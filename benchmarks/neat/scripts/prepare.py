#!/usr/bin/env python3
"""Prepare a NEAT deployment and check that it is ready for measurement."""
import argparse
import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evidence import Collector, committee_ready, committee_settings, save_evidence
from rpc import Subscriptions, command, evm_acceptance_address, integer, rpc, subscription_plan
from transfers import (check_mainnet_config, finalized_head, require_w1_committee, source_subscription_plan,
                       stable_committee_snapshot)
from protocol import DEV_KEY, SOLANA_DEVNET_GENESIS, public_solana_signer
from solana_wire import base58_decode, base58_encode

REPO = Path(__file__).resolve().parents[3]
EXPECTED_OWNER = '0x82144e003d7c24e733f5ed77ed7dc6e1d38351e1'
EXPECTED_CHAINS = dict(ethereum=11155111, arbitrum=421614, avalanche=43113, base=84532, bsc=97)
DEFAULT_NODE_TARGET = 300_000_000_000_000  # 0.0003 native token per node, only for this pilot.

AUTHORITY = 'KEPAZvnDydg6QBiLcXYfrt8XNYcNWgWf1FaV5wf9xHE'
LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111'
NODE_IDS = [
    'Node-ve3tav5jw5ico7or34gcb6ni7rtmd35uokriuijygabd3tsltd7fj6ia',
    'Node-j3fcdy5twah7csa6pr4jhgxcvszycxdms2hsen5m7lrvtezqlv52cqaa',
    'Node-2folhfgf4kuyfdenaq3l4dnamv7yxrnqq3zbp64thfa5esqgxhv6wzqa',
    'Node-oq2lcra5u4ksufzsv2ciqbl56dkp5c653ikzkx3lh62tai566d7dseia',
]
NODE_TARGET = 2_000_000


def build_binaries():
    target = REPO / 'target'
    scratch = target / 'neat-build'
    output = target / 'neat-bin'
    target.mkdir(exist_ok=True)
    # Keep the lock across cleanup, compilation and publication. The OS
    # releases it even if an interrupted build leaves scratch files behind.
    with (target / '.neat-build.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit('A NEAT native build is already running') from None
        if scratch.exists():
            shutil.rmtree(scratch)
        scratch.mkdir()
        try:
            build_env = {**os.environ, 'CARGO_TARGET_DIR': str(scratch), 'CARGO_BUILD_BUILD_DIR': str(scratch)}
            subprocess.run(
                ['cargo', 'build', '--locked', '--release', '--target-dir', str(scratch),
                 '-p', 'lyquor-node', '--bin', 'lyquor', '-p', 'shaker', '--bin', 'shaker'],
                cwd=REPO, env=build_env, pass_fds=(lock.fileno(),), check=True,
            )
            binaries = [scratch / 'release' / name for name in ('lyquor', 'shaker')]
            for binary in binaries:
                if not binary.is_file():
                    raise SystemExit(f'Expected native executable at {binary}')
            output.mkdir(exist_ok=True)
            for binary in binaries:
                binary.replace(output / binary.name)
            print(f'NEAT binaries: {output}', flush=True)
        finally:
            shutil.rmtree(scratch)


def write_config():
    def env(name):
        return os.environ[name]

    source, destination = env("SOURCE"), env("DESTINATION")
    network = os.environ.get("NETWORK", "local")
    if network not in ("local", "public_testnet", "mainnet"):
        raise ValueError("NETWORK must be local, public_testnet or mainnet")
    mainnet = network == "mainnet"

    def deployment_field(name):
        return os.environ.get(name, "") if mainnet else env(name)

    source_svm = source == "solana"
    dest_svm = destination == "solana"
    remote_verifier = os.environ.get("NEAT_REMOTE_EVM_VERIFIER")
    sequence_role = os.environ.get("NEAT_SEQUENCE_ROLE") or (
        "source_evm" if (remote_verifier and not source_svm) or (mainnet and dest_svm) else "auxiliary_evm" if dest_svm else "destination_evm")
    if remote_verifier and dest_svm:
        raise ValueError("An EVM Receiver requires an EVM destination")
    if (sequence_role == "source_evm" and (source_svm or not (remote_verifier or dest_svm)) or
            sequence_role == "destination_evm" and (dest_svm or (remote_verifier and not source_svm)) or
            sequence_role == "auxiliary_evm" and not dest_svm or
            sequence_role not in ("source_evm", "destination_evm", "auxiliary_evm")):
        raise ValueError("Sequence backend role does not match the source and destination")
    sequence_rpc = env("SOURCE_HTTP") if sequence_role == "source_evm" else env("DEST_HTTP")
    sequence_ws = os.environ.get("SOURCE_WS" if sequence_role == "source_evm" else "DEST_WS")
    node_endpoints = os.environ.get("NEAT_NODE_ENDPOINTS")
    if (mainnet or sequence_role == "source_evm") and not node_endpoints:
        raise ValueError("Set NEAT_NODE_ENDPOINTS to the sequencing nodes' WebSocket URLs")
    size = int(os.environ.get("NEAT_COMMITTEE_SIZE", "4"))
    config = dict(
        network=network,
        rpc_transport=json.loads(os.environ["NEAT_RPC_TRANSPORT"]) if os.environ.get("NEAT_RPC_TRANSPORT") else None,
        schema_version=4, observation_mode="finalized_snapshot", metric="finalized_batch_t2_subscription_observed", committee_size=size, threshold=2 * size // 3 + 1, payload_bytes=256,
        source=dict(name=source, family="svm" if source_svm else "evm", rpc=env("SOURCE_HTTP"),
                    ws=os.environ.get("SOURCE_WS") or None,
                    identity=env("SOURCE_IDENTITY"), contract=deployment_field("SOURCE_CONTRACT"),
                    authority=deployment_field("SOURCE_AUTHORITY"),
                    confirmations=None if mainnet else int(env("CONFIRMATIONS")),
                    confirmation_policy="finalized",
                    **({"compute_unit_limit": 600_000} if source_svm else
                       {"gas_price_floor_wei": int(os.environ.get("NEAT_SOURCE_GAS_PRICE_WEI", "0")),
                        "gas_estimation_block": "latest" if network == "public_testnet" else "automatic"})),
        destination=dict(name=destination, family="svm" if dest_svm else "evm",
                         rpc=env("SOLANA_RPC") if dest_svm else env("DEST_HTTP"),
                         ws=(os.environ.get("NEAT_SOLANA_WS") if dest_svm else
                             env("DEST_WS") if remote_verifier else os.environ.get("DEST_WS")),
                         **({"verifier": remote_verifier} if remote_verifier else {"sink": deployment_field("SINK")}),
                         identity=env("SOLANA_GENESIS") if dest_svm else str(integer(rpc(env("DEST_HTTP"), "eth_chainId", []))),
                         program=deployment_field("SVM_PROGRAM"), account=deployment_field("SVM_ACCOUNT"),
                         seq_id=deployment_field("SEQ_ID"),
                         acceptance_policy="confirmed" if dest_svm else "included_success"),
        sequence_backend=dict(rpc=sequence_rpc, websocket=sequence_ws, chain_id=integer(rpc(sequence_rpc, "eth_chainId", [])),
                              role=sequence_role,
                              block_time_seconds=float(env("BLOCK_TIME")) if network == "local" else None),
        endpoint=env("DEMO_PRIMARY_WS"), lyquid_contract=env("LYQUID_CONTRACT"), lyquid_target=env("LYQUID_TARGET"),
        node_endpoints=(node_endpoints.split(",") if node_endpoints else
                        [f"ws://127.0.0.1:{10087 + 1000*i}/ws" for i in range(size)]),
        topic_hash=command("cast", "keccak", "facts"),
        messages=int(env("MESSAGES")), warmup=0, timeout=float(env("TIMEOUT")),
        message_topic=command("cast", "keccak", "Message(bytes32,bytes)"),
        accepted_topic=command("cast", "keccak", "Accepted(bytes32,bytes32)"),
        git_commit=command("git", "rev-parse", "HEAD"),
        git_dirty=bool(command("git", "status", "--porcelain")),
        versions={tool: command(tool, "--version") for tool in ("lyquor", "shaker", "forge", "cast") +
                  (("anvil",) if not mainnet else ())},
    )
    if remote_verifier:
        dest = config["destination"]
        dest["signing_domain"] = command("cast", "call", "--rpc-url", dest["rpc"], remote_verifier,
                                         "signingDomain(bytes32)(bytes32)", dest["seq_id"])
        dest["oracle_key"] = command("cast", "call", "--rpc-url", dest["rpc"], remote_verifier,
                                     "oracleKey(bytes32,bytes32)(bytes32)", dest["seq_id"], config["topic_hash"])
    if not dest_svm and (broadcast := os.environ.get("LYQUOR_ETH_BROADCAST_CONCURRENCY")):
        config["evm_broadcast_concurrency"] = int(broadcast)
        if not 1 <= config["evm_broadcast_concurrency"] <= 100:
            raise ValueError("LYQUOR_ETH_BROADCAST_CONCURRENCY must be in 1..=100")
    committee_settings(config)
    if mainnet:
        check_mainnet_config(config, rpc)
    print(json.dumps(config, indent=2))


def mainnet_payer_balances(config, payers):
    balances = []
    for role, address, minimum in payers:
        if role not in ('source', 'destination'):
            raise ValueError('payer role must be source or destination')
        minimum = int(minimum)
        if minimum <= 0:
            raise ValueError('payer minimum must be positive in wei or lamports')
        chain = config[role]
        if chain['family'] == 'evm':
            if not re.fullmatch(r'0x[0-9a-fA-F]{40}', address):
                raise ValueError('expected a public EVM payer address')
            balance = integer(rpc(chain['rpc'], 'eth_getBalance', [address, 'latest']))
            unit = 'wei'
        else:
            if not 32 <= len(address) <= 44 or len(base58_decode(address)) != 32:
                raise ValueError('expected a public Solana payer address')
            balance = rpc(chain['rpc'], 'getBalance', [address, {'commitment': 'finalized'}])['value']
            unit = 'lamports'
        balances.append(dict(role=role, chain=chain['name'], address=address, unit=unit,
                             balance=balance, minimum=minimum, sufficient=balance >= minimum))
    return balances


def mainnet_preflight(config_path, payers):
    config = json.loads(config_path.read_text())
    if config.get('network') != 'mainnet':
        raise ValueError('mainnet preflight requires a mainnet W1 run.json')
    if not any(role == 'destination' for role, _, _ in payers):
        raise ValueError('provide at least one destination payer and its minimum balance')
    check_mainnet_config(config, rpc)
    size, threshold = committee_settings(config)
    source, dest = config['source'], config['destination']
    height = finalized_head(source, rpc)
    backend = config['sequence_backend']
    if rpc(backend['rpc'], 'eth_getCode', [config['lyquid_contract'], 'latest']) in ('0x', None):
        raise ValueError('Lyquid companion has no code on the sequence backend')
    if dest['family'] == 'evm':
        if rpc(dest['rpc'], 'eth_getCode', [evm_acceptance_address(dest), 'latest']) in ('0x', None):
            raise ValueError('certificate acceptance contract has no code on the destination')
    else:
        program = rpc(dest['rpc'], 'getAccountInfo', [dest['program'], dict(encoding='base64', commitment='finalized')])
        if not program['value'] or not program['value']['executable']:
            raise ValueError('Solana receiver program is not executable on the destination')
        solana_helper().check_v1(dest['rpc'])
    balances = mainnet_payer_balances(config, payers)
    snapshot = stable_committee_snapshot(Collector(config, rpc, command))
    require_w1_committee(config, snapshot, size, threshold)
    message_id = '0x' + '00' * 32
    plan = source_subscription_plan(source) + subscription_plan(config, message_id)[1:]
    subscriptions = Subscriptions(config, message_id, plan=plan).start()
    subscriptions.close()
    state = snapshot['destination_oracle']['state']
    report = dict(network='mainnet', source=source['name'], destination=dest['name'],
                  source_finalized_height=height, subscriptions_acknowledged=True,
                  epoch=state['epoch'], config_hash=state['config_hash'], committee_size=size, threshold=threshold,
                  payer_balances=balances, ready_to_run=all(payer['sufficient'] for payer in balances))
    print(json.dumps(report, indent=2))
    if not report['ready_to_run']:
        raise SystemExit(1)


def budget_policy(chains, reserves, nodes, best_effort):
    required = dict(reserves)
    if best_effort:
        # User-authorized partial preparation: enough for the immediate top-ups
        # and their transfer gas, without claiming the full deployment is funded.
        required['destination'] = sum(n['topup_wei'] for n in nodes) + 21_000 * sum(n['topup_wei'] > 0 for n in nodes) * chains['destination']['gas_price_wei']
    ready = all(v['balance_wei'] >= required[role] and v['nonce_latest'] == v['nonce_pending'] for role, v in chains.items())
    return ready, required


def checked_key(name):
    key = os.environ.get(name, '')
    if not key or key.removeprefix('0x').lower() == DEV_KEY[2:].lower():
        raise ValueError(f'{name}: missing signer or unsafe Anvil signer')
    return key


def preflight(fund_nodes):
    source, destination = os.environ['SOURCE'], os.environ['DESTINATION']
    sequence_chain = os.environ.get('SEQUENCE_CHAIN', destination)
    urls = dict(source=os.environ['SOURCE_HTTP'], destination=os.environ['DEST_HTTP'])
    source_svm = source == 'solana'
    keys = dict(destination=checked_key('DEST_DEPLOYER_KEY'))
    if not source_svm:
        keys['source'] = checked_key('SOURCE_DEPLOYER_KEY')
    owners = {role: command('cast', 'wallet', 'address', '--private-key', key) for role, key in keys.items()}
    if any(address.lower() != EXPECTED_OWNER for address in owners.values()):
        raise ValueError('Deployer differs from the user-authorized MetaMask address')
    if source_svm:
        authority = os.environ['SOURCE_AUTHORITY']
        public_solana_signer(authority)
        if rpc(urls['source'], 'getGenesisHash', []) != SOLANA_DEVNET_GENESIS:
            raise ValueError('source: wrong Solana devnet genesis')
        source_lamports = rpc(urls['source'], 'getBalance', [authority, {'commitment': 'finalized'}])['value']
        # No source program deployment: only fee-paying zero-SOL Memo messages.
        solana_reserve = max(1_000_000, 50_000*(int(os.environ['MESSAGES'])+int(os.environ['WARMUP'])))
    for role, chain in (('source', source), ('destination', sequence_chain)):
        if source_svm and role == 'source':
            continue
        if integer(rpc(urls[role], 'eth_chainId', [])) != EXPECTED_CHAINS[chain]:
            raise ValueError(f'{role}: wrong chain ID')
    node_target = DEFAULT_NODE_TARGET
    best_effort = os.environ.get('NEAT_BEST_EFFORT_BUDGET', '0') == '1'
    nodes = []
    for index in range(4):
        key = checked_key(f'SUBMITTER_KEY_{index}')
        address = command('cast', 'wallet', 'address', '--private-key', key)
        if address.lower() in {a.lower() for a in owners.values()} | {n['address'].lower() for n in nodes}:
            raise ValueError('Submitter addresses must be distinct from each other and the deployer')
        balance = integer(rpc(urls['destination'], 'eth_getBalance', [address, 'latest']))
        nodes.append(dict(index=index, address=address, balance_wei=balance, topup_wei=max(0, node_target-balance)))
    chains = {}
    for role in keys:
        address, url = owners[role], urls[role]
        latest = integer(rpc(url, 'eth_getTransactionCount', [address, 'latest']))
        pending = integer(rpc(url, 'eth_getTransactionCount', [address, 'pending']))
        quoted_price = integer(rpc(url, 'eth_gasPrice', []))
        floor_name = 'NEAT_DEST_GAS_PRICE_WEI' if role == 'destination' else 'NEAT_SOURCE_GAS_PRICE_WEI'
        floor = int(os.environ.get(floor_name, '0'))
        if floor < 0:
            raise ValueError(f'{floor_name} must be nonnegative')
        chains[role] = dict(address=address, rpc=url, balance_wei=integer(rpc(url, 'eth_getBalance', [address, 'latest'])),
                            nonce_latest=latest, nonce_pending=pending, rpc_gas_price_wei=quoted_price,
                            gas_price_floor_wei=floor, gas_price_wei=max(quoted_price, floor))
    estimates = {}
    for role, contract in (('source', 'Source'), ('destination', 'Sink')):
        if source_svm and role == 'source':
            continue
        if destination == 'solana' and role == 'destination':
            continue
        bytecode = json.loads((REPO/'target/neat-forge/out'/f'{contract}.sol'/f'{contract}.json').read_text())['bytecode']['object']
        estimates[contract] = integer(rpc(urls[role], 'eth_estimateGas', [{'from': owners[role], 'data': bytecode if bytecode.startswith('0x') else '0x'+bytecode}, 'latest']))
    # Reserve, not an exact gas estimate for the complete NEAT bootstrap.
    reserves = dict(destination=30_000_000*max(chains['destination']['gas_price_wei'], 1)*3 + sum(n['topup_wei'] for n in nodes))
    if not source_svm:
        reserves['source'] = (estimates['Source'] + 100_000 * (int(os.environ['MESSAGES'])+int(os.environ['WARMUP'])))*chains['source']['gas_price_wei']*3
    ready, required_balances = budget_policy(chains, reserves, nodes, best_effort)
    if source_svm:
        ready = ready and source_lamports >= solana_reserve
        chains['source'] = dict(address=authority, rpc=urls['source'], balance_lamports=source_lamports,
                                genesis_hash=SOLANA_DEVNET_GENESIS, signer_public_key_verified=True,
                                nonce_semantics='recent_blockhash_not_evm_nonce')
    report = dict(checked_at_utc=datetime.now(timezone.utc).isoformat(), source=source, destination=destination,
                  evm_sequence_chain=sequence_chain,
                  accounts=chains, submitters=nodes, deployment_gas_estimates=estimates, conservative_reserve_wei=reserves,
                  reserve_is_not_complete_deployment_estimate=True, ready_to_run=ready, transactions_sent=[],
                  budget_policy='best_effort_existing_balance' if best_effort else 'conservative_full_round',
                  required_balances_wei=required_balances, node_target_wei=node_target)
    if source_svm:
        report['conservative_reserve_lamports'] = {'source': solana_reserve}
    if fund_nodes:
        if not ready:
            raise ValueError('Funds/nonce checks failed; no funding sent')
        for node in nodes:
            if node['topup_wei']:
                fee_args = ['--legacy', '--gas-price', str(chains['destination']['gas_price_wei'])] if os.environ.get('NEAT_DEST_GAS_PRICE_WEI') else []
                receipt = json.loads(command('cast','send','--rpc-url',urls['destination'],'--private-key',keys['destination'],
                                             *fee_args,'--value',str(node['topup_wei']),'--json',node['address'],timeout=180))
                if integer(receipt['status']) != 1:
                    raise ValueError('Node funding reverted; stop and inspect chain')
                report['transactions_sent'].append(dict(address=node['address'],value_wei=node['topup_wei'],receipt=receipt))
                # Persist each success immediately; never lose the partial funding journal.
                Path(os.environ['WORK_DIR'],'node-funding-progress.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report, indent=2))


def verify_program(program, program_account, programdata_account, binary):
    if not program_account or program_account['owner'] != LOADER or not program_account['executable']:
        raise ValueError('Receiver is not an executable upgradeable program')
    raw = base64.b64decode(program_account['data'][0], validate=True)
    if len(raw) != 36 or raw[:4] != (2).to_bytes(4, 'little'):
        raise ValueError('Invalid receiver Program account')
    address = base58_encode(raw[4:])
    if not programdata_account or programdata_account['owner'] != LOADER or programdata_account['executable']:
        raise ValueError('Invalid receiver ProgramData owner/type')
    data = base64.b64decode(programdata_account['data'][0], validate=True)
    if (len(data) < 45 + len(binary) or data[:4] != (3).to_bytes(4, 'little') or
            data[45:45+len(binary)] != binary or any(data[45+len(binary):])):
        raise ValueError('Deployed receiver bytecode differs from the local SBF artifact')
    return dict(program=program, programdata_address=address, binary_sha256=hashlib.sha256(binary).hexdigest(),
                programdata_sha256=hashlib.sha256(data).hexdigest(), executable_bytes_match=True)


def solana_helper():
    path = REPO/'benchmarks/neat/scripts/solana.py'
    spec = importlib.util.spec_from_file_location('svm_probe', path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def solana_preflight():
    url, program = os.environ['SOLANA_RPC'], os.environ['SVM_PROGRAM']
    authority = os.environ['NEAT_SOLANA_AUTHORITY']
    if authority != AUTHORITY or command('solana', 'address') != authority:
        raise ValueError('Solana authority differs from the previously authorized CLI wallet')
    if command('solana', 'address', '--keypair', os.environ['NEAT_SOLANA_KEYPAIR']) != authority:
        raise ValueError('Funding keypair differs from the authorized wallet')
    if rpc(url, 'getGenesisHash', []) != SOLANA_DEVNET_GENESIS:
        raise ValueError('Not Solana devnet')
    helper = solana_helper()
    helper.check_v1(url)
    account = rpc(url, 'getAccountInfo', [program, dict(encoding='base64', commitment='finalized')])
    if not account['value']:
        raise ValueError('Receiver program is not deployed on devnet')
    data = base64.b64decode(account['value']['data'][0], validate=True)
    if len(data) != 36:
        raise ValueError('Invalid Program account size')
    programdata_address = base58_encode(data[4:36])
    programdata = rpc(url, 'getAccountInfo', [programdata_address, dict(encoding='base64', commitment='finalized')])
    binary = (REPO/'toolchain/solana/target/deploy/lyquor_solana_oracle.so').read_bytes()
    verified = verify_program(program, account['value'], programdata['value'], binary)
    rent = rpc(url, 'getMinimumBalanceForRentExemption', [8192])
    nodes = []
    for node in NODE_IDS:
        address = helper.node_pubkey(node)
        balance = rpc(url, 'getBalance', [address, dict(commitment='finalized')])['value']
        nodes.append(dict(node_id=node, address=address, balance_lamports=balance, topup_lamports=max(0, NODE_TARGET-balance)))
    balance = rpc(url, 'getBalance', [authority, dict(commitment='finalized')])['value']
    reserve = rent + sum(n['topup_lamports'] for n in nodes) + 200_000
    report = dict(checked_at_utc=datetime.now(timezone.utc).isoformat(), authority=authority, rpc=url,
                  genesis=SOLANA_DEVNET_GENESIS, v1_probe_decoded=True, receiver=verified,
                  raw_program_account=account, raw_programdata_account=programdata,
                  balance_lamports=balance, oracle_account_rent_lamports=rent,
                  conservative_reserve_lamports=reserve, ready_to_run=balance >= reserve,
                  node_payers=nodes, transactions=[])
    report['ready_to_run'] = report['ready_to_run'] and all(n['topup_lamports'] == 0 for n in nodes)
    (Path(os.environ['WORK_DIR'])/'solana-preflight-raw.json').write_text(json.dumps(report, indent=2)+'\n')
    # Raw program bytes are retained in the saved report, not repeated in console logs.
    report.pop('raw_programdata_account')
    print(json.dumps(report, indent=2))
    if not report['ready_to_run']:
        raise SystemExit('Insufficient devnet authority or node-payer SOL; no transaction sent')


def solana_mainnet_plan(args):
    """Read-only preparation: public addresses only, never sign or broadcast."""
    genesis = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
    if not 1 <= args.directions <= 4 or not 1 <= args.messages <= 127:
        raise ValueError('Use 1..4 directions and 1..127 messages per fresh epoch (advance consumes one nonce)')
    for address in [args.authority, args.program, *args.payer]:
        if address and len(base58_decode(address)) != 32:
            raise ValueError('Expected a 32-byte Solana public address')
    if rpc(args.rpc, 'getGenesisHash', []) != genesis:
        raise ValueError('RPC is not Solana mainnet; no transaction sent')
    solana_helper().check_v1(args.rpc)
    report = dict(checked_at_utc=datetime.now(timezone.utc).isoformat(), network='mainnet',
                  genesis=genesis, v1_probe_decoded=True, transactions_sent=0,
                  ready_to_run=False, messages_per_direction=args.messages, directions=args.directions,
                  nonce_capacity_per_epoch=128, nonces_required_per_fresh_direction=args.messages+1,
                  authority=args.authority, program=args.program, payers=[], receiver=None,
                  remaining_checks=['complete 11-of-16 transaction simulation',
                                    'source authorization and independent destination accounts',
                                    'first epoch synchronization and one-message acceptance check'])
    # Rent is a refundable storage deposit, not the expected transaction fee.
    account_rent = rpc(args.rpc, 'getMinimumBalanceForRentExemption', [8192])
    # The receiver keeps its 8-byte retirement marker at the same PDA.
    retired_rent = rpc(args.rpc, 'getMinimumBalanceForRentExemption', [8])
    report['storage_deposit_lamports'] = dict(per_direction=account_rent,
                                            all_directions=account_rent*args.directions,
                                            retained_per_retired_direction=retired_rent,
                                            refundable_per_direction=account_rent-retired_rent)
    if args.binary:
        binary = args.binary.read_bytes()
        if not binary.startswith(b'\x7fELF'):
            raise ValueError('Receiver artifact is not ELF')
        report['binary'] = dict(bytes=len(binary), sha256=hashlib.sha256(binary).hexdigest())
        # Upgradeable loader metadata: Program=36, ProgramData=45, Buffer=37.
        # Exact-size allocation only; deployment tool may choose additional capacity.
        report['storage_deposit_lamports'].update({
            name: rpc(args.rpc, 'getMinimumBalanceForRentExemption', [size])
            for name, size in [('program', 36), ('programdata_exact_size', 45+len(binary)),
                               ('temporary_buffer_exact_size', 37+len(binary))]})
        deposits = report['storage_deposit_lamports']
        # Loader-v3 drains the buffer to the payer BEFORE creating ProgramData.
        # Count that capital once, not as two simultaneous full-size deposits.
        deposits['fresh_deployment_peak_exact_size'] = (
            deposits['program'] + max(deposits['programdata_exact_size'],
                                      deposits['temporary_buffer_exact_size']) + deposits['all_directions'])
        deposits['retained_after_deploy_exact_size'] = (
            deposits['program'] + deposits['programdata_exact_size'] + deposits['all_directions'])
        report['deployment_allocation'] = 'exact ELF length; buffer funds reused by loader-v3; no doubled capacity'
    elif args.program:
        raise ValueError('--program requires --binary to verify deployed bytecode')
    if args.program:
        account = rpc(args.rpc, 'getAccountInfo', [args.program, dict(encoding='base64', commitment='finalized')])['value']
        if not account:
            raise ValueError('Requested receiver program is not deployed')
        raw = base64.b64decode(account['data'][0], validate=True)
        if len(raw) != 36 or raw[:4] != (2).to_bytes(4, 'little'):
            raise ValueError('Invalid upgradeable Program account')
        data = rpc(args.rpc, 'getAccountInfo', [base58_encode(raw[4:]),
                                              dict(encoding='base64', commitment='finalized')])['value']
        report['receiver'] = verify_program(args.program, account, data, binary)
        raw_data = base64.b64decode(data['data'][0], validate=True)
        if raw_data[12] not in (0, 1):
            raise ValueError('Invalid upgrade authority encoding')
        upgrade_authority = base58_encode(raw_data[13:45]) if raw_data[12] else None
        report['receiver']['upgrade_authority'] = upgrade_authority
        if args.authority and upgrade_authority != args.authority:
            raise ValueError('Receiver upgrade authority differs from --authority')
    for address in sorted(set(args.payer + ([args.authority] if args.authority else []))):
        balance = rpc(args.rpc, 'getBalance', [address, dict(commitment='finalized')])['value']
        report['payers'].append(dict(address=address, balance_lamports=balance))
    report['transaction_fee_budget_lamports'] = None
    report['budget_note'] = 'Storage deposits only; fees and funding shortfall require full transaction simulation and an authorized deployment payer.'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))
    return report


def wait_for_committee(config_path):
    config = json.loads(config_path.read_text())
    size, threshold = committee_settings(config)
    collector = Collector(config, rpc, command)
    deadline = time.monotonic() + 180
    while True:
        snapshot = collector.committees()
        destination = snapshot['destination_oracle']['state']
        if committee_ready(snapshot, size, threshold):
            save_evidence(config_path.parent / 'initialization-evidence', 'ready', snapshot)
            print(f'All {size} source views match destination epoch', destination['epoch'])
            break
        if time.monotonic() >= deadline:
            save_evidence(config_path.parent / 'initialization-evidence', 'not-ready', snapshot)
            raise SystemExit('Source/destination committee mismatch; no business message sent')
        time.sleep(2)


def stop_run(parent, root):
    # Bash defers its TERM trap while waiting for a foreground command. Stop
    # that command too, so it cannot send another benchmark transaction.
    try:
        processes = subprocess.check_output(['ps', '-axo', 'pid=,ppid='], text=True)
    except (OSError, subprocess.CalledProcessError):
        # Still stop the nodes and request normal shell cleanup if process
        # inventory is unavailable in a restricted environment.
        processes = '\n'.join(f'{p.read_text().strip()} {parent}' for p in root.glob('node*/pid'))
    children = {}
    for line in processes.splitlines():
        pid, ppid = map(int, line.split())
        children.setdefault(ppid, []).append(pid)
    descendants = []

    def visit(pid):
        for child in children.get(pid, []):
            if child == os.getpid():
                continue
            visit(child)
            descendants.append(child)

    visit(parent)
    for pid in [parent, *descendants]:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def watch_catchup(parent, root):
    patterns = ('slot crawler sync failed', 'refusing to overwrite persisted Lyquid logs')
    while True:
        for i in range(4):
            path = root / f'node{i}/lyquor.log'
            if not path.exists():
                continue
            for line in path.read_text(errors='replace').splitlines():
                if any(pattern in line for pattern in patterns):
                    report = dict(node=i, reason=line, action='stop_this_run_and_redeploy_fresh_lyquid', reuse_database=False)
                    (root / 'catchup-error.json').write_text(json.dumps(report, indent=2) + '\n')
                    print(f'Node {i} catch-up error: stop this run; use a fresh deployment.', flush=True)
                    stop_run(parent, root)
                    raise SystemExit(1)
        try:
            os.kill(parent, 0)
        except ProcessLookupError:
            break
        time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('build', help='clean build of lyquor and shaker, retaining only the binaries')
    commands.add_parser('config', help='write the runner configuration as JSON')
    check = commands.add_parser('preflight', help='check testnet funding or inspect a deployed mainnet W1 direction')
    mode = check.add_mutually_exclusive_group()
    mode.add_argument('--config', type=Path, help='read-only preflight for a mainnet W1 run.json')
    mode.add_argument('--fund-nodes', action='store_true', help='send the required testnet EVM node top-ups')
    check.add_argument('--payer', nargs=3, action='append', default=[], metavar=('ROLE', 'ADDRESS', 'MINIMUM'),
                       help='mainnet public payer and minimum balance (wei or lamports); repeat for each payer')
    commands.add_parser('solana-preflight', help='check the deployed Solana receiver and fee payers')
    svm = commands.add_parser('solana-mainnet-plan', help='read-only mainnet compatibility, receiver and storage-deposit checks')
    svm.add_argument('--rpc', required=True)
    svm.add_argument('--output', type=Path, required=True)
    svm.add_argument('--binary', type=Path)
    svm.add_argument('--program', help='existing receiver program to verify, if any')
    svm.add_argument('--authority', help='public deployment/upgrade authority; no keypair required')
    svm.add_argument('--payer', action='append', default=[], help='public transaction fee payer; repeat if needed')
    svm.add_argument('--directions', type=int, default=4)
    svm.add_argument('--messages', type=int, default=100)
    wait = commands.add_parser('wait', help='wait for the nodes and target committee to agree')
    wait.add_argument('config', type=Path)
    watch = commands.add_parser('watch', help='stop the deployment on a catch-up or replay error')
    watch.add_argument('parent', type=int)
    watch.add_argument('directory', type=Path)
    args = parser.parse_args()

    match args.command:
        case 'build':
            try:
                build_binaries()
            except subprocess.CalledProcessError as error:
                raise SystemExit(error.returncode) from None
        case 'config':
            write_config()
        case 'preflight':
            if args.config:
                mainnet_preflight(args.config, args.payer)
            else:
                if args.payer or os.environ.get('NETWORK') == 'mainnet':
                    check.error('mainnet preflight and --payer require --config')
                preflight(args.fund_nodes)
        case 'solana-preflight':
            solana_preflight()
        case 'solana-mainnet-plan':
            solana_mainnet_plan(args)
        case 'wait':
            wait_for_committee(args.config)
        case 'watch':
            watch_catchup(args.parent, args.directory)


if __name__ == '__main__':
    main()
