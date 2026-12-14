"""Prepare and simulate Ethereum-source deployment; never signs or broadcasts."""
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import urllib.request
import urllib.error

ROOT = Path('/home/ccclr0302/neat-fourchain')
OUT = ROOT / 'upgrades/ethereum-source-20261121'
OWNER = '0x82144e003d7c24e733f5ed77ed7dc6e1d38351e1'
CAST = '/home/ccclr0302/.foundry/bin/cast'
ETH_RPC = 'https://ethereum-rpc.publicnode.com'
SOL_RPC = 'https://solana-rpc.publicnode.com'
GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
PROGRAM = 'HxnHoaqHEM1SSnx7sjKMb92c9MxTEeeoDYYE3xbB8h3E'
AUTHORITY = 'GqCiTf7BtmCigMGiaMKj7bRvJmDpEwgSC7vQ4zfjcJdj'
ZERO = '0x' + '00' * 20
PROVIDERS = {
    'bsc': 'https://bsc-rpc.publicnode.com',
    'base': 'https://base-rpc.publicnode.com',
    'arbitrum': 'https://arbitrum-one-rpc.publicnode.com',
    'avalanche': 'https://api.avax.network/ext/bc/C/rpc',
}
IDS = {'bsc': 56, 'base': 8453, 'arbitrum': 42161, 'avalanche': 43114}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def read(p):
    return json.loads(Path(p).read_text())


def save(name, value):
    p = OUT / name
    tmp = p.with_suffix('.next')
    tmp.write_text(json.dumps(value, indent=2) + '\n')
    tmp.replace(p)


_VALIDATED_RPCS = set()


def rpc(url, method, params):
    alternatives = {
        ETH_RPC: (1, [ETH_RPC, 'https://ethereum.publicnode.com', 'https://eth.drpc.org']),
        PROVIDERS['bsc']: (56, [PROVIDERS['bsc'], 'https://bsc-dataseed.bnbchain.org']),
        PROVIDERS['base']: (8453, [PROVIDERS['base'], 'https://mainnet.base.org']),
        PROVIDERS['arbitrum']: (42161, ['https://arb1.arbitrum.io/rpc', PROVIDERS['arbitrum']]),
        'https://arb1.arbitrum.io/rpc': (42161, ['https://arb1.arbitrum.io/rpc', PROVIDERS['arbitrum']]),
        PROVIDERS['avalanche']: (43114, [PROVIDERS['avalanche'], 'https://avalanche-c-chain-rpc.publicnode.com']),
        SOL_RPC: (GENESIS, [SOL_RPC, 'https://api.mainnet-beta.solana.com']),
    }
    identity, urls = alternatives.get(url, (None, [url]))
    # A failed broadcast must be reconciled by its saved hash, never replayed here.
    if method in ('sendTransaction', 'eth_sendRawTransaction', 'eth_sendTransaction'):
        urls = [url]
    def request(endpoint, name, args):
        body = json.dumps(dict(jsonrpc='2.0', id=1, method=name, params=args)).encode()
        req = urllib.request.Request(endpoint, data=body, headers={'Content-Type': 'application/json',
                                                                  'User-Agent': 'curl/8.5.0'})
        with urllib.request.urlopen(req, timeout=45 if name == 'eth_simulateV1' else 15) as response:
            answer = json.load(response)
        if 'error' in answer:raise ValueError(f'{name}: {answer["error"]}')
        return answer['result']
    last = None
    for endpoint in urls:
        try:
            if identity is not None and endpoint not in _VALIDATED_RPCS:
                observed = request(endpoint, 'eth_chainId' if isinstance(identity, int) else 'getGenesisHash', [])
                assert (int(observed, 16) if isinstance(identity, int) else observed) == identity
                _VALIDATED_RPCS.add(endpoint)
            return request(endpoint, method, params)
        except (urllib.error.URLError, TimeoutError) as error:
            last = error
    raise RuntimeError(f'{method}: all configured providers unavailable ({type(last).__name__})') from None


def cast(*args):
    return subprocess.check_output([CAST, *args], text=True, env={**os.environ, 'NO_DNA': '1'}).strip()


def main():
    os.umask(0o077)
    OUT.mkdir(exist_ok=True)
    assert not (OUT / 'deployment-plan.json').exists(), 'Preserve existing plan; reconcile before preparing again'
    assert int(rpc(ETH_RPC, 'eth_chainId', []), 16) == 1
    nonce = int(rpc(ETH_RPC, 'eth_getTransactionCount', [OWNER, 'latest']), 16)
    assert nonce == int(rpc(ETH_RPC, 'eth_getTransactionCount', [OWNER, 'pending']), 16), 'Owner has pending transactions'
    plan = read(ROOT / 'plans.json')
    nodes = plan['nodes']
    assert len(nodes) == 16 and len({n['node_id'] for n in nodes}) == 16
    node_keys = []
    for node in nodes:
        key = base64.b32decode(node['node_id'].removeprefix('Node-'), casefold=True)[:32]
        assert len(key) == 32
        node_keys.append('0x' + key.hex())
    arrays = '[' + ','.join(node_keys) + ']'
    labels = ['oracle-library', 'ed25519-library', 'bartender', 'neat-lyquid']
    addresses = {name: cast('compute-address', OWNER, '--nonce', str(nonce + i)).split()[-1].lower()
                 for i, name in enumerate(labels)}
    for address in addresses.values():
        assert rpc(ETH_RPC, 'eth_getCode', [address, 'latest']) == '0x', 'Predicted address already has code'
    old = {name: read(ROOT / f'deployments/avalanche/{name}.receipt.json')['contractAddress'].lower()
           for name in labels}

    def replace_public_addresses(data):
        value = data.lower()
        for name, address in old.items():
            value = value.replace(address[2:], addresses[name][2:])
        return value

    entries = []

    def item(label, data, description, to=None, creates=None):
        row = dict(label=label, fromAddress=OWNER, chainId='0x1', type='0x2', value='0x0',
                   data=data, nonce=hex(nonce + len(entries)), description=description)
        if to:
            row['to'] = to
        if creates:
            row['creates'] = creates
        entries.append(row)

    for name, title in zip(labels[:3], ('部署 Oracle 库', '部署 Ed25519 验签库', '部署 Ethereum Bartender')):
        tx = read(ROOT / f'deployments/avalanche/{name}.transaction.json')
        item('deploy-' + name, replace_public_addresses(tx['input']), title, creates=addresses[name])
    upgrade = read(ROOT / 'upgrades/arbitrum-solana/upgrade.json')
    pack_path = Path(upgrade['pack_path'])
    assert hashlib.sha256(pack_path.read_bytes()).hexdigest() == upgrade['pack_sha256']
    pack = read(pack_path)
    code = '0x' + bytes(pack['evm_deployment']).hex()
    digest = '0x' + pack['digest']['digest'].removeprefix('0x')
    assert digest == upgrade['image_digest']
    constructor = cast('abi-encode', 'f(address,address,bytes32,string,address[])',
                       addresses['bartender'], ZERO, digest, '', '[]')
    item('deploy-neat-lyquid', code + constructor[2:], '部署新的 Ethereum NEAT companion',
         creates=addresses['neat-lyquid'])
    binding = read(ROOT / 'deployments/avalanche/bind-bartender.transaction.json')
    assert rpc(ETH_RPC, 'eth_getCode', [binding['to'], 'latest']) != '0x'
    item('bind-16-identities', replace_public_addresses(binding['input']),
         '将已有 16 个节点的公开身份凭证绑定到新的 Ethereum Bartender', to=binding['to'])
    item('configure-ethereum-native-source', cast('calldata', 'configure_native_transfer_source(bool,string)', 'false', '1'),
         '将 Ethereum 主网原生 ETH 转账设为消息来源', to=addresses['neat-lyquid'])

    def target(name):
        cfg = read(ROOT / f'{name}-plan.json')
        url = PROVIDERS[name]
        assert int(rpc(url, 'eth_chainId', []), 16) == IDS[name]
        code_ = rpc(url, 'eth_getCode', [cfg['receiver'], 'latest'])
        assert code_ and code_ != '0x'
        return name, dict(chain_id=IDS[name], receiver=cfg['receiver'], rpc=url, code_observation_tag='latest',
                          code_sha256=hashlib.sha256(bytes.fromhex(code_[2:])).hexdigest())

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        targets = dict(pool.map(target, IDS))
    for name in IDS:
        t = targets[name]
        item('configure-ethereum-' + name,
             cast('calldata', 'configure_remote_evm(bytes32[],uint64,address)', arrays, str(t['chain_id']), t['receiver']),
             '配置 Ethereum → ' + name + ' 的独立 16 人委员会及已有 Receiver', to=addresses['neat-lyquid'])
    preimage = b'lyquor_sequence_backend' + (1).to_bytes(8, 'big') + bytes.fromhex(addresses['bartender'][2:])
    seq_id = cast('keccak', '0x' + preimage.hex())
    shaker = ROOT / 'upgrades/solana-destination/shaker'
    status = json.loads(subprocess.check_output([
        str(shaker), 'solana-oracle', 'status', '--rpc', SOL_RPC, '--genesis-hash', GENESIS,
        '--program-id', PROGRAM, '--authority', AUTHORITY, '--topic', 'facts', '--seq-id', seq_id,
    ], text=True, env={**os.environ, 'NO_DNA': '1'}, timeout=45))
    assert status['state'] is None, 'Ethereum destination PDA already initialized; reconcile first'
    pubkeys = [GENESIS, PROGRAM]
    account_bytes = bytes(status['target']['target']['SVM']['oracle_account'])
    import sys
    sys.path.insert(0, '/home/ccclr0302/lyquor/benchmarks/neat')
    from solana_wire import base58_decode, base58_encode
    account = base58_encode(account_bytes)
    encoded = ['0x' + base58_decode(v).hex() for v in pubkeys] + ['0x' + account_bytes.hex()]
    item('configure-ethereum-solana', cast('calldata', 'configure_svm(bytes32,bytes32,bytes32)', *encoded),
         '绑定共享 Solana 接收程序及新的 Ethereum 专属 PDA', to=addresses['neat-lyquid'])
    item('initialize-ethereum-solana-committee',
         cast('calldata', '__lyquor_oracle_initialize_svm(string,bytes32,bytes32,bytes32,bytes32[],uint16)',
              'facts', *encoded, arrays, '11'),
         '初始化 Ethereum → Solana 的 16 人委员会，门限 11', to=addresses['neat-lyquid'])
    calls = [{**{k: v for k, v in e.items() if k in ('to', 'value', 'data', 'nonce')},
              'from': OWNER, 'gas': hex(16_000_000)} for e in entries]
    simulation = rpc(ETH_RPC, 'eth_simulateV1', [dict(
        blockStateCalls=[dict(stateOverrides={OWNER: dict(nonce=hex(nonce), balance=hex(10**24))}, calls=calls)],
        validation=False, traceTransfers=False, returnFullTransactions=False), 'latest'])
    results = simulation[0]['calls']
    assert len(results) == len(entries) == 12
    for entry, result in zip(entries, results):
        assert result['status'] == '0x1', (entry['label'], result.get('error'))
        entry['simulated_gas'] = int(result['gasUsed'], 16)
        entry['gas'] = hex((entry['simulated_gas'] * 115 + 99) // 100)
        assert int(entry['gas'], 16) <= 16_777_216
        if entry.get('creates'):
            raw = bytes.fromhex(result['returnData'][2:])
            entry['runtime_sha256'] = hashlib.sha256(raw).hexdigest()
            entry['runtime_bytes'] = len(raw)
    head = rpc(ETH_RPC, 'eth_getBlockByNumber', ['latest', False])
    history = rpc(ETH_RPC, 'eth_feeHistory', ['0x14', 'latest', [50]])
    base = int(head['baseFeePerGas'], 16)
    tip = max(10_000_000, int(statistics.median(int(r[0], 16) for r in history['reward'])))
    cap = 2 * base + tip
    balance = int(rpc(ETH_RPC, 'eth_getBalance', [OWNER, 'latest']), 16)
    assert cap <= 1_000_000_000, 'Refresh budget approval if Ethereum fee cap exceeds 1 gwei'
    maximum = sum(int(e['gas'], 16) * cap for e in entries)
    expected = sum(e['simulated_gas'] * (base + tip) for e in entries)
    assert balance >= maximum, 'Wallet balance below full phase-A maximum budget'
    baseline = {}
    for lane in sorted((ROOT / 'lanes').glob('*/run.json')):
        baseline[str(lane)] = hashlib.sha256(lane.read_bytes()).hexdigest()
    for path in (ROOT / 'plans.json', *(ROOT / f'{c}-plan.json' for c in IDS)):
        baseline[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    save('existing-files-baseline.json', baseline)
    save('simulation.json', simulation)
    save('target-preflight.json', targets)
    save('solana-status-before.json', status)
    manifest = dict(prepared_at=now(), network='Ethereum Mainnet', chain_id=1, owner=OWNER,
        nonce_start=nonce, nonce_end=nonce + len(entries) - 1, rpc=ETH_RPC,
        fallback_rpc='https://ethereum.publicnode.com', websocket='wss://ethereum-rpc.publicnode.com',
        addresses=addresses, image_digest=digest, pack_path=str(pack_path), pack_sha256=upgrade['pack_sha256'],
        sequence_id=seq_id, committee_size=16, threshold=11,
        node_ids=[n['node_id'] for n in nodes], targets=targets,
        solana=dict(program=PROGRAM, account=account, authority=AUTHORITY, genesis=GENESIS, rpc=SOL_RPC),
        node_ports=dict(api=15687, upc=15680, sequence_proxy=15691, source_proxy=15690),
        unsigned=entries, simulation_block=int(head['number'], 16), simulated_gas_total=sum(e['simulated_gas'] for e in entries),
        base_fee_wei=base, priority_fee_wei=tip, fee_cap_wei=cap, estimated_fee_wei=expected,
        maximum_fee_wei=maximum, owner_balance_wei=balance, ready_to_sign=True,
        stage='phase_a_contracts_and_source_configuration_only',
        remaining=['verify Ethereum finality', 'stage image and replay 16 Ethereum nodes',
                   'verify staged committees', 'register four EVM destination routes',
                   'initialize Solana PDA with user wallet', 'advance/finalize five epochs', 'publish five ready lanes'],
        transactions_sent=0)
    save('deployment-plan.json', manifest)
    (OUT / 'deployment-plan.sha256').write_text(hashlib.sha256((OUT / 'deployment-plan.json').read_bytes()).hexdigest() + '\n')
    print(json.dumps({k: manifest[k] for k in ('prepared_at', 'owner', 'nonce_start', 'nonce_end', 'addresses',
        'sequence_id', 'simulated_gas_total', 'estimated_fee_wei', 'maximum_fee_wei', 'owner_balance_wei', 'solana')}))


if __name__ == '__main__':
    main()
