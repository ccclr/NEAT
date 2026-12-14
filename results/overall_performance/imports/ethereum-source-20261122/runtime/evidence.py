"""Per-message transaction locations and observed oracle committee evidence.

Collection happens outside the T2 interval. RPC responses remain attached to
observations so a decoded summary can be checked against its inputs.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time

from rpc import native_call
from solana_wire import base58_decode, base58_encode, certified_call, oracle_account

CERT_SIGNATURE = "ethCertifiedCall(((bytes32,bytes32,bytes32,address,bytes32,address,bytes32,uint32,bytes32),bool,uint32[],bytes[]),(address,address,string,string,bytes,uint8))"


def committee_settings(config):
    size = config.get('committee_size', 4)
    threshold = config.get('threshold', 3)
    endpoints = config['node_endpoints']
    if (type(size) is not int or type(threshold) is not int or not 1 <= threshold <= size or
            len(endpoints) != size or len(set(endpoints)) != size or config['endpoint'] not in endpoints):
        raise ValueError('committee size, threshold and distinct node endpoints must agree')
    return size, threshold


def committee_ready(snapshot, size, threshold, *, native=False):
    target = snapshot['destination_oracle']['state']
    nodes = snapshot['source_oracle']['observations']
    return (target['epoch'] > 0 and target['threshold'] == threshold and
            len(target['members']) == size and len(nodes) == size and
            all((not native or node['state'].get('native_transfer_source')) and
                all(node['state']['current'][key] == target[key] for key in ('epoch', 'config_hash', 'threshold'))
                for node in nodes))


class ABI:
    def __init__(self, value):
        self.data = bytes.fromhex(value.removeprefix("0x"))

    def word(self, offset):
        if offset < 0 or offset + 32 > len(self.data):
            raise ValueError("truncated ABI word")
        return self.data[offset:offset+32]

    def uint(self, offset):
        return int.from_bytes(self.word(offset), "big")

    def blob(self, offset):
        length = self.uint(offset)
        end = offset + 32 + length
        if end > len(self.data):
            raise ValueError("truncated ABI bytes")
        return self.data[offset+32:end]

    def hexword(self, offset):
        return "0x" + self.word(offset).hex()

    def address(self, offset):
        if any(self.word(offset)[:12]):
            raise ValueError("invalid ABI address")
        return "0x" + self.word(offset)[12:].hex()


def evm_config(value):
    abi = ABI(value)
    start = abi.uint(0)
    members = start + abi.uint(start)
    count = abi.uint(members)
    if count > len(abi.data)//64:
        raise ValueError("invalid committee length")
    return dict(threshold=abi.uint(start+32), members=[
        dict(signer_id=abi.uint(members+32+i*64), node_public_key=abi.hexword(members+64+i*64))
        for i in range(count)])


def _evm_header_and_signatures(abi, cert):
    names = ("topic_hash", "group_hash", "proposer", "target", "seq_id", "companion_contract", "config_hash", "epoch", "nonce")
    header = {}
    for i, name in enumerate(names):
        offset = cert+i*32
        header[name] = abi.uint(offset) if name == "epoch" else abi.address(offset) if name in ("target", "companion_contract") else abi.hexword(offset)
    signers = cert + abi.uint(cert+320)
    count = abi.uint(signers)
    if count > len(abi.data)//32:
        raise ValueError("invalid signer length")
    signer_ids = [abi.uint(signers+32+i*32) for i in range(count)]
    sigs = cert + abi.uint(cert+352)
    if abi.uint(sigs) != count:
        raise ValueError("certificate signature count mismatch")
    signatures = ["0x"+abi.blob(sigs+32+abi.uint(sigs+32+i*32)).hex() for i in range(count)]
    return dict(header=header, signer_ids=signer_ids, signatures=signatures,
                has_config_delta=bool(abi.uint(cert+288)))


def _evm_params(abi, params):
    return dict(origin=abi.address(params), caller=abi.address(params+32),
                group=abi.blob(params+abi.uint(params+64)).decode(),
                method=abi.blob(params+abi.uint(params+96)).decode(),
                input="0x"+abi.blob(params+abi.uint(params+128)).hex(), abi=abi.uint(params+160))


def evm_certificate(calldata, expected_input=None):
    if not calldata.startswith("0x") or len(calldata) < 10:
        raise ValueError("missing certificate calldata")
    abi = ABI("0x" + calldata[10:])
    selector = calldata[:10]
    if selector == "0xbe713fd2":  # ethCertifiedCall(OracleCert, CallParams)
        value = _evm_header_and_signatures(abi, abi.uint(0))
        value.update(selector=selector, params=_evm_params(abi, abi.uint(32)), envelope="direct")
        return value
    if selector != "0xeddfc069":  # __lyquor_submit_certified_calls(CallParams[])
        raise ValueError("not a supported certificate submission")
    array = abi.uint(0)
    count = abi.uint(array)
    if count > len(abi.data)//32:
        raise ValueError("invalid call count")
    candidates = []
    for i in range(count):
        params = _evm_params(abi, array+32+abi.uint(array+32+i*32))
        inner = ABI(params["input"])
        message_input = "0x"+inner.blob(inner.uint(0)).hex()
        certificate = _evm_header_and_signatures(inner, inner.uint(32))
        params["input"] = message_input
        certificate.update(selector=selector, params=params, envelope="submit_certified_calls", call_index=i)
        if expected_input is None or message_input.lower() == expected_input.lower():
            candidates.append(certificate)
    if len(candidates) != 1:
        raise ValueError("missing or ambiguous matching certificate in transaction")
    return candidates[0]


def timing():
    return dict(utc=datetime.now(timezone.utc).isoformat(), monotonic_ns=time.monotonic_ns())


def lyquid_call_args(config, method, types=(), values=()):
    destination = config.get("destination", {})
    if destination.get("oracle_key"):
        method += "_for"
        types = ("uint64", *types)
        values = (destination["identity"], *values)
    return (f"{method}({','.join(types)})(bytes)", *values)


class Collector:
    def __init__(self, config, rpc, command):
        self.config, self.rpc, self.command = config, rpc, command

    def source_oracle(self):
        config = self.config
        dest = config.get("destination", {})
        observations = []
        for endpoint in config["node_endpoints"]:
            started = timing()
            raw = native_call(self.command, endpoint, config["lyquid_contract"],
                              *lyquid_call_args(config, "get_audit_state"),
                              rpc_timeout=15, timeout=20)
            value = json.loads(bytes.fromhex(raw.removeprefix("0x")))
            if dest.get("oracle_key"):
                target = value["target"]
                remote = target["target"].get("RemoteEvm", {})
                if (remote.get("chain_id") != int(dest["identity"]) or
                        remote.get("target", "").lower() != dest["verifier"].lower() or
                        remote.get("eth_contract", "").lower() != dest["verifier"].lower() or
                        bytes(target["seq_id"]).hex() != dest["seq_id"].lower().removeprefix("0x")):
                    raise ValueError("source Lyquid target does not match the configured receiver route")
            observations.append(dict(endpoint=endpoint, read_started=started, read_finished=timing(),
                                     semantics="node_current_view_at_executed_chain_position", state=value,
                                     raw_return_bytes=raw))
        return dict(location="Lyquid oracle source state on sequence backend; not the source event contract",
                    observations=observations)

    def destination_committee(self, block=None):
        config = self.config
        dest = config["destination"]
        started = timing()
        if dest["family"] == "evm":
            verifier = dest.get("verifier") or config["lyquid_contract"]
            header = self.rpc(dest["rpc"], "eth_getBlockByNumber", [block or "latest", False])
            if header is None:
                raise ValueError("committee snapshot block missing")
            methods = {"epoch": "getEpoch(bytes32)", "config_hash": "getConfigHash(bytes32)",
                       "change_count": "getChangeCount(bytes32)", "config": "getConfig(bytes32)"}
            raw = {}
            state_read_retries = []
            deadline = time.monotonic() + 15
            for name, signature in methods.items():
                data = self.command("cast", "calldata", signature, dest.get("oracle_key") or config["topic_hash"])
                while True:
                    try:
                        raw[name] = self.rpc(dest["rpc"], "eth_call", [dict(to=verifier, data=data), header["number"]])
                        break
                    except ValueError as error:
                        # Fuji RPC backends can briefly disagree on whether this
                        # exact block is accepted. Wait only for read availability;
                        # never change the pinned block or resubmit a transaction.
                        if (dest.get("name") != "avalanche" or
                                "block not found: not accepted yet: block " not in str(error) or
                                time.monotonic() >= deadline):
                            raise
                        state_read_retries.append(dict(method=name, block=header["number"], error=str(error), **timing()))
                        time.sleep(.5)
            check = self.rpc(dest["rpc"], "eth_getBlockByNumber", [header["number"], False])
            if check is None or check["hash"] != header["hash"]:
                raise ValueError("committee snapshot block changed")
            state = dict(epoch=ABI(raw["epoch"]).uint(0), config_hash=ABI(raw["config_hash"]).hexword(0),
                         change_count=ABI(raw["change_count"]).uint(0), **evm_config(raw["config"]))
            return dict(read_started=started, read_finished=timing(),
                        semantics="end_of_block_state_not_transaction_prestate", block=header,
                        contract=verifier, state=state, raw_eth_call_results=raw,
                        state_read_retries=state_read_retries)
        if self.rpc(dest["rpc"], "getGenesisHash", []) != dest["identity"]:
            raise ValueError("destination genesis mismatch during evidence collection")
        raw = self.rpc(dest["rpc"], "getAccountInfo", [dest["account"], dict(encoding="base64", commitment="confirmed")])
        value = raw["value"]
        if not value or value["owner"] != dest["program"] or value["executable"]:
            raise ValueError("invalid oracle account owner or type")
        state = oracle_account(base64.b64decode(value["data"][0], validate=True))
        if state["genesis"] != dest["identity"] or state["seq_id"] != dest["seq_id"] or state["topic"] != "facts":
            raise ValueError("oracle account binding mismatch")
        return dict(read_started=started, read_finished=timing(), semantics="confirmed_account_observation_not_historical_prestate",
                    context_slot=raw["context"]["slot"], raw_account_info=raw, state=state)

    def committees(self, destination_block=None):
        # These are separate reads, with individual observation times; not an atomic cross-chain snapshot.
        source_governance = self.config.get("sequence_backend", {}).get("role") == "source_evm"
        return dict(source_chain_committee=dict(
                        applicable=source_governance,
                        reason=("Lyquid governance is sequenced on the message source chain" if source_governance
                                else "Lyquid governance is sequenced separately from the message source chain")),
                    source_oracle=self.source_oracle(), destination_oracle=self.destination_committee(destination_block))

    def transaction(self, role, reference, expected_input=None):
        chain = self.config[role]
        started = timing()
        observed_identity = (str(int(self.rpc(chain["rpc"], "eth_chainId", []), 16)) if chain["family"] == "evm"
                             else self.rpc(chain["rpc"], "getGenesisHash", []))
        if observed_identity != chain["identity"]:
            raise ValueError("chain identity changed during evidence collection")
        if chain["family"] == "evm":
            receipt = self.rpc(chain["rpc"], "eth_getTransactionReceipt", [reference])
            tx = self.rpc(chain["rpc"], "eth_getTransactionByHash", [reference])
            if receipt is None or tx is None:
                raise ValueError("transaction evidence unavailable")
            block = self.rpc(chain["rpc"], "eth_getBlockByNumber", [receipt["blockNumber"], False])
            index = int(receipt["transactionIndex"], 16)
            if (receipt["transactionHash"].lower() != reference.lower() or tx["hash"].lower() != reference.lower() or
                    block is None or block["hash"] != receipt["blockHash"] or tx["blockHash"] != block["hash"] or
                    tx["blockNumber"] != receipt["blockNumber"] or tx["transactionIndex"] != receipt["transactionIndex"] or
                    index >= len(block["transactions"]) or block["transactions"][index].lower() != reference.lower()):
                raise ValueError("transaction/block evidence mismatch")
            evidence = dict(read_started=started, read_finished=timing(), family="evm", chain_identity=chain["identity"],
                            transaction_hash=reference, block_number=int(receipt["blockNumber"], 16), block_hash=block["hash"],
                            transaction_index=index, sender=tx["from"], sender_nonce=int(tx["nonce"], 16),
                            recipient=tx["to"], status=int(receipt["status"], 16),
                            raw_transaction=tx, raw_receipt=receipt, raw_block=block)
            if role == "destination":
                try:
                    verifier = chain.get("verifier") or self.config["lyquid_contract"]
                    if tx["to"].lower() != verifier.lower():
                        raise ValueError("destination is not the configured verifier")
                    certificate = evm_certificate(tx["input"], expected_input)
                    if chain.get("oracle_key") and (
                            certificate["header"]["seq_id"].lower() != chain["signing_domain"].lower() or
                            certificate["header"]["topic_hash"].lower() != self.config["topic_hash"].lower() or
                            certificate["header"]["target"].lower() != verifier.lower() or
                            certificate["header"]["companion_contract"].lower() != verifier.lower() or
                            certificate["params"]["caller"].lower() != self.config["lyquid_target"].lower()):
                        raise ValueError("destination certificate does not match the configured source route")
                    evidence["certificate"] = certificate
                except (ValueError, UnicodeError) as error:
                    # Preserve raw transaction evidence even if a newer envelope cannot be decoded.
                    evidence["certificate_decode_error"] = str(error)
            return evidence
        commitment = "finalized" if role == "source" else "confirmed"
        tx = self.rpc(chain["rpc"], "getTransaction", [reference, dict(encoding="json", commitment=commitment, maxSupportedTransactionVersion=1)])
        if tx is None:
            raise ValueError("Solana transaction evidence unavailable")
        block = self.rpc(chain["rpc"], "getBlock", [tx["slot"], dict(transactionDetails="signatures", commitment=commitment, maxSupportedTransactionVersion=1)])
        if block is None or reference not in block["signatures"] or tx["transaction"]["signatures"][0] != reference:
            raise ValueError("Solana signature missing from slot")
        evidence = dict(read_started=started, read_finished=timing(), family="svm", chain_identity=chain["identity"],
                        signature=reference, slot=tx["slot"], block_hash=block["blockhash"],
                        transaction_index=block["signatures"].index(reference), sender_nonce=None,
                        sender=tx["transaction"]["message"]["accountKeys"][0],
                        recent_blockhash=tx["transaction"]["message"]["recentBlockhash"],
                        nonce_semantics="Solana uses recent blockhash, not an EVM sender nonce", commitment=commitment,
                        raw_transaction=tx, raw_block=block)
        if role == "destination":
            evidence["certificate"] = svm_certificate(tx, chain, expected_input)
        return evidence


def svm_certificate(tx, chain, expected_input=None):
    keys = list(tx['transaction']['message']['accountKeys'])
    loaded = tx['meta'].get('loadedAddresses', {})
    keys += loaded.get('writable', []) + loaded.get('readonly', [])
    candidates = []
    for index, instruction in enumerate(tx['transaction']['message']['instructions']):
        if keys[instruction['programIdIndex']] != chain['program']:
            continue
        try:
            call = certified_call(base58_decode(instruction['data']))
        except (ValueError, UnicodeError):
            continue
        accounts = [keys[i] for i in instruction['accounts']]
        if (not accounts or accounts[0] != chain['account'] or call['genesis'] != chain['identity'] or
                call['program'] != chain['program'] or call['account'] != chain['account'] or call['seq_id'] != chain['seq_id']):
            continue
        call['input'] = '0x'+call['input'].hex()
        if expected_input is not None and call['input'].lower() != expected_input.lower():
            continue
        call['header'] = {key: call[key] for key in ('genesis', 'program', 'account', 'seq_id', 'epoch')}
        call['header'].update(config_hash='0x'+call['config_hash'], nonce='0x'+call['nonce'])
        call['params'] = dict(origin='0x'+call['origin'], caller='0x'+call['caller'], group=call['group'],
                              method=call['method'], input=call['input'], abi=0)
        candidates.append(dict(instruction_index=index, **call))
    if len(candidates) != 1:
        raise ValueError('ambiguous or missing matching SVM certificate evidence')
    return candidates[0]


def save_evidence(directory, name, value):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (name + ".json")
    data = (json.dumps(value, indent=2) + "\n").encode()
    with path.open("xb") as output:
        output.write(data)
        output.flush()
        import os
        os.fsync(output.fileno())
    return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest())
