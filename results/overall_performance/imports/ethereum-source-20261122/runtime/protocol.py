"""Shared destination verification and deployment checks."""

import json, os, math, time
from pathlib import Path
from rpc import command, rpc, integer, evm_acceptance_address
from solana_wire import base58_decode, certified_call

TESTNET_IDS = {'11155111', '421614', '43113', '84532', '97'}

DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

SOLANA_DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"

def successful_receipt(receipt):
    if integer(receipt["status"]) != 1:
        raise ValueError("transaction reverted")
    return receipt

def evm_fee(receipt):
    return integer(receipt["gasUsed"]) * integer(receipt["effectiveGasPrice"])

def public_solana_signer(authority):
    """Resolve an explicitly authorized existing signer without reading its secret."""
    expected = os.environ.get("NEAT_SOLANA_AUTHORITY")
    if not expected or expected != authority:
        raise ValueError("Solana source authority requires explicit NEAT_SOLANA_AUTHORITY authorization")
    keypair = str(Path(os.environ.get("NEAT_SOLANA_KEYPAIR", "~/.config/solana/id.json")).expanduser())
    if command("solana-keygen", "pubkey", keypair) != expected:
        raise ValueError("Solana keypair does not match the authorized source authority")
    return keypair

def confirmed_solana_transaction(url, signature):
    for attempt in range(9):
        tx = rpc(url, "getTransaction", [signature, dict(encoding="json", commitment="confirmed",
                                                        maxSupportedTransactionVersion=1)])
        if tx is not None:
            return tx
        if attempt < 8:
            time.sleep(min(2 ** attempt, 4))
    raise RuntimeError("confirmed transaction evidence unavailable after bounded retries")


def destination_acceptance(config, message_id, payload_hash, expected_input, notification):
    dest = config["destination"]
    if dest["family"] == "evm":
        log = notification
        emitter = evm_acceptance_address(dest).lower()
        if (log.get("removed") or log.get("address", "").lower() != emitter or
                log.get("topics") != [config["accepted_topic"], message_id] or
                log.get("data", "").lower() != payload_hash.lower()):
            return None
        receipt = rpc(dest["rpc"], "eth_getTransactionReceipt", [log["transactionHash"]])
        if receipt is None:
            raise RuntimeError("accepted event has no verifiable receipt; stop without polling")
        successful_receipt(receipt)
        if (receipt["transactionHash"].lower() != log["transactionHash"].lower() or
                receipt["blockHash"] != log["blockHash"] or
                not any(item.get("address", "").lower() == emitter and
                        item.get("topics") == log["topics"] and item.get("data", "").lower() == payload_hash.lower() and
                        item.get("logIndex") == log.get("logIndex") for item in receipt.get("logs", []))):
            raise ValueError("destination subscription event does not match receipt")
        return dict(transaction=receipt["transactionHash"], fee=evm_fee(receipt), block=integer(receipt["blockNumber"]),
                    block_hash=receipt["blockHash"], transaction_index=integer(receipt["transactionIndex"]))
    signatures = [notification["value"]]
    for entry in signatures:
        if entry["err"] is not None:
            continue
        # Notification time is retained by the observer. RPC visibility lag is
        # evidence collection only; never replace t_A or rebroadcast the transaction.
        tx = confirmed_solana_transaction(dest["rpc"], entry["signature"])
        if tx["meta"]["err"] is not None or tx["transaction"]["signatures"][0] != entry["signature"]:
            raise ValueError("failed or mismatched destination transaction")
        keys = list(tx["transaction"]["message"]["accountKeys"])
        loaded = tx["meta"].get("loadedAddresses", {})
        keys += loaded.get("writable", []) + loaded.get("readonly", [])
        for instruction in tx["transaction"]["message"]["instructions"]:
            if keys[instruction["programIdIndex"]] != dest["program"]:
                continue
            accounts = [keys[i] for i in instruction["accounts"]]
            if not accounts or accounts[0] != dest["account"]:
                continue
            try:
                call = certified_call(base58_decode(instruction["data"]))
            except (ValueError, UnicodeError):
                continue
            if (call["genesis"] == dest["identity"] and call["program"] == dest["program"] and
                    call["account"] == dest["account"] and call["seq_id"] == dest["seq_id"] and
                    call["group"] == "facts" and call["method"] == "receive" and
                    call["origin"] == "00" * 20 and call["caller"] == config["lyquid_target"][2:].lower() and
                    call["input"] == bytes.fromhex(expected_input[2:])):
                return dict(transaction=entry["signature"], fee=tx["meta"]["fee"], slot=tx["slot"])
    return None

def evm_destination_notification(config, message_id, payload_hash, log):
    dest = config['destination']
    if (log.get('removed') or log.get('address', '').lower() != evm_acceptance_address(dest).lower() or
            log.get('topics') != [config['accepted_topic'], message_id] or
            log.get('data', '').lower() != payload_hash.lower()):
        return None
    return dict(transaction=log['transactionHash'], block=integer(log['blockNumber']),
                block_hash=log['blockHash'], transaction_index=integer(log['transactionIndex']))

def decode_submission(value, profiled=False):
    if not profiled:
        return value, None
    profile = json.loads(bytes.fromhex(value.removeprefix('0x')).decode())
    times = [profile[key] for key in ('entered_ms', 'observed_ms', 'certified_ms', 'submitted_ms')]
    if any(type(t) is not int or t < 0 for t in times):
        raise ValueError('invalid node profiling timestamps')
    valid = profile.get('timing_valid') is True and times == sorted(times)
    profile['timing_valid'] = valid
    if valid:
        profile.update(source_observation_ms=times[1]-times[0], certification_ms=times[2]-times[1],
                       bridge_pre_submit_ms=times[2]-times[0], submission_ms=times[3]-times[2])
    return profile['submission'], profile

def percentile(values, percentile):
    values = sorted(values)
    return values[max(0, math.ceil(percentile * len(values)) - 1)] if values else None

def check_config(config):
    if config.get('network') != 'public_testnet':
        raise ValueError('load runner only supports explicitly configured public testnets')
    for role in ('source', 'destination'):
        chain = config[role]
        if chain['family'] == 'evm':
            actual = str(int(rpc(chain['rpc'], 'eth_chainId', []), 16))
            if actual not in TESTNET_IDS or actual != chain['identity']:
                raise ValueError(f'{role}: expected allowlisted testnet')
        elif chain['family'] == 'svm':
            if chain['identity'] != SOLANA_DEVNET_GENESIS or rpc(chain['rpc'], 'getGenesisHash', []) != SOLANA_DEVNET_GENESIS:
                raise ValueError(f'{role}: expected Solana devnet')
        else:
            raise ValueError('unsupported chain family')
