#!/usr/bin/env python3
"""Activate a staged facts epoch on the remote EVM receiver and sync it back."""
import argparse
import base64
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evidence import Collector, committee_settings, lyquid_call_args
from rpc import command, native_call, rpc


def wait_for(action, label, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = action()
        if value:
            return value
        time.sleep(2)
    raise SystemExit(f"Timed out waiting for {label}")


def sequence_rpc(config, read=rpc):
    """Finalize on the governance chain, which need not be the message source."""
    source, dest, backend = config['source'], config['destination'], config['sequence_backend']
    if dest['family'] != 'evm' or source['family'] not in ('evm', 'svm'):
        raise ValueError('Expected an EVM Receiver and an EVM or Solana message source')
    sequenced = dest if source['family'] == 'svm' else source
    role = 'destination_evm' if source['family'] == 'svm' else 'source_evm'
    if backend['role'] != role or int(backend['chain_id']) != int(sequenced['identity']):
        raise ValueError('Sequence backend does not match the governance chain')
    for chain in (source, dest):
        identity = (read(chain['rpc'], 'getGenesisHash', []) if chain['family'] == 'svm' else
                    str(int(read(chain['rpc'], 'eth_chainId', []), 16)))
        if identity != chain['identity']:
            raise ValueError('RPC chain identity differs from the run config')
    url = backend['rpc']
    if int(read(url, 'eth_chainId', []), 16) != int(backend['chain_id']):
        raise ValueError('Governance RPC chain ID differs from the run config')
    return url


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--pin-bootstrap", action="store_true",
                        help="Pin the agreed initial source config using NEAT_RECEIVER_DEPLOYER_KEY")
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    source, dest = config["source"], config["destination"]
    try:
        governance_rpc = sequence_rpc(config)
    except ValueError as error:
        parser.error(str(error))
    size, threshold = committee_settings(config)
    verifier = dest["verifier"]

    def receiver_call(signature, *values):
        return command("cast", "call", "--rpc-url", dest["rpc"], verifier, signature, *values)

    oracle_key = dest.get("oracle_key")
    lookup_types, lookup_args = ("bytes32", (oracle_key,)) if oracle_key else ("", ())
    if oracle_key and (
            receiver_call("oracleKey(bytes32,bytes32)(bytes32)", dest["seq_id"], config["topic_hash"]).lower()
            != oracle_key.lower() or
            receiver_call("signingDomain(bytes32)(bytes32)", dest["seq_id"]).lower() != dest["signing_domain"].lower()):
        parser.error("Receiver route key or signing domain differs from the run config")
    lyquid = receiver_call(f"sourceLyquid({lookup_types})(address)", *lookup_args)
    if lyquid.lower() != config["lyquid_target"].lower() and not (oracle_key and int(lyquid, 16) == 0 and args.pin_bootstrap):
        parser.error("Receiver source Lyquid differs from the run config")
    if dest.get("sink") and receiver_call("sink()(address)").lower() != dest["sink"].lower():
        parser.error("Receiver Sink differs from the run config")

    collector = Collector(config, rpc, command)

    def source_views():
        views = [item["state"] for item in collector.source_oracle()["observations"]]
        first = views[0]
        if any(view["target"] != first["target"] or view["current"] != first["current"] or
               view["staging"] != first["staging"] for view in views[1:]):
            return None
        return first

    def read_target():
        return collector.destination_committee()["state"]

    def submit(method):
        result = native_call(command, config["endpoint"], config["lyquid_contract"], *lyquid_call_args(config, method))
        if result == "0x":
            return None
        if len(result) != 66 or not result.startswith("0x"):
            raise SystemExit(f"{method} returned an invalid transaction hash")
        print(f"{method} submitted {result}", flush=True)
        return result

    def require_receipt(chain_rpc, tx):
        receipt = wait_for(lambda: rpc(chain_rpc, "eth_getTransactionReceipt", [tx]), tx, args.timeout)
        if int(receipt["status"], 16) != 1:
            raise SystemExit(f"Transaction reverted: {tx}")

    view = wait_for(source_views, f"{size} matching source views", args.timeout)
    active = read_target()
    epoch = view["current"]["epoch"]
    if active["epoch"] not in (epoch, epoch + 1):
        raise SystemExit("Source and target are more than one transition apart")

    if args.pin_bootstrap:
        if epoch != 0 or active["epoch"] != 0:
            raise SystemExit("Bootstrap pinning requires both epochs to be zero")
        staged = view["staging"]
        if staged["threshold"] != threshold or len(staged["members"]) != size:
            raise SystemExit(f"Expected the staged benchmark committee to be {threshold} of {size}")
        expected = staged["config_hash"]
        pinned = receiver_call(f"bootstrapConfigHash({lookup_types})(bytes32)", *lookup_args)
        if int(pinned, 16) == 0:
            key = os.environ["NEAT_RECEIVER_DEPLOYER_KEY"]
            registration = ("registerSource(bytes32,address,bytes32)", dest["seq_id"], config["lyquid_target"], expected) \
                if oracle_key else ("pinBootstrapConfig(bytes32)", expected)
            command("cast", "send", "--rpc-url", dest["rpc"], "--private-key", key, verifier, *registration)
        elif pinned.lower() != expected.lower():
            raise SystemExit("Receiver is already pinned to a different initial configuration")

    if active["epoch"] == epoch:
        if epoch and active["config_hash"] != view["current"]["config_hash"]:
            raise SystemExit("Source and target disagree on the current configuration")
        if epoch and view["staging"]["config_hash"] == view["current"]["config_hash"]:
            print(f"Source and target already agree on epoch {epoch}; no committee change is staged")
            return
        for member in view["staging"]["members"]:
            node_id = base64.b32decode(member["node_id"].removeprefix("Node-"), casefold=True)
            if len(node_id) != 35:
                raise SystemExit("Invalid node ID in the staged configuration")
            actual = command("cast", "call", "--rpc-url", dest["rpc"], verifier,
                             "getEd25519Address(bytes32)(address)", "0x" + node_id[:32].hex())
            if int(actual, 16) == 0 or actual.lower() != member["verifying_key"].lower():
                raise SystemExit(f"Receiver has no matching binding for {member['node_id']}")
        tx = submit("advance_facts_epoch")
        if not tx:
            raise SystemExit("Source committee did not produce an advance certificate")
        require_receipt(dest["rpc"], tx)
        active = read_target()
        if active["epoch"] != epoch + 1:
            raise SystemExit("Target epoch did not advance")

    tx = wait_for(lambda: submit("finalize_facts_epoch"), "target finality and finalize certificate", args.timeout)
    require_receipt(governance_rpc, tx)

    def matching_epoch():
        updated = source_views()
        return updated and (updated["current"]["epoch"], updated["current"]["config_hash"]) == (
            active["epoch"], active["config_hash"])

    wait_for(matching_epoch, f"the {size} nodes to adopt the target epoch", args.timeout)
    print(f"Source and target agree on epoch {active['epoch']} ({active['config_hash']})")


if __name__ == "__main__":
    main()
