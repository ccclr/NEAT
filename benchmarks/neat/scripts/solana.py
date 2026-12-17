#!/usr/bin/env python3
"""Convert Solana identities/signatures and confirm a submitted business message."""
import argparse
import base64
import hashlib
import json
import time
import urllib.request

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def decode(value):
    number = 0
    for char in value:
        number = number * 58 + ALPHABET.index(char)
    zeros = len(value) - len(value.lstrip("1"))
    return b"\0" * zeros + number.to_bytes((number.bit_length() + 7) // 8, "big")


def encode(value):
    zeros = len(value) - len(value.lstrip(b"\0"))
    number = int.from_bytes(value, "big")
    result = ""
    while number:
        number, digit = divmod(number, 58)
        result = ALPHABET[digit] + result
    return "1" * zeros + result


def node_pubkey(value):
    if not value.startswith("Node-"):
        raise ValueError("expected a Node ID")
    payload = value[5:]
    try:
        raw = base64.b32decode(payload.upper() + "=" * (-len(payload) % 8))
    except ValueError:
        raise ValueError("invalid Node ID base32") from None
    if len(raw) != 35 or raw[32:] != hashlib.sha256(raw[:32]).digest()[:2] + b"\0":
        raise ValueError("invalid Node ID length/checksum/version")
    return encode(raw[:32])


# Official solana-message 4.6.0 / solana-transaction 4.3.0 + wincode serialization.
# V1, no instructions, dummy payer [1; 32], zero signatures. Simulation only: no state changes.
V1_PROBE = "gQEAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQFQwwAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


def check_v1(url):
    try:
        result = rpc(url, "simulateTransaction", [V1_PROBE, {
            "encoding": "base64", "sigVerify": False, "replaceRecentBlockhash": True,
        }])
    except ValueError as error:
        raise ValueError(
            "Solana RPC rejected the v1 compatibility probe. Use Surfpool 1.5+ or a v1-capable "
            f"validator (the verified example uses Anza CLI 4.2.1). Original error: {error}"
        ) from None
    value = result.get("value")
    if not isinstance(value, dict) or "err" not in value:
        raise ValueError("invalid v1 simulation response")
    # AccountNotFound for the dummy payer is expected: decoding succeeded.


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        result = json.load(response)
    if "error" in result:
        raise ValueError(f"RPC error: {result['error']}")
    return result["result"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("pubkey", help="base58 identity to ABI bytes32 hex").add_argument("value")
    commands.add_parser("signature", help="raw signature hex to base58").add_argument("value")
    commands.add_parser("node-pubkey", help="Node ID to its Solana fee payer public key").add_argument("value")
    commands.add_parser("check-v1", help="read-only v1 wire compatibility probe").add_argument("--rpc", required=True)
    confirm = commands.add_parser("confirm", help="wait for finalized success; accepts raw hex or base58")
    confirm.add_argument("value")
    confirm.add_argument("--rpc", required=True)
    confirm.add_argument("--genesis-hash", required=True)
    confirm.add_argument("--timeout", type=float, default=90)
    args = parser.parse_args()
    try:
        if args.command == "check-v1":
            check_v1(args.rpc)
            print("Solana RPC decoded the v1 probe successfully")
            return
        if args.command == "node-pubkey":
            print(node_pubkey(args.value))
            return
        if args.command == "pubkey":
            raw = decode(args.value)
            if len(raw) != 32:
                raise ValueError("identity must decode to 32 bytes")
            print("0x" + raw.hex())
            return
        raw = bytes.fromhex(args.value[2:]) if args.value.startswith("0x") else decode(args.value)
        if len(raw) != 64:
            raise ValueError("signature must decode to 64 bytes")
        signature = encode(raw)
        if args.command == "signature":
            print(signature)
            return
        if rpc(args.rpc, "getGenesisHash", []) != args.genesis_hash:
            raise ValueError("RPC genesis hash differs from configured destination")
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            result = rpc(args.rpc, "getSignatureStatuses", [[signature], {"searchTransactionHistory": True}])
            status = result["value"][0]
            if status is not None:
                if "err" not in status:
                    raise ValueError("signature status is missing err")
                if status["err"] is not None:
                    raise ValueError(f"Solana transaction failed: {status['err']}")
                if status.get("confirmationStatus") == "finalized":
                    print(json.dumps({"signature": signature, "status": "finalized", "slot": status["slot"]}))
                    return
            time.sleep(1)
        raise ValueError(f"confirmation timed out; outcome unknown, inspect {signature} before retrying")
    except (ValueError, KeyError, IndexError, OSError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
