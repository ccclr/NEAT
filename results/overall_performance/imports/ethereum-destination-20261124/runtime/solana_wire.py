"""Strict decoder for the repository's postcard SVM certified-call instruction.

Matches toolchain/solana/interface and ldk/primitives; rejects unknown versions.
"""

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MAX_COMMITTEE = 16  # Matches toolchain/solana/interface/src/state.rs.


def base58_encode(data):
    number = int.from_bytes(data, "big")
    result = ""
    while number:
        number, remainder = divmod(number, 58)
        result = ALPHABET[remainder] + result
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + result


def base58_decode(value):
    number = 0
    for char in value:
        number = number * 58 + ALPHABET.index(char)
    return b"\0" * (len(value) - len(value.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        if size < 0 or self.pos + size > len(self.data):
            raise ValueError("truncated postcard data")
        value = self.data[self.pos:self.pos + size]
        self.pos += size
        return value

    def uint(self):
        value = 0
        for shift in range(0, 70, 7):
            byte = self.take(1)[0]
            value |= (byte & 127) << shift
            if byte < 128:
                if shift and byte == 0:
                    raise ValueError("noncanonical postcard integer")
                return value
        raise ValueError("postcard integer overflow")

    def blob(self, size=None):
        result = self.take(self.uint())
        if size is not None and len(result) != size:
            raise ValueError("postcard fixed bytes length mismatch")
        return result


def certified_call(data):
    r = Reader(data)
    if r.uint() != 1:
        raise ValueError("not SvmCertifiedCall")
    proposer = r.take(35)
    if r.uint() != 2:
        raise ValueError("not SVM target")
    genesis, program, account = (base58_encode(r.take(32)) for _ in range(3))
    seq_id = "0x" + r.blob(32).hex()
    config_hash = r.blob(32)
    epoch = r.uint()
    nonce = r.blob(32)
    signers = [r.uint() for _ in range(r.uint())]
    signatures = [r.blob(64) for _ in range(r.uint())]
    origin, caller = r.blob(20), r.blob(20)
    group, method = r.blob().decode(), r.blob().decode()
    payload = r.blob()
    abi = r.uint()
    if r.pos != len(data) or abi != 0 or len(signers) != len(signatures):
        raise ValueError("invalid call envelope")
    return dict(genesis=genesis, program=program, account=account, seq_id=seq_id,
                epoch=epoch, nonce=nonce.hex(), proposer=proposer.hex(), config_hash=config_hash.hex(),
                origin=origin.hex(), caller=caller.hex(), group=group, method=method, input=payload,
                signer_ids=signers, signatures=["0x"+signature.hex() for signature in signatures])


def _header(reader):
    proposer = reader.take(35).hex()
    if reader.uint() != 2:
        raise ValueError("not SVM target")
    genesis, program, account = (base58_encode(reader.take(32)) for _ in range(3))
    return dict(proposer=proposer, genesis=genesis, program=program, account=account,
                seq_id="0x"+reader.blob(32).hex(), config_hash="0x"+reader.blob(32).hex(),
                epoch=reader.uint(), nonce="0x"+reader.blob(32).hex())


def _params(reader):
    return dict(origin="0x"+reader.blob(20).hex(), caller="0x"+reader.blob(20).hex(),
                group=reader.blob().decode(), method=reader.blob().decode(),
                input="0x"+reader.blob().hex(), abi=reader.uint())


def oracle_account(data):
    """Decode the exact OracleDest v2 account layout, including latest message."""
    if len(data) != 8192 or data[:8] != b"LYQORCL2":
        raise ValueError("invalid OracleDest size or discriminator")
    length = int.from_bytes(data[8:12], "little")
    if length > len(data)-12 or any(data[12+length:]):
        raise ValueError("invalid OracleDest payload length or padding")
    r = Reader(data[12:12+length])
    if r.take(1) != b"\2":
        raise ValueError("unsupported OracleDest version")
    bump = r.take(1)[0]
    authority = base58_encode(r.take(32))
    topic = r.blob().decode()
    genesis = base58_encode(r.take(32))
    seq_id, initial_config_hash = ("0x"+r.blob(32).hex() for _ in range(2))
    count = r.uint()
    if count > MAX_COMMITTEE:
        raise ValueError("invalid committee size")
    members = [dict(signer_id=r.uint(), node_public_key="0x"+r.blob(32).hex()) for _ in range(count)]
    threshold = r.uint()
    config_hash = "0x"+r.blob(32).hex()
    change_count, epoch, nonce_count, used_count = (r.uint() for _ in range(4))
    if used_count > 128 or nonce_count != used_count:
        raise ValueError("invalid replay state")
    used = [r.blob(32).hex() for _ in range(used_count)]
    if used != sorted(set(used)):
        raise ValueError("invalid nonce ordering")
    present = r.take(1)
    if present == b"\1":
        latest = dict(header=_header(r), params=_params(r))
    elif present == b"\0":
        latest = None
    else:
        raise ValueError("invalid Option tag")
    if r.pos != len(r.data):
        raise ValueError("trailing OracleDest payload")
    return dict(version=2, bump=bump, authority=authority, topic=topic, genesis=genesis, seq_id=seq_id,
                initial_config_hash=initial_config_hash, members=members, threshold=threshold,
                config_hash=config_hash, change_count=change_count, epoch=epoch, nonce_count=nonce_count,
                used_nonce=used, latest_message=latest)
