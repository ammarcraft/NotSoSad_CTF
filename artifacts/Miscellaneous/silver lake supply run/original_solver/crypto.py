import hashlib
import json

def key_from_result(result) -> bytes:
    canon = json.dumps(result, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hashlib.sha256(canon).digest()

def decrypt_docket(result, entry: dict) -> str:
    key = key_from_result(result)
    nonce = bytes.fromhex(entry["nonce"])
    ct = bytes.fromhex(entry["ciphertext"])
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hashlib.blake2s(nonce + ctr.to_bytes(4, 'big'), key=key, digest_size=32).digest())
        ctr += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    actual = hashlib.sha256(pt).hexdigest()
    if actual != entry["digest"]:
        raise ValueError(f"Digest mismatch for docket {entry['number']}: expected {entry['digest']}, got {actual}")
    return pt.decode('utf-8')
