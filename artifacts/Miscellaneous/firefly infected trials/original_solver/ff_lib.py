import base64
import hashlib
import hmac
import json
import struct
import zlib
from pathlib import Path

BASE = Path("/home/gulshan/.gemini/antigravity/brain/66f41621-3e87-4776-b701-43fc4e10ac70/scratch/firefly")
JSON_PATH = BASE / "Firefly_Infected_Trials.json"
PT_DIR = BASE / "plaintexts"
ANS_DIR = BASE / "answers"
PT_DIR.mkdir(parents=True, exist_ok=True)
ANS_DIR.mkdir(parents=True, exist_ok=True)

def load_data():
    return json.loads(JSON_PATH.read_text(encoding="utf-8"))

def canon_json(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True)

def sha3_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha3_256(key + nonce + struct.pack(">I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])

def decrypt_record(num: int, prev_result, raw_key_mode=True):
    data = load_data()
    rec = next(r for r in data["sealed_experiments"] if r["number"] == num)
    canon = canon_json(prev_result) if not isinstance(prev_result, str) or False else prev_result
    # Always canon_json(prev_result) if not pre-serialized
    h = hashlib.sha256(canon.encode("utf-8"))
    key = h.digest() if raw_key_mode else h.hexdigest().encode("ascii")
    nonce = bytes.fromhex(rec["nonce"])
    ct = bytes.fromhex(rec["ciphertext"])
    ks = sha3_stream(key, nonce, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    got = hashlib.sha256(pt).hexdigest()
    exp = rec["digest"]
    if got != exp:
        raise ValueError(f"L{num:02d} SHA256 mismatch: {got} != {exp}")
    (PT_DIR / f"L{num:02d}.txt").write_bytes(pt)
    if num > 1:
        (ANS_DIR / f"L{num-1:02d}.json").write_text(canon, encoding="utf-8")
    return pt.decode("utf-8"), got

def decrypt_archive(token: str):
    data = load_data()
    arch = data["sealed_archive"]
    desc = arch["descriptor"]
    key = hashlib.sha256(token.encode("ascii")).digest()
    nonce = bytes.fromhex(desc["nonce"])
    ct = base64.b64decode(arch["data"])
    out = bytearray()
    ctr = 0
    while len(out) < len(ct):
        out.extend(hmac.new(key, nonce + struct.pack(">I", ctr), hashlib.sha256).digest())
        ctr += 1
    comp = bytes(a ^ b for a, b in zip(ct, out[:len(ct)]))
    raw = zlib.decompress(comp)
    got = hashlib.sha256(raw).hexdigest()
    assert got == desc["sha256"], f"Archive SHA256 mismatch: {got} != {desc['sha256']}"
    out_path = BASE / "archive_decrypted.json"
    out_path.write_bytes(raw)
    return raw.decode("utf-8"), got
