import hashlib
import json
import struct
import zlib
from pathlib import Path
from ff_lib import BASE, JSON_PATH, PT_DIR, ANS_DIR, load_data, decrypt_record, decrypt_archive
from s2_lib import S2_PT, S2_ANS, get_arch_data, decrypt_s2

# 1. Confirm preserved original JSON matches uploaded attachment byte-for-byte
orig_upload = Path("/home/gulshan/.gemini/antigravity/brain/66f41621-3e87-4776-b701-43fc4e10ac70/.user_uploaded/media_1798267232655_eaaedf95.json")
assert JSON_PATH.read_bytes() == orig_upload.read_bytes(), "Original JSON modified!"
print(f"Original Firefly_Infected_Trials.json untouched: sha256={hashlib.sha256(JSON_PATH.read_bytes()).hexdigest()}")

# 2. Verify Set 1 (L02..L34)
data = load_data()
for r in data["sealed_experiments"]:
    num = r["number"]
    prev_ans = (ANS_DIR / f"L{num-1:02d}.json").read_text(encoding="utf-8")
    pt, sha = decrypt_record(num, prev_ans)
    assert sha == r["digest"]
print(f"Set 1 verified: L02..L34 all 33 SHA-256 digests OK")

# 3. Verify sealed archive
token = (PT_DIR / "L34.txt").read_text(encoding="utf-8").strip()
raw_text, arch_sha = decrypt_archive(token)
desc = data["sealed_archive"]["descriptor"]
assert len((BASE / "archive_decrypted.json").read_bytes()) == desc["bytes"]
assert arch_sha == desc["sha256"]
print(f"Sealed archive verified: {desc['bytes']} bytes, sha256={arch_sha}")

# 4. Verify Set 2 (dispatch CRC32 + R01..R20)
s2 = get_arch_data()
dispatch = (S2_ANS / "R00_dispatch.txt").read_text(encoding="utf-8")
crc = zlib.crc32(dispatch.encode("utf-8")) & 0xFFFFFFFF
assert crc == s2["configuration"]["dispatch_crc"]
print(f"Set 2 dispatch verified: {dispatch} (CRC32={crc})")

# Verify R01..R20 chain strictly from saved answers
for seq in range(1, 21):
    prev = dispatch if seq == 1 else (S2_ANS / f"R{seq-1:02d}.txt").read_text(encoding="utf-8")
    ct = bytes.fromhex(s2["archive"][seq - 1])
    ks = hashlib.shake_256(s2["configuration"]["domain"].encode("ascii") + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))
    raw = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    saved = (S2_PT / f"R{seq:02d}.txt").read_text(encoding="utf-8")
    assert raw.decode("utf-8") == saved
flag = (S2_PT / "R20.txt").read_text(encoding="utf-8")
print(f"Set 2 verified: R01..R20 all 20 SHAKE256+zlib records OK")
print(f"FINAL FLAG: {flag}")
