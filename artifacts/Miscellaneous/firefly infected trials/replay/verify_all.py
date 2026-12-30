import hashlib
import json
from pathlib import Path
from ff_lib import BASE, PT_DIR, ANS_DIR, load_data, decrypt_record, decrypt_archive

data = load_data()
all_ok = True
for r in data["sealed_experiments"]:
    num = r["number"]
    prev_ans = (ANS_DIR / f"L{num-1:02d}.json").read_text(encoding="utf-8")
    pt, sha = decrypt_record(num, prev_ans)
    saved_pt = (PT_DIR / f"L{num:02d}.txt").read_text(encoding="utf-8")
    assert pt == saved_pt
    assert sha == r["digest"]
    rec_info = ""
    if pt.startswith("{"):
        obj = json.loads(pt)
        rec_info = f"{obj['id']}: {obj['record']}"
    else:
        rec_info = f"TOKEN ({pt})"
    print(f"L{num:02d} OK | sha256={sha} | {rec_info}")

token = (PT_DIR / "L34.txt").read_text(encoding="utf-8").strip()
raw_text, arch_sha = decrypt_archive(token)
desc = data["sealed_archive"]["descriptor"]
raw_bytes = (BASE / "archive_decrypted.json").read_bytes()
print("\n--- SEALED ARCHIVE ---")
print(f"Token: {token}")
print(f"Filename: {desc['filename']}")
print(f"Size: {len(raw_bytes)} bytes (expected {desc['bytes']})")
print(f"SHA256: {arch_sha} (expected {desc['sha256']})")
assert len(raw_bytes) == desc["bytes"]
assert arch_sha == desc["sha256"]
print("ALL 33 RECORDS + SEALED ARCHIVE VERIFIED!")

arch_obj = json.loads(raw_text)
print("Archive top-level keys:", list(arch_obj.keys()))
# Search recursively for BYPASS_CTF
def find_flags(x, path=""):
    if isinstance(x, str):
        if "BYPASS_CTF" in x:
            print(f"FOUND at {path}: {x}")
    elif isinstance(x, dict):
        for k, v in x.items():
            find_flags(v, f"{path}.{k}")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            find_flags(v, f"{path}[{i}]")

find_flags(arch_obj)
if len(raw_text) < 2000:
    print(raw_text)
else:
    print("Archive preview (first 1500 chars):")
    print(raw_text[:1500])
