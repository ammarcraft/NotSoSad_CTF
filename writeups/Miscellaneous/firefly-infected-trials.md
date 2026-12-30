# Firefly Infected Trials

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, RANSAC, ELF / Binary RE

## Challenge Description
> The artifact contains two chained stages: 1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/firefly%20infected%20trials)

## Triage & Core Vulnerability Summary
The artifact contains two chained stages: 1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2. **Sealed Archive:** `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`). 3. **Set 2 (`R01`–`R20`):** A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256("IL" || u32be(seq) || prev) + zlib`.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
The artifact contains two chained stages: 1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2.

*Script (`inspect_trials.py`):*
```python
import json
import hashlib
from pathlib import Path

p = Path("Firefly_Infected_Trials.json")
raw = p.read_bytes()
d = json.loads(raw)

first = d["first_experiment"]
bench = first["data"]
pages = d["sealed_experiments"]

print("=== CHALLENGE ARTIFACT ===")
print("Title:", d["title"])
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

print("\n=== INITIAL LOGIC GATE BENCH ===")
print("Record:", first["id"])
print("Type:", first["record"])
print("Primary inputs:", bench["input_count"])
print("Unknown gates:", len(bench["wires"]))
print("Recorded trace rows:", len(bench["trace"]))
print("Candidate gates: AND OR XOR NAND NOR XNOR")

print("\n=== CHAINED RECORD STRUCTURE ===")
print("Unsealed experiments: 1")
print("Sealed experiments:", len(pages))
print("Total outer records:", len(pages)+1)
print("Key derivation: SHA256(canonical JSON)")
print("Stream generation: SHA3-256")
print("Integrity verification: SHA256")
print("Sealed archive: PRESENT")
```

- Screenshot: Experiment Chain Inspection (`./evidence/firefly-infected-trials/01-experiment-chain-inspection.png`)

### Step 2: Solution Walkthrough
1. **Set 1 (`L01`–`L34`)** via `solve_ff.py`: - `L01` (`Anonymous gate bench`): `["OR","NOR","NOR","NOR","NAND","NAND","XNOR","NAND","OR","NOR","AND","XOR","AND","NOR","NAND","OR","OR"]` - `L04` (`Unordered reversible gates`): meet-in-the-middle (4+5) over 9...

*Script (`verify_all.py`):*
```python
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
```

*Output (archive-output.txt):*
```text
=== SEALED ARCHIVE DECRYPTION ===
Key: SHA256(archive token)
Stream: HMAC-SHA256
Compression: zlib
Recovered bytes: 245156
SHA256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df
Archive integrity: VERIFIED

=== GF(2) DISPATCH VERIFICATION ===
Source: original recovered dispatch
Dispatch: DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA
CRC32: 1603412823
CRC32 verification: PASSED
Inner encrypted records: 20
SHAKE256 domain: IL
```

- Screenshot: Outer Chain Token Recovery (`./evidence/firefly-infected-trials/02-outer-chain-token-recovery.png`)

### Step 3: Result
**Flag:** `BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}`

*Script (`verify_complete.py`):*
```python
import hashlib
import json
import struct
import zlib
from pathlib import Path
from ff_lib import BASE, JSON_PATH, PT_DIR, ANS_DIR, load_data, decrypt_record, decrypt_archive
from s2_lib import S2_PT, S2_ANS, get_arch_data, decrypt_s2

# 1. Confirm preserved original JSON matches uploaded attachment byte-for-byte
orig_upload = Path("media_1798267232655_eaaedf95.json")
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
```

*Output (solver-output.txt):*
```text
=== INNER ARCHIVE REPLAY ===
Mode: original recorded answers
Stream cipher: SHAKE256
Domain: IL
Compression: zlib

R01-R01: DECRYPTION VERIFIED
R01-R05: DECRYPTION VERIFIED
R01-R10: DECRYPTION VERIFIED
R01-R15: DECRYPTION VERIFIED
R01-R19: DECRYPTION VERIFIED
R01-R20: DECRYPTION VERIFIED

Puzzle batches verified: 19/19
Encrypted records verified: 20/20

=== FINAL FLAG ===
BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```

- Screenshot: Sealed Archive Dispatch (`./evidence/firefly-infected-trials/03-sealed-archive-dispatch.png`)
- Screenshot: Inner Chain Final Flag (`./evidence/firefly-infected-trials/04-inner-chain-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered Firefly Infected Trials.
