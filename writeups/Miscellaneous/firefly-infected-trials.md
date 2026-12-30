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

- Screenshot: Experiment Chain Inspection (`./evidence/firefly-infected-trials/01-experiment-chain-inspection.png`)

### Step 2: Solution Walkthrough
1. **Set 1 (`L01`–`L34`)** via `solve_ff.py`: - `L01` (`Anonymous gate bench`): `["OR","NOR","NOR","NOR","NAND","NAND","XNOR","NAND","OR","NOR","AND","XOR","AND","NOR","NAND","OR","OR"]` - `L04` (`Unordered reversible gates`): meet-in-the-middle (4+5) over 9...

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
