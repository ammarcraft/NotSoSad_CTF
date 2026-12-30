# Aster Meridian

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, RANSAC

## Challenge Description
> A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Aster%20Meridian)

## Triage & Core Vulnerability Summary
*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`.

1. **Image geometry & palette:** - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`. - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each. - Each atlas cell uses one of **7** exact background colors and foreground glyph color `(22, 35, 40)` with no anti-aliasing: - `(189, 199, 220)` (1,517 cells) - `(218, 201, 160)` (1,351 cells) - `(180, 202, 172)` (1,318 cells) - `(158, 190, 200)` (1,310 cells) - `(218, 175, 155)` (1,273 cells) - `(155, 188, 167)` (1,243 cells) - `(171, 165, 190)` (1,204 cells) -...

**Core Mechanism:** 1. **Stage 0 (Visual Atlas + Distance Graph):** - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally altered. - Fuzzy matching produces **exactly 3 candidate placements per plate**, every one scoring **118/121** and aligned to `(2 + 14i, 2 + 14j)` for `i, j ∈ {0..5}`: - `A`: `(44,72), (16,16), (16,2)` (`flip=0, rot=90`) - `B`: `(58,44), (2,58), (2,2)` (`flip=0, rot=90`) - `C`: `(72,44), (30,44), (2,16)` (`flip=0, rot=0`) - `D`: `(72,2),...

## Chronological Investigation & Execution
### Step 1: B. Category-wise Technical Writeups
Misc / Forensic-Algorithmic (Official Category Label Unavailable)

- Screenshot: Png Hidden Archive Inspection (`./evidence/aster-meridian/01-png-hidden-archive-inspection.png`)

### Step 2: Challenge Overview
*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character...

*Output (inspection-output.txt):*
```text
=== ASTER MERIDIAN ===
File: Aster_Meridian.png
Size: 754871 bytes
SHA256: f965611b560dd15191cb1bf1053008352745ea7ea8834ec6491ac624b5e03371
Dimensions: 1910 x 1280
Color mode: RGB

=== PNG CHUNK DISTRIBUTION ===
IHDR    : 1
tEXt    : 2
IDAT    : 1
aSTr    : 61
IEND    : 1
Chunk CRC32 validation: PASSED

=== HIDDEN ARCHIVE ===
Encrypted chunks: 61
Sequence range: 1 - 61
Ciphertext bytes: 588643

=== ARCHIVE METADATA ===
edition: 4
count: 61
domain: AM
initial: recovered dispatch
terminal: UTF-8 flag
Encryption: SHAKE256 XOR
Compression: zlib
```

- Screenshot: Fuzzy Plate Matching (`./evidence/aster-meridian/02-fuzzy-plate-matching.png`)

### Step 3: Initial Observations
1. **Image geometry & palette:** - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`. - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each.

*Output (matching-output.txt):*
```text
=== FUZZY ATLAS MATCHING ===
Atlas: 96 x 96 cells
Plate size: 11 x 11 cells
Palette colors: 7
Orientations tested: 8 per plate

Plate A: 118/121 | 3 candidates
Plate B: 118/121 | 3 candidates
Plate C: 118/121 | 3 candidates
Plate D: 118/121 | 3 candidates
Plate E: 118/121 | 3 candidates
Plate F: 118/121 | 3 candidates

=== DISTANCE CONSTRAINTS ===
Candidate combinations: 729
Valid constraints: 14/14
Unique layout: 1
Corrupted CD squared distance: 1901
Corrected CD squared distance: 1764

=== RECOVERED PLATE POSITIONS ===
A: (16,2) flip=0 rot=270
B: (58,44) flip=0 rot=270
C: (72,44) flip=0 rot=0
D: (72,2) flip=0 rot=0
E: (30,58) flip=0 rot=0
F: (58,72) flip=1 rot=270
```

- Screenshot: Base32 Dispatch Recovery (`./evidence/aster-meridian/03-base32-dispatch-recovery.png`)

### Step 4: Technical Analysis
1. **Stage 0 (Visual Atlas + Distance Graph):** - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally...

*Output (solver-output.txt):*
```text
=== ASTER MERIDIAN ARCHIVE REPLAY ===
Mode: recorded-answer cryptographic replay
Domain: AM
Encrypted chunks: 61
Canonical answer batches: 60
Dispatch validation: PASSED

Chunk 01: DECRYPTED | 2 puzzles
Chunk 02: DECRYPTED | 2 puzzles
Chunk 03: DECRYPTED | 2 puzzles
Chunk 04: DECRYPTED | 2 puzzles
Chunk 05: DECRYPTED | 2 puzzles
Chunk 06: DECRYPTED | 2 puzzles
Chunk 07: DECRYPTED | 2 puzzles
Chunk 08: DECRYPTED | 2 puzzles
Chunk 09: DECRYPTED | 2 puzzles
Chunk 10: DECRYPTED | 2 puzzles
Chunk 11: DECRYPTED | 2 puzzles
Chunk 12: DECRYPTED | 2 puzzles
Chunk 13: DECRYPTED | 2 puzzles
Chunk 14: DECRYPTED | 2 puzzles
Chunk 15: DECRYPTED | 2 puzzles
Chunk 16: DECRYPTED | 2 puzzles
Chunk 17: DECRYPTED | 2 puzzles
Chunk 18: DECRYPTED | 2 puzzles
Chunk 19: DECRYPTED | 2 puzzles
Chunk 20: DECRYPTED | 2 puzzles
Chunk 21: DECRYPTED | 2 puzzles
Chunk 22: DECRYPTED | 2 puzzles
Chunk 23: DECRYPTED | 2 puzzles
Chunk 24: DECRYPTED | 2 puzzles
Chunk 25: DECRYPTED | 2 puzzles
Chunk 26: DECRYPTED | 2 puzzles
Chunk 27: DECRYPTED | 2 puzzles
Chunk 28: DECRYPTED | 2 puzzles
... (output truncated; see full log in repo)
```

- Screenshot: Complete Archive Final Flag (`./evidence/aster-meridian/04-complete-archive-final-flag.png`)

### Step 5: Solution Walkthrough
Step 1: Recover plate layout and coordinates from `SURVEY R2 - 1 BAD` Solving the 14 valid squared distances scaled by `1/196` established a unique relative geometry (up to reflection/rotation): Step 2: Fuzzy-match the six 11×11 plates against the 96×96 atlas...

### Step 6: Solution Script / Proof of Concept
Core `aSTr` decryption and state verification library (`am_lib.py`): Solver module inventory retained in `scratch/`: - `am_lib.py` — `aSTr` chunk loader, `SHAKE256`+`zlib` decryptor, HTML `<article>` parser, verified state store (`state.json`) -...

*Script (`inspect_artifact.py`):*
```python
import struct
import hashlib
import zlib
import json
from pathlib import Path
from collections import Counter
from PIL import Image

p = Path("Aster_Meridian.png")
raw = p.read_bytes()

assert raw[:8] == b"\x89PNG\r\n\x1a\n"

im = Image.open(p)

print("=== ASTER MERIDIAN ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Dimensions:",im.width,"x",im.height)
print("Color mode:",im.mode)

counts = Counter()
metadata = {}
archives = {}
i = 8

while i < len(raw):
    n = struct.unpack(">I",raw[i:i+4])[0]
    kind = raw[i+4:i+8]
    payload = raw[i+8:i+8+n]
    crc = struct.unpack(">I",raw[i+8+n:i+12+n])[0]

    assert zlib.crc32(kind+payload)&0xffffffff == crc

    counts[kind.decode("ascii")] += 1

    if kind == b"tEXt":
        k,v = payload.split(b"\x00",1)
        metadata[k.decode()] = v.decode()

    if kind == b"aSTr":
        seq = struct.unpack(">I",payload[:4])[0]
        assert seq not in archives
        archives[seq] = payload[4:]

    i += n+12

    if kind == b"IEND":
        break

assert sorted(archives)==list(range(1,62))

print("\n=== PNG CHUNK DISTRIBUTION ===")

for k,v in counts.items():
    print(f"{k:8s}: {v}")

print("Chunk CRC32 validation: PASSED")

print("\n=== HIDDEN ARCHIVE ===")
print("Encrypted chunks:",len(archives))
print("Sequence range:",min(archives),"-",max(archives))
print("Ciphertext bytes:",sum(map(len,archives.values())))

print("\n=== ARCHIVE METADATA ===")

meta = json.loads(metadata["archive-record"])

for k in ("edition","count","domain","initial","terminal"):
    print(f"{k}: {meta[k]}")

print("Encryption: SHAKE256 XOR")
print("Compression: zlib")
```

## Verified Flag
```text
BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Aster Meridian.
