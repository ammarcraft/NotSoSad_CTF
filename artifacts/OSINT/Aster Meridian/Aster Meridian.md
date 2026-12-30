# BYPASS CTF 2026 — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Aster Meridian | Misc / Forensic-Algorithmic (official category unavailable in prompt) | Solved — Complete Documentation | Yes | Original PNG (`media_1798307204465_5d6894be.png`), full solver suite (`am_lib.py`, `solve_all.py`, `solvers_a.py`–`solvers_ai.py`), `state.json` (answers 0–60), terminal outputs verifying chunks 1–61 |

> **Note:** Competition platform submission/acceptance confirmation is not present in the conversation history. Only cryptographic verification via `zlib.decompress` across the sequential `aSTr` chain through terminal chunk 61 is available.

---

## B. Category-wise Technical Writeups

# Misc / Forensic-Algorithmic (Official Category Label Unavailable)

## 1. Aster Meridian

### Challenge Description

- **Points:** 250
- **Author:** `jasuskixd`
- **Original Description:**
  > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.
- **Flag format:** `BYPASS_CTF{...}`

**Provided Resources:**

- `media_1798307204465_5d6894be.png` — 1910×1280 RGB PNG image (754,871 bytes) showing the *ASTER MERIDIAN — REGIONAL SURVEY – ATLAS* map, six 11×11 plates (`PLATE A`–`PLATE F`), a `SURVEY R2 - 1 BAD` pairwise squared-distance table, and the label `DISPATCH B32 / A-F`.

`[Evidence placeholder: Provided PNG image media_1798307204465_5d6894be.png showing the 96x96 colored Base32 atlas grid, Plates A–F, and the SURVEY R2 - 1 BAD distance table]`

### Solution

#### Challenge Overview

*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`. Stages 1–60 are HTML documents containing two JSON-backed algorithmic/forensic puzzles each (120 puzzle instances across 72 unique archetypes). Stage 61 is the UTF-8 flag.

#### Tools Used

- Python 3 (standard library: `struct`, `hashlib`, `zlib`, `json`, `re`, `html`, `base64`, `math`, `random`, `heapq`, `collections`, `itertools`, `fractions`, `pathlib`)
- `Pillow` (`PIL.Image`)
- `NumPy`

#### Initial Observations

1. **Image geometry & palette:**
   - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`.
   - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each.
   - Each atlas cell uses one of **7** exact background colors and foreground glyph color `(22, 35, 40)` with no anti-aliasing:
     - `(189, 199, 220)` (1,517 cells)
     - `(218, 201, 160)` (1,351 cells)
     - `(180, 202, 172)` (1,318 cells)
     - `(158, 190, 200)` (1,310 cells)
     - `(218, 175, 155)` (1,273 cells)
     - `(155, 188, 167)` (1,243 cells)
     - `(171, 165, 190)` (1,204 cells)
   - Exactly **32** distinct crisp 1-bit pixel glyphs appear across the 9,216 cells, matching the RFC 4648 Base32 alphabet (`A`–`Z`, `2`–`7`).
2. **Plates (`PLATE A`–`PLATE F`):**
   - Located in two rows of three at `y=112..387` and `y=438..713`, `x ∈ {1020, 1308, 1596}`.
   - Each plate is `275 × 275` pixels: an `11 × 11` grid of `25 × 25` pixel cells using the same 7 exact colors.
   - Numbered marker cells (`01`–`16` for A and B; `01`–`15` for C, D, E, and F) contain crisp 5×7 digit bitmaps (92 markers total).
3. **`SURVEY R2 - 1 BAD` distance table:**
   - Lists 15 pairwise squared distances between plates A–F:
     - Every entry except `CD = 01901` is divisible by `196 = 14²`.
     - Scaled by `1/196`: `AB=18, AC=25, AD=16, AE=17, AF=34, BC=1, BD=10, BE=5, BF=4, CE=10, CF=5, DE=25, DF=26, EF=5` (`CD` is the single faulty entry).
4. **PNG chunk structure inspection:**
   - Beyond `IHDR` and `IDAT`, the PNG contains two `tEXt` metadata chunks (`field-record` and `archive-record`) and **61** ancillary `aSTr` chunks.
   - `archive-record` specifies the exact stream format:
     ```json
     {
       "edition": "4",
       "count": 61,
       "transport": "PNG ancillary aSTr payload: sequence:u32be | ciphertext; inflated UTF-8 HTML. Observations in application/json blocks.",
       "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
       "domain": "AM",
       "sequence": "1-based",
       "initial": "recovered dispatch",
       "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
       "terminal": "UTF-8 flag"
     }
     ```

#### Technical Analysis

1. **Stage 0 (Visual Atlas + Distance Graph):**
   - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally altered.
   - Fuzzy matching produces **exactly 3 candidate placements per plate**, every one scoring **118/121** and aligned to `(2 + 14i, 2 + 14j)` for `i, j ∈ {0..5}`:
     - `A`: `(44,72), (16,16), (16,2)` (`flip=0, rot=90`)
     - `B`: `(58,44), (2,58), (2,2)` (`flip=0, rot=90`)
     - `C`: `(72,44), (30,44), (2,16)` (`flip=0, rot=0`)
     - `D`: `(72,2), (58,58), (58,16)` (`flip=0, rot=0`)
     - `E`: `(72,72), (72,58), (30,58)` (`flip=0, rot=0`)
     - `F`: `(72,30), (58,72), (30,2)` (`flip=1, rot=90`)
   - Enforcing the 14 non-faulty squared-distance constraints (`d² = 196 · (Δi² + Δj²)`) uniquely selects a single placement (14/14 satisfied, true `CD² = 9 × 196 = 1764`).
   - Reading the transformed numbered cells in order `A(01..16), B(01..16), C(01..15), D(01..15), E(01..15), F(01..15)` yields a 92-character Base32 string that decodes (with `=` padding) to a 57-byte ASCII dispatch token.

2. **Stages 1–60 (Sequential `aSTr` Chain):**
   - Each chunk `seq` (`1..61`) stores `seq:u32be || ciphertext`.
   - Decryption computes `key = SHAKE256(b"AM" + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))`, XORs with `ct`, and decompresses with `zlib.decompress`.
   - Because `zlib.decompress` validates the deflate stream and Adler-32 checksum, every stage's canonical answer is **self-verifying**: only the exact canonical output unlocks the next chunk.
   - Chunks 1–36 introduce 72 distinct puzzle archetypes (two per chunk); chunks 37–60 repeat 48 of those archetypes with fresh instances.

#### Solution Walkthrough

##### Step 1: Recover plate layout and coordinates from `SURVEY R2 - 1 BAD`

Solving the 14 valid squared distances scaled by `1/196` established a unique relative geometry (up to reflection/rotation):

```
Found: {'A': (0, 0), 'B': (3, 3), 'C': (4, 3), 'D': (4, 0), 'E': (1, 4), 'F': (3, 5)} CD^2 = 9 (*196 = 1764)
```

##### Step 2: Fuzzy-match the six 11×11 plates against the 96×96 atlas

Comparing all 8 dihedral orientations of each plate against every 11×11 window in the atlas returned exactly 3 candidates per plate at `118/121` agreement, all on the `2 + 14k` grid. Intersecting those `3⁶ = 729` combinations with the 14 valid squared distances yielded a single unique placement:

```
MATCH 14/14:
  A: tile=(1,0) pos=(16, 2)   [flip=0, rot=90]
  B: tile=(4,3) pos=(58, 44)  [flip=0, rot=90]
  C: tile=(5,3) pos=(72, 44)  [flip=0, rot=0]
  D: tile=(5,0) pos=(72, 2)   [flip=0, rot=0]
  E: tile=(2,4) pos=(30, 58)  [flip=0, rot=0]
  F: tile=(4,5) pos=(58, 72)  [flip=1, rot=90]
  CD d2 = 9 (*196 = 1764)
```

##### Step 3: Extract the Base32 dispatch string

Using exact 1-bit template clustering, all 32 atlas glyphs (`A`–`Z`, `2`–`7`) and all 10 plate digit bitmaps (`0`–`9`) were extracted with zero ambiguity. Mapping the numbered markers through each plate's inverse dihedral transform produced:

```
Plate A (16): IREVGUCBKRBUQLJQ
Plate B (16): GE3DEOKDIMYEGRJQ
Plate C (15): GAYUCNJXHFCDKNJ
Plate D (15): UII4EIRRQGE4EMN
Plate E (15): KCGVCEIMCGGVDEI
Plate F (15): OJZG4YDKQKDIFCA

Full B32 (len=92): IREVGUCBKRBUQLJQGE3DEOKDIMYEGRJQGAYUCNJXHFCDKNJUII4EIRRQGE4EMNKCGVCEIMCGGVDEIOJZG4YDKQKDIFCA
Decoded: b'DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD'
```

##### Step 4: Inspect PNG chunks and discover the `aSTr` chain

Inspecting the PNG chunk table revealed `field-record`, `archive-record`, and 61 ancillary `aSTr` chunks (`seq = 1..61`). Passing `DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD` as `previous` for `seq=1` successfully decrypted and decompressed chunk 1 (`Survey bulletin 001`), confirming the transport specification.

##### Step 5: Build the automated solver pipeline (`am_lib.py`, `solve_all.py`, `solvers_a.py`–`solvers_ai.py`)

A reusable runner (`solve_all.py`) loaded each decrypted HTML chunk, parsed `<article>` blocks containing problem statements and `<script type="application/json">` data, dispatched each article by title to its solver, persisted verified answers in `state.json`, and validated each stage immediately by decrypting `seq + 1`.

**Notable failure/fix retained because it shaped the working implementation:**

- **Chunk 14 (`Last Logbook: Anonymous Media`):** Initial linear backward traversal assumed unique header digests, failing on `AssertionError: ambiguous digest ...: 2`. Replaced with DFS backtracking that verifies SHA-256 against matching `amber`/`obsidian` fragments at each step.
- **Chunk 14 (`Unwritten Parities`):** Initial bigint GF(2) elimination did not reduce new rows against higher pivots before insertion, causing a CRC mismatch (`4243955611 != 1669728848`). Replaced with full NumPy RREF over GF(2), matching expected CRC32 (`1669728848`).
- **Chunk 20 (`Relative Datum`):** Initial code assumed every frame had direct ties to `F0`. Replaced with BFS transform propagation across connected frames.
- **Chunk 28 (`Cold Constellation: Twin Plates`):** Initial 2-point similarity fit tolerance (`tol + 0.5`) was too tight prior to refinement. Loosened initial gating to `tol + 5.0` followed by least-squares refinement over the 5 fiducials.
- **Chunk 30 (`solve_all.py` inspector):** Handled list-valued JSON payloads (not only dicts) when printing unknown chunk schemas.

##### Step 6: Complete all 60 chunks (72 unique puzzle archetypes)

| Chunk | Puzzle 1 | Puzzle 2 |
|---|---|---|
| 01 | Interference Spectrum | State Bus |
| 02 | Mosaic of Salt: Damaged Tesserae | Polyform Foundry |
| 03 | Rotated Bit Bus | Drift Register |
| 04 | Overlapping Export | Fragmented Seating |
| 05 | Sable Grammar: Fractured Dialects | Drifted Public Clocks |
| 06 | Interaction Ghost | Calibration Film |
| 07 | Single-Pass Itinerary | Circular Bloom: Repeated Islands |
| 08 | Factory Interlock | Congruence Matrix |
| 09 | Network Projection | Signed Road Register |
| 10 | Matching Vault | Column Cipher |
| 11 | Sequence Alignment | Adjacent Powers |
| 12 | Coupled Placement | Projective Alphabet |
| 13 | Stripe Morgue | Serpentine Film |
| 14 | Last Logbook: Anonymous Media | Unwritten Parities |
| 15 | Threefold Budget | Split Codeword |
| 16 | Subset Transcript | Scarred Inscription |
| 17 | Prism Matrix | Sealed Cargo |
| 18 | Circular Multiplication | Archive of Echoes: Broken Directory |
| 19 | Copper Ledger: Split Settlement | Trajectory Forge |
| 20 | Numbered Shares | Relative Datum |
| 21 | Residue Mirror | Erased Stripes |
| 22 | Projection Calc | Weighted Syntax |
| 23 | Differential Stream | Transposed Bitplanes |
| 24 | Meridian Ash: Broken Datum | Latent Channel |
| 25 | Mutual Preference | Perspective Survey |
| 26 | Phase Mesh | Root Register |
| 27 | Twofold Inventory | Cipher Cages |
| 28 | Cold Constellation: Twin Plates | Anonymous Scans |
| 29 | Lane Permutation | Mixed Radix |
| 30 | Reordered Alphabet | Reservoir Relay |
| 31 | Ghost Instrument: Coupled Sensors | Affine Transport |
| 32 | Hidden Dendrite | Balanced Severance |
| 33 | Blackout Timetable | Violet Transit: Curfew Network |
| 34 | Red Dispatch: Shared Rig | Composite Register |
| 35 | Ivory Mosaic: Missing Runs | Causal Order |
| 36 | Unglossed Register | Fracture Plane |
| 37–60 | *(Repeated instances of 48 archetypes from chunks 1–36)* | *(Auto-solved and verified sequentially)* |

Once the solvers through `solvers_ai.py` were added at chunk 36, `solve_all.py` completed chunks 36 through 60 automatically without intervention and decrypted terminal chunk 61:

```
[OK] Verified chunk 36 -> unlocked chunk 37
...
[OK] Verified chunk 60 -> unlocked chunk 61
=== TERMINAL CHUNK 61 ===
BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}
```

#### Solution Script / Proof of Concept

Core `aSTr` decryption and state verification library (`am_lib.py`):

```python
import struct, hashlib, zlib, json, re, html as htmllib
from pathlib import Path

PNG_PATH = "/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/.user_uploaded/media_1798307204465_5d6894be.png"
STATE_PATH = Path("/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/scratch/state.json")

INIT_DISPATCH = "DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD"

def load_astr():
    data = open(PNG_PATH, "rb").read()
    astr = {}
    i = 8
    while i < len(data):
        length = struct.unpack(">I", data[i:i+4])[0]
        ctype = data[i+4:i+8]
        payload = data[i+8:i+8+length]
        if ctype == b"aSTr":
            seq = struct.unpack(">I", payload[:4])[0]
            astr[seq] = payload[4:]
        i += 12 + length
        if ctype == b"IEND":
            break
    return astr

ASTR = load_astr()

def decrypt(seq, prev_str):
    ct = ASTR[seq]
    h = hashlib.shake_256(b"AM" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(ct))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, h))).decode("utf-8")

def parse_articles(html_text):
    arts = []
    for m in re.finditer(r'<article><h2>(.*?)</h2><pre>(.*?)</pre><script type="application/json">(.*?)</script></article>', html_text, re.S):
        arts.append((htmllib.unescape(m.group(1)), htmllib.unescape(m.group(2)), json.loads(m.group(3))))
    return arts
```

Solver module inventory retained in `scratch/`:

- `am_lib.py` — `aSTr` chunk loader, `SHAKE256`+`zlib` decryptor, HTML `<article>` parser, verified state store (`state.json`)
- `solve_all.py` — unified dispatcher executing chunks `1..61`
- `solvers_a.py`–`solvers_ai.py` — 35 modules implementing exact solvers for all puzzle archetypes:
  - **Combinatorial / Optimization:** MRV graph coloring, exact cover (polyforms), Held-Karp precedence TSP, job-shop B&B, QAP B&B, 3D knapsack B&B, conflict bin packing, stable matching B&B, balanced min-cut with quotas, crew scheduling B&B, convex polygon triangulation DP, sequence alignment DP, weighted CYK parsing, Viterbi HMM, curfew/voucher resource-constrained Dijkstra.
  - **Algebra / Number Theory / Coding:** GF(2) RREF parity recovery, GF(257) Lagrange/circulant/affine/Möbius RANSAC, Cantor-Zassenhaus root finding mod 1,000,003, CRT + Tonelli-Shanks, mixed-radix permutation recovery, Reed-Solomon stripe recovery, meet-in-the-middle subset sum.
  - **Geometry / Metrology / Forensics:** 2D/3D datum alignment (signed axis permutations + scales), 2D/3D beacon trilateration with RANSAC, rational homography RANSAC, star-plate similarity fitting with reflection, ultrametric dendrogram recovery, circular phase mesh voting, 49-tile raster mosaic assembly, calibration film nibble recovery, bitplane RLE transpose, affine/differential/XOR-delta stream framing, custom Base32 alphabet recovery, RAID-style XOR stripe recovery.
  - **Sequence / Language / Logs:** Circular DNA de Bruijn assembly with paired-end bridges, trace reconstruction (substitutions + indels), morphology/word-order grammar induction, prefix-free lexicon inference, hash-chained journal reconstruction, split-settlement financial ledger reconciliation.

#### Result

After solving and verifying all 60 intermediate stages (120 puzzles), terminal chunk 61 decrypted cleanly to the UTF-8 flag:

**Flag:**

`BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}`

---

## C. Missing Information

The following items are not present in this conversation and should be added manually if required for final team submission:

1. **Official challenge category label** for *Aster Meridian* (the prompt supplied the title `Aster Meridian`, score `250`, author `jasuskixd`, description, and flag format, without a category tag).
2. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`)** — referenced in the request instructions, but not attached in the conversation files. The writeup structure follows the explicit template specified in the prompt.
3. **Platform acceptance evidence** — no screenshot or confirmation message indicating that the flag was submitted and accepted on the BYPASS CTF 2026 scoreboard is available in this conversation.
4. **Other challenges** — only *Aster Meridian* was present in this conversation. Solutions for other challenges must be consolidated from other conversations/tools.

---

## D. Export

This document has been exported to:

- `BYPASS_CTF_2026_Recovered_Writeups.md`
