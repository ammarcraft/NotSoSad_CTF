# BYPASS CTF 2026 — Solution Recovery and Technical Writeup

> **Scope Note:** This document recovers only the challenge solved within this conversation session (`17f858bc-8ce4-4078-8fd9-f34e2c5b8283`). Formatting follows the structure requested and the reference style of last year's `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` (`/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/Round 1/Writeup/BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`). No competition platform submission or acceptance confirmation is present in this conversation. Because `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups.md` already contained a recovered writeup from a separate session (`Overlook Milepost`), this writeup is exported separately as `Winter_Protocol_Recovered_Writeup.md` to avoid overwriting it.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Winter Protocol | Unavailable in prompt (Misc / Algorithmic / Crypto / Forensics / DSP) | Solved — Complete Documentation | Yes (`BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}`) | Uploaded `Winter_Protocol.zip`, extracted `Winter_Protocol.txt`, full solver `runner.py` (6,985 lines), saved answers `state.json`, decrypted batches `batch_02.json`–`batch_47.json`, verified terminal output |

---

## B. Category-wise Technical Writeups

# Misc / Algorithmic (Official Category Unavailable)

## 1. Winter Protocol

**Points:** 200  
**Author:** `jasuskixd`

### Challenge Description

> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Uploaded archive: `Winter_Protocol.zip` (saved as `/home/gulshan-yadav/.gemini/antigravity/brain/17f858bc-8ce4-4078-8fd9-f34e2c5b8283/.user_uploaded/media_1798359552797_514dd445.zip`)
  - Size: `1,256,837` bytes
  - SHA-256: `0239c0c34bced59cb0ee0a63df3d7d9c79d7e9ff6129b752647898247b8a59cd`
- Extracted single file: `Winter_Protocol.txt`
  - Size: `1,552,463` bytes (`56` lines)
  - SHA-256: `effeacd7bc9415ed191e31515aae0caf5bf5d461a08fe118b09e3175921072cb`

### Solution

#### Challenge Overview

`Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer budget-constrained graph optimization problem (`budget = 228`). Solving that initial problem produces a `DISPATCH-...` string that unlocks Record 1. Each of Records 1 through 54 is a base85-encoded, zlib-compressed, SHAKE256-XOR-encrypted JSON object containing two independent computational puzzles (`cases` array) spanning 94 distinct record types across cryptography, finite-field algebra, robust regression/geometry, DSP/audio decoding, image/nonogram reconstruction, DNA assembly, constraint satisfaction, and combinatorial optimization. The exact canonical answers for batch `i` (joined by `\n` with no trailing newline) derive the keystream for record `i + 1`. Record 55 decrypts directly to the UTF-8 flag.

#### Tools Used

- Shell utilities: `mkdir`, `unzip`, `ls`, `file`, `wc`, `head`, `tail`, `sha256sum`, `stat`
- Python 3 standard library: `base64`, `collections`, `fractions`, `hashlib`, `heapq`, `io`, `itertools`, `json`, `math`, `pathlib`, `random`, `struct`, `wave`, `zlib`
- Python third-party packages: `numpy`, `PIL` (`Pillow`)
- Note: `scipy`, `sympy`, `z3`, `pulp`, `ortools`, and `cvxpy` were verified unavailable in the environment; all solvers were implemented directly using Python standard library, `numpy`, and `Pillow`.

#### Initial Observations

1. Extracting `Winter_Protocol.zip` yielded a single ASCII text file `Winter_Protocol.txt` with 56 lines (1,552,463 bytes).
2. Line 1 (12,224 bytes) parsed as JSON with top-level keys `['archive-record', 'budget', 'layers', 'glyphs']`:

```json
{
  "edition": "second set",
  "count": 55,
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag",
  "record_encoding": "UTF-8 JSON with cases array",
  "domain": "WP",
  "transport": "First line JSON. Each remaining line: decimal archive sequence|base85 ciphertext. Dispatch: start at node zero before layer zero, choose one edge per chronological layer; edge=[prior,dest,cost,reward]. Maximize total reward with total cost <= budget, tie by lexicographically smallest complete node sequence. Read destination glyph of each layer."
}
```

3. Lines 2–56 follow the format `<decimal_seq>|<base85_ciphertext>`, where `seq` runs from `1` to `55`:
   - `seq=1`: `110,767` base85 chars
   - `seq=2`: `8,455` base85 chars
   - `seq=3`: `75,637` base85 chars
   - `seq=4`: `1,654` base85 chars
   - `seq=5`: `10,877` base85 chars
   - `seq=54`: `93,468` base85 chars
   - `seq=55`: `85` base85 chars

#### Technical Analysis

Every archive record `seq` (1-based) is encrypted with a deterministic stream cipher chained on the exact canonical solution of the previous batch:

1. Decode the base85 ciphertext: `ct = base64.b85decode(ct_b85)`.
2. Derive the keystream of length `len(ct)`: `ks = SHAKE256(b"WP" || struct.pack(">I", seq) || previous.encode("utf-8"))`.
3. XOR and decompress: `plaintext = zlib.decompress(ct XOR ks).decode("utf-8")`.

Because `zlib.decompress` fails immediately with `incorrect header check` if even a single character of `previous` is wrong, the archive itself strictly validates every batch answer before unlocking the next record. Many individual cases also embed an `answer_sha256` or `crc32` for local verification.

#### Solution Walkthrough

##### Step 1: Extract and inspect `Winter_Protocol.txt`

The zip archive was extracted to `/home/gulshan-yadav/.gemini/antigravity/brain/17f858bc-8ce4-4078-8fd9-f34e2c5b8283/scratch/winter_protocol/` and inspected to verify line count, metadata schema, and available Python packages.

```bash
unzip -o media_1798359552797_514dd445.zip -d scratch/winter_protocol
file scratch/winter_protocol/Winter_Protocol.txt
wc -l scratch/winter_protocol/Winter_Protocol.txt
```

##### Step 2: Recover the initial `dispatch` key via backward DP

The bootstrap problem defines `57` chronological layers with `4` nodes per layer (`0..3`) and `budget = 228`. Starting at node `0` before layer `0`, each layer offers edges `[prior, dest, cost, reward]`.

Backward dynamic programming computed `dp[i][node][remaining_cost] = max_reward` from layer `i` onward, then reconstructed the lexicographically smallest destination node sequence achieving that optimum:

- **Maximum reward:** `9611`
- **Recovered dispatch:** `DISPATCH-F9079D285EC075D731C6DBD159CC7C484DFD95E70E09F47C`

Using this string as `previous` for `seq = 1` successfully decrypted and inflated Batch 1 (`118,464` bytes of JSON).

##### Step 3: Build an incremental batch runner (`runner.py`)

A stateful script `runner.py` (`6,985` lines, `247,172` bytes) was written to:

1. Load cached answers and `previous` strings from `state.json`.
2. Decrypt the next batch `seq`.
3. If either case's `record` type was not yet implemented in `SOLVERS`, dump the decrypted batch to `batch_XX.json` and print the case specifications and observation schemas.
4. Once both solvers were implemented, compute the canonical answers, join them with `\n`, persist them to `state.json`, and advance.

In total, **94 unique record types** were implemented across Batches 1–47; Batches 48–54 reused already-implemented record types with fresh instances and completed automatically.

##### Step 4: Batch-by-batch record types solved

| Batch | Case 0 | Case 1 |
|---|---|---|
| 01 | Carry Cipher | Mosaic of Salt: Damaged Tesserae |
| 02 | Road Time Audit | Network Projection |
| 03 | Quiet Carrier: Overlapping Frames | Factory Interlock |
| 04 | Adjacent Powers | Mixed Radix |
| 05 | Black Pendulum: Phantom Clock | State Echo |
| 06 | Sealed Cargo | Violet Transit: Curfew Network |
| 07 | Walking Survey | Differential Stream |
| 08 | Residue Chronicle | Interference Spectrum |
| 09 | Glass Orchard: False Plates | Weighted Syntax |
| 10 | Numbered Shares | Two Half-Rounds |
| 11 | Prism Matrix | Orphan Recurrence |
| 12 | Matching Vault | Oblique Datum |
| 13 | Projection Calc | Sequence Alignment |
| 14 | Unglossed Register | Phantom Choir: Detuned Pilot |
| 15 | Sable Grammar: Fractured Dialects | Twofold Inventory |
| 16 | Rotated Bit Bus | Causal Order |
| 17 | Reordered Alphabet | Reservoir Relay |
| 18 | Signed Road Register | Phase Mesh |
| 19 | Spectrum Card | Cold Constellation: Twin Plates |
| 20 | Fragmented Seating | Mutual Preference |
| 21 | Archive of Echoes: Broken Directory | Sparse Quadratic Instrument |
| 22 | Perspective Survey | Fracture Plane |
| 23 | Resonance Kernel | Balanced Severance |
| 24 | Ghost Instrument: Coupled Sensors | Line of Sight |
| 25 | Circular Bloom: Repeated Islands | Feedback Alphabet |
| 26 | Locked Circuit: Clockwork Labyrinth | Ivory Mosaic: Missing Runs |
| 27 | Erased Stripes | Projective Alphabet |
| 28 | Cipher Cages | Lane Permutation |
| 29 | Feedback Cell | Serpentine Film |
| 30 | Interaction Ghost | Congruence Matrix |
| 31 | Meridian Ash: Broken Datum | Blackout Timetable |
| 32 | Threefold Budget | Unwritten Parities |
| 33 | State Bus | Stripe Morgue |
| 34 | Trajectory Forge | Residue Mirror |
| 35 | Relative Datum | Polyform Foundry |
| 36 | Fractional Press | Root Register |
| 37 | Exponent Ledger | Drift Register |
| 38 | Split Codeword | Hidden Dendrite |
| 39 | Anonymous Scans | Scarred Inscription |
| 40 | Trellis Echo | Circular Multiplication |
| 41 | Drifted Public Clocks | Composite Register |
| 42 | Triangular Function | Serial Operators |
| 43 | Anisotropic Survey | Coupled Placement |
| 44 | Subset Transcript | Latent Channel |
| 45 | Overlapping Export | Single-Pass Itinerary |
| 46 | Red Dispatch: Shared Rig | Copper Ledger: Split Settlement |
| 47 | Column Cipher | Last Logbook: Anonymous Media |
| 48 | Road Time Audit | Subset Transcript |
| 49 | Unwritten Parities | Projection Calc |
| 50 | Cipher Cages | Feedback Cell |
| 51 | Prism Matrix | Violet Transit: Curfew Network |
| 52 | Weighted Syntax | State Bus |
| 53 | Triangular Function | Oblique Datum |
| 54 | Copper Ledger: Split Settlement | Blackout Timetable |

Key solver categories implemented in `runner.py`:
- **Finite-field & algebraic cryptanalysis:** Linear recurrence recovery, affine/Feistel/projective maps over `F251`/`F257`/`F65537`, GF(2) Gaussian elimination (triangular functions, missing parities), circular convolution inversion, Lagrange/Vandermonde RANSAC polynomial recovery, modular discrete log via base powers, CRT with faulty channels.
- **Robust estimation & geometry:** IRLS (`L1`-style iteratively reweighted least squares) + RANSAC for corrupted linear systems, 2D/3D signed axis permutations, least-squares complex similarity transforms, homography recovery with exact `Fraction` verification, 3D ray intersection, 2D/3D trilateration with decoy beacon clusters, constant-acceleration track recovery.
- **Signal processing & media forensics:** Spread-spectrum chip timing recovery + Hamming(7,4) deinterleaving (`Quiet Carrier`), stereo differential DTMF/dual-tone decoding with clock-drift calibration (`Phantom Choir`, `Spectrum Card`), BGR LSB fiducial-lattice extraction across rotated/reflected plates (`Glass Orchard`), PPM edge-matching mosaic backtracking (`Mosaic of Salt`), convolutional Viterbi decoding (`Trellis Echo`), XOR/RLE/RAID/polynomial-stripe archive reconstruction (`Differential Stream`, `Archive of Echoes`, `Erased Stripes`, `Stripe Morgue`, `Last Logbook`).
- **Combinatorial optimization & CSP:** Job-shop branch-and-bound, constrained bin packing, time-dependent curfew/voucher Dijkstra, weighted CYK parsing, polygon triangulation DP, balanced graph min-cut, multi-dimensional knapsack, Held-Karp TSP with precedence, stable matching with cost minimization, nonogram line propagation + search, Killer Sudoku (`Cipher Cages`), polyform exact cover, De Bruijn circular DNA assembly with paired-end bridges, and shared-rig crew scheduling.

##### Step 5: Notable Debugging Fixes That Unlocked Progression

Several subtle edge cases failed `zlib.decompress` or assertions on the first attempt and were diagnosed and fixed:

1. **Batch 5 — `Black Pendulum: Phantom Clock`:** Initial solver indexed `xs[tk + k]`, producing `k = 0` and failing to decrypt Batch 6. Because the sensor measures position *after* the update at physical tick `t + k`, the correct index was `xs[tk + k + 1]`, yielding `k = -1` (`-122,16,17,231,-1,2,114|48,56,80,84,104,112`).
2. **Batch 6 — `Sealed Cargo`:** Stopping at the first valid 8-bin assignment in item order produced `((0, 5), (1, 2), (3, 6, 11), (4, 7), (8, 9), (10, 14), (12,), (13,))`, which was not lexicographically smallest across complete bin vectors. Exhaustive search with exact prefix pruning found the true optimum: `8|0,5;1,2;3,6;4;7,13;8,9;10,11;12,14`.
3. **Batch 19 — `Cold Constellation: Twin Plates`:** Integer rounding amplified error in the initial 2-point similarity fit. Widening the initial filter to `3.0 * tol` and refining the complex similarity `w * z + b` via least squares across all 5 fiducials recovered the exact transform.
4. **Batch 20 — `Mutual Preference`:** The blocking-pair check had `rr_rl < rank_r[r][l2]` reversed; changing it to `rank_r[r][l2] < rr_rl` fixed stability validation.
5. **Batch 25 — `Feedback Alphabet`:** Period `5` showed `bad = 2` mismatches instead of `1` against the naive majority estimate (`top_a = 203` with 518 votes). Relaxing the threshold to `bad <= 2` passed SHA-256 verification and unlocked Batch 26.
6. **Batch 35 — `Relative Datum`:** The tie graph had edges `('F0','F1')`, `('F0','F3')`, `('F1','F2')`, `('F1','F4')`, `('F2','F3')`, `('F3','F4')`, with no direct ties from `F0` to `F2` or `F4`. Replacing single-hop lookup with BFS over the resolved frame set solved all five frames cleanly.

##### Step 6: Decrypt Terminal Record 55

After Batch 54 completed cleanly, `runner.py` derived the final keystream with `seq = 55` and the newline-joined answers of Batch 54, inflated the plaintext, and printed the flag.

Sample verified intermediate outputs stored in `state.json`:

```text
Batch 1:  ans0='MARP39VW9TUX8DFFJR859L5GMK6B9V3R' | ans1='22R43ZZ6:0,A465Y79V:0,6273GKPL:2,A5H6L3RE:3,PDRHL9AT:3,JQ2JB...'
Batch 2:  ans0='32,37,11,35,37,40,7,33,31,9,36,5,25,15,23,30,15,24,9,3,30,40...' | ans1='V00>V01,V00>V10,V01>V02,V01>V22,V02>V03,V02>V16,V03>V04,V03>...'
Batch 5:  ans0='-122,16,17,231,-1,2,114|48,56,80,84,104,112' | ans1='BDBCBCCCCBBBADBAAACDCAABBBBDDDCCBDDCDBDABBADBBDABCBDCACCDDAB...'
Batch 6:  ans0='8|0,5;1,2;3,6;4;7,13;8,9;10,11;12,14' | ans1='N00>N05>N08>N15>N21>N24>N30>N32>N38>N42>N48|E154|181|41'
Batch 54: ans0='AC008:10045,AC017:-77998,AC022:-13813,AC024:40369,AC036:-787...' | ans1='G00:3,2,2;G01:4,3,2;G02:3,2,2;G03:9,0,4;G04:5,1,2;G05:7,6,6;...'
```

#### Solution Script / Proof of Concept

Core archive decryption and bootstrap DP used in `runner.py`:

```python
import base64
import hashlib
import json
import struct
import zlib

def decrypt_record(seq, ct_b85, prev_str):
    ct = base64.b85decode(ct_b85)
    seed = b"WP" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")
```

The complete 6,985-line solver covering all 94 unique record types is preserved at:
- `/home/gulshan-yadav/.gemini/antigravity/brain/17f858bc-8ce4-4078-8fd9-f34e2c5b8283/scratch/winter_protocol/runner.py`
- Cached answers: `/home/gulshan-yadav/.gemini/antigravity/brain/17f858bc-8ce4-4078-8fd9-f34e2c5b8283/scratch/winter_protocol/state.json`

#### Result

Running `python3 runner.py` through all 54 batches unlocked and verified Terminal Record 55:

```text
[OK] Batch 47/55: ['Column Cipher', 'Last Logbook: Anonymous Media']
[OK] Batch 48/55: ['Road Time Audit', 'Subset Transcript']
[OK] Batch 49/55: ['Unwritten Parities', 'Projection Calc']
[OK] Batch 50/55: ['Cipher Cages', 'Feedback Cell']
[OK] Batch 51/55: ['Prism Matrix', 'Violet Transit: Curfew Network']
[OK] Batch 52/55: ['Weighted Syntax', 'State Bus']
[OK] Batch 53/55: ['Triangular Function', 'Oblique Datum']
[OK] Batch 54/55: ['Copper Ledger: Split Settlement', 'Blackout Timetable']

=== TERMINAL RECORD 55 ===
BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}
```

A standalone re-verification against `state.json` and `Winter_Protocol.txt` confirmed all 54 batches and the terminal record decrypt cleanly to the same flag.

**Flag:**

`BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}`

---

## C. Missing Information

The following details were not available in this conversation and should be filled in manually when assembling the final team submission if required:

- **Official CTF category** for *Winter Protocol* (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`).
- **Platform submission / acceptance confirmation** (no screenshot or message confirming the flag was accepted by the CTF scoreboard exists in this conversation).
- **Other challenges** solved in separate conversations/tools (this conversation contains only *Winter Protocol*; consolidate with `BYPASS_CTF_2026_Recovered_Writeups.md` for *Overlook Milepost* and any other recovered writeups).
