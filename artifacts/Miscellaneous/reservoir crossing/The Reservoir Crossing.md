# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope Note:** This document recovers the challenge solved within conversation session `a8356515-5d0a-4f3c-9a5b-4044de67fb79`. No reference writeup PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was attached to this session; formatting follows the structure specified in the recovery request. No competition platform submission or acceptance confirmation exists in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| The Reservoir Crossing | Unavailable in prompt (Misc / Algorithmic / Cryptography) | Solved — Complete Documentation | Yes (`BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}`) | Inline challenge JSON (`scratch/data.json`), `helper.py`, C solvers (`solve2.c`, `solve10.c`, `solve12.c`, `solve15.c`, `solve20.c`), decrypted `page_01.json`–`page_21.txt`, terminal outputs |

---

## B. Category-wise Technical Writeups

# Misc / Algorithmic (Official Category Unavailable)

## 1. The Reservoir Crossing

**Points:** 100  
**Author:** `jasuskixd`

### Challenge Description

> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Inline JSON payload (saved to `/home/gulshan-yadav/.gemini/antigravity/brain/a8356515-5d0a-4f3c-9a5b-4044de67fb79/scratch/data.json`, ~80 KB / 81,768 bytes) containing top-level keys: `title`, `register` (3 algorithmic tasks), `token` (hash specification), and `notebook` (21 base64-encoded encrypted pages with salt and per-page SHA-256 hashes).

### Solution

#### Challenge Overview

The challenge consists of two stages:

1. **Stage 0 (`register`):** Solve three exact combinatorial optimization problems (*Fuel route*, *Dispatch jobs*, and *Relief assignment*). Hash the compact ASCII JSON array of their results with SHA-256 (lowercase hex) to obtain the **native token**.
2. **Stage 1 (`notebook`):** Use the native token to decrypt a chained sequence of 21 sealed field notes. Each page (1–20) decrypts to a JSON object describing a self-contained algorithmic, cryptographic, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 21 decrypts to the literal flag.

#### Tools Used

- Linux shell commands: `mkdir`, `cat`, `ls`, `python3`, `gcc` (`-O3`)
- Python 3 standard library: `json`, `heapq`, `itertools`, `hashlib`, `hmac`, `struct`, `base64`, `zlib`, `collections`, `random`, `subprocess`, `pathlib`
- Python packages: `numpy`
- C (compiled with `gcc -O3`) for performance-critical exact search on Notes 2, 10, 12, 15, and 20

#### Initial Observations

1. The inline JSON payload was saved to `scratch/data.json`.
2. The `notebook` object uses salt `b3fa3b8c81c38d4fc09a71df9d480f59` and specifies:
   - `key = SHA256(UTF-8(previous_answer) || salt_bytes)`
   - Keystream = concatenation of `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` starting at `counter = 0`
   - Plaintext = `zlib.decompress(base64_decode(body) XOR keystream)`, checked against the page's `sha256` field.
   - First `previous_answer` is the recovered native token; each subsequent `previous_answer` is the exact canonical answer string from the preceding note with no trailing newline.
3. **Two payload anomalies were encountered and resolved:**
   - **Page 1 byte corruption:** Using the correct native token produced a valid zlib header (`78da659a...`) and inflated valid JSON through compressed offset 847 (ending at `["E001","N00","N02",6,4`), then failed at offset 855 with `zlib.error: Error -3 while decompressing data: invalid distance too far back`. A single-byte flip search in offsets 845–860 found that flipping byte 854 from `0x65` to `0x62` (`body[854] ^= (0x65 ^ 0x62)`) allowed full inflation and matched page 1's SHA-256 (`c04c6b9ccdaa8cd2f26deb154c2d64263e61c9f4debb5675dd77b3ec485a9e6b`).
   - **Page 17 `sha256` field mismatch:** Page 17's JSON `sha256` field (`23152b318c74692532aa55d10e2100dd5a58001d91bbb29dcaf0c534cdbe5f32`) duplicated page 19's `sha256`. Decrypted page 17 inflated to valid 50,029-byte JSON with actual SHA-256 `47b123584eccabf7ea5f25b1c978910bbee96ed6fa60e5d332e0544bc9b29dcd`. Updating that field in `scratch/data.json` allowed the chained helper to continue.

#### Technical Analysis

Every stage is designed with an exact, verifiable optimum and strict canonical formatting:

- **Register tasks:**
  - *Fuel route* (14 nodes, 57 directed edges, portals `[2,4,11,10]`, budget `40`): Dijkstra over `(node, fuel, portal_used)` minimizing `[time, fuel, portal_used]`. The direct edge `0 → 13` gave `[17, 5, 0]`.
  - *Dispatch jobs* (12 jobs): By earliest-deadline-first (EDF) exchange argument, any feasible subset can be scheduled in non-decreasing deadline order. Exhaustive enumeration over all `2^12 = 4,096` masks gave unique maximum profit `250`, finishing time `30`, mask `3821`.
  - *Relief assignment* (8×8 costs, groups `[0,0,0,0,1,1,1,1]`, quota `2`): Exhaustive search over all `8! = 40,320` permutations with exactly 2 group-0-to-group-0 matches gave minimum cost `72` and lexicographically smallest assignment `[3, 0, 4, 6, 7, 2, 5, 1]`.
- **Chained notebook (Notes 1–20):** Each note presents a distinct exact problem (time-dependent constrained shortest path, fixed-point dynamics with outliers, damaged 24×24 nonogram, crew scheduling with shared rig, 8×8 cage Latin square, noisy ultrametric tree, min-cost flow, 36-item meet-in-the-middle subset sum, 5D signed-permuted registry alignment, 11×11 QAP, 15-item bin packing with conflicts, 22-vertex balanced min-cut, 56-gon triangulation, weighted CYK parsing, 24-item 3D knapsack, mixed-radix permutation, 20-register reversible VM, 9-tap FIR filter with RANSAC + CRC-32, 2D ballistic track recovery, and 5×3 job-shop scheduling). Because each page's key depends on SHA-256 of the preceding exact canonical answer, every step is cryptographically verified by the successful decryption and SHA-256 check of the next page.

#### Solution Walkthrough

##### Step 1: Save the challenge JSON and solve the 3 register tasks

Saved the inline JSON to `scratch/data.json` and ran a Python solver for all three register tasks:

```text
Results: [[17,5,0],[250,30,3821],[72,[3,0,4,6,7,2,5,1]]]
Token: 118b96c7e5f9b1decd189f4e6955a19baffb89e48e04ab35275c3614cf02c3ab
```

Task 2's EDF schedule for mask `3821` (total time `30`, total profit `250`) was verified:

```text
job 10: dur=1 dl=12 prof=11 finish=1
job 9:  dur=4 dl=13 prof=24 finish=5
job 11: dur=3 dl=17 prof=21 finish=8
job 7:  dur=3 dl=20 prof=31 finish=11
job 2:  dur=6 dl=22 prof=27 finish=17
job 3:  dur=2 dl=25 prof=38 finish=19
job 5:  dur=5 dl=26 prof=32 finish=24
job 0:  dur=3 dl=28 prof=26 finish=27
job 6:  dur=3 dl=33 prof=40 finish=30
```

##### Step 2: Diagnose and fix the single corrupted byte in Page 1

Attempting to decrypt Page 1 with the native token yielded a valid zlib header (`78da659a...`) and failed at offset 855. Testing single-byte flips around offsets 845–860 located the exact fix:

```text
SHA MATCH! pos=854 orig=0x65 new=0x62
```

Applying `body[854] ^= (0x65 ^ 0x62)` inside the reusable decryptor helper `scratch/helper.py` cleanly inflated Page 1 and passed its SHA-256 verification.

##### Step 3: Solve Notes 1–20 sequentially

| Note | Problem Summary | Method Used | Key Result / Canonical Answer |
|---|---|---|---|
| 1 | Directed time-dependent DAG shortest path (49 nodes, 223 edges, checkpoints `N15`,`N32`, energy `48`, risk `32`, deadline `102`, voucher color `2` discount `17`, change fee `5`) | Dijkstra ordered by `(cost, t, path, v_eid)` with Pareto pruning on `(t, eng, risk)` and reverse lower bounds (`pops=9344`) | `N00>N05>N10>N15>N21>N25>N31>N32>N33>N37>N43>N48\|E188\|184\|42` |
| 2 | Fixed-point dynamics `v+=imp[t]-floor(x/d); x+=v` over 136 ticks, 31 readings with 6 corrupted, unknown `(ix,iv,d,k,gain,bias)` | Exact C search (`solve2.c`, `gcc -O3`) | `-25,-19,17,119,-1,3,-417\|24,36,72,76,104,116` |
| 3 | 24×24 damaged nonogram (7 rows & 7 cols with 2 `null` runs, 4 quadrant counts `[72,72,80,77]`, 2 diagonal counts `[13,10]`) | Line DP constraint propagation + MRV backtracking (`41 nodes`, 301 ones) | 576-bit row-major string (full string unavailable in printed log; decrypted page 4) |
| 4 | 14 tasks × 7 crews (2 tasks/crew), shared rig exclusivity, transfer times/fees | Precomputed valid pairs per crew + branch-and-bound with suffix min costs | `C00:J06>J13\|C01:J03>J12\|C02:J01>J08\|C03:J09>J10\|C04:J05>J11\|C05:J02>J07\|C06:J00>J04\|10572` |
| 5 | 8×8 Latin square with 23 sum cages & 18 givens | Backtracking with MRV and cage min/max bounds (`47 nodes`) | `1327854625436187647258317834165282613475571643283658271441857263` |
| 6 | 32-leaf binary ultrametric tree from 7 noisy replicates/pair (3,472 total) | Mode voting per pair (all 496 pairs had mode count 5) + union-find merge in increasing height order | 31 merges, starting `5:L12,L15;19:L10,L23;...` (full string truncated in log; decrypted page 7) |
| 7 | Min-cost flow (31 nodes, 119 pipes, demand `21`) | Successive shortest augmenting paths (SPFA) | `164427914\|P001:7,P004:14,P014:7,P038:14,P039:7,P047:7,P075:14,P083:7,P101:14,P108:14,P111:7` |
| 8 | 36-item exact subset sum on `(mass, flux, 5 class counts)` | Meet-in-the-middle (left table size `262,144`) | `M00,M03,M05,M07,M08,M10,M11,M12,M13,M17,M18,M22,M27,M28,M29,M32,M33` |
| 9 | 23-record 5D registry alignment (unknown axis perm, signs, offsets, 2 cal faults, 1 record fault) | Exhaustive `5! × 2^5` transform search with `Counter` offset voting (`perm=(0,4,2,1,3)`, `signs=(1,-1,1,-1,1)`, `off=(-179,250,-204,-242,18)`, 11/13 inliers) | `2ATFMHE:DBSPABM,...,ZL3WBVS:H2EJR5E` (full string printed in session log) |
| 10 | 11×11 Quadratic Assignment Problem (41 forbidden, 43/55 nonzero interactions) | Exact C branch-and-bound (`solve10.c`, `10,610 nodes`) | `1,5,9,3,8,6,4,7,2,10,0\|8021` |
| 11 | 15-item bin packing with 16 incompatibilities (cap `35`) | Enumerated 111 valid subsets + bitmask DP + lex-smallest reconstruction | `7\|0,1;2,3;4,6,9;5,7;8,10;11,12;13,14` |
| 12 | 22-vertex balanced graph partition (left size `11`, vertex `0` left, 5 quota groups) | Exact C Gosper's hack over `C(21,10)` (`solve12.c`) | `1797\|0,1,3,5,7,9,11,16,18,19,21` |
| 13 | Minimum-weight triangulation of convex 56-gon | Standard interval DP (`53` internal diagonals, 2 ties) | `45051\|0-7,0-54,1-3,...` (full string truncated in log; decrypted page 14) |
| 14 | Weighted binary CYK parse (4 nonterminals, 22 terminals, 45 rules, root `A`) | Bottom-up CYK DP minimizing `(cost, serialized_tree)` | `111\|A(A(A(A(A(1),B(D(0),B(D(0),B(D(0),B(D(D(0),C(2)),B(D(0),B(1))))))),B(D(D(D(D(D(D(0),A(A(3),B(1))),C(2)),A(A(3),B(D(D(0),C(2)),B(1)))),C(2)),C(2)),B(1))),B(D(0),B(1))),B(1))` |
| 15 | 24-item 3D 0-1 knapsack (budgets `[94,89,105]`) | Exact C branch-and-bound with suffix benefit bound (`solve15.c`) | `1500\|B01,B03,B06,B07,B10,B11,B16,B20,B22,B23` |
| 16 | 11-base mixed-radix export permutation (28 probes) | Per-slot candidate intersection across all probes (`perm=[5,10,6,1,2,0,9,7,8,4,3]`); SHA-256 verified | `3131670507290` |
| 17 | 20-register reversible VM (120 compound traces, 2,600-instruction program, 7 unknown opcodes + export perm) | Enumerated all `7! = 5,040` opcode bijections, inferred export perm, inverted program | `824c24f1320b574627e58bebceeeb923a179dd7a\|3,11,14,9,6,19,12,17,8,4,15,10,5,18,7,16,0,1,13,2\|28:SWAP,82:XORMIX,101:ADD,104:XOR,133:ROL,170:MUL,249:MIX` |
| 18 | 9-tap causal FIR filter (41 trials, 9 faults) + rotated 96-byte ASCII capture | `numpy` RANSAC (`attempt 22`: `coeffs=[1,2,-3,-2,2,-1,-3,1,-2]`, `bias=3`, 32 inliers) + tested all 96 rotations against CRC-32 `1394171387` (`rot=83`) | `2W8W7UT4MKB6XWLLDL93Y3FCGF3YBY2LCTYLDGFC2QXEVWX27BV4D3LHCEGPBHUDWYHW93WATECMUZQEMPUVUR6GAFQTZSGC\|1,2,-3,-2,2,-1,-3,1,-2,3` |
| 19 | 2D constant-acceleration trajectory (11 frames, anchored at `(-884,-603)`) | Exact 2×2 integer system on first/last nonzero frames, verified across all 11 ticks (`vx=-8,vy=-8,ax=2,ay=-1`) | `-884,-603,-8,-8,2,-1\|-884,-603;-902,-630;-898,-680;-848,-765;-694,-926;-398,-1170;428,-1751;1546,-2466;3788,-3815;6578,-5426;10226,-7478` |
| 20 | 5-job × 3-machine job-shop scheduling (15 ops) | Exact C branch-and-bound with job/machine remaining-work LB (`solve20.c`, `22,876,270 nodes`) | `32\|0,0,0,1,2,2,3,2,4,3,1,4,3,1,4` |

##### Step 4: Decrypt Page 21

Passing Note 20's canonical answer `32|0,0,0,1,2,2,3,2,4,3,1,4,3,1,4` into `show_page(21, canon)` verified its SHA-256 (`215fde207844064d430383937e2e25eca792f19c62529795ad0fb95ab77dca00`) and returned the 37-byte plaintext flag.

#### Solution Script / Proof of Concept

Reusable notebook decryption helper saved at `scratch/helper.py`:

```python
import json, hashlib, hmac, struct, base64, zlib
from pathlib import Path

SCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/a8356515-5d0a-4f3c-9a5b-4044de67fb79/scratch')

with open(SCRATCH / 'data.json') as f:
    DATA = json.load(f)

SALT = bytes.fromhex(DATA['notebook']['salt'])

def decrypt_page(n, prev_answer):
    page = DATA['notebook']['pages'][n - 1]
    assert page['number'] == n
    body = bytearray(base64.b64decode(page['body']))
    if n == 1:
        body[854] ^= (0x65 ^ 0x62)
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    stream = bytearray()
    c = 0
    while len(stream) < len(body):
        stream.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())
        c += 1
    full = bytes(a ^ b for a, b in zip(body, stream))
    plain = zlib.decompress(full)
    sha = hashlib.sha256(plain).hexdigest()
    assert sha == page['sha256'], f"Page {n} SHA mismatch: {sha} != {page['sha256']}"
    text = plain.decode('utf-8')
    (SCRATCH / f'page_{n:02d}.txt').write_text(text)
    return text
```

#### Result

Page 21 decrypted cleanly and matched its expected SHA-256 digest:

```text
=== PAGE 21 (len=37) ===
BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}
```

**Flag:**

`BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}`

---

## C. Missing Information

- **Official challenge category:** Not stated in the prompt. Classified as *Misc / Algorithmic* based on challenge content.
- **Platform acceptance confirmation:** No confirmation of scoreboard submission/acceptance exists in this conversation.
- **Reference writeup PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached in this session.
- **Screenshots:** None exist in this conversation.
- **Full canonical answer strings for Notes 3, 6, and 13:** Truncated/omitted in the printed terminal logs (576-bit nonogram string, 31 ultrametric merges, and 53 triangulation diagonals), though each was verified by successfully decrypting the subsequent page.
- **Standalone Python solver scripts:** Notes 1, 3–9, 11, 13–14, 16–19 were run via inline `python3 - << 'EOF'` heredocs rather than saved `.py` files. The C solver sources (`solve2.c`, `solve10.c`, `solve12.c`, `solve15.c`, `solve20.c`) and `helper.py` are preserved in `scratch/`.
