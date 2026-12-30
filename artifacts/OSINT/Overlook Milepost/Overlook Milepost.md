# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope Note:** This document recovers only the challenge solved within this conversation session (`30eaf175-bd2a-4080-ad7b-2d44d7341682`). No reference writeup PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was attached to this session; formatting follows the structure specified in the recovery request. No competition platform submission or acceptance confirmation exists in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Overlook Milepost | Unavailable in prompt (Misc / Forensics / Algorithmic) | Solved — Complete Documentation | Yes (`BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}`) | Local PNG `tEXt` chunk, decrypted `page1.json`–`page20.txt`, terminal outputs, `nb.py` helper |

---

## B. Category-wise Technical Writeups

# Misc / Forensics (Official Category Unavailable)

## 1. Overlook Milepost

**Points:** 100  
**Author:** `jasuskixd`

### Challenge Description

> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Original file: `/home/gulshan-yadav/Downloads/Overlook_Milepost.png` (171,506 bytes; 148×37 8-bit RGB PNG)
- Note: Earlier chat uploads (`media_1798377217318_7f2d2123.jpg` and `media_1798377786859_7279d12a.jpg`, SHA-256 `74469de638e806f1d05f7aa4a3f62bcc739a0566e34dae0f1a782acde77a39aa`, 4,958 bytes, 148×37 baseline JPEG) had been re-encoded to JPEG by the chat uploader, stripping the embedded PNG `tEXt` chunk.

### Solution

#### Challenge Overview

`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solving the four charts yields a SHA-256 native token that unlocks the first page of a 20-page encrypted chain (`notebook`). Each decrypted JSON note presents a self-contained combinatorial, geometric, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 20 decrypts to the literal flag.

#### Tools Used

- Linux shell commands: `ls`, `file`, `sha256sum`, `strings`, `find`
- Python 3 standard library: `json`, `hashlib`, `hmac`, `struct`, `base64`, `zlib`, `heapq`, `itertools`, `collections`, `random`, `pathlib`
- Python packages: `Pillow` (`PIL.Image`), `numpy`

#### Initial Observations

1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments). Upscaling and RGB difference channels (`G−R`, `B−R`, `G−B`) showed only mottled green/blue/beige pixels with JPEG DCT/subsampling artifacts.
2. Inspecting the unmodified file `/home/gulshan-yadav/Downloads/Overlook_Milepost.png` revealed four PNG chunks:

```text
file bytes: 171506
PNG chunks: 4 [('IHDR', 13), ('tEXt', 168789), ('IDAT', 2648), ('IEND', 0)] trailing bytes: 0
```

3. The `tEXt` chunk key was `Survey` and contained a JSON document with top-level keys:

```text
['chart_width', 'layout', 'reference', 'legend', 'landmark_palette', 'readings', 'token', 'charts', 'notebook']
```

#### Technical Analysis

- **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37. Each chart lists 6 logical landmark coordinates corresponding in order to the 6 colors in `landmark_palette`. Each chart also has 7 range observations giving 6 squared Euclidean distances to those landmarks, with exactly one erroneous reading per observation. Finding the unique non-landmark integer cell matching 5 of 6 distances, transforming it to physical `(X, Y)`, and mapping its RGB pixel to `legend` yields 28 rows `[chart, x, y, terrain_index]`. The native token is the lowercase hex SHA-256 of the compact ASCII JSON array.
- **Notebook Decryption Chain (Pages 1–20):** The `notebook` object uses salt `dff4763ad98603df987fbee14b366fea`. For 1-based record `n`:
  - `key = SHA256(UTF-8(previous_answer) || salt_bytes)`
  - Keystream is the concatenation of `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` for `counter = 0, 1, ...`
  - XOR with the base64-decoded `body`, inflate with `zlib.decompress`, and verify against the page's `sha256` field.
  - Page 1 uses the recovered native token as `previous_answer`; pages 2–20 use the exact canonical answer string from the preceding note (no trailing newline).

#### Solution Walkthrough

##### Step 1: Extract the `Survey` PNG metadata chunk

Inspected the PNG chunk layout and dumped the `Survey` `tEXt` payload to `scratch/survey.json`. Key parameters observed:

```text
legend: [[29, 42, 37], [79, 119, 74], [152, 142, 97], [70, 103, 142], [199, 199, 165]]
landmark_palette: [[243, 67, 61], [255, 210, 28], [45, 228, 192], [230, 67, 218], [62, 151, 244], [250, 250, 250]]
notebook salt: dff4763ad98603df987fbee14b366fea
num pages: 20
chart 0..3: 6 landmarks, 7 obs each
```

##### Step 2: Recover affine transforms mod 37, trilaterate targets, and compute native token

Located all 6 colored landmark pixels in each 37×37 sub-image, solved the 3×3 affine system modulo 37 from a non-collinear triple (verified against all 6 landmarks), matched each observation on 5 of 6 squared Euclidean distances across `[0..36]×[0..36]`, looked up each target's terrain index in `legend`, and hashed the compact JSON array.

Output:

```text
Chart 0: affine X=7x+10y+31, Y=10x+36y+3 (verified on all 6 landmarks)
Chart 1: affine X=27x+7y+32, Y=22x+19y+22 (verified on all 6 landmarks)
Chart 2: affine X=1x+0y+25, Y=25x+9y+13 (verified on all 6 landmarks)
Chart 3: affine X=24x+4y+5, Y=11x+32y+36 (verified on all 6 landmarks)

Rows count: 28
Token: 011ad8c366afd515512cab0d31934918d279db7b5ce3141e04681df91cb25850
```

Decrypting page 1 with this token succeeded and passed the SHA-256 check.

##### Step 3: Solve Notes 1–19 sequentially to unlock Page 20

Each page was decrypted with `nb.py` (shown in the Proof of Concept section below), solved exactly in Python, verified against its constraints and `answer_sha256` (when present), and used to unlock the next page:

| Note | Problem | Method | Key Result / Output |
|---|---|---|---|
| 1 | 7×7 rotated PPM jigsaw mural (`anchor`: `U2YHRCFB`, `threshold`: 228, dark edges `<= 6`) | Precomputed 4 CW rotations and clockwise 22-pixel non-corner edge distances; row-major backtracking anchored at `(0,0)` | Unique solution (`Solutions found: 1`), `U2YHRCFB:0,RCY8DCBY:0,...` (full string in Proof of Concept / Canonical Answers) |
| 2 | 2D constant-acceleration track recovery (`x0=1061, y0=855`, `v∈[-20,20]`, `a∈[-3,3]`) | Independent 1D projection filtering across all 11 ticks `[0,3,7,12,19,27,41,54,73,91,110]` | `xcands: [(4, 1)] ycands: [(-18, 3)]`; `1061,855,4,-18,1,3\|1061,855;...;7496,16860` |
| 3 | 3D signed-axis permutation point cloud alignment (65 global points, 5 scans, 21 inliers each) | Enumerated all 48 signed axis permutations; translation voting via `Counter` | `R00`–`R04` each unique at 21 inliers |
| 4 | 2D scaled/signed-permuted landmark plate (uniform scale 2–5, 22 inliers) | Enumerated scale × 8 signed permutations; translation voting; verified `answer_sha256` | `scale=4 perm=(0, 1) signs=(1, -1) t=(39,896) c=22` |
| 5 | Affine clock calibration mod 10007 (scale 2–7, 10 false readings) and event ordering | Per-device `Counter` voting over `lt - a*gt mod 10007`; inverted logs; filtered `[1000,4000]` with ≥2 clocks agreeing; verified `answer_sha256` | 22 real events (`t=1066` `UNNYAGG` to `t=2158` `QGWH65S`) |
| 6 | Time-dependent DAG constrained shortest path (49 nodes, 227 edges, checkpoints `N15`,`N32`, voucher color 2 disc 17, change fee 5) | Dijkstra ordered by `(cost, t, path, vid)` with Pareto pruning on `(t, en, rk)` | `popped total: 4115`; cost `144`, arrival `40`, voucher `E106` |
| 7 | Gate schedule inference (`period∈[3,9]`, 3 faults/gate) + constrained shortest path | Brute-forced `(p,a,s)` per gate matching exact fault count; ran same Dijkstra solver | All 9 gates `G00`–`G08` unique; cost `112`, arrival `40`, voucher `Q119` |
| 8 | 5-channel signed-permuted-offset registry matching (23 records, 1 corrupted channel/record) | Voting for each right axis `j` mapping `right[j] = s*left[i] + b`; matched on ≥4 of 5 channels | Unique bijection across all 23 IDs (`right[0]=+1*left[0]+177`, `right[1]=-1*left[1]-48`, `right[2]=-1*left[3]-13`, `right[3]=-1*left[2]+101`, `right[4]=-1*left[4]+156`) |
| 9 | Exact Quadratic Assignment Problem (11 instruments × 11 sites, forbidden cells, Manhattan dist) | Randomized greedy UB (`7479`) + exact branch-and-bound with MRV/regret ordering and admissible lower bounds | `EXACT OPTIMUM: 7033 [5, 0, 3, 4, 1, 7, 2, 8, 6, 10, 9]` |
| 10 | Bin packing with incompatibilities (15 items, sum 211, cap 35) | Enumerated 121 valid subsets sorted lex by index tuple grouped by LSB; iterative-deepening DFS | `K=7`: `7\|0;1,7,8;2,12;3,5;4,10;6,9,14;11,13` |
| 11 | Balanced 22-vertex graph min-cut (left size 11, vertex 0 fixed left, 5 quota groups) | Brute-forced all `C(21,10)` combinations passing all 5 quotas (initial B&B attempt had a pruning bug returning `1494`, which failed zlib decompression on page 12 and prompted exact brute-force verification) | `valid masks: 195 EXACT BEST: (1632, (0, 3, 6, 7, 11, 13, 14, 15, 18, 20, 21))` |
| 12 | Convex 56-gon minimum-weight triangulation (53 internal diagonals) | Standard interval DP over `(i, k, j)` excluding boundary segments | `diags: 53 (expected 53), cost=41653` |
| 13 | Weighted sequence alignment (`M`, `D`, `I`) minimizing cost then lex op string | Bottom-up DP from `(n,m)` to `(0,0)` with greedy lex tie-breaking `D < I < M` | `opt cost=162, len(ops)=107` |
| 14 | 3D 0-1 knapsack (24 items, budgets `[94,89,105]`) | Branch-and-bound with admissible 1D surrogate fractional upper bound | `BEST: 1268 ('B00', 'B03', 'B05', 'B07', 'B08', 'B10', 'B19', 'B21', 'B23')` |
| 15 | 9×9 anchored polyomino exact cover (7 holes, 22 pieces, total area 74) | Bitmask placement generation respecting own anchor / forbidding others + MRV backtracking | Unique solution (`Solutions found: 1`) |
| 16 | 4-frame affine RANSAC (13/19 inliers/frame) + 2D squared-distance trilateration | Exact 3-point integer Cramer solver per frame; randomized 3-circle intersection voting | Frame 0 `(5,6,190,-2,-4,-253)`, Frame 1 `(-2,0,-279,4,2,146)`, Frame 2 `(-5,3,251,-6,-2,-33)`, Frame 3 `(3,1,-254,-5,-1,290)`; decoy `(970,174)` (20 inliers), true beacon `(833,387)` (24 inliers) |
| 17 | 3D forward ray intersection (42 rays, 18 true, 14 decoy) | Exact integer pairwise intersection across axis pairs + `Counter` voting + forward-ray check; verified `answer_sha256` | `Point (310, 363, 37): votes=153, inliers=18` |
| 18 | 27×27 grid walk with dihedral direction transform and 7 false observations | Tested all 8 dihedral maps × valid starting positions; verified `answer_sha256` | `FOUND! 12,6\|17,0 dm= [(0, -1), (-1, 0), (0, 1), (1, 0)]` |
| 19 | Alias-to-location matching (22 aliases, 30 symbols, exact Hamming distance 11) | Exact Hamming-11 matching + iterative unique elimination | Unique 1-to-1 match for all 22 aliases |

##### Notable Debugging Note (Note 11)

The first branch-and-bound script for Note 11 returned `1494|0,2,4,5,7,9,11,12,13,14,18`, which failed `zlib.decompress` when unlocking page 12. Checking against the 5 quota constraints revealed two quotas were violated (5 vs 6 and 4 vs 5). Replacing it with an exhaustive check over all `C(21,10)` subsets containing vertex `0` yielded 195 valid partitions and the true optimum `1632|0,3,6,7,11,13,14,15,18,20,21`, which unlocked page 12 cleanly.

##### Step 4: Unlock Page 20

Using `Answer 19` to decrypt page 20 yielded the literal flag (verified against page 20's SHA-256):

```text
=== PAGE 20 ===
BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}
```

#### Solution Script / Proof of Concept

Reusable notebook decryption helper (`scratch/nb.py`):

```python
import json, hashlib, hmac, struct, base64, zlib
from pathlib import Path

SCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/30eaf175-bd2a-4080-ad7b-2d44d7341682/scratch')
SURVEY = json.load(open(SCRATCH / 'survey.json'))
SALT = bytes.fromhex(SURVEY['notebook']['salt'])
PAGES = SURVEY['notebook']['pages']

def decrypt_page(n, prev_answer):
    page = PAGES[n-1]
    assert page['number'] == n
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    body = base64.b64decode(page['body'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(body):
        stream.extend(hmac.new(key, struct.pack('>HI', n, counter), hashlib.sha256).digest())
        counter += 1
    raw = bytes(b ^ s for b, s in zip(body, stream))
    plain = zlib.decompress(raw)
    assert hashlib.sha256(plain).hexdigest() == page['sha256'], f"sha256 mismatch on page {n}"
    txt = plain.decode('utf-8')
    (SCRATCH / f'page{n}.txt').write_text(txt)
    return txt
```

Complete canonical answer chain recovered in this session:

- **Token:** `011ad8c366afd515512cab0d31934918d279db7b5ce3141e04681df91cb25850`
- **Answer 1:** `U2YHRCFB:0,RCY8DCBY:0,3VNEWMQE:1,B95PNKER:2,7E6KQA9G:1,3TX4Z769:0,GH6WQJY2:3,Q8HJ3AAZ:2,TRLCC7M7:2,Q3W7RQB8:1,TNQAJTGT:3,7J66R29V:2,SDKCCVMH:3,NU28UDH5:3,WQRD5HAW:0,5MNG8EAS:3,4L8QMDLJ:0,W8XUQEAG:2,8SUMQMUT:1,BNGLTD7E:0,AVCTURGA:0,BFVHBMSH:0,EN3AHSNH:1,FXSD9F6C:3,UCL7ANJ6:0,NWT655ZB:0,42CU3USP:3,6EAR3VDK:0,7B723BW3:3,BPKXMFVU:2,X6MAQ4XW:0,TQD9M9CA:3,LYV4GAFB:2,TNKVTYTZ:1,SXB34BER:1,WRWCAD8T:3,ZBCEJ7EG:1,DRAJ5ER2:3,CPEADPB9:1,Y2U6SVCJ:0,JKUWZ6VJ:0,D6KM2H9D:1,SKG6BB73:3,DMBKFX28:1,NGZAM38E:3,H8BR467N:0,D7689J3P:2,43CMJMS7:1,8JLJ8JFK:1`
- **Answer 2:** `1061,855,4,-18,1,3|1061,855;1076,810;1110,792;1175,837;1308,1026;1520,1422;2045,2577;2708,4176;3981,7425;5520,11502;7496,16860`
- **Answer 3:** `R00:2,0,1,1,-1,1,1495,-1864,-449;R01:2,0,1,-1,1,-1,367,544,-1148;R02:1,0,2,1,-1,-1,1473,-952,-968;R03:2,0,1,1,-1,1,1986,-1404,1355;R04:2,0,1,-1,-1,-1,-549,894,183`
- **Answer 4:** `2TUR5CR,2YDTD7U,655NAJK,76BZCK2,8PC98W4,B4P6FNW,BWTPPZ8,DKGTNXR,E7WQ3FP,ENFD6BC,ENL5N3Q,F6BAK42,F85XGK6,FUKAQCW,K97AC23,MMSUWCB,NQ952SQ,QBBR86Z,R2J5GEZ,RKZTPA5,T6JRVQW,YYYDTB7`
- **Answer 5:** `UNNYAGG,C4EXGET,6Z8WCFC,5GF8PU4,WJUA86P,ZZTZG6Q,6MN6SBD,XGW5YR3,M64FM9V,RMQBRMZ,UGDZ7PZ,K9RA8NE,9RS3TSM,JC3XQSJ,7B2Z4D2,UXFZX6U,UQCU953,3C4JDB9,QFQ6FCR,6S8H82Y,P5ZJNLE,QGWH65S`
- **Answer 6:** `N00>N07>N13>N15>N21>N22>N29>N32>N35>N39>N41>N48|E106|144|40`
- **Answer 7:** `G00:6,0,5;G01:7,5,4;G02:7,0,5;G03:6,5,1;G04:7,3,6;G05:7,3,6;G06:9,5,6;G07:5,4,2;G08:6,4,1|N00>N02>N09>N11>N15>N22>N24>N28>N35|Q119|112|40`
- **Answer 8:** `2YER9S7:6SGPRZ2,3BQ9QGF:XG39XWA,3BXFYSE:VF2J4DZ,3SD9QUG:AAZ7SM7,3T3W9V5:56U8VBT,879BHW5:7NFJDM5,94NVJCX:V7B3UZ8,9BEZXVK:RU9LBZK,9CBMS7M:QGLHTZL,B758HVL:R2JF258,CJUVVJD:JDMDZG2,DNT2HTG:Q7MS4UJ,E33933S:RWYQZC5,FF8GYNU:K5BLHHS,KAGAGPE:JTT5GF2,MPG2T9V:5W286AA,NYDQD5W:EVDW666,PW647G5:RR893CC,PZTDDC2:8TMUF7G,S2VP69F:NP285TB,U6W4XC4:7GU8UFC,V59SUPF:QM52E9H,XAWXJK3:84F5949`
- **Answer 9:** `5,0,3,4,1,7,2,8,6,10,9|7033`
- **Answer 10:** `7|0;1,7,8;2,12;3,5;4,10;6,9,14;11,13`
- **Answer 11:** `1632|0,3,6,7,11,13,14,15,18,20,21`
- **Answer 12:** `41653|0-5,0-54,1-3,1-4,1-5,5-53,5-54,6-24,6-26,6-27,6-28,6-53,7-24,8-18,8-19,8-23,8-24,9-13,9-15,9-16,9-17,9-18,10-13,11-13,13-15,19-21,19-22,19-23,24-26,28-48,28-49,28-53,29-48,30-32,30-46,30-48,32-34,32-46,34-44,34-45,34-46,35-37,35-38,35-39,35-40,35-41,35-42,35-43,35-44,46-48,49-51,49-52,49-53` *(originally truncated in Step 91 terminal preview; recomputed from `page12.txt` and verified by decrypting `page13.txt`)*
- **Answer 13:** `162|MIMMMDMMMMIIMMDMIMMMMMMMMMMMIMMMMMMMMDMIIMMMMMMMMMMMMMMMMIMDMMIMMIMMMMIMMMMMMMMMMMMIMMMMMMMMMMMIMDMMMDMMMMM`
- **Answer 14:** `1268|B00,B03,B05,B07,B08,B10,B19,B21,B23`
- **Answer 15:** `4KWPW:5.2,5.3,6.3,7.3,5.4,5.5|4PRN5:4.0,5.0,4.1,5.1,4.2|7DZ4Q:2.8|BMT2D:1.2,1.3,1.4,2.4,1.5|FKZSU:3.3,4.3,3.4,4.4|G7BEB:0.5,0.6,1.6,2.6|GFLGN:6.4|GUL89:3.0,3.1,3.2|HHKNF:0.8|JXS6K:6.0,6.1,6.2,7.2,8.2|LMWLA:7.0,7.1|PDZCW:0.4|PPXKB:3.7,4.7,3.8,4.8|SE68Y:8.7|SWRV8:2.1,2.2,2.3|TE7CQ:4.6,5.6,5.7|UW5NJ:0.0,1.0,2.0,0.1,0.2,0.3|V9D25:3.5,4.5,3.6|WKAH2:8.3,7.4,8.4,8.5|WLK3R:6.5,7.5,7.6,8.6,7.7,7.8|X88GX:6.7,5.8,6.8|XCYFG:1.7,2.7,1.8`
- **Answer 16:** `833,387|T002,T004,T008,T014,T016,T017,T103,T104,T107,T110,T117,T118,T205,T206,T207,T208,T211,T215,T300,T306,T307,T308,T311,T315|S006,S007,S008,S009,S010,S011,S012,S013,S014,S015,S016,S017,S106,S107,S108,S109,S110,S111,S112,S113,S114,S115,S116,S117,S206,S207,S208,S209,S210,S211,S212,S213,S214,S215,S216,S217,S306,S307,S308,S309,S310,S311,S312,S313,S314,S315,S316,S317`
- **Answer 17:** `310,363,37|R18,R19,R20,R21,R22,R23,R24,R25,R26,R27,R28,R29,R30,R31,R32,R33,R34,R35,R36,R37,R38,R39,R40,R41`
- **Answer 18:** `12,6|17,0`
- **Answer 19:** `55VFUX,SAQAE2,VZE29G,MT8MGL,X62X3Z,X75T7R,J9DEN3,F36LGR,P79WBN,VSTQW4,SVMYDJ,AZMAB4,FCBVX8,FSZVMT,EDCLJK,NKDXNT,PM6TUH,TN8J63,7PVWCH,9NTG37,4B86GA,428UPF`

#### Result

Decrypting page 20 with the canonical answer to Note 19 produced the literal flag string, verified against page 20's SHA-256 digest in `survey.json`. Platform submission/acceptance was not recorded in this conversation.

**Flag:**

`BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}`

---

## C. Missing Information

The following items were not present in this conversation and should be added manually when consolidating the final team submission:

1. **Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation or found in the workspace/Downloads directory.
2. **Official Challenge Category:** The prompt for *Overlook Milepost* did not state the competition category (only title, points `100`, author `jasuskixd`, and description).
3. **Platform Acceptance Evidence:** No screenshot or confirmation message showing that `BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}` was accepted by the scoreboard exists in this conversation.
4. **Other Challenges:** This conversation covers only *Overlook Milepost*. Other challenge folders present in `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF` (`clockwork_requiem`, `dead_air`, `firefly_pager`, `ladder_tax`, `sable_waypoint`, `silver_lake`, `when_the_network_went_dark`, `Round 1`) were solved or worked on in separate conversations and are not included here.
5. **Original PNG Upload:** The chat history contains only JPEG-re-encoded copies of the image; the official unmodified challenge file `/home/gulshan-yadav/Downloads/Overlook_Milepost.png` is referenced locally and should be preserved alongside the writeup if attaching challenge files.
