# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope note:** This document recovers the single challenge solved in this conversation (**Sable Waypoint**). All filenames, hashes, commands, intermediate outputs, and scripts are taken directly from verified conversation logs and workspace artifacts. No unverified platform acceptance is claimed.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Sable Waypoint | OSINT *(per user confirmation)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}`) | Original PNG handout, Stage 1 verification strips (`pairs.png`, `pairs_left.png`, `pairs_right.png`, `bottom_right.png`, `cell_map.json`), `chain.py`, all 55 decrypted HTML records (`rec_001.html`–`rec_055.html`), and 54 canonical answer files (`ans_001.txt`–`ans_054.txt`) |

---

## B. Category-wise Technical Writeups

# OSINT

## 1. Sable Waypoint

### Challenge Description

> **Sable Waypoint**  
> **Points:** 200  
> **Author:** `jasuskixd`  
> A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took.  
> **Flag format:** `BYPASS_CTF{...}`

**Provided Resources:**
- `Sable_Waypoint.png` (`1,335,404` bytes, `1910×1280` RGB PNG; SHA-256: `d17d88c6272a1f9e4b23a4f56000b9afc782bc604d3ee38a95d9933f14b427d4`)
- Originally uploaded to chat as a re-encoded JPEG (`711,398` bytes, SHA-256: `da48d232c3c6045c33db7171f67a20437fe635e275b68534fcff0003d091db47`), which stripped the PNG ancillary chunks required for Stage 2.

---

### Solution

#### Challenge Overview

*Sable Waypoint* is a two-stage puzzle disguised as a regional survey image:

1. **Stage 1 (Visual Atlas & Plate Alignment):** Six rotated/reflected `11×11` colored sub-plates (`A`–`F`) contain numbered waypoints (`01`–`16`). Matching each plate against a `96×96` colored character Atlas yields 3 candidate placements per plate (1 true location + 2 decoys). Disambiguating with the supplied squared Euclidean distance table (`SURVEY R2 - 1 BAD`) recovers a 92-character Base32 string that decodes to a 57-byte `DISPATCH-...` key.
2. **Stage 2 (Chained Encrypted PNG Ancillary Archive):** The original PNG contains two `tEXt` metadata manifests (`field-record` and `archive-record`) and 55 custom ancillary `aSTr` chunks. Each `aSTr` chunk decrypts sequentially using `SHAKE256("SW" || u32be(seq) || previous_utf8)` XOR + `zlib.decompress`. Record 1 is unlocked by the Stage 1 dispatch key; records `002`–`055` are unlocked by the canonical answers of the immediately preceding record (two algorithmic/forensic sub-problems per record, 108 total), terminating in the plaintext flag in Record 55.

#### Tools Used

- **Python 3** with `numpy`, `Pillow` (`PIL`), and standard library modules (`base64`, `collections`, `fractions`, `hashlib`, `heapq`, `io`, `itertools`, `json`, `math`, `os`, `random`, `re`, `struct`, `wave`, `zlib`)
- **Shell utilities:** `ls`, `sha256sum`, `grep`, `find`
- **Web search** (performed during intermediate triage of the Stage 1 `DISPATCH-...` token)

#### Initial Observations

1. **Image geometry (from initial `.jpg` inspection):**
   - Image dimensions: `1910×1280` RGB.
   - Left panel (`REGIONAL SURVEY - ATLAS`): `96×96` grid of `10×10 px` colored cells occupying `x=[35, 995]`, `y=[90, 1050]` (`960×960 px`).
   - Right panel (`PLATE A`–`PLATE F`): Six `11×11` grids of `25×25 px` colored cells (`275×275 px` each) at origins:
     - `A`: `(1020, 112)` | `B`: `(1308, 112)` | `C`: `(1596, 112)`
     - `D`: `(1020, 438)` | `E`: `(1308, 438)` | `F`: `(1596, 438)`
   - Bottom-right text blocks: `SURVEY R2 - 1 BAD` (15 pairwise squared Euclidean distances between plate origins, 1 corrupted) and `DISPATCH B32 / A-F`.

2. **Significant failed attempt that revealed Stage 2:**
   - The Stage 1 Base32 string decoded cleanly to:
     `DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43`
   - Submitting `BYPASS_CTF{DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43}` and variants without `DISPATCH-` or in lowercase were all rejected.
   - Cross-checking the JPEG showed `0` trailing bytes and no EXIF/COM metadata.
   - Searching the workspace revealed that other BYPASS CTF 2026 challenges (`Hollow_Automaton_HANDOFF.md` and `Clockwork_Requiem.cvm`) used the exact same 57-byte `DISPATCH-<48 hex>` format as the **Stage 1 initial key** for a chained `SHAKE256` + `zlib` archive, not as the flag.
   - Inspecting the original `Sable_Waypoint.png` in `/home/gulshan-yadav/Downloads/` immediately exposed 2 `tEXt` chunks and 55 `aSTr` ancillary chunks.

#### Technical Analysis

- **Stage 1 Color-Grid Alignment & Dihedral Matching:**
  - The Atlas uses a 7-color palette (`[204,180,161]`, `[186,198,180]`, `[168,169,184]`, `[188,198,216]`, `[163,192,202]`, `[155,186,168]`, `[212,202,172]`) and all 32 Base32 characters uniformly (`257`–`321` occurrences each).
  - Sampling cell border rings avoids interference from the dark Atlas characters and white plate waypoint badges.
  - Matching all 8 dihedral symmetries (`rot0`, `rot90`, `rot180`, `rot270`, each with and without horizontal flip) against the `96×96` Atlas gives exactly 3 near-exact matches per plate (MAE ~3.5–4.4 vs >11.6 for non-matches), all aligned on the stride-14 lattice `(2 + 14i, 2 + 14j)`.
  - Checking all `3^6 = 729` plate-position combinations against `SURVEY R2 - 1 BAD` yields a **unique** 14/15 match, isolating `AF` (`05233` reported vs `5096` actual) as the single corrupted distance.
  - Verification across repeated extracted glyphs and repeated waypoint badges confirmed `0` pixel discrepancy for every character and number `01`–`16`.

- **Stage 2 Archive Format (`archive-record` `tEXt` chunk):**
  - Verbatim manifests embedded in `Sable_Waypoint.png`:
    ```json
    field-record: {"atlas":[35,90,10,96],"plates":[[1020,112,25,11],[1308,112,25,11],[1596,112,25,11],[1020,438,25,11],[1308,438,25,11],[1596,438,25,11]],"range2":[[0,5,5233],[2,4,1764],[1,5,980],[1,4,196],[3,4,3332],[0,4,6664],[1,3,1960],[2,5,196],[0,1,4900],[1,2,1960],[4,5,784],[2,3,6272],[3,5,4900],[0,2,4900],[0,3,3332]],"faults":1,"dispatch":"B32"}
    ```
    ```json
    archive-record: {"edition":"4","count":55,"transport":"PNG ancillary aSTr payload: sequence:u32be | ciphertext; inflated UTF-8 HTML. Observations in application/json blocks.","stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib","domain":"SW","sequence":"1-based","initial":"recovered dispatch","previous":"canonical record answers in printed order, joined by LF, no trailing LF","terminal":"UTF-8 flag"}
    ```
  - Each `aSTr` chunk stores `sequence (u32be) || ciphertext`. Because decryption of record `n` depends on the exact UTF-8 serialization of record `n-1`'s canonical answers (joined by `\n` with no trailing newline), every record acts as an integrity check on the previous record via `zlib.decompress`.

---

#### Solution Walkthrough

##### Stage 1: Recovering the Dispatch Key

1. **Locate and measure grids:** Detected the Atlas bounding box (`x=35..994`, `y=90..1049`, `96×96` cells of `10×10 px`) and the six plate bounding boxes (`11×11` cells of `25×25 px`) from background-color distance.
2. **Match plates across all 8 dihedral symmetries:** Sampled border rings of each Atlas and plate cell to find the top 3 matching positions per plate:
   - **Plate A** (`rot0`): `(72, 58)`, `(44, 72)`, `(44, 2)`
   - **Plate B** (`rot270_flip`): `(16, 16)`, `(44, 30)`, `(58, 58)`
   - **Plate C** (`rot0`): `(30, 16)`, `(72, 72)`, `(2, 58)`
   - **Plate D** (`rot90_flip`): `(72, 30)`, `(58, 2)`, `(30, 2)`
   - **Plate E** (`rot0_flip`): `(16, 30)`, `(72, 2)`, `(2, 16)`
   - **Plate F** (`rot0_flip`): `(2, 44)`, `(16, 2)`, `(16, 72)`
3. **Disambiguate with `SURVEY R2 - 1 BAD`:** Checked all `729` combinations against the 15 squared Euclidean distances $(\Delta r)^2 + (\Delta c)^2$. Exactly one solution matched **14/15** pairs (with `AF` as the single bad measurement: reported `05233`, true `5096`):
   - `A`: `(72, 58)`, `rot0`
   - `B`: `(16, 16)`, `rot270_flip`
   - `C`: `(2, 58)`, `rot0`
   - `D`: `(58, 2)`, `rot90_flip`
   - `E`: `(2, 16)`, `rot0_flip`
   - `F`: `(2, 44)`, `rot0_flip`
4. **Extract marked cells and verify glyphs:** Counted waypoint markers per plate (`A`: 16, `B`: 16, `C`: 15, `D`: 15, `E`: 15, `F`: 15 — 92 total). Generated side-by-side verification strips (`pairs.png`, `pairs_left.png`, `pairs_right.png`) pairing each plate number badge with its transformed Atlas glyph. Sorting by marker number `01..16` yielded:
   - `A`: `IREVGUCBKRBUQLJV`
   - `B`: `IYZTCMBQGY4TCQKE`
   - `C`: `GIYUENRZIQ4UGOJ`
   - `D`: `QGM2UMOCCIIYDKQ`
   - `E`: `JSHE2TGOBUHBBTE`
   - `F`: `MZQHA4ECOKDGQZQ`
5. **Base32 decode (`DISPATCH B32 / A-F`):**
   ```text
   Input (92 chars, 460 bits, trailing 4 bits = 0000):
   IREVGUCBKRBUQLJVIYZTCMBQGY4TCQKEGIYUENRZIQ4UGOJQGM2UMOCCIIYDKQJSHE2TGOBUHBBTEMZQHA4ECOKDGQZQ

   Decoded (57 bytes):
   DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43
   ```

   `[Evidence placeholder: Existing generated verification images pairs_left.png and pairs_right.png in Round 1/ctf/sable_waypoint/ showing all 92 matched plate numbers and Atlas glyphs]`

   `[Evidence placeholder: Existing cropped image bottom_right.png in Round 1/ctf/sable_waypoint/ showing SURVEY R2 - 1 BAD and DISPATCH B32 / A-F]`

##### Stage 2: Inspecting and Decrypting `Sable_Waypoint.png`

6. **Inspect PNG chunks:** Copied `/home/gulshan-yadav/Downloads/Sable_Waypoint.png` into `sable_waypoint/` (now archived under `Round 1/ctf/sable_waypoint/`) and parsed all PNG chunks:
   - `IHDR` (len 13), `tEXt` (len 349, `field-record`), `IDAT` (len 165,266), `tEXt` (len 437, `archive-record`), **55 × `aSTr`** chunks, `IEND` (0 trailing bytes).
7. **Build reusable chain driver (`chain.py`):** Parsed all `aSTr` chunks keyed by big-endian `u32` sequence number `1..55`, decrypted each using `SHAKE256(b"SW" + struct.pack(">I", seq) + previous.encode("utf-8"))` XOR + `zlib.decompress`, extracted `<article>` specs and embedded `application/json` data blocks, and cached outputs in `records/`.
8. **Solve all 54 chained records (108 sub-problems):** Each record contained two independent problems (cryptanalysis, signal processing, coding theory, combinatorial optimization, computational geometry, binary/archive forensics, or grammar induction). Below is the complete verified progression of all 54 records:

| Seq | Sub-problem 1 | Sub-problem 2 |
|---|---|---|
| 01 | Cipher Cages (8×8 KenKen-style Latin square, unique) | Split Codeword (deg-9 poly over $\mathbb{F}_{257}$, 5 faults) |
| 02 | Drift Register (7 drifted clocks w/ floor step, 5 faults/dev) | Interference Spectrum (min-cost 4-coloring, 21 nodes) |
| 03 | Residue Mirror (CRT over 12 primes, $<2^{105}$) | Lane Permutation (8-lane byte perm + XOR, 4 faults) |
| 04 | Spectrum Card (dual-tone WAV, clock factor `0.975`, CRC32) | Threefold Budget (24-item 3D knapsack, opt `1249`) |
| 05 | Unglossed Register (prefix-free lexicon CSP, len 2–4) | Stripe Morgue (8 groups poly-coded shards over $\mathbb{F}_{257}$) |
| 06 | Phantom Choir: Detuned Pilot (stereo diff WAV, factor `1.025`) | Resonance Kernel (9-tap filter + circular shift, 9 faults) |
| 07 | Twofold Inventory (36-item MITM subset sum, 5 classes) | Single-Pass Itinerary (15-node TSP w/ precedence, opt `510`) |
| 08 | Projective Alphabet ($\mathrm{PGL}(2,\mathbb{F}_{257})$, 9 faults) | Trellis Echo (4-bit memory conv code, Viterbi + CRC32) |
| 09 | State Echo (11-state Mealy machine inference from compound traces) | Anonymous Landmarks (2D signed perm + scale 2–5 + shift) |
| 10 | Sable Grammar: Fractured Dialects (3-tense OVS/SOV/VSO morphology) | Triangular Function (24-bit nonlinear GF(2) inversion) |
| 11 | Reservoir Relay (31-node min-cost flow, cost `125927608`) | Trajectory Forge (2D constant-accel track in clutter) |
| 12 | Column Cipher (7-symbol block sub + permutation) | Anonymous Scans (5 3D point clouds, 21 matches each) |
| 13 | Interaction Ghost (6-feature affine + 1 pairwise term, 14 faults) | Projection Calc (6×6 grid w/ signed projections, 7 faults) |
| 14 | Ivory Mosaic: Missing Runs (24×24 nonogram, quads + diags) | Violet Transit: Curfew Network (time-dependent routing, cost `216`) |
| 15 | Fracture Plane (convex 56-gon min triangulation, opt `51969`) | Anisotropic Survey (axis swap, independent scales `2,3`) |
| 16 | Circular Bloom: Repeated Islands (de Bruijn assembly, len `742`, bridges) | Perspective Survey (rational homography, denom const `101`) |
| 17 | Road Time Audit (25-edge graph, 140 walks, 22 faults) | Fragmented Seating (10-slot CSP w/ distance/before/parity/gap) |
| 18 | Sequence Alignment (94×91 weighted edit distance, opt `128`) | Scarred Inscription (12 records × 9 copies, ed≤2 + CRC32) |
| 19 | Serial Operators (affine bijections over $\mathbb{F}_{65537}$) | Oblique Datum (4 affine frames + 2D trilateration) |
| 20 | Copper Ledger: Split Settlement (dual-export reconciliation, 11 diffs) | Erased Stripes (6+1 XOR RAID stripe recovery) |
| 21 | Cold Constellation: Twin Plates (2D similarity w/ y-refl, 42 stars) | Feedback Alphabet (mod 251 periodic stream, $P=10, a=152$) |
| 22 | Glass Orchard: False Plates (4 BMP pairs, LSB XOR grid + CRC32) | Coupled Placement (11-site QAP, opt `6126`) |
| 23 | Drifted Public Clocks (integer quadratics w/ outliers) | Latent Channel (8-state Viterbi, lex tie-break, opt `1072`) |
| 24 | Black Pendulum: Phantom Clock (fixed-point physics, $d=39$) | Serpentine Film (boustrophedon row masks XOR 17) |
| 25 | Red Dispatch: Shared Rig (7 crews × 2 jobs, rig mutex, opt `10496`) | Line of Sight (3D ray intersection, 18 inliers) |
| 26 | Numbered Shares (deg-11 poly over $\mathbb{F}_{65537}$, 9 faults) | Carry Cipher (stateful linear cipher over $\mathbb{F}_{257}$) |
| 27 | Signed Road Register (1D offset graph, 6 faults) | Phase Mesh (55-node phase diff mod 257, 260 faults) |
| 28 | Mutual Preference (9×9 min-cost stable matching, opt `1968`) | Quiet Carrier: Overlapping Frames (DSSS + Hamming(7,4) + CRC32) |
| 29 | Root Register (deg-9 monic poly roots over prime field) | Circular Multiplication (17-cell circulant conv over $\mathbb{F}_{257}$) |
| 30 | Two Half-Rounds (8-bit 2-round Feistel nibble cipher) | Polyform Foundry (9×9 exact cover, 21 anchored polyforms) |
| 31 | Factory Interlock (5×3 job shop, opt makespan `38`) | Last Logbook: Anonymous Media (dual-medium clock sync + SHA-256 chain) |
| 32 | Rotated Bit Bus (32-bit perm + XOR, 9 single-bit faults) | Residue Chronicle (24-channel affine CRT $<2^{150}$, 5 faults) |
| 33 | Fractional Press (96-char exact integer arithmetic coding) | Walking Survey (27×27 grid walk, dihedral dirs, 7 faults) |
| 34 | Unwritten Parities (13×13 binary image, 63 unknowns, GF(2)) | Mosaic of Salt: Damaged Tesserae (7×7 PPM mural, 49 tiles) |
| 35 | Balanced Severance (22-node min-cut w/ 5 quotas, opt `1335`) | Meridian Ash: Broken Datum (3 frames + 2D trilateration) |
| 36 | State Bus (Mealy inverse trace recovery) | Matching Vault (23-record 5D signed perm+offset match) |
| 37 | Composite Register (6D affine map over $\mathbb{F}_{257}$, 5 faults) | Network Projection (25-node adjacency + export perm recovery) |
| 38 | Prism Matrix (6-ch chained affine mod 31 + perm) | Feedback Cell (linear recurrence over $\mathbb{F}_{65537}$) |
| 39 | Sealed Cargo (15-item bin packing w/ conflicts, `7` bins) | Ghost Instrument: Coupled Sensors (8-feat affine, minority model) |
| 40 | Adjacent Powers (43-cycle perm recovery from $p^k, p^{k+1}$) | Reordered Alphabet (custom-alphabet Base32 + CRC32) |
| 41 | Overlapping Export (cyclic 16-cell fragments on ring of 101) | Exponent Ledger (8 odd exponents mod `65537`) |
| 42 | Causal Order (24-event poset + 6 group positional moments) | Subset Transcript (34-bit MITM subset sum, popcount 15) |
| 43 | Congruence Matrix (7 tables of 5-var linear mod $p$ + CRT) | Alias Notebooks (22-item bipartite match, Hamming dist 11) |
| 44 | Archive of Echoes: Broken Directory (dual-rev RLE+XOR chain, 29 blks) | Blackout Timetable (9 periodic gates + constrained routing) |
| 45 | Hidden Dendrite (32-leaf ultrametric tree from 7 replicates/pair) | Locked Circuit: Clockwork Labyrinth (17×17 BFS/Dijkstra, opt `83`) |
| 46 | Mixed Radix (11-base permuted mixed-radix decode) | Relative Datum (5-frame 3D chain + 3D trilateration) |
| 47 | The Twelve Notices (6 affine clocks mod `10007`, 10 faults) | Weighted Syntax (CYK lex-min parse tree, opt `89`) |
| 48 | Drifted Public Clocks (integer quadratics w/ outliers) | Sequence Alignment (weighted edit distance, opt `133`) |
| 49 | Polyform Foundry (exact cover, 22 anchored polyforms) | Composite Register (6D affine map over $\mathbb{F}_{257}$) |
| 50 | Threefold Budget (24-item 3D knapsack, opt `1305`) | Road Time Audit (25-edge graph, 22 faults) |
| 51 | Weighted Syntax (CYK lex-min parse tree, opt `137`) | Red Dispatch: Shared Rig (7 crews × 2 jobs, opt `8775`) |
| 52 | Ivory Mosaic: Missing Runs (24×24 nonogram, `296` ones) | Serial Operators (affine bijections over $\mathbb{F}_{65537}$) |
| 53 | Anonymous Scans (3D point cloud matching) | Hidden Dendrite (32-leaf ultrametric tree, 31 merges) |
| 54 | Serpentine Film (boustrophedon row masks XOR 17) | Scarred Inscription (12 records × 9 copies, ed≤2 + CRC32) |

9. **Terminal record decryption (Record 55):** Solving Record 54 and feeding its two canonical answers (`WKLDMO3U2D2B3Y65LGYWW7YUURFJ622R` and the 12 reconstructed inscriptions) into `chain.save_and_open_next(54, [ans0, ans1])` decrypted `rec_055.html` (59 bytes), containing the final flag.

---

#### Solution Script / Proof of Concept

Core archive decryption and chaining driver ([chain.py](file:///mnt/data/GY/Study/MISC/Hackathon/Bypass%20CTF/Round%201/ctf/sable_waypoint/chain.py)):

```python
import hashlib
import json
import os
import re
import struct
import zlib

PNG_PATH = os.path.join(os.path.dirname(__file__), "Sable_Waypoint.png")
CACHE_DIR = os.path.join(os.path.dirname(__file__), "records")
DISPATCH = "DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43"
DOMAIN = b"SW"


def load_astr():
    raw = open(PNG_PATH, "rb").read()
    pos = 8
    chunks = {}
    while pos < len(raw):
        ln = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + ln]
        pos += 12 + ln
        if ctype == b"aSTr":
            seq = struct.unpack(">I", data[:4])[0]
            chunks[seq] = data[4:]
        elif ctype == b"IEND":
            break
    return chunks


def decrypt_record(seq, previous, chunks=None):
    if chunks is None:
        chunks = load_astr()
    ct = chunks[seq]
    key = hashlib.shake_256(DOMAIN + struct.pack(">I", seq) + previous.encode("utf-8")).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, key))
    dec = zlib.decompress(pt)
    os.makedirs(CACHE_DIR, exist_ok=True)
    out_path = os.path.join(CACHE_DIR, f"rec_{seq:03d}.html")
    with open(out_path, "wb") as f:
        f.write(dec)
    return dec.decode("utf-8")


def parse_record(html):
    articles = re.findall(r"<article>(.*?)</article>", html, re.S)
    parsed = []
    for art in articles:
        title_m = re.search(r"<h2>(.*?)</h2>", art, re.S)
        spec_m = re.search(r"<pre>(.*?)</pre>", art, re.S)
        json_m = re.search(r'<script type="application/json">(.*?)</script>', art, re.S)
        parsed.append({
            "title": title_m.group(1).strip() if title_m else "",
            "spec": spec_m.group(1).strip() if spec_m else "",
            "data": json.loads(json_m.group(1)) if json_m else [],
        })
    return parsed


def save_and_open_next(seq, answers, chunks=None):
    """Save answers for `seq` and decrypt `seq+1`."""
    ans_path = os.path.join(CACHE_DIR, f"ans_{seq:03d}.txt")
    prev = "\n".join(answers)
    with open(ans_path, "w", encoding="utf-8") as f:
        f.write(prev)
    if chunks is None:
        chunks = load_astr()
    if seq + 1 in chunks:
        html = decrypt_record(seq + 1, prev, chunks)
        print(f"=== DECRYPTED RECORD {seq + 1} (len={len(html)}) ===")
        if seq + 1 == max(chunks):
            print(html)
        else:
            for i, p in enumerate(parse_record(html)):
                sizes = [len(json.dumps(x.get("json", x))) for x in p["data"]]
                print(f"  [{i}] {p['title']} | data sizes={sizes}")
                print(f"      spec: {p['spec'][:220].replace(chr(10), ' ')}")
        return html
    return None
```

Key terminal output after solving Record 54:

```text
Serpentine Film verified! ans0= WKLDMO3U2D2B3Y65LGYWW7YUURFJ622R
Scarred Inscription verified! recs=12
=== DECRYPTED RECORD 55 (len=59) ===
BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}
```

#### Result

All 55 chained `aSTr` chunks in `Sable_Waypoint.png` were decrypted and verified in sequence. Record 55 yielded the 59-byte terminal flag verbatim. All 55 decrypted HTML records (`rec_001.html`–`rec_055.html`) and all 54 canonical answer files (`ans_001.txt`–`ans_054.txt`) remain preserved under `Round 1/ctf/sable_waypoint/records/`.

**Platform acceptance status:** Not confirmed in this conversation.

**Flag:**

`BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}`

---

## C. Missing Information

1. **Platform acceptance confirmation:** The conversation ends immediately after recovering Record 55's flag; no submission result screenshot or confirmation from the CTF platform is present.
2. **Standalone per-record solver scripts:** Records `001`–`054` were solved via inline `python3 -c "..."` invocations rather than saved as separate `.py` files on disk (though `chain.py`, all 55 `rec_XXX.html` files, and all 54 `ans_XXX.txt` files are preserved on disk for full verification/reproducibility).
3. **Final consolidation:** The workspace root already contains an existing `BYPASS_CTF_2026_Recovered_Writeups.md` documenting a separate challenge (`WLF Roll Call`). That file was intentionally left untouched; merge this document with it (and any other recovered challenge writeups) when building the final team submission.
