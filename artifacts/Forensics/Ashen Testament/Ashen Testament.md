# BYPASS CTF 2026 — Recovered Technical Writeups

> **Note:** Only one challenge (`Ashen Testament`) is present in this conversation history. No screenshots exist in this conversation; verification evidence consists of actual terminal outputs, scripts, and state artifacts produced during solving. No competition platform submission/acceptance confirmation is present in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Ashen Testament | Forensics *(inferred; category label not printed in prompt)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}`) | Terminal outputs, `driver.py`, `state.json`, `chain_payload.bin`, SHA-256/CRC32 verifications across all 55 stages |

---

## B. Category-wise Technical Writeups

# Forensics

## 1. Ashen Testament

### Challenge Description

```
Ashen Testament
200
Author: jasuskixd
The last surviving storage volume from a burned FEDRA records office has been pulled from the rubble. Its final account was never filed.

Flag format: BYPASS_CTF{...}
```

**Provided Resources:**

- Disk image: `Ashen_Testament.img` (stored locally as `media_1798320775348_949af318.img`)
  - Size: `2,319,360` bytes (`4,530` sectors × `512` bytes, zero remainder)
  - SHA-256: `230a93418c5a1c12889c1f7135a2688a4831a8ea935a435fc5baded7737be306`
- No external URLs were provided.

---

### Solution

#### Challenge Overview

`Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers:

1. **Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`):** A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted sectors) that hides a zlib-compressed dispatch token (`DISPATCH-...`).
2. **Layer 2 (`PLV4` / `PLX4` / `PLR4`):** A 55-stage chained archive where each `PLX4` stream is encrypted by XORing with `SHAKE256("AT" || u32be(sequence) || previous)` and zlib-compressed. Stages 1–54 each contain a `PLR4` bundle of **2 independent technical sub-records** (108 sub-records total across 54 stages), covering signal processing, error-correcting codes, finite-field algebra, binary/modular cryptanalysis, combinatorial optimization, forensic carving, compression reversal, and grammar/VM inference. Stage 55 decrypts directly to the UTF-8 flag.

#### Tools Used

- `file`, `ls`, `xxd`, `strings` (initial image inspection)
- `python3` standard library: `struct`, `zlib`, `hashlib`, `json`, `base64`, `wave`, `io`, `math`, `random`, `itertools`, `heapq`, `fractions.Fraction`, `functools.lru_cache`, `collections` (`Counter`, `defaultdict`, `deque`)
- Custom reusable driver script: `driver.py` with persistent progress in `state.json`

#### Initial Observations

Running `file` and `ls -lh` showed `Ashen_Testament.img` is a `2.3M` raw binary file (`data`). Dumping the first 512 bytes with `xxd -l 512` revealed a custom `ASHN2` header with a 32-byte digest and an inline format specification:

```text
00000000: 4153 484e 3200 d476 099a 08e7 d7b9 0ee9  ASHN2..v........
00000010: 97a8 5f99 5081 32c2 7156 ca89 1c41 92d2  .._.P.2.qV...A..
00000020: 53d6 b1c5 0f88 0a35 3132 2d62 7974 6520  S......512-byte 
00000030: 7365 6374 6f72 733b 2062 6967 2065 6e64  sectors; big end
00000040: 6961 6e3b 2074 7261 696c 696e 6720 4352  ian; trailing CR
00000050: 4333 320a 434c 4b32 206d 6564 6975 6d3a  C32.CLK2 medium:
00000060: 7538 2072 6566 6572 656e 6365 3a75 3332  u8 reference:u32
00000070: 206c 6f63 616c 3a75 3332 0a48 4958 3220   local:u32.HIX2 
00000080: 7365 713a 7531 3620 7469 636b 3a75 3332  seq:u16 tick:u32
00000090: 2069 643a 3820 7072 6576 3a33 3220 7368   id:8 prev:32 sh
000000a0: 6132 3536 3a33 320a 504c 4632 206d 6564  a256:32.PLF2 med
000000b0: 6975 6d3a 7538 206c 6f63 616c 3a75 3332  ium:u8 local:u32
000000c0: 2066 7261 676d 656e 743a 3136 0a64 6967   fragment:16.dig
000000d0: 6573 743d 5348 4132 3536 2873 6571 7c74  est=SHA256(seq|t
000000e0: 6963 6b7c 6964 7c70 7265 767c 7061 796c  ick|id|prev|payl
000000f0: 6f61 6429 3b20 7061 796c 6f61 643d 2841  oad); payload=(A
00000100: 7c42 2920 584f 5220 7072 6576 0a44 2c69  |B) XOR prev.D,i
00000110: 6e64 6578 3a75 382c 7369 7a65 3a75 382c  ndex:u8,size:u8,
00000120: 6461 7461 3b20 4e3d 6e6f 7461 7469 6f6e  data; N=notation
00000130: 3b20 7374 7265 616d 3d7a 6c69 620a       ; stream=zlib.
```

Scanning 4-byte sector prefixes across all `4,530` sectors revealed:

- `ASHN`: 1 sector (sector `0`)
- `CLK2`: 30 sectors (sectors `22`–`1223`, 15 per medium, all CRC32-valid)
- `HIX2`: 120 sectors (sectors `7`–`1332`, 5 entries per sequence `0..23`, all CRC32-valid)
- `PLF2`: 288 sectors (sectors `5`–`1335`, 240 CRC32-valid = 120 per medium, 48 bad CRC)
- `PLV4`: 1 descriptor spanning sectors `1339`–`1340`
- `PLX4`: 2,889 sectors (sectors `1341`–`4529`, 2,664 CRC32-valid + 225 single-byte-corrupted duplicates)
- Remaining sectors: high-entropy random filler (`OTHER`)

> **Important Note on CRC32 Placement:** The trailing CRC32 for `CLK2`, `HIX2`, `PLF2`, and `PLX4` is placed immediately after the structured record bytes (followed by random filler in `CLK2`/`HIX2`/`PLF2` and zero padding in `PLX4`), rather than at byte offset `508` of the 512-byte sector.

#### Technical Analysis

1. **Layer 1 (`ASHN2` Chain):**
   - `CLK2` gave `diff = local - reference` constant on 12/15 readings per medium (`+4311` on medium 0, `+6340` on medium 1), with 3 outliers per medium.
   - `PLF2` timestamps exhibited uniform integer jitter in `[-3, +3]` around `tick + offset` (with `HIX2` ticks spaced by `1200` from `190000` to `217600`).
   - Testing `SHA256(struct.pack('>HI', seq, tick) + id + prev + ((A + B) XOR prev))` matched 5 complete length-24 chains; only **chain 2** ended with the header digest `d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88` and had `'N'` at sequence `23`.
   - Extracting the 3 `D` records (at sequences `3`, `9`, and `17`) and decompressing with `zlib.decompress` produced the initial dispatch token.

2. **Layer 2 (`PLV4` / `PLX4` / `PLR4`):**
   - Scanning unusual non-filler sectors located the `PLV4` JSON specification in sectors `1339`–`1340`:

```json
{"edition":"4","count":55,"transport":"512-byte sectors. PLX4|sequence:u16be|part:u16be|parts:u16be|size:u16be|bytes|crc32be over prefix+bytes; part zero first. Inflated PLR4, repeat header_length:u32be, file_count:u32be, JSON header, then files [name_length:u16be,size:u32be,name,bytes].","stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib","domain":"AT","sequence":"1-based","initial":"recovered dispatch","previous":"canonical record answers in printed order, joined by LF, no trailing LF","terminal":"UTF-8 flag"}
```

   - Reassembling the 2,664 CRC32-valid `PLX4` sectors formed exactly **55 complete streams** (`1`–`55`, `0` incomplete, `1,265,732` total bytes). All 225 invalid-CRC `PLX4` sectors were verified to be single-byte-corrupted copies of valid `(sequence, part)` sectors.
   - Because each stage's `SHAKE256` keystream depends on the exact UTF-8 string of the previous stage's canonical answers joined by `\n`, **every single stage is self-verifying** via `zlib.decompress`.
   - A key initial observation on Stage 1: after solving Record 1 (`Phantom Choir: Detuned Pilot`), Stage 2 failed to decompress until inspecting the full inflated `PLR4` buffer, which revealed the `repeat` structure containing **2 records per stage**.

#### Solution Walkthrough

##### Step 1: Identify file type, header, and sector layout

```bash
file /home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img
ls -lh /home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img
xxd -l 512 /home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img
```

This confirmed 512-byte big-endian sectors, the `ASHN2` header digest (`d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88`), and the record formats for `CLK2`, `HIX2`, and `PLF2`.

##### Step 2: Calibrate `CLK2`, reconstruct the `HIX2`/`PLF2` chain, and extract the dispatch token

- Validated inline CRC32 values:
  - `CLK2`: `sec[13:17]` over `sec[:13]` → `30 valid, 0 bad`
  - `HIX2`: `sec[82:86]` over `sec[:82]` → `120 valid, 0 bad`
  - `PLF2`: `sec[25:29]` over `sec[:25]` → `240 valid, 48 bad`
- Recovered clock offsets:
  - Medium `0`: `loc - ref = 4311` (12/15 inliers; outliers `4980`, `4976`, `4737`)
  - Medium `1`: `loc - ref = 6340` (12/15 inliers; outliers `6581`, `6779`, `7090`)
- Observed `PLF2` delta distribution in `[-3, +3]` around `tick + offset`, grouped fragments by nearest sequence `round((loc - off - 190000) / 1200)`, and verified all 5 length-24 chains.
- Chain `2` matched the header digest `d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88` and contained 3 `D` chunks (sequences `3`, `9`, `17`) + 21 `N` records.
- Zlib-decompressing the concatenated `D` chunks yielded:

```text
DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54
```

##### Step 3: Locate the `PLV4` descriptor and reassemble `PLX4` streams

Scanning non-standard sectors for unusual zero/printable byte counts revealed the `PLV4` header in sectors `1339`–`1340` (`length = 553` bytes). Reassembling valid `PLX4` sectors (`struct.unpack('>HHHH', sec[4:12])` + CRC32 immediately after payload) produced `55` complete streams (`1..55`), with `0` incomplete and `225` single-byte-corrupted duplicates discarded.

##### Step 4: Build the persistent stage driver (`driver.py`)

To unpack, inspect, and chain all 55 stages cleanly, `driver.py` was written in the scratch directory to cache `PLX4` streams, derive `SHAKE256(b'AT' + struct.pack('>I', seq) + prev.encode('utf-8'))`, decompress, parse repeated `PLR4` records, and persist canonical `prevs` in `state.json`.

##### Step 5: Solve Stages 1–54 sequentially

Every stage decrypted into 2 `PLR4` records. Each record's answer was independently validated against embedded checksums, CRCs, SHA-256 digests, or exact constraint checks, and confirmed by successful zlib decompression of the subsequent stage.

| Stage | Record 1 | Record 2 |
|---|---|---|
| 1 | Phantom Choir: Detuned Pilot (3 files) | Archive of Echoes: Broken Directory (159 files) |
| 2 | Fragmented Seating (1 file) | Residue Mirror (1 file) |
| 3 | Phase Mesh (1 file) | Threefold Budget (1 file) |
| 4 | Meridian Ash: Broken Datum (2 files) | Overlapping Export (1 file) |
| 5 | Reversible Loom (1 file) | Adjacent Powers (1 file) |
| 6 | Feedback Alphabet (1 file) | Frozen Recurrence (1 file) |
| 7 | Mutual Preference (1 file) | Spectrum Card (3 files) |
| 8 | Scarred Inscription (1 file) | Sequence Alignment (1 file) |
| 9 | Fractional Press (1 file) | Resonance Kernel (2 files) |
| 10 | Packed Oracle (4 files) | Field of Mirrors (2 files) |
| 11 | State Bus (1 file) | Rational Refraction (1 file) |
| 12 | Postfix Scriptorium (1 file) | Coupled Placement (1 file) |
| 13 | Stripe Morgue (97 files) | Blackout Timetable (2 files) |
| 14 | State Echo (2 files) | Violet Transit: Curfew Network (1 file) |
| 15 | Interaction Ghost (1 file) | Copper Ledger: Split Settlement (3 files) |
| 16 | Masked Parity Volume (1 file) | Black Pendulum: Phantom Clock (1 file) |
| 17 | Balanced Severance (1 file) | Redundant Delta Log (1 file) |
| 18 | Ghost Instrument: Coupled Sensors (3 files) | Drifted Public Clocks (1 file) |
| 19 | Directory Rollback (1 file) | Polyform Foundry (1 file) |
| 20 | Residue Chronicle (2 files) | Composite Register (1 file) |
| 21 | Binary Lattice (1 file) | Mosaic of Salt: Damaged Tesserae (50 files) |
| 22 | Prism Matrix (2 files) | Quiet Carrier: Overlapping Frames (3 files) |
| 23 | Circular Multiplication (1 file) | Rotated Bit Bus (1 file) |
| 24 | Sealed Cargo (1 file) | Twofold Inventory (1 file) |
| 25 | Causal Order (1 file) | Red Dispatch: Shared Rig (1 file) |
| 26 | Projection Calc (1 file) | The Twelve Notices (1 file) |
| 27 | Triangular Function (1 file) | Network Projection (1 file) |
| 28 | Anonymous Erasure Rows (1 file) | Weighted Syntax (1 file) |
| 29 | Hidden Dendrite (1 file) | Last Logbook: Anonymous Media (3 files) |
| 30 | Column Cipher (1 file) | Anonymous Scans (1 file) |
| 31 | Serpentine Film (1 file) | Latent Channel (1 file) |
| 32 | Numbered Shares (1 file) | Sable Grammar: Fractured Dialects (1 file) |
| 33 | Subset Transcript (1 file) | Two Half-Rounds (1 file) |
| 34 | Textile Codec (58 files) | Perspective Survey (1 file) |
| 35 | Parity Cathedral: Twin Choirs (1 file) | Interference Spectrum (1 file) |
| 36 | Clockwork Oracle: Scrambled Register Bus (2 files) | Trellis Echo (2 files) |
| 37 | Congruence Matrix (1 file) | Circular Bloom: Repeated Islands (2 files) |
| 38 | Mixed Radix (1 file) | Carved Record Trail (1 file) |
| 39 | Fragment Pool (1 file) | Unwritten Parities (1 file) |
| 40 | Sheared Codebook (2 files) | Broken Telegraph: Lost Codebook (1 file) |
| 41 | Exponent Ledger (1 file) | Nonlinear Parity (1 file) |
| 42 | Single-Pass Itinerary (1 file) | Signed Road Register (1 file) |
| 43 | Matching Vault (2 files) | Alias Notebooks (1 file) |
| 44 | Factory Interlock (1 file) | Ivory Mosaic: Missing Runs (1 file) |
| 45 | Drift Register (1 file) | Relative Datum (2 files) |
| 46 | Unglossed Register (2 files) | Trajectory Forge (1 file) |
| 47 | Glass Orchard: False Plates (9 files) | Projective Alphabet (1 file) |
| 48 | Mutual Preference (1 file) | Violet Transit: Curfew Network (1 file) |
| 49 | Redundant Delta Log (1 file) | Mosaic of Salt: Damaged Tesserae (50 files) |
| 50 | Quiet Carrier: Overlapping Frames (3 files) | Exponent Ledger (1 file) |
| 51 | Textile Codec (58 files) | Carved Record Trail (1 file) |
| 52 | Directory Rollback (1 file) | Anonymous Scans (1 file) |
| 53 | Archive of Echoes: Broken Directory (159 files) | Residue Mirror (1 file) |
| 54 | Projection Calc (1 file) | Blackout Timetable (2 files) |
| **55** | **Terminal UTF-8 Flag** | — |

Key methodology notes by puzzle family:

- **Signal & Error-Correction (`Phantom Choir`, `Spectrum Card`, `Quiet Carrier`, `Trellis Echo`, `Sheared Codebook`, `Broken Telegraph`):**
  - *Phantom Choir:* Measured pilot differential bursts (`656`, `820` vs nominal `640`, `800`, factor `1.025`), scaled Goertzel frequencies by `1/factor`, searched `start=466` with alternating durations, validated CRC32 (`ee98e2c8`).
  - *Spectrum Card:* Recovered 32-pair codebook from `training.wav` (`d_tr=624`, factor `0.975`), located burst boundary `s0=294`, `durs=(624, 702)`, validated CRC32.
  - *Quiet Carrier:* Extracted timing (`base=3`, `p=19` on Stage 22 and Stage 50) from `pilot.i16`, used prefix sums for O(1) chip correlation across `31`-chip codes, deinterleaved column-major Hamming(7,4), corrected 1-bit errors, and verified big-endian CRC32.
  - *Trellis Echo:* Brute-forced `(mask, polarity)` over `31 × 2 = 62` pairs per output channel against noisy training traces (`masks=[31,27,25]`, `pols=[1,0,1]`), then ran 16-state Viterbi ML decoding terminated at state `0` and stripped 4 tail zero bits.
  - *Sheared Codebook:* Majority-voted bit permutation `[0,6,5,3,4,2,1]` and polarities `[0,1,0,0,1,1,1]` from noisy Hamming(7,4) training pairs; brute-forced the `7!` plane ordering (`[4,1,6,0,3,5,2]`) until CRC32 passed.
  - *Broken Telegraph:* Tested all unique permutations of erased length multiset `[4,5,6,7]` and contiguous 2–4 bit burst flips in windows `[39,57)` and `[242,260)`, using **ragged lane deinterleaving** (because `450 % 4 = 2` gives lane sizes `[113,113,112,112]`).
- **Forensics, Archives & Steganography (`Archive of Echoes`, `Textile Codec`, `Carved Record Trail`, `Fragment Pool`, `Glass Orchard`, `Directory Rollback`, `Copper Ledger`, `Last Logbook`, `Redundant Delta Log`, `Scarred Inscription`, `Stripe Morgue`, `Anonymous Erasure Rows`):**
  - *Archive of Echoes:* Parsed both Revision A (`<BBHI`, count/value RLE) and Revision B (`>IBBH`, value/count RLE), unwhitened with `(parent_tag ^ (ordinal*29)) & 255`, reversed XOR-delta, and DFS-chained 29 blocks by low CRC byte and `ordinal = pos % 8` to match `terminal_crc32` and `archive_sha256`.
  - *Textile Codec:* Majority-voted 95-entry initial MTF table from 4 witnesses/index, decoded RLE + MTF, brute-forced BWT primary rows against block CRC32, sorted 16 chunks by header index, and verified `terminal_crc32` and `archive_sha256`.
  - *Carved Record Trail / Fragment Pool:* Scanned/reassembled frames, checked CRC32 + `SHA256[:16]` (or `BLAKE2s-96`), and walked backward from trusted terminal digest to zero genesis.
  - *Glass Orchard:* Parsed 4 top-down 128×128 BGR BMPs, found all axis-aligned square fiducial triads, XORed exposed vs reference channel `(x+2y+c)%3` LSB across `(1..15, 1..15)`, verified per-plate frame CRC32s, and picked the 3 ordered parts matching `combined_crc32`.
  - *Stripe Morgue:* Grouped shards by 10-byte tag, used combinatorial RANSAC (`C(12,8)=495`) over `GF(257)` to identify 2 corrupt shards per group, interpolated all 20 columns, and validated framed CRC32.
- **Finite-Field Algebra & Cryptanalysis (`Residue Mirror`, `Residue Chronicle`, `Congruence Matrix`, `Field of Mirrors`, `Parity Cathedral`, `Rational Refraction`, `Projective Alphabet`, `Composite Register`, `Prism Matrix`, `Circular Multiplication`, `Binary Lattice`, `Unwritten Parities`, `Triangular Function`, `Nonlinear Parity`, `Feedback Alphabet`, `Frozen Recurrence`, `Exponent Ledger`, `Rotated Bit Bus`, `Two Half-Rounds`, `Column Cipher`, `Adjacent Powers`, `State Bus`, `State Echo`, `Postfix Scriptorium`, `Packed Oracle`, `Clockwork Oracle`, `Reversible Loom`):**
  - Solved via exact modular Gaussian elimination (`GF(p)` / `GF(2)`), RANSAC for outlier rejection, CRT reconstruction, discrete log table lookup in `GF(65537)`, 2-path consensus, ANF degree-2 solving over `GF(2)`, and permutation/opcode bijection inference.
- **Geometry, Clocks & Combinatorial Optimization (`Phase Mesh`, `Signed Road Register`, `Drift Register`, `Drifted Public Clocks`, `The Twelve Notices`, `Meridian Ash`, `Relative Datum`, `Anonymous Scans`, `Perspective Survey`, `Trajectory Forge`, `Black Pendulum`, `Interaction Ghost`, `Ghost Instrument`, `Projection Calc`, `Fragmented Seating`, `Threefold Budget`, `Twofold Inventory`, `Subset Transcript`, `Mutual Preference`, `Coupled Placement`, `Balanced Severance`, `Interference Spectrum`, `Sealed Cargo`, `Causal Order`, `Red Dispatch`, `Single-Pass Itinerary`, `Factory Interlock`, `Blackout Timetable`, `Violet Transit`, `Sequence Alignment`, `Weighted Syntax`, `Latent Channel`, `Polyform Foundry`, `Mosaic of Salt`, `Ivory Mosaic`, `Hidden Dendrite`, `Circular Bloom`, `Matching Vault`, `Alias Notebooks`, `Sable Grammar`, `Unglossed Register`):**
  - Solved via voting/RANSAC, exact `Fraction` linear solvers, meet-in-the-middle hashing, branch-and-bound DFS with bitmask/quota/lower-bound pruning, backward DP for exact lexicographic tie-breaking (Viterbi, Held-Karp, Needleman-Wunsch, CYK), Pareto-pruned Dijkstra, unitig-compressed De Bruijn DFS, and iterative nonogram constraint propagation (24×24 solved in `< 1s`).

##### Step 6: Decrypt Stage 55 (Terminal Flag)

After storing Stage 54's answers in `state.json["prevs"]["55"]`, running `driver.py 55` decrypted and inflated the terminal payload:

```text
=== STAGE 55 TERMINAL ===
BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}
```

#### Solution Script / Proof of Concept

Core reusable driver used to cache `PLX4` streams, decrypt `SHAKE256` stages, and parse repeated `PLR4` records ([driver.py](file:///home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/scratch/driver.py)):

```python
#!/usr/bin/env python3
import struct, zlib, hashlib, json, sys, os
from collections import defaultdict

IMG_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img'
STATE_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/scratch/state.json'

_PLX_CACHE = None

def load_plx():
    global _PLX_CACHE
    if _PLX_CACHE is not None:
        return _PLX_CACHE
    data = open(IMG_PATH, 'rb').read()
    n_sec = len(data) // 512
    plx_by_a = defaultdict(dict)
    plx_total_c = {}
    for i in range(n_sec):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b'PLX4':
            continue
        a, b, c, length = struct.unpack('>HHHH', sec[4:12])
        if 12 + length + 4 > 512:
            continue
        crc = struct.unpack('>I', sec[12+length:12+length+4])[0]
        if crc != (zlib.crc32(sec[:12+length]) & 0xffffffff):
            continue
        plx_by_a[a][b] = sec[12:12+length]
        plx_total_c[a] = c
    _PLX_CACHE = {a: b''.join(plx_by_a[a][b] for b in range(plx_total_c[a])) for a in plx_by_a}
    return _PLX_CACHE

def unpack_stage(seq, prev_str):
    plx = load_plx()
    ct = plx[seq]
    ks = hashlib.shake_256(b'AT' + struct.pack('>I', seq) + prev_str.encode('utf-8')).digest(len(ct))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    inf = zlib.decompress(pt)
    if not inf.startswith(b'PLR4'):
        return None, inf
    off = 4
    recs = []
    while off < len(inf):
        hlen, fcnt = struct.unpack('>II', inf[off:off+8])
        off += 8
        hdr = json.loads(inf[off:off+hlen].decode('utf-8'))
        off += hlen
        files = {}
        for _ in range(fcnt):
            nlen, fsz = struct.unpack('>HI', inf[off:off+6])
            off += 6
            name = inf[off:off+nlen].decode('utf-8')
            off += nlen
            body = inf[off:off+fsz]
            off += fsz
            files[name] = body
        recs.append((hdr, files))
    return recs, inf
```

*(Note: Individual stage-solving scripts were executed inline via `python3 - <<'EOF'` heredocs against `driver.py` and are persisted as verified canonical inputs inside `state.json`. Full per-stage intermediate answers can be regenerated directly from `driver.py` and `state.json`.)*

#### Result

Every one of the 55 stages (`1`–`55`) unlocked and verified cleanly end-to-end against `Ashen_Testament.img`. Stage 55 returned the terminal UTF-8 flag:

- `Stage 55` verification output:
  `=== STAGE 55 TERMINAL ===`
  `BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}`

**Flag:**

`BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}`

---

## C. Missing Information

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Not attached in this conversation, so exact visual layout/styling from last year's PDF could not be inspected.
2. **Official Platform Category & Acceptance Status:** The exact competition category label (e.g., Forensics / Misc) and platform flag-acceptance confirmation are not present in this conversation.
3. **Standalone Per-Stage Scripts:** Stages 1–54 were solved via inline `python3` heredocs rather than saved standalone `.py` files (though `driver.py`, `chain_payload.bin`, and `state.json` containing all 55 verified stage inputs are preserved in the scratch directory).
4. **Screenshots:** No screenshots exist in this conversation; if desired for the final team PDF, capture terminal output from `driver.py 55` showing the decrypted flag.
5. **Other Challenges:** Only `Ashen Testament` appears in this conversation; any other challenges solved in separate conversations or tools will need to be consolidated separately.
