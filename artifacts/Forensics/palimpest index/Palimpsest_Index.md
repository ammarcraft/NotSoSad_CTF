# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope Note:** This document recovers only the challenge solved within this conversation session (`08fa0be3-6313-402e-baff-b7a457917385`). No reference writeup PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was attached to this conversation; formatting follows the structure specified in the recovery request. No competition platform submission or acceptance confirmation exists in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Palimpsest Index | Unavailable in prompt (Forensics / Misc / Algorithmic) | Solved — Complete Documentation | Yes (`BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}`) | Original image `Palimpsest_Index.img`, decrypted stages 1–61, scripts `palimpsest.py`, `solvers.py`, `run_all.py`, cached `state.json`, verified terminal outputs |

---

## B. Category-wise Technical Writeups

# Forensics / Misc (Official Category Unavailable)

## 1. Palimpsest Index

**Points:** 250  
**Author:** `jasuskixd`

### Challenge Description

> A recovered FEDRA archive holds the last surviving account of a quarantine zone's mysterious collapse.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Original disk/archive image: `Palimpsest_Index.img` (uploaded as `/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/.user_uploaded/media_1798356538286_40c6d9a3.img`)
- Size: `2,354,688` bytes (`4,599` × `512`-byte sectors, remainder `0`)
- SHA-256: `f84cf7849233bcb907b483980a41e08a812039dce3aecc0a8101962955ba42be`

### Solution

#### Challenge Overview

`Palimpsest_Index.img` is a custom two-layer forensic archive formatted into 512-byte big-endian sectors with per-record CRC32 checks:

1. **Outer `PALM2` container (sectors 0–1338):** Contains clock-synchronization records (`CLK2`), hash-chained index headers (`HIX2`), and split 16-byte payload fragments (`PLF2`) across two storage media (`0` and `1`) with constant clock offsets and corrupt decoy records. Recovering the valid hash chain and inflating the `D`-tagged zlib stream yields a dispatch token.
2. **Inner `PLV4` / `PLX4` / `PLR4` container (sectors 1339–4598):** Contains 61 sequentially encrypted archives (`sequence = 1..61`). Each stage is decrypted with `SHAKE256("PI" || sequence_u32be || previous_utf8)` XORed against the reassembled `PLX4` stream and zlib-inflated into a `PLR4` archive. Stages 1–60 each contain two independent puzzle records drawn from a pool of 75 problem types; joining both canonical answers with `\n` (no trailing newline) unlocks the next stage. Stage 61 decrypts directly to the UTF-8 flag.

#### Tools Used

- Linux utilities: `ls`, `file`, `xxd`, `which`
- Python 3 standard library: `struct`, `zlib`, `hashlib`, `json`, `re`, `math`, `base64`, `heapq`, `random`, `itertools`, `fractions`, `collections`, `os`, `sys`
- Python package: `numpy` (used for linear/affine/homography/trilateration solvers on stages requiring real-valued matrix solving before exact integer verification)

#### Initial Observations

1. `file` identified `Palimpsest_Index.img` as generic `data`. Inspecting the first 512 bytes with `xxd` revealed the `PALM2` header, a 32-byte hash at bytes `6..38`, and a plaintext schema specification:

```text
genesis (32B): 2b781b8cce0b227706a9bb6e70f9576eda06db42613f275823765b91faea12bc
512-byte sectors; big endian; trailing CRC32
CLK2 medium:u8 reference:u32 local:u32
HIX2 seq:u16 tick:u32 id:8 prev:32 sha256:32
PLF2 medium:u8 local:u32 fragment:16
digest=SHA256(seq|tick|id|prev|payload); payload=(A|B) XOR prev
D,index:u8,size:u8,data; N=notation; stream=zlib
```

2. Counting 4-byte sector magics across all 4,599 sectors showed:
   - `PALM`: 1 (sector 0)
   - `PLF2`: 288 (sectors 2–1338; `240` pass per-record CRC32)
   - `HIX2`: 120 (sectors 3–1329; `120` pass per-record CRC32)
   - `CLK2`: 30 (sectors 35–1285; `30` pass per-record CRC32)
   - `PLX4`: 2,958 (sectors 1341–4597; `2,732` pass per-record CRC32)
   - Other/noise sectors: 1,202

3. Searching for embedded keywords revealed the `PLV4` specification header at sector `1339` (byte offset `685568`):

```json
{"edition":"4","count":61,"transport":"512-byte sectors. PLX4|sequence:u16be|part:u16be|parts:u16be|size:u16be|bytes|crc32be over prefix+bytes; part zero first. Inflated PLR4, repeat header_length:u32be, file_count:u32be, JSON header, then files [name_length:u16be,size:u32be,name,bytes].","stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib","domain":"PI","sequence":"1-based","initial":"recovered dispatch","previous":"canonical record answers in printed order, joined by LF, no trailing LF","terminal":"UTF-8 flag"}
```

#### Technical Analysis

- **CRC32 Framing (Notable Discovery):** Initial CRC32 checks over the full 508-byte sector body returned zero valid sectors for all record types. Testing shorter offsets showed that each record places its big-endian CRC32 immediately after its logical payload rather than at offset 508:
  - `CLK2`: 13 bytes payload, CRC32 at `13..17`
  - `HIX2`: 82 bytes payload, CRC32 at `82..86`
  - `PLF2`: 25 bytes payload, CRC32 at `25..29`
  - `PLX4`: `12 + size` bytes payload, CRC32 at `12+size .. 16+size`
- **Clock Alignment & Hash-Chain Verification:** Using `CLK2` records (`15` per medium), the robust median of `local - reference` gave exact constant offsets (`+7876` for medium `0`, `+3379` for medium `1`), with 3 outlier readings per medium. Applying these offsets aligned `PLF2` fragments into 24 groups of 5 fragments per medium (`seq = 0..23`, nominal tick spacing `1200` starting at `190000`, jitter `±3`).
- **Outer Dispatch Recovery:** Walking backwards from the terminal digest in sector 0 (`2b781b8cce0b227706a9bb6e70f9576eda06db42613f275823765b91faea12bc`) to `0x00 * 32` yielded a unique 24-record chain. Matching `(f0 | f1) XOR prev` against `SHA256(seq|tick|id|prev|payload)` matched all 120 `HIX2` records (5 parallel chains), each containing 3 `D` records (`idx=0, 1, 2`; sizes `25, 25, 12`) and 21 `N` notation records. Inflating the 62-byte zlib stream yielded:
  `DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659`
- **Inner 61-Stage Pipeline:** Reassembling all valid `PLX4` chunks by `(sequence, part)` yielded 61 complete archives (`61/61`, zero missing parts). Each `PLR4` archive can contain multiple consecutive `(header_length, file_count, JSON_header, files[])` records (two per stage for stages 1–60).

#### Solution Walkthrough

##### Step 1: Identify `PALM2` layout and verify per-record CRC32s

Inspected sector 0 and verified exact CRC32 offsets across all record types:

```text
CLK2: total=30, valid_crc=30
HIX2: total=120, valid_crc=120
PLF2: total=288, valid_crc=240
PLX4: total=2958, valid_crc=2732
```

##### Step 2: Align `CLK2` clocks and match `PLF2` fragments to `HIX2`

Computed the dominant clock offset per medium:
- Medium `0`: `diff = 7876` (12/15 readings; outliers at `ref=120000, 128500, 137000`)
- Medium `1`: `diff = 3379` (12/15 readings; outliers at `ref=120000, 128500, 137000`)

Walked backwards from the sector-0 digest `2b781b8cce0b...` through `seq=23..0`, matched each `PLF2` pair `(f0, f1)` so that `payload = (f0 | f1) XOR prev` satisfied the `HIX2` SHA-256 digest, concatenated the `D` records (`seq=3, 9, 17`; 62 bytes total, starting `78da05c1410e8030`), and inflated with `zlib.decompress`:

```text
DECOMPRESSED: b'DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659'
```

##### Step 3: Read `PLV4` header and reassemble all 61 `PLX4` archives

Located `PLV4` at sector `1339` and grouped all 2,732 CRC32-valid `PLX4` sectors by `(fid, idx)`. All 61 files (`fid = 1..61`) were complete (`Complete files: 61/61, Incomplete: []`, total `1,295,972` bytes).

##### Step 4: Build stage decrypter and incremental solver harness

Created three scripts in `/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/`:
- `palimpsest.py` — loads CRC32-valid `PLX4` chunks, decrypts stage `seq` with `SHAKE256`, zlib-decompresses, and parses repeated `PLR4` records.
- `run_all.py` — runs sequentially from stage 1 to 61, caching each stage's canonical `\n`-joined answer in `state.json` and stopping with the JSON header and file previews whenever an unimplemented record type is encountered.
- `solvers.py` — implements all 75 distinct record solvers, adding each new solver as it first appeared in stages 1–38 (stages 39–60 reused previously implemented solvers).

##### Step 5: Notable debugging corrections made during stage progression

1. **Stage 1 (`PLR4` multi-record parsing):** Initial parser asserted `off == len(buf)` after reading one record (`8950 vs 11050`); updated `parse_plr4` to loop `while off < len(buf)` to support multiple records per archive.
2. **Stage 3 (`Sealed Cargo`):** First DFS returned the first feasible packing (`6|0,2,8;1,3,4;5,6;7,12;9,10,11;13,14`) rather than the lexicographically smallest sorted-container vector, causing stage 4 `zlib.decompress` failure. Updated to full search with lex prefix pruning, yielding `6|0;1,2,4;3,11,12;5,8,9,10;6,14;7,13`, which unlocked stage 4 cleanly.
3. **Stage 18 (`Sheared Codebook`):** Initial decode failed CRC32 because exported planes in `capture.json` were tagged and shuffled relative to `plane_tags` in `codebook-calibration.json`. Reordered planes by `actual_plane` tag mapping.
4. **Stage 19 (`Circular Bloom: Repeated Islands`):** Fixed Eulerian wrap-around closure check from `cur_suf == anchor[1:]` to `cur_suf == anchor[:-1]`.
5. **Stage 20 (`Factory Interlock`):** Replaced slow branch-and-bound with iterative-deepening DFS (`iddfs`) with memoized failed states `(j_idx, j_ready, m_ready)`.
6. **Stage 21 (`Last Logbook: Anonymous Media`):** Grouped duplicate headers by `digest` (60 duplicate digests existed with corrupted fields) and validated each candidate header against `amber + obsidian` payload fragments before stepping to `parent`.
7. **Stage 28 (`Interference Spectrum`):** Removed an invalid `suf[step]` index bound (since MRV vertex ordering is not sequential index order), keeping the live `avail`-based lower bound.
8. **Stage 29 (`Network Projection`):** Updated `probe_tests` parsing from tuple indexing (`p[0]`, `p[1]`) to dictionary keys (`p['probe']`, `p['measured']`).

##### Step 6: Complete stage-by-stage progression (Stages 1–61)

Verified directly against `Palimpsest_Index.img` and `state.json`:

| Stage | Record 0 | Record 1 |
|---|---|---|
| 1 | Trajectory Forge | Column Cipher |
| 2 | State Bus | Serpentine Film |
| 3 | Balanced Severance | Sealed Cargo |
| 4 | Stripe Morgue | Sable Grammar: Fractured Dialects |
| 5 | Latent Channel | Fractional Press |
| 6 | Glass Orchard: False Plates | Broken Telegraph: Lost Codebook |
| 7 | Transposed Bitplanes | Weighted Syntax |
| 8 | Affine Transport | Mosaic of Salt: Damaged Tesserae |
| 9 | Violet Transit: Curfew Network | Matching Vault |
| 10 | Mutual Preference | Fragmented Seating |
| 11 | Binary Lattice | Coupled Placement |
| 12 | Subset Transcript | Reordered Alphabet |
| 13 | Numbered Shares | Mixed Radix |
| 14 | Unglossed Register | Erased Stripes |
| 15 | Overlapping Export | Residue Mirror |
| 16 | Hidden Dendrite | Threefold Budget |
| 17 | Rotated Bit Bus | Twofold Inventory |
| 18 | Ivory Mosaic: Missing Runs | Sheared Codebook |
| 19 | Circular Bloom: Repeated Islands | Unwritten Parities |
| 20 | Factory Interlock | State Echo |
| 21 | Ghost Instrument: Coupled Sensors | Last Logbook: Anonymous Media |
| 22 | Interaction Ghost | Signed Road Register |
| 23 | Field of Mirrors | Lane Permutation |
| 24 | Calibration Film | Causal Order |
| 25 | Perspective Survey | Projection Calc |
| 26 | Sequence Alignment | Differential Stream |
| 27 | Nonlinear Parity | Congruence Matrix |
| 28 | Interference Spectrum | Archive of Echoes: Broken Directory |
| 29 | Relative Datum | Network Projection |
| 30 | Composite Register | Circular Multiplication |
| 31 | Meridian Ash: Broken Datum | Textile Codec |
| 32 | Single-Pass Itinerary | Drifted Public Clocks |
| 33 | Residue Chronicle | Drift Register |
| 34 | Scarred Inscription | Red Dispatch: Shared Rig |
| 35 | Prism Matrix | Adjacent Powers |
| 36 | Phase Mesh | Anonymous Scans |
| 37 | Polyform Foundry | Blackout Timetable |
| 38 | Copper Ledger: Split Settlement | Causal Order |
| 39 | Blackout Timetable | Signed Road Register |
| 40 | Affine Transport | Circular Bloom: Repeated Islands |
| 41 | Twofold Inventory | Lane Permutation |
| 42 | Factory Interlock | Projection Calc |
| 43 | Fractional Press | Trajectory Forge |
| 44 | Textile Codec | Anonymous Scans |
| 45 | Adjacent Powers | Serpentine Film |
| 46 | Relative Datum | Threefold Budget |
| 47 | Glass Orchard: False Plates | Sheared Codebook |
| 48 | Coupled Placement | Composite Register |
| 49 | Phase Mesh | Mosaic of Salt: Damaged Tesserae |
| 50 | Binary Lattice | Sequence Alignment |
| 51 | Calibration Film | Ivory Mosaic: Missing Runs |
| 52 | Sable Grammar: Fractured Dialects | Meridian Ash: Broken Datum |
| 53 | Numbered Shares | Latent Channel |
| 54 | Interaction Ghost | Copper Ledger: Split Settlement |
| 55 | Unglossed Register | Weighted Syntax |
| 56 | Hidden Dendrite | Differential Stream |
| 57 | Red Dispatch: Shared Rig | Column Cipher |
| 58 | Rotated Bit Bus | Single-Pass Itinerary |
| 59 | Network Projection | Matching Vault |
| 60 | Violet Transit: Curfew Network | Nonlinear Parity |
| **61** | **Terminal UTF-8 Flag** | — |

#### Solution Script / Proof of Concept

Core loader/decrypter (`scratch/palimpsest.py`):

```python
import struct, zlib, hashlib, json
from collections import defaultdict

IMG = '/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/.user_uploaded/media_1798356538286_40c6d9a3.img'
INITIAL = 'DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659'

_files = None

def load_plx4():
    global _files
    if _files is not None:
        return _files
    with open(IMG, 'rb') as f:
        data = f.read()
    n = len(data) // 512
    files = defaultdict(dict)
    for i in range(n):
        sec = data[i*512:(i+1)*512]
        if sec[:4] == b'PLX4':
            fid, idx, tot, length = struct.unpack('>HHHH', sec[4:12])
            if (zlib.crc32(sec[:12+length]) & 0xffffffff) == struct.unpack('>I', sec[12+length:16+length])[0]:
                files[fid][idx] = sec[12:12+length]
    _files = files
    return files

def decrypt_stage(seq, prev):
    files = load_plx4()
    chunks = files[seq]
    ct = b''.join(chunks[j] for j in sorted(chunks))
    seed = b'PI' + struct.pack('>I', seq) + prev.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_plr4(buf):
    assert buf[:4] == b'PLR4', f'bad magic: {buf[:8]!r}'
    off = 4
    records = []
    while off < len(buf):
        hlen, fcnt = struct.unpack('>II', buf[off:off+8])
        off += 8
        hdr = json.loads(buf[off:off+hlen].decode('utf-8'))
        off += hlen
        out = []
        for _ in range(fcnt):
            nlen, flen = struct.unpack('>HI', buf[off:off+6])
            off += 6
            name = buf[off:off+nlen].decode('utf-8')
            off += nlen
            body = buf[off:off+flen]
            off += flen
            out.append((name, body))
        records.append((hdr, out))
    return records
```

Full runner (`scratch/run_all.py`):

```python
import sys, json
sys.path.insert(0, '/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch')
import palimpsest as P
import solvers

def main():
    start = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    prev = P.INITIAL
    state_path = '/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/state.json'
    try:
        with open(state_path) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}

    if start > 1 and str(start - 1) in state:
        prev = state[str(start - 1)]

    for seq in range(1, 62):
        if seq < start and str(seq) in state:
            prev = state[str(seq)]
            continue
        raw = P.decrypt_stage(seq, prev)
        if seq == 61:
            print(f'\n*** STAGE 61 (TERMINAL) ***')
            print(raw.decode('utf-8'))
            return
        recs = P.parse_plr4(raw)
        answers = []
        unknown = []
        for idx, (hdr, files) in enumerate(recs):
            rname = hdr.get('record')
            if rname not in solvers.SOLVERS:
                unknown.append((idx, hdr, files))
            else:
                answers.append(solvers.SOLVERS[rname](hdr, files))
        if unknown:
            print(f'\n[STAGE {seq}] {len(recs)} records ({len(unknown)} unknown)')
            return
        prev = '\n'.join(answers)
        state[str(seq)] = prev
        with open(state_path, 'w') as f:
            json.dump(state, f)
        print(f'[STAGE {seq:2d}] OK: {[h.get("record") for h, _ in recs]} (ans_len={len(prev)})')

if __name__ == '__main__':
    main()
```

Full solver suite (75 solvers, 200,174 bytes) is preserved locally at:
- [solvers.py](file:///home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/solvers.py)
- [palimpsest.py](file:///home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/palimpsest.py)
- [run_all.py](file:///home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/run_all.py)
- [state.json](file:///home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/state.json)

The 75 solver functions registered in `solvers.SOLVERS` cover:
- **Linear Algebra / Coding / Crypto:** `Binary Lattice`, `Nonlinear Parity`, `Unwritten Parities`, `Congruence Matrix`, `Composite Register`, `Circular Multiplication`, `Prism Matrix`, `Affine Transport`, `Column Cipher`, `Rotated Bit Bus`, `Transposed Bitplanes`, `Lane Permutation`, `Sheared Codebook`, `Stripe Morgue`, `Erased Stripes`, `Numbered Shares`, `Field of Mirrors`, `Residue Chronicle`, `Residue Mirror`, `Mixed Radix`, `Adjacent Powers`, `Differential Stream`, `Archive of Echoes: Broken Directory`, `Textile Codec`, `Fractional Press`, `Broken Telegraph: Lost Codebook`, `Reordered Alphabet`, `Scarred Inscription`, `Overlapping Export`, `Calibration Film`, `Serpentine Film`, `Glass Orchard: False Plates`, `Mosaic of Salt: Damaged Tesserae`, `Last Logbook: Anonymous Media`
- **Geometry / Registration / Modeling:** `Trajectory Forge`, `Perspective Survey`, `Projection Calc`, `Interaction Ghost`, `Ghost Instrument: Coupled Sensors`, `Relative Datum`, `Meridian Ash: Broken Datum`, `Anonymous Scans`, `Phase Mesh`, `Signed Road Register`, `Drift Register`, `Drifted Public Clocks`, `Network Projection`, `Matching Vault`
- **Combinatorial Optimization / DP / Parsing / Assembly:** `Balanced Severance`, `Sealed Cargo`, `Mutual Preference`, `Fragmented Seating`, `Coupled Placement`, `Subset Transcript`, `Threefold Budget`, `Twofold Inventory`, `Interference Spectrum`, `Ivory Mosaic: Missing Runs`, `Polyform Foundry`, `Single-Pass Itinerary`, `Factory Interlock`, `Red Dispatch: Shared Rig`, `Violet Transit: Curfew Network`, `Blackout Timetable`, `Causal Order`, `Latent Channel`, `Weighted Syntax`, `Sequence Alignment`, `State Bus`, `State Echo`, `Sable Grammar: Fractured Dialects`, `Unglossed Register`, `Circular Bloom: Repeated Islands`, `Hidden Dendrite`, `Copper Ledger: Split Settlement`

#### Result

Running `python3 run_all.py 38` completed stages 38–60 automatically (using the previously built solvers) and decrypted stage 61 directly to the UTF-8 flag:

```text
[STAGE 38] OK: ['Copper Ledger: Split Settlement', 'Causal Order'] (ans_len=352)
...
[STAGE 60] OK: ['Violet Transit: Curfew Network', 'Nonlinear Parity'] (ans_len=649)

*** STAGE 61 (TERMINAL) ***
BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}
```

Re-verifying all 61 stages from `Palimpsest_Index.img` and `state.json` reproduced the exact same flag. No competition platform submission or acceptance confirmation exists in this conversation.

**Flag:**

`BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}`

---

## C. Missing Information

The following items were not present in this conversation and should be added manually when consolidating the final team submission:

1. **Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation or found in the workspace directory.
2. **Official Challenge Category:** The prompt for *Palimpsest Index* did not state the competition category (only title, points `250`, author `jasuskixd`, and description).
3. **Platform Acceptance Evidence:** No screenshot or confirmation message showing that `BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}` was accepted by the scoreboard exists in this conversation.
4. **Full Inlined `solvers.py`:** Because `solvers.py` is 200,174 bytes (75 solvers), it is linked locally rather than pasted in full inside the Markdown file; attach or excerpt specific solvers if the submission format requires all code inline.
5. **Other Challenges / Existing File:** This conversation covers only *Palimpsest Index*. A separate file already exists at `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups.md` containing *Overlook Milepost* from a different session (`30eaf175-bd2a-4080-ad7b-2d44d7341682`), so this writeup was written separately to avoid overwriting it.
