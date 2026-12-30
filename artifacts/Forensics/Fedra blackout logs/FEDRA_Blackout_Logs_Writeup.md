# BYPASS CTF 2026 — Recovered Technical Writeup (FEDRA Blackout Logs)

> **Scope Note:** This document recovers the challenge solved within this conversation session (`4b939c26-164a-4afe-875f-45e7d89d202d`). No reference writeup PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was attached to this session; formatting follows the structure specified in the recovery request. No competition platform submission or acceptance confirmation exists in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| FEDRA Blackout Logs | Unavailable in prompt (Forensics / Misc / Algorithmic) | Solved — Complete Documentation | Yes (`BYPASS_CTF{7h3_c17y_n3v3r_w0k3}`) | Uploaded `FEDRA_Blackout_Logs.img`, recovered `archive.bin`, Python solver scripts (`reconstruct.py`, `solve_blkt2_v2.py`, `plx4_lib.py`, `solve_seq1.py`–`solve_seq16.py`), intermediate answer files (`ans1.txt`–`ans15.txt`), terminal outputs |

---

## B. Category-wise Technical Writeups

# Forensics / Misc (Official Category Unavailable)

## 1. FEDRA Blackout Logs

**Points:** 150  
**Author:** `jasuskixd`

### Challenge Description

> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Original file: `FEDRA_Blackout_Logs.img` (1,440,317 bytes; stored in session as `/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/.user_uploaded/media_1798356441484_c3e97cc7.img`)

### Solution

#### Challenge Overview

`FEDRA_Blackout_Logs.img` is a three-layer forensic container:

1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image.
2. **`BLKT2` sector log**: 2,076 big-endian 512-byte sectors containing `CLK2` clock-sync records, `HIX2` hash-chained headers, `PLF2` split/XOR-masked payload fragments across two storage media, and 435 `PLX4` transport sectors. Recovering the two clock offsets and walking the 24-record `HIX2` chain yields the initial dispatch token (`DISPATCH-...`).
3. **`PLX4` / `PLR4` encrypted record chain (sequences 1–17)**: Each sequence is encrypted via `SHAKE256("BA" || seq_u32be || prev_answers)` and zlib-compressed. Sequences `1..16` each contain two self-contained forensic/algorithmic/cryptographic sub-problems whose canonical answers (joined by `\n`) unlock the next sequence. Sequence 17 decrypts directly to the flag.

#### Tools Used

- Linux shell commands: `ls`, `file`, `xxd`, `strings`, `mkdir`
- Python 3 standard library: `struct`, `json`, `zlib`, `hashlib`, `base64`, `itertools`, `collections`, `fractions`, `math`, `heapq`, `random`

#### Initial Observations

1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root pointer, extent parity scheme, and expected archive digest.
2. Verifying sizes confirmed zero padding between records:
   - `1997 + 1383 * 1040 = 1440317` bytes (exact match to file size).
3. After reconstructing and inflating the `BLKCAP7` payload, the resulting `archive.bin` (1,062,912 bytes, 2,076 × 512-byte sectors) started with magic `BLKT2\x00` and contained embedded ASCII specifications describing both the `BLKT2` sector format and the `PLX4`/`PLR4` chained edition (`"edition":"4","count":17`).

#### Technical Analysis

- **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`. Logical-to-physical tag mapping is a fixed 16-bit permutation followed by XOR with `mask = cal[0] = 0x20e4`. Inverting this mapping across all 57 calibration pairs recovers logical tags. Traversing `kind 5` (`[7095, 19]`) → `kind 4` → 41 `kind 3` records yields 205 extents (`0..204`). Each extent specifies 5 data lanes, 1 XOR parity lane, committed generation, and SHA-256 digest; in every extent, exactly one data lane is absent and is recovered by XORing the parity lane with the remaining four data lanes.
- **Layer 2 (`BLKT2` Clock Offset & Hash Chain):** `BLKT2` stores 512-byte big-endian sectors with trailing CRC32 covering only the active header bytes (not zero padding):
  - `CLK2`: `medium:u8 | ref:u32 | local:u32 | crc32:u32` (15 points per medium; mode gives exact offsets `medium 0: 7935`, `medium 1: 13065`, rejecting 3 outlier points per medium).
  - `PLF2`: `medium:u8 | local:u32 | fragment:16 | crc32:u32` (after subtracting the medium's offset, timestamps exhibit ±3 tick jitter relative to `HIX2` ticks).
  - `HIX2`: `seq:u16 | tick:u32 | id:8 | prev:32 | sha256:32 | crc32:u32`, where `payload = (A || B) XOR prev` and `digest = SHA256(seq | tick | id | prev | payload)`.
- **Layer 3 (`PLX4` / `PLR4` Keyed Stream):** Each `PLX4` sector holds `PLX4 | seq:u16be | part:u16be | parts:u16be | size:u16be | bytes | crc32be`. Validating CRC32 discards 35 corrupted sectors, leaving complete parts for sequences `1..17`. Reassembling parts `0..parts-1`, XORing with `SHAKE256(b"BA" + struct.pack(">I", seq) + prev_utf8)` of equal length, and calling `zlib.decompress` yields either a `PLR4` multi-record archive (`seq 1..16`) or the raw UTF-8 flag (`seq 17`).

#### Solution Walkthrough

##### Step 1: Inspect the `BLKCAP7` header

```bash
ls -la "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/.user_uploaded/media_1798356441484_c3e97cc7.img"
file "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/.user_uploaded/media_1798356441484_c3e97cc7.img"
xxd -l 512 "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/.user_uploaded/media_1798356441484_c3e97cc7.img"
```

Parsed header summary:
- `Magic: b'BLKCAP7\x00'`
- `Header len: 1981`, `Record count: 1383`
- `root: [[7095, 19, "eb2ee2ddc1531d388ac4b11a8ac2af28a252abecefd937086bbac0395d839331"]]`
- `compressed_length: 1045182`
- `archive_sha256: e112673d77a2b61c21d073b6b7a22013b4f11441e722356f6b087df7a8518fc9`

##### Step 2: Reconstruct all 205 extents and inflate `archive.bin`

Executed `reconstruct.py` to invert the 16-bit tag wiring, verify all 1,383 `BSEC` records, traverse the metadata tree, rebuild the missing data lane in each extent via XOR parity, truncate to 1,045,182 bytes, and zlib-inflate.

```text
All 205 extents verified! (205 reconstructed via XOR parity)
Decompressed size: 1062912, SHA256: e112673d77a2b61c21d073b6b7a22013b4f11441e722356f6b087df7a8518fc9
Archive SHA256 MATCHED!
```

##### Step 3: Solve the `BLKT2` sector log to recover the initial dispatch token

Initial inspection (`parse_blkt2.py`) showed 30 `CLK2`, 120 `HIX2`, 288 `PLF2` (240 CRC-valid), and 435 `PLX4` sectors. The first solver attempt (`solve_blkt2.py`) matched only 4/24 `HIX2` records due to ±3 tick jitter between corrected `PLF2` timestamps and `HIX2` ticks. Inspecting the delta (`[-3, +3]` ticks) and snapping each corrected `PLF2` timestamp to the nearest `HIX2` tick in `solve_blkt2_v2.py` matched all 120 `HIX2` records (24 unique sequences) and recovered the complete 24-node chain:

```text
Offsets: {0: 7935, 1: 13065}
Total matched HIX2 records: 120 (unique seqs: 24)
Chain length: 24
Data chunks: 3 (keys: [0, 1, 2])
Compressed len: 62

=== Decompressed BLKT2 stream (57 bytes) ===
DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180
```

##### Step 4: Parse `PLX4` sequences and solve records 1–16 sequentially

Using `plx4_lib.py` to load CRC-valid `PLX4` sectors (400 valid across sequences `1..17`; 35 bad CRC discarded), each sequence was decrypted and solved in order:

| Seq | Sub-problem 0 | Sub-problem 1 | Key Method / Verified Result |
|---|---|---|---|
| 1 | Carved Record Trail | Last Logbook: Anonymous Media | `9d5352` frame carving + dual-media clock offset (`amber`/`obsidian`) 42-record hash chain; `ans0` SHA-256 matched (`28VTHJ3PHM2CYEH3DHW59T3WU5BZG8C2JGV6U44QR6GYZDZG`) |
| 2 | Red Dispatch: Shared Rig | Archive of Echoes: Broken Directory | Branch-and-bound crew/job scheduling (`9530`) + Rev A/B RLE+XOR-delta 29-block chain (`archive_sha256` matched) |
| 3 | Matching Vault | Scarred Inscription | 5D signed/permuted/offset axis recovery `((0,3,1,2,4), (-1,-1,1,1,1), (135,-97,34,-266,12))` + 12-inscription indel/sub CRC32 recovery |
| 4 | Factory Interlock | Drifted Public Clocks | A* + lex-min DFS job-shop (`28\|0,0,2,3,0,1,3,2,2,4,3,4,1,1,4`) + exact `Fraction` quadratic RANSAC (`answer_sha256` matched: `26642,39109,78696,3650,67941,33048,57978,17328,6614`) |
| 5 | Reordered Alphabet | Calibration Film | Permuted base32 recovery + P6/P3 PPM row-unshifted nibble extraction (both `archive_sha256` matched) |
| 6 | Causal Order | Textile Codec | 6×4-event constrained chronology (`order_crc32` matched) + MTF + inverse BWT + RLE 16-chunk chain (`archive_sha256` matched) |
| 7 | Transposed Bitplanes | Masked Parity Volume | 8-bit permutation+polarity consensus on RLE planes + 7-lane XOR parity recovery (both digests matched) |
| 8 | Trajectory Forge | Erased Stripes | 2D constant-acceleration track recovery (`1345,-480,9,-18,2,-2`) + 6+1 XOR parity stripe recovery (`archive_sha256` matched) |
| 9 | Twofold Inventory | Signed Road Register | Meet-in-the-middle 5-class subset sum + spanning-tree RANSAC (83/89 inliers; `answer_sha256` matched) |
| 10 | Sable Grammar: Fractured Dialects | Overlapping Export | Role/affix parser (`qu`/`za`, `-il`/`-or`, `-um`/`-es`/`-ak`) for 32 queries + cyclic 101-cell overlap merge (`answer_sha256` matched) |
| 11 | Fragment Pool | Fragmented Seating | `BLAKE2s-96` frame pool chain (`DSZYWGCWHNXD7K9HNDPAP6CMTZJJD2ST487G4JZV7DJDV7V5`) + 10-slot CSP (`4RHG7M,QWNSAA,W5WDDF,UBZNPE,7R59MK,AMZPPV,ZGJ52Z,F7CCU2,8QXZ4Q,V4JJDU`) |
| 12 | Anonymous Erasure Rows | Mosaic of Salt: Damaged Tesserae | $\mathbb{F}_{257}$ Lagrange interpolation (`answer_sha256` matched: `HQY9P8U224A66PPHVSWE4354L6QVZ2RT5YSY432HGG65RS76`) + 7×7 rotated PPM mural anchored at `V6TSFVUF:1` |
| 13 | Drift Register | Redundant Delta Log | Stepped-clock `gain*t+bias+floor(t/period)` recovery across `D00`–`D06` + delta-XOR replica voting/CRC search (`7KAFL5TJNU5ES7KRQTU64ALJUTG46RGQ3YS2MSEPU5CL6UXK`) |
| 14 | Circular Bloom: Repeated Islands | Threefold Budget | Double-stranded `k=17` de Bruijn Eulerian cycle with 7 paired-read bridges (1 unique 742-bp solution) + 3D 0-1 knapsack (`1349\|B01,B02,B03,B06,B07,B10,B14,B15,B22`) |
| 15 | Unglossed Register | Stripe Morgue | Prefix-free 2–4 char lexicon CSP (32/32 symbols, `crc32` matched) + $\mathbb{F}_{257}$ degree-7 polynomial recovery (8 groups, 16 corrupt shards identified) |
| 16 | Affine Transport | Differential Stream | Affine `(231*x + 144) mod 256` with feedback `220` (`XAYQFMDN5V677LJHENZ3JUNXVXZ6NRW5ETE4II7MPW4BX2OL`) + differential XOR frame chain (`VT24CKBJ2LNPJBWCO7JPXGWTBYCG4XTKSSUTZ3KA42BAKB3I`) |

##### Step 5: Decrypt Sequence 17 (Final Flag)

Running `solve_seq16.py` verified both Sequence 16 answers against their SHA-256 digests and decrypted Sequence 17 directly:

```text
Rec 0 VERIFIED: XAYQFMDN5V677LJHENZ3JUNXVXZ6NRW5ETE4II7MPW4BX2OL
Rec 1 VERIFIED: VT24CKBJ2LNPJBWCO7JPXGWTBYCG4XTKSSUTZ3KA42BAKB3I

=== UNLOCKING SEQ 17 (FINAL FLAG!) ===
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

#### Solution Script / Proof of Concept

Core helper library (`plx4_lib.py`) used to unlock all 17 `PLX4` sequences:

```python
import struct, zlib, hashlib, json
from collections import defaultdict

ARCHIVE_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin"
DISPATCH = "DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180"

def load_parts():
    data = open(ARCHIVE_PATH, "rb").read()
    parts = defaultdict(dict)
    for i in range(len(data)//512):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b"PLX4":
            continue
        seq, part, total, sz = struct.unpack(">HHHH", sec[4:12])
        payload = sec[12:12+sz]
        stored_crc, = struct.unpack(">I", sec[12+sz:16+sz])
        if (zlib.crc32(sec[:12+sz]) & 0xffffffff) != stored_crc:
            continue
        parts[seq][part] = (total, payload)
    return parts

PARTS = load_parts()

def decrypt_seq(seq, prev_str):
    p = PARTS[seq]
    total = next(iter(p.values()))[0]
    blob = b"".join(p[k][1] for k in range(total))
    key = hashlib.shake_256(b"BA" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(blob))
    return zlib.decompress(bytes(a ^ b for a, b in zip(blob, key)))

def unpack_plr4(raw):
    if not raw.startswith(b"PLR4"):
        return None
    pos = 4
    records = []
    while pos < len(raw):
        hlen, fcount = struct.unpack(">II", raw[pos:pos+8])
        pos += 8
        hdr = json.loads(raw[pos:pos+hlen].decode("utf-8"))
        pos += hlen
        files = {}
        for _ in range(fcount):
            nlen, fsz = struct.unpack(">HI", raw[pos:pos+6])
            pos += 6
            name = raw[pos:pos+nlen].decode("utf-8")
            pos += nlen
            fbytes = raw[pos:pos+fsz]
            pos += fsz
            files[name] = fbytes
        records.append((hdr, files))
    return records
```

All complete layer and sequence scripts are preserved in `/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/`:
- `reconstruct.py` (Layer 1: `BLKCAP7` → `archive.bin`)
- `solve_blkt2_v2.py` (Layer 2: `BLKT2` → `DISPATCH-...`)
- `plx4_lib.py` (Layer 3: `PLX4`/`PLR4` decryption & unpacking)
- `solve_seq1.py` through `solve_seq16.py` (plus inline Python runs for Seq 1, Seq 4, Seq 5, and Seq 8 where noted)

#### Result

Every layer digest, CRC32 check, and SHA-256 verification passed sequentially through Sequence 17, which decrypted to the final flag. No competition platform acceptance confirmation is present in this conversation.

**Flag:**

`BYPASS_CTF{7h3_c17y_n3v3r_w0k3}`

---

## C. Missing Information

- **Official challenge category**: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content.
- **Reference PDF**: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but not attached in this conversation.
- **Platform acceptance confirmation**: No screenshot or message confirming submission acceptance on the CTF platform exists in this session.
- **Screenshots**: No screenshots exist in this conversation; all evidence consists of terminal outputs, binary/JSON artifacts, and Python solver scripts.
- **Other challenges**: Only **FEDRA Blackout Logs** was solved in this conversation. (An existing file `BYPASS_CTF_2026_Recovered_Writeups.md` in the workspace already contains the recovered writeup for **Overlook Milepost** from a separate session and was left untouched.)
