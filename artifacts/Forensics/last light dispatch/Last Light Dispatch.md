# BYPASS CTF 2026 — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Last Light Dispatch | Unavailable in conversation (Network Forensics / Misc) | Solved — Complete Documentation | Yes | Terminal outputs, extracted PCAP metadata, `extract.py`, `solver.py`, `archives.pkl`, `cache.pkl`, and verified terminal decryption output (`seq=55`) |

> **Note:** Competition platform acceptance of the recovered flag is not recorded in this conversation.

---

## B. Category-wise Technical Writeups

# Network Forensics / Misc (Official Category Unavailable)

## 1. Last Light Dispatch

### Challenge Description

> **Last Light Dispatch** — **200**
>
> **Author:** `jasuskixd`
>
> The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again.
>
> **Flag format:** `BYPASS_CTF{...}`

**Provided Resources:**
- `Last_Light_Dispatch.pcap` (1.6 MB, Ethernet / microsecond little-endian PCAP v2.4, snaplen 65535)

### Solution

#### Challenge Overview

The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`). Archives 1 through 54 each contain two `LNP3`-wrapped JSON puzzle records drawn from 94 distinct problem types (combinatorial optimization, signal processing, DSP/audio decoding, finite-field algebra, binary/image forensics, graph theory, grammar induction, and reversible VM reversal). Each archive is decrypted using the exact canonical answers of the preceding archive, and archive 55 decrypts directly to the UTF-8 flag.

#### Tools Used

- `python3` (standard library: `struct`, `zlib`, `hashlib`, `json`, `pickle`, `itertools`, `collections`, `base64`, `wave`, `io`, `random`, `math`, `heapq`, `fractions`, `functools`, `os`)
- `numpy`
- `scipy` (`scipy.optimize.milp`, `LinearConstraint`, `Bounds`)
- `file` (initial file-type identification)
- `tcpdump` (attempted; blocked by file permissions on the uploaded path, so parsing was performed directly in Python)

#### Initial Observations

1. `Last_Light_Dispatch.pcap` is a standard little-endian PCAP v2.4 file (`magic=0xa1b2c3d4`, `link=1` Ethernet, `snaplen=65535`) containing **4,104** Ethernet frames.
2. Every frame carries IPv4 (`0x0800`) and UDP (`proto=17`) traffic strictly in one direction: `192.0.2.11` → `198.51.100.31`.
3. Only **2** IPv4 packets are unfragmented; the remaining **4,102** packets form **2,051** two-fragment IPv4 datagrams (grouped by IPv4 Identification field).
4. Reassembling all **2,053** UDP datagrams revealed four 4-byte record magics:
   - `LDC3`: **1** datagram (JSON control metadata)
   - `LDP3`: **8** datagrams (anchor dispatch chunks, `seq=0`, 6 total parts with 2 CRC-valid duplicate alternatives)
   - `LDA3`: **2,009** datagrams (55 archive streams, `1..55`; **1,901** pass CRC-32 and **108** fail CRC-32)
   - `FILL`: **35** datagrams (noise/padding payloads)

#### Technical Analysis

The `LDC3` control record specifies the entire wire format and decryption chain:

```json
{
  "edition": "second set",
  "count": 55,
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag",
  "record_encoding": "LNP3 magic; repeated u32le length | UTF-8 JSON records",
  "domain": "LL",
  "transport": "IPv4 fragments; UDP: LDC3 JSON control; LDP3 and LDA3 records [magic:4, sequence:u16be, part:u16be, total:u16be, len:u16be, payload, crc32be over preceding bytes]. LDP3 sequence=0; compressed dispatch digest below. LDA3 sequence=archive index. Reassemble fragments before parsing records.",
  "anchor_sha256": "2b7ae6560ffc85c20fcb011739b0d505223f375cd631d15499638ba57b250cb4"
}
```

Key protocol properties that made recovery deterministic:
- **IPv4 Fragment Reassembly:** Each fragmented UDP datagram is split across two IPv4 fragments sharing an IP ID, often arriving out of order. Sorting fragments by `(frag_offset * 8)` and copying them into a buffer reconstructs the complete UDP header and payload.
- **Integrity Filtering:** For `LDA3` records, CRC-32 over `[magic .. payload]` uniquely isolates the 1,901 genuine chunks (0 parts have multiple CRC-valid variants) and discards all 108 corrupted duplicates.
- **Anchor Disambiguation:** `LDP3` contains two CRC-valid candidates each for parts 1 and 3. Checking the SHA-256 of the reassembled compressed blob against `anchor_sha256` uniquely identifies the true zlib stream.
- **Strict Chaining:** Because each archive `seq` is XOR-encrypted with `SHAKE256(b"LL" || u32be(seq) || prev_utf8)` and then zlib-compressed, even a single-character error or tie-breaking mismatch in archive `seq - 1` causes `zlib.decompress` to fail immediately on archive `seq`.

#### Solution Walkthrough

##### Step 1: Identify file format and inspect packet distribution

`file` confirmed a standard PCAP file. Because `tcpdump` returned `Permission denied` on the uploaded file path, a direct Python PCAP parser was used to inspect headers and flows.

```text
magic=0xa1b2c3d4 v=2.4 snap=65535 link=1
total pkts: 4104
eth_types: Counter({'0x800': 4104})
ip_protos: Counter({17: 4104})
IP pairs: Counter({('192.0.2.11', '198.51.100.31'): 4104})
Frag stats (flags, frag_off>0): Counter({(0, True): 2051, (1, False): 2051, (0, False): 2})
```

##### Step 2: Reassemble IPv4 fragments, parse `LDC3`, and verify the `LDP3` anchor

Reassembling by IP ID and filtering by big-endian CRC-32 yielded:

```text
Total reassembled datagrams: 2053
Magics: Counter({b'LDA3': 2009, b'FILL': 35, b'LDP3': 8, b'LDC3': 1})
CRC OK: Counter({b'LDA3': 1901, b'LDP3': 8})
CRC BAD: Counter({b'LDA3': 108})
```

Testing the combinations of CRC-valid `LDP3` parts `0..5` produced two decompressible candidates, and matching against `anchor_sha256` (`2b7ae6560ffc85c20fcb011739b0d505223f375cd631d15499638ba57b250cb4`) verified the genuine initial dispatch:

```text
Verified LDP3 anchor: DISPATCH-D8CB3FBE116CBED3C87543FE3C9C0D44580C54298F89AC54
LDA3 archives: 55 (1..55), multi-valid-crc parts: 0
```

All 55 raw encrypted archive payloads and the verified anchor string were serialized to `archives.pkl` by `extract.py`.

##### Step 3: Decrypt archives sequentially and implement all 94 record solvers

An incremental harness (`solver.py`) decrypted archive `seq` using the previous stage's newline-joined canonical answers, parsed its `LNP3` stream (`b"LNP3"` followed by repeated `u32le` length-prefixed UTF-8 JSON objects), and stopped whenever an unseen record type appeared so a dedicated solver could be added.

Key bugs discovered and resolved during development via failed decryption / assertions:
1. **`Projection Calc` (seq 4):** The initial MILP used a fixed big-M (`100.0`) and sliced `vec[col::w]` across the fault indicator variables instead of `vec[:n][col::w]`. Replacing `M` with a per-equation safe bound `abs(rval) + max_cell * sum(abs(mask)) + 1` and fixing the slice made HiGHS solve it cleanly.
2. **`Sealed Cargo` (seq 6):** Greedy DFS assigned items into existing bins first, which produced a valid minimum-container packing (`K=6`) that was **not** lexicographically smallest (e.g., `(0, 1)` vs `(0,) < (0, 1)`). Replacing it with memoized bin-feasibility (`can_pack(rem_mask, k)`) plus prefix-ordered reconstruction produced the exact lex-smallest partition and unlocked archive 7.
3. **`Mutual Preference` (seq 13):** A reversed inequality in the blocking-pair check (`rr_r_l < rrank[r][l2]` instead of `rrank[r][l2] < rr_r_l`) rejected valid stable matchings. Fixing the direction resolved archive 13 immediately.
4. **`Feedback Alphabet` (seq 17):** A single corrupted ciphertext cell `c[i]` affects two consecutive equations (`i` and `i + 1`), so the outlier budget per candidate `(period, a)` needed to allow up to 2 mismatches rather than 1.
5. **`Last Logbook: Anonymous Media` (seq 34):** Two headers shared the terminal digest, one at `sequence=38` and one at `sequence=41`. Replacing the dict overwrite with a list-valued digest map and backtracking on `sequence == expect_seq` recovered the exact 42-record chain.
6. **`Sable Grammar: Fractured Dialects` (seq 35):** Irregular plural stems caused a strict 1-to-1 gloss-to-stem check to reject the true verb column; removing that overly strict filter during position discovery solved the grammar cleanly.
7. **Caching (seq 41+):** Added `cache.pkl` persistence in `solver.py` so solved archives 1–40 did not need to be recomputed on subsequent runs.

##### Step 4: Summary of all 55 chained archives

Archives 1–47 introduced **94 unique record types** (two records per archive); archives 48–54 repeated earlier record types with new instances; archive 55 contained the terminal UTF-8 flag.

| Seq | Record 0 | Record 1 |
|---:|---|---|
| 1 | `Latent Channel` | `Masked Parity Volume` |
| 2 | `Fragmented Seating` | `Interference Spectrum` |
| 3 | `Meridian Ash: Broken Datum` | `Broken Telegraph: Lost Codebook` |
| 4 | `Projection Calc` | `Glass Orchard: False Plates` |
| 5 | `Clockwork Oracle: Scrambled Register Bus` | `Resonance Kernel` |
| 6 | `Sealed Cargo` | `Unwritten Parities` |
| 7 | `Residue Chronicle` | `Blackout Timetable` |
| 8 | `Drift Register` | `Mosaic of Salt: Damaged Tesserae` |
| 9 | `Coupled Placement` | `Overlapping Export` |
| 10 | `Violet Transit: Curfew Network` | `Circular Multiplication` |
| 11 | `Polyform Foundry` | `Numbered Shares` |
| 12 | `Frozen Recurrence` | `Parity Cathedral: Twin Choirs` |
| 13 | `Rational Refraction` | `Mutual Preference` |
| 14 | `Packed Oracle` | `Exponent Ledger` |
| 15 | `Perspective Survey` | `Scarred Inscription` |
| 16 | `Congruence Matrix` | `Prism Matrix` |
| 17 | `Feedback Alphabet` | `State Echo` |
| 18 | `Field of Mirrors` | `Postfix Scriptorium` |
| 19 | `Ghost Instrument: Coupled Sensors` | `Trellis Echo` |
| 20 | `Red Dispatch: Shared Rig` | `Sheared Codebook` |
| 21 | `Hidden Dendrite` | `Fragment Pool` |
| 22 | `Signed Road Register` | `Serpentine Film` |
| 23 | `Interaction Ghost` | `Relative Datum` |
| 24 | `Phantom Choir: Detuned Pilot` | `Carved Record Trail` |
| 25 | `Factory Interlock` | `Redundant Delta Log` |
| 26 | `Sequence Alignment` | `Single-Pass Itinerary` |
| 27 | `Causal Order` | `Rotated Bit Bus` |
| 28 | `Column Cipher` | `Textile Codec` |
| 29 | `Network Projection` | `Nonlinear Parity` |
| 30 | `State Bus` | `Matching Vault` |
| 31 | `Triangular Function` | `Reversible Loom` |
| 32 | `Quiet Carrier: Overlapping Frames` | `Adjacent Powers` |
| 33 | `Balanced Severance` | `Anonymous Erasure Rows` |
| 34 | `Last Logbook: Anonymous Media` | `Composite Register` |
| 35 | `Residue Mirror` | `Sable Grammar: Fractured Dialects` |
| 36 | `Circular Bloom: Repeated Islands` | `Black Pendulum: Phantom Clock` |
| 37 | `Mixed Radix` | `Subset Transcript` |
| 38 | `Trajectory Forge` | `Stripe Morgue` |
| 39 | `Projective Alphabet` | `Binary Lattice` |
| 40 | `Spectrum Card` | `Quadrature Watermark` |
| 41 | `Feedback Cell` | `Ivory Mosaic: Missing Runs` |
| 42 | `Copper Ledger: Split Settlement` | `Archive of Echoes: Broken Directory` |
| 43 | `Unglossed Register` | `Phase Mesh` |
| 44 | `Eight-Lane Stegogram` | `Weighted Syntax` |
| 45 | `Drifted Public Clocks` | `Fractional Press` |
| 46 | `Twofold Inventory` | `Anonymous Scans` |
| 47 | `Two Half-Rounds` | `Threefold Budget` |
| 48 | `Phase Mesh` | `Serpentine Film` |
| 49 | `Trellis Echo` | `Projective Alphabet` |
| 50 | `Ghost Instrument: Coupled Sensors` | `Last Logbook: Anonymous Media` |
| 51 | `Unglossed Register` | `Sealed Cargo` |
| 52 | `Interaction Ghost` | `Fragment Pool` |
| 53 | `Congruence Matrix` | `Coupled Placement` |
| 54 | `Copper Ledger: Split Settlement` | `Adjacent Powers` |
| 55 | **Terminal UTF-8 Flag** | — |

#### Solution Script / Proof of Concept

Core extraction and reassembly (`extract.py`, 111 lines):

```python
import struct, zlib, hashlib, json, itertools, pickle
from collections import defaultdict

PCAP = "/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/.user_uploaded/media_1798379124410_a5a473f7.pcap"

with open(PCAP, 'rb') as f:
    f.read(24)
    frags = defaultdict(list)
    unfrags = []
    while True:
        hdr = f.read(16)
        if len(hdr) < 16: break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)
        data = f.read(incl_len)
        ip = data[14:]
        ver_ihl, tos, tot_len, ip_id, flags_frag, ttl, proto, csum = struct.unpack('!BBHHHBBH', ip[:12])
        ihl = (ver_ihl & 0x0f) * 4
        flags = flags_frag >> 13
        frag_off = (flags_frag & 0x1fff) * 8
        payload = ip[ihl:tot_len]
        if flags == 0 and frag_off == 0:
            unfrags.append((ip_id, payload))
        else:
            frags[ip_id].append((frag_off, flags, payload))

datagrams = [(ip_id, p) for ip_id, p in unfrags]
for ip_id, parts in sorted(frags.items()):
    parts.sort(key=lambda x: x[0])
    buf = bytearray()
    for off, fl, p in parts:
        if off > len(buf):
            buf.extend(b'\x00' * (off - len(buf)))
        buf[off:off+len(p)] = p
    datagrams.append((ip_id, bytes(buf)))

ldc3 = None
lda3 = defaultdict(lambda: defaultdict(list))
ldp3 = defaultdict(list)
for ip_id, full in datagrams:
    sp, dp, ulen, ucsum = struct.unpack('!HHHH', full[:8])
    body = full[8:ulen]
    magic = body[:4]
    if magic == b'LDC3':
        ldc3 = json.loads(body[4:].decode())
    elif magic in (b'LDP3', b'LDA3'):
        seq, part, total, length = struct.unpack('!HHHH', body[4:12])
        payload = body[12:12+length]
        trailer = body[12+length:12+length+4]
        crc_ok = len(trailer) == 4 and struct.unpack('!I', trailer)[0] == (zlib.crc32(body[:12+length]) & 0xffffffff)
        if crc_ok:
            if magic == b'LDP3':
                ldp3[part].append((total, payload))
            else:
                lda3[seq][part].append((total, payload))

target = ldc3['anchor_sha256']
dispatch = None
for combo in itertools.product(*(ldp3[i] for i in range(6))):
    blob = b''.join(x[1] for x in combo)
    if hashlib.sha256(blob).hexdigest() == target:
        dispatch = zlib.decompress(blob).decode()
        break
assert dispatch is not None

archives = {}
for seq in sorted(lda3):
    total = next(iter(lda3[seq].values()))[0][0]
    archives[seq] = b''.join(lda3[seq][p][0][1] for p in range(total))

with open("archives.pkl", "wb") as f:
    pickle.dump((dispatch, archives), f)
```

Decryption and `LNP3` parser (`solver.py`, 6,356 lines total containing all 94 solvers):

```python
def decrypt_seq(seq, prev_str, ct):
    seed = b"LL" + struct.pack('!I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f"bad magic: {data[:16]!r}"
    pos = 4
    recs = []
    while pos < len(data):
        (n,) = struct.unpack_from('<I', data, pos)
        pos += 4
        rec = json.loads(data[pos:pos+n].decode('utf-8'))
        pos += n
        recs.append(rec)
    return recs
```

*Full solver script location:* `/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/scratch/solver.py`

*Key solver techniques used across the 94 record types:*
- **MILP (`scipy.optimize.milp` / HiGHS):** `Projection Calc`, `Resonance Kernel`, `Causal Order`, `Network Projection`, `Balanced Severance`, `Threefold Budget`
- **Finite-field algebra & polynomial recovery (`_solve_mod_p`, Tonelli–Shanks, CRT, RANSAC):** `Circular Multiplication`, `Numbered Shares`, `Frozen Recurrence`, `Parity Cathedral: Twin Choirs`, `Rational Refraction`, `Exponent Ledger`, `Congruence Matrix`, `Prism Matrix`, `Field of Mirrors`, `Composite Register`, `Residue Mirror`, `Stripe Morgue`, `Projective Alphabet`, `Anonymous Erasure Rows`, `Feedback Cell`, `Residue Chronicle`
- **GF(2) linear algebra (`_gf2_solve_rows`):** `Unwritten Parities`, `Nonlinear Parity`, `Triangular Function`, `Binary Lattice`
- **Exact search / DP / Branch-and-Bound:** `Latent Channel` (Viterbi), `Fragmented Seating`, `Interference Spectrum`, `Sealed Cargo`, `Blackout Timetable`, `Violet Transit: Curfew Network`, `Coupled Placement`, `Polyform Foundry`, `Mutual Preference`, `Factory Interlock`, `Sequence Alignment`, `Single-Pass Itinerary`, `Weighted Syntax` (CYK), `Ivory Mosaic: Missing Runs` (nonogram propagation + DFS), `Subset Transcript` & `Twofold Inventory` (meet-in-the-middle), `Mosaic of Salt: Damaged Tesserae` (edge-matching DFS)
- **DSP / Audio / Image / Coding theory:** `Glass Orchard: False Plates` (BMP fiducials + LSB XOR), `Broken Telegraph: Lost Codebook` (canonical Huffman + burst repair), `Trellis Echo` (Viterbi convolutional decoding), `Sheared Codebook` & `Eight-Lane Stegogram` (Hamming(7,4)), `Phantom Choir: Detuned Pilot` (DTMF tone power + clock stretch), `Spectrum Card`, `Quadrature Watermark` (FFT bin detection), `Quiet Carrier: Overlapping Frames` (spread-spectrum despreading + Hamming(7,4)), `Textile Codec` (MTF + inverse BWT)
- **VM / Cryptanalysis / Forensics / Reconstruction:** `Clockwork Oracle: Scrambled Register Bus`, `Packed Oracle`, `Postfix Scriptorium`, `State Echo`, `Feedback Alphabet`, `Two Half-Rounds`, `Reversible Loom`, `Fragment Pool` (BLAKE2s-96 chain), `Carved Record Trail` (SHA-256 chain), `Last Logbook: Anonymous Media`, `Archive of Echoes: Broken Directory`, `Copper Ledger: Split Settlement`, `Sable Grammar: Fractured Dialects`, `Unglossed Register`, `Circular Bloom: Repeated Islands`, `Black Pendulum: Phantom Clock`, `Trajectory Forge`, `Meridian Ash: Broken Datum`, `Relative Datum`, `Anonymous Scans`, `Perspective Survey`, `Ghost Instrument: Coupled Sensors`, `Interaction Ghost`, `Hidden Dendrite`, `Phase Mesh`, `Signed Road Register`, `Drifted Public Clocks`

#### Result

Running `solver.py` verified all 54 chained archives and decrypted archive 55 directly to the flag:

```text
seq=47 OK: ['Two Half-Rounds', 'Threefold Budget']
seq=48 OK: ['Phase Mesh', 'Serpentine Film']
seq=49 OK: ['Trellis Echo', 'Projective Alphabet']
seq=50 OK: ['Ghost Instrument: Coupled Sensors', 'Last Logbook: Anonymous Media']
seq=51 OK: ['Unglossed Register', 'Sealed Cargo']
seq=52 OK: ['Interaction Ghost', 'Fragment Pool']
seq=53 OK: ['Congruence Matrix', 'Coupled Placement']
seq=54 OK: ['Copper Ledger: Split Settlement', 'Adjacent Powers']
=== TERMINAL seq=55 ===
BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}
```

**Flag:**

`BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}`

---

## C. Missing Information

1. **Official challenge category:** The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category name before final submission.
2. **Platform submission confirmation:** No screenshot or confirmation of platform flag acceptance exists in this conversation.
3. **Full solver code embedding:** Because `solver.py` is 6,356 lines long, only the core transport/decryption/parsing routines are embedded inline above; the full script remains saved at `/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/scratch/solver.py` if you want to attach it to the final repository/archive.
4. **Screenshots:** No screenshots exist in this conversation; all evidence consists of terminal outputs and Python scripts.
