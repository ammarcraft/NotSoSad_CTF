# BYPASS CTF 2026 — Solution Recovery and Technical Writeup

> **Scope Note:** Per request, this document recovers **Clockwork Requiem** only from conversation `963d3ee1-fc8f-492a-a06b-907e60749f89`. No reference writeup PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was attached to this session; formatting follows the structure specified in the recovery request. No competition platform submission or acceptance confirmation exists in this conversation.
>
> **File Note:** An existing `BYPASS_CTF_2026_Recovered_Writeups.md` for a different challenge (*Overlook Milepost*) is already present in the workspace root and was left untouched. This file is saved separately in the conversation artifact directory.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Clockwork Requiem | Unavailable in prompt (Reverse Engineering / Cryptography / Algorithmic) | Solved — Complete Documentation | Yes (`BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}`) | Uploaded `Clockwork_Requiem.cvm` analysis, `arcv.py`, `rec9.py`–`rec41.py`, `auto_solve.py`, `qap.cpp`, `part.cpp`, `state.json`, terminal outputs |

---

## B. Category-wise Technical Writeups

# Reverse Engineering / Cryptography (Official Category Unavailable)

## 1. Clockwork Requiem

**Points:** 250  
**Author:** `jasuskixd`

### Challenge Description

> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Uploaded file: `Clockwork_Requiem.cvm` (`application/octet-stream`, 702,333 bytes; saved during session as `clockwork_requiem/Clockwork_Requiem.cvm`, copied from `/home/gulshan-yadav/.gemini/antigravity/brain/963d3ee1-fc8f-492a-a06b-907e60749f89/.user_uploaded/media_1798365989296_c7b69e29.cvm`)

### Solution

#### Challenge Overview

`Clockwork_Requiem.cvm` is a custom `CVM3` binary container holding a reversible 80-cell byte virtual machine (`HEAD`, `ASMB`, `TRCE`, `PROG`, `TERM`) and a chained archive (`ARCI`, `ARCV`) of **61 encrypted records**.

Solving the challenge requires two major phases:
1. **Reverse the CV3 VM and its export layer** to invert `PROG` (6,500 instructions) on `TERM` and recover the initial dispatch string (`DISPATCH-...`).
2. **Unlock all 61 `ARCV` records in sequence.** Each record decrypts via `SHAKE256("CR" || u32be(seq) || prev_answers_utf8)` followed by `zlib` decompression. Records 1–60 each contain two self-contained technical sub-challenges (CVM4 `SPEC`/`DATA` TLV pairs); joining their canonical answers with `\n` unlocks the next record. Record 61 decrypts directly to the 62-byte UTF-8 flag.

#### Tools Used

- `python3` (standard library: `struct`, `hashlib`, `zlib`, `json`, `base64`, `random`, `itertools`, `heapq`, `collections`, `math`, `io`, `wave`, `subprocess`)
- `numpy`
- `g++` (`-O3`, for exact branch-and-bound helpers `qap.cpp` and `part.cpp`)
- `file`, `xxd` (initial binary inspection)

#### Initial Observations

Inspecting the header and chunk table of `Clockwork_Requiem.cvm` showed magic bytes `CVM3` followed by 7 TLV chunks (`tag:4B`, `length:u32be`, `body`), totaling 702,333 bytes with 0 leftover bytes:

| Chunk | Length (bytes) | Purpose |
|---|---:|---|
| `HEAD` | 383 | Format specification for the CV3 VM and initial frame |
| `ASMB` | 288 | 48 `(logical[3], physical[3])` instruction encoding pairs |
| `TRCE` | 17,165 | 100 execution traces (`count:u8`, `before[80]`, `physical[3*count]`, `export[80]`) |
| `PROG` | 19,500 | 6,500 packed 3-byte physical instructions |
| `TERM` | 80 | Exported 80-byte terminal VM state |
| `ARCI` | 418 | JSON metadata describing the 61-record `ARCV` chain |
| `ARCV` | 664,439 | Repeated `u32be length \| ciphertext` records |

Key text recovered from `HEAD`:
```text
CV3; 80 unsigned byte cells; mod 256.
ASMB: logical[3], physical[3]. TRCE: count:u8, before[80], physical[3*count], export[80].
Logical: opcode,a,b. Operations: XOR a^=b; ADD a+=b; ROL rotate a left b; SWAP cells a,b; MIX a+=cell[b]; MUL a*=2*b+1; XORMIX a^=cell[b].
PROG: physical instruction stream. TERM: exported terminal cells.
Initial frame: CV|length:u8|data|crc32be|padding.
```

Key JSON recovered from `ARCI`:
```json
{
  "edition": "4",
  "count": 61,
  "transport": "CVM ARCV section: repeated u32be length | ciphertext in order; inflated CVM4 with SPEC and DATA u32be-length TLVs.",
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "domain": "CR",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag"
}
```

#### Technical Analysis

1. **Physical Instruction Packing (`ASMB`)**  
   Checking the 48 `(logical, physical)` pairs in `ASMB` showed 43 clean pairs and 5 corrupted pairs (indices `0, 11, 22, 33, 44`). All 43 clean pairs satisfy:
   - `opcode = p1 ^ 0x9e`
   - `a      = p0 ^ 0x75`
   - `b      = p2 ^ 0x03`  
   Applying this decoding to all 6,500 instructions in `PROG` produced `0` invalid opcodes or out-of-range cell indices (`op in 0..6`, `a, b in 0..79`).

2. **Export Bus Permutation and Mask (`TRCE`)**  
   Running the logical instructions with the nominal opcode order failed on `100/100` traces because:
   - The terminal `export[80]` array is permuted and XOR-masked relative to the canonical 80-cell state.
   - The 7 numeric opcodes are bijectively remapped relative to the `HEAD` listing.  
   Comparing each exported byte `export[k]` against `before[j]` across all 100 traces (where only 2–5 instructions execute per trace, leaving ~90% of cells untouched) uniquely recovered all 80 `(perm[k], mask[k])` pairs with consensus counts of 89–99/100.

3. **Opcode Bijection (`TRCE`)**  
   Filtering for isolated instructions (cells `a` and `b` touched only once in a trace with `a != b`) gave 35–52 clean examples per opcode, uniquely identifying the exact mapping:

   | Opcode | Operation | Isolated Matches |
   |---:|---|---:|
   | `0` | `SWAP` (`s[a], s[b] = s[b], s[a]`) | `49/49` |
   | `1` | `ROL` (`rol8(s[a], b)`) | `40/40` |
   | `2` | `ADD` (`(s[a] + b) & 0xff`) | `47/47` |
   | `3` | `MIX` (`(s[a] + s[b]) & 0xff`) | `45/45` |
   | `4` | `XORMIX` (`s[a] ^= s[b]`) | `37/37` |
   | `5` | `MUL` (`(s[a] * (2 * b + 1)) & 0xff`) | `35/35` |
   | `6` | `XOR` (`s[a] ^= b`) | `52/52` |

   This matched **100/100** traces exactly. In `PROG`, neither `MIX` (`3`) nor `XORMIX` (`4`) ever had `a == b`, so every instruction in `PROG` is strictly invertible mod 256.

4. **Chained Archive (`ARCV`)**  
   After inverting `PROG` to recover the dispatch string, each record `seq` (1 to 61) decrypts via:
   ```python
   seed = b"CR" + struct.pack(">I", seq) + prev_str.encode("utf-8")
   ks = hashlib.shake_256(seed).digest(len(ct))
   raw = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
   ```
   Records 1–60 inflate to a `CVM4` stream containing two pairs of `SPEC` and `DATA` TLVs (each `DATA` payload is a JSON array of named files with `json`, `text`, or `base64` contents). The challenge draws from a recurring library of algorithmic, coding-theory, signal-processing, crypto, and combinatorial puzzle families (each instantiated with fresh parameters and often sparse faults/corruptions).

#### Solution Walkthrough

1. **Copy and inspect container structure**  
   Copied the uploaded `.cvm` file into `clockwork_requiem/Clockwork_Requiem.cvm`, checked file headers, and parsed the 7 `CVM3` chunks.
   ```bash
   mkdir -p clockwork_requiem && cp /home/gulshan-yadav/.gemini/antigravity/brain/963d3ee1-fc8f-492a-a06b-907e60749f89/.user_uploaded/media_1798365989296_c7b69e29.cvm clockwork_requiem/Clockwork_Requiem.cvm && ls -la clockwork_requiem/ && file clockwork_requiem/Clockwork_Requiem.cvm && xxd -l 256 clockwork_requiem/Clockwork_Requiem.cvm
   ```
   Confirmed `CVM3` container with `HEAD`, `ASMB`, `TRCE`, `PROG`, `TERM`, `ARCI`, and `ARCV`.

2. **Recover instruction packing from `ASMB`**  
   Verified `decoded = (p1 ^ 0x9e, p0 ^ 0x75, p2 ^ 0x03)` against all 48 pairs in `ASMB`, finding 5 intentionally corrupted pairs (`0, 11, 22, 33, 44`) and 43 exact matches. Verified `0` bad instructions across `PROG`.

3. **Recover export permutation, XOR mask, and opcode mapping from `TRCE`**  
   Computed the mode XOR `before[j] ^ export[k]` over all 100 traces to recover the bijective 80-cell export mapping, then tested isolated single-instruction effects on `unexport(export)` to obtain the exact 7-opcode bijection. Verified:
   ```text
   TRCE exact match: 100/100
   PROG op 3/4 with a==b: []
   ```

4. **Invert `PROG` on unexported `TERM` to recover initial dispatch**  
   Applied the inverse of all 6,500 instructions in reverse order:
   ```text
   Initial frame repr: b'CV9DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667\x9a\x13\xa7\xa7\x11\x94\xcb U\x80\x9e\xe8\xad\xb5\x9b\xe6\xae\xe1\xfe\xc9'
   Magic OK! len=57, payload=b'DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667'
   CRC32 exp=9a13a7a7, got=9a13a7a7, match=True
   ```

5. **Build `ARCV` decryption helper (`arcv.py`)**  
   Created `arcv.py` to split `ARCV` into all 61 length-prefixed ciphertexts (`leftover=0`), decrypt any record given `(seq, prev_str)`, parse multiple `SPEC`/`DATA` TLV pairs from `CVM4`, and verify `answer_sha256` where provided.

6. **Solve Records 1–41 individually and persist state**  
   Solved Records 1–41 sequentially (saving progress in `scratch/state.json` and writing per-record scripts `rec9.py`–`rec41.py`, plus C++ branch-and-bound helpers `qap.cpp` for Quadratic Assignment and `part.cpp` for balanced graph partitioning). Every intermediate unlock acted as an exact cryptographic checkpoint via `zlib` decompression.

   Notable recovered stages and techniques across Records 1–41:

   | Rec | Sub-challenge 0 | Sub-challenge 1 | Key Technique / Note |
   |---:|---|---|---|
   | 1 | Interaction Ghost | Exponent Ledger | RANSAC over feature pairs + odd discrete log mod `65537` (`K2RPS2ASBUMBL9L4PDRYYLFRNW5AYFBH`) |
   | 2 | Rotated Bit Bus | Binary Lattice | Bitwise correlation + GF(2) RANSAC affine inversion (`EDYLSXH69QE6A5RM3RQXKUJBY6QXRCC2`) |
   | 3 | Split Codeword | Reordered Alphabet | Monic deg-9 RANSAC mod `257` + base32 alphabet recovery & CRC32 filter |
   | 4 | Interference Spectrum | Quiet Carrier: Overlapping Frames | Branch-and-bound 4-coloring (`750\|003211113133201111102`) + DSSS despreading & Hamming(7,4) (`U9ELZ34CU8DMNDFERLCP68HM892DCMJ6`) |
   | 5 | Numbered Shares | Circular Multiplication | Polynomial share recovery mod `65537` + circular convolution inverse mod `257` |
   | 6 | Rational Refraction | Affine Transport | Rational function RANSAC mod `65537` + odd-multiplier affine CFB inverse mod `256` |
   | 7 | Composite Register | Triangular Function | Affine map RANSAC mod `257` + degree-2 triangular GF(2) bit-by-bit inversion |
   | 8 | Resonance Kernel | Packed Oracle | 9-tap FIR RANSAC + rotation search; VM packing/export/opcode inference & inversion |
   | 9 | Sheared Codebook | Locked Circuit: Clockwork Labyrinth | Hamming(7,4) calibration + 7! plane search with CRC32; Dijkstra with time mod 5 & switch bitmask (`122\|DLLLULL...`) |
   | 10 | Textile Codec | Projective Alphabet | Witness MTF table + inverse BWT (CRC32 primary row) across 16 chunks; Möbius map RANSAC mod `257` |
   | 11 | Serpentine Film | Black Pendulum: Phantom Clock | Row-mask XOR `17` & odd-row reversal; exact backward simulation over `(divisor, final_v, k, gain)` |
   | 12 | Residue Chronicle | Factory Interlock | Per-channel affine calibration + CRT RANSAC (`< 2^150`, SHA-256 check); exact job-shop Dijkstra (`36\|0,1,0,1,2,2,3,0,3,4,2,3,4,1,4`) |
   | 13 | Feedback Alphabet | Single-Pass Itinerary | Exhaustive `(period, a)` mode search mod `251`; Held-Karp DP with precedence mask (`597\|0,12,2,13,9,7,8,3,11,10,4,1,6,5,14`) |
   | 14 | Clockwork Oracle: Scrambled Register Bus | Mixed Radix | Compound-trace VM export/opcode inference + mixed-radix permutation recovery |
   | 15 | Erased Stripes | Weighted Syntax | RAID-6-like single-erasure XOR stripe recovery + CYK minimum-cost parse tree |
   | 16 | Lane Permutation | Archive of Echoes: Broken Directory | 8-lane consensus XOR/perm + dual-revision (A/B) RLE/XOR-delta fragment DFS matching terminal CRC32 & SHA-256 |
   | 17 | Serial Operators | Adjacent Powers | Affine bijection composition/inversion mod `65537` + 1-step cycle map recovery |
   | 18 | Broken Telegraph: Lost Codebook | Nonlinear Parity | Canonical Huffman missing-length + dual-burst repair (CRC32); degree-2 GF(2) ANF RANSAC (`195` examples) |
   | 19 | Polyform Foundry | Integer Lifts | MRV exact-cover solver with anchors + exact quadratic integer-cell reversal |
   | 20 | Transposed Bitplanes | Root Register | RLE bitplane consensus decoding + Cantor-Zassenhaus root finding mod `1000003` |
   | 21 | Calibration Film | Blackout Timetable | PPM row-shift undo + prototype nibble map; periodic gate inference + Pareto-pruned resource-constrained Dijkstra (`145\|40`) |
   | 22 | Parity Cathedral: Twin Choirs | Scarred Inscription | Sum-polynomial RANSAC + `2^7` sign-split search; Levenshtein alignment consensus + CRC32 |
   | 23 | Frozen Recurrence | Cipher Cages | Order-11 linear recurrence RANSAC mod `65537` + 8×8 Killer-Sudoku MRV backtracking |
   | 24 | Two Half-Rounds | Phase Mesh | 2-round Feistel lookup inversion + 2-hop cycle majority voting mod `257` (260 bad edges identified) |
   | 25 | Matching Vault | Trellis Echo | Signed/offset axis-transform consensus + Viterbi decoding of rate-1/3 memory-4 convolutional code |
   | 26 | Projection Calc | State Echo | Overdetermined integer grid RANSAC (IRLS fallback) + Mealy machine inference from compound traces |
   | 27 | Threefold Budget | Ghost Instrument: Coupled Sensors | 3D 0/1 knapsack DP (`1576\|B01,B04,...`) + sweep-line quantized affine model search rejecting alternate majority model |
   | 28 | Unglossed Register | State Bus | Constraint-propagation variable-length prefix-free lexicon inference + Mealy state-bus inversion |
   | 29 | Overlapping Export | Unwritten Parities | Cyclic fragment overlap reconstruction (len 101) + GF(2) Gaussian elimination over 63 missing cells |
   | 30 | Coupled Placement | Differential Stream | C++ branch-and-bound QAP solver (`qap.cpp`, `0,10,5,8,1,9,6,3,7,4,2\|7525`) + CRC-chained XOR-delta frame decoding |
   | 31 | Feedback Cell | Sequence Alignment | 2×2 modular linear update inversion mod `65537` + weighted edit-distance DP (`161\|MMMDIM...`) |
   | 32 | Network Projection | Reservoir Relay | Export-perm consensus + IRLS binary adjacency recovery + successive shortest-path MCMF (`cost=176897249`) |
   | 33 | Sable Grammar: Fractured Dialects | Stripe Morgue | Affix/stem role induction across tenses + Reed-Solomon-like stripe RANSAC mod `257` |
   | 34 | Fractional Press | Prism Matrix | Exact big-integer rational arithmetic decoding + 6×6 affine CFB inversion mod `31` |
   | 35 | Postfix Scriptorium | Spectrum Card | `6!` RPN operator bijection search + clock-scaled dual-tone DFT codebook & alternating-duration sync search |
   | 36 | Field of Mirrors | Balanced Severance | Prime GCD recovery (`p=65543`) + mirror pair split + C++ quota-constrained min-cut (`part.cpp`, `1969\|0,1,2,5,10,11,12,14,15,16,17`) |
   | 37 | Subset Transcript | Reversible Loom | Meet-in-the-middle (`17+17`) subset sum/cube check + rule/rotation search (`rule=212, rot=34`) & cellular reversal |
   | 38 | Carry Cipher | Fragmented Seating | Stateful affine stream inversion mod `257` + constraint-satisfaction backtracking (10 slots) |
   | 39 | Latent Channel | Column Cipher | Minimum-cost Viterbi path (`cost=771`) + `7!` column-permutation/substitution search |
   | 40 | Congruence Matrix | Two Half-Rounds | Multi-modulus RANSAC + CRT + 2-round Feistel lookup inversion |
   | 41 | Exponent Ledger | Residue Chronicle | Odd discrete log mod `65537` + per-channel calibration & CRT RANSAC |

7. **Automate Records 42–60 with `auto_solve.py`**  
   Because Records 42–60 reuse the same puzzle families with fresh instances, all solved handlers were consolidated into `scratch/auto_solve.py` and executed iteratively against `state.json`. Two small handler additions (`Postfix Scriptorium` at Rec 43, `Blackout Timetable` / `Broken Telegraph` etc. at Rec 46, and `Quiet Carrier: Overlapping Frames` at Rec 58) completed the entire chain:

   ```text
   Record 42: ['Projective Alphabet', 'Cipher Cages'] -> SOLVED 42!
   Record 43: ['State Bus', 'Postfix Scriptorium'] -> SOLVED 43!
   Record 44: ['Numbered Shares', 'Threefold Budget'] -> SOLVED 44!
   Record 45: ['Column Cipher', 'Circular Multiplication'] -> SOLVED 45!
   Record 46: ['Blackout Timetable', 'Broken Telegraph: Lost Codebook'] -> SOLVED 46!
   Record 47: ['Calibration Film', 'Root Register'] -> SOLVED 47!
   Record 48: ['Prism Matrix', 'Overlapping Export'] -> SOLVED 48!
   Record 49: ['Reversible Loom', 'Latent Channel'] -> SOLVED 49!
   Record 50: ['Feedback Alphabet', 'Lane Permutation'] -> SOLVED 50!
   Record 51: ['Coupled Placement', 'Ghost Instrument: Coupled Sensors'] -> SOLVED 51!
   Record 52: ['Spectrum Card', 'Polyform Foundry'] -> SOLVED 52!
   Record 53: ['Feedback Cell', 'Affine Transport'] -> SOLVED 53!
   Record 54: ['Fractional Press', 'Congruence Matrix'] -> SOLVED 54!
   Record 55: ['Unglossed Register', 'Field of Mirrors'] -> SOLVED 55!
   Record 56: ['Frozen Recurrence', 'Clockwork Oracle: Scrambled Register Bus'] -> SOLVED 56!
   Record 57: ['Resonance Kernel', 'Sable Grammar: Fractured Dialects'] -> SOLVED 57!
   Record 58: ['Quiet Carrier: Overlapping Frames', 'Nonlinear Parity'] -> SOLVED 58!
   Record 59: ['Projection Calc', 'Differential Stream'] -> SOLVED 59!
   Record 60: ['Single-Pass Itinerary', 'Serial Operators'] -> SOLVED 60!
   ```

8. **Decrypt Record 61 (Final Flag)**  
   Record 60's answers (`593|0,1,5,9,7,3,12,6,11,10,8,13,2,4,14\n10459`, preserved in `scratch/state.json`) unlocked Record 61, which inflated directly to a 62-byte raw UTF-8 payload containing the flag.

#### Solution Script / Proof of Concept

Core `ARCV` container helper (`scratch/arcv.py`):

```python
import struct, hashlib, zlib, json

with open("/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/clockwork_requiem/Clockwork_Requiem.cvm", "rb") as f:
    _data = f.read()

_pos = 4
CHUNKS = {}
while _pos + 8 <= len(_data):
    _tag = _data[_pos:_pos+4].decode()
    _ln = struct.unpack(">I", _data[_pos+4:_pos+8])[0]
    CHUNKS[_tag] = _data[_pos+8:_pos+8+_ln]
    _pos += 8 + _ln

_arcv = CHUNKS["ARCV"]
RECS = []
_p = 0
while _p < len(_arcv):
    _ln = struct.unpack(">I", _arcv[_p:_p+4])[0]
    RECS.append(_arcv[_p+4:_p+4+_ln])
    _p += 4 + _ln

INIT = "DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667"

def open_rec_raw(seq, prev_str):
    ct = RECS[seq - 1]
    seed = b"CR" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def open_rec(seq, prev_str):
    raw = open_rec_raw(seq, prev_str)
    if raw[:4] != b"CVM4":
        return [("RAW", raw)]
    tp = 4
    items = []
    cur_spec = None
    while tp < len(raw):
        tag = raw[tp:tp+4].decode()
        ln = struct.unpack(">I", raw[tp+4:tp+8])[0]
        val = raw[tp+8:tp+8+ln]
        tp += 8 + ln
        if tag == "SPEC":
            cur_spec = val.decode("utf-8", errors="replace")
        elif tag == "DATA":
            items.append((cur_spec, json.loads(val.decode("utf-8"))))
            cur_spec = None
        else:
            items.append((tag, val))
    return items

def verify(ans, d):
    if isinstance(d, dict) and "answer_sha256" in d:
        h = hashlib.sha256(str(ans).encode("utf-8")).hexdigest()
        return h == d["answer_sha256"]
    return None
```

Additional full solver scripts retained in the conversation scratch directory (`/home/gulshan-yadav/.gemini/antigravity/brain/963d3ee1-fc8f-492a-a06b-907e60749f89/scratch/`):
- `rec9.py` through `rec41.py` (individual stage solvers)
- `qap.cpp` / `qap` (C++ branch-and-bound Quadratic Assignment solver for *Coupled Placement*)
- `part.cpp` / `part` (C++ exact quota-constrained min-cut solver for *Balanced Severance*)
- `auto_solve.py` (consolidated solver for Records 42–60 and decryption of Record 61)
- `state.json` (final Record 60 checkpoint used to decrypt Record 61)

#### Result

After clearing Record 60, `auto_solve.py` decrypted Record 61 and printed the exact 62-byte flag payload:

```text
Record 60: ['Single-Pass Itinerary', 'Serial Operators']
  -> SOLVED 60!

=== RECORD 61 RAW (len=62) ===
BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}
```

**Flag:**

`BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}`

---

## C. Missing Information

1. **Official challenge category:** Not included in the challenge prompt; categorized provisionally as *Reverse Engineering / Cryptography* based on challenge content.
2. **Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation, so formatting follows the inline specification in the request.
3. **Platform submission confirmation:** No scoreboard or platform acceptance confirmation appears in this conversation.
4. **Workspace copy of challenge binary:** After a server restart, `clockwork_requiem/Clockwork_Requiem.cvm` is no longer present in the workspace root (the original upload was accessed from the conversation `.user_uploaded/` directory, and the full solver scripts remain in the conversation scratch directory).
5. **Truncated console outputs for Records 1–41:** Some intermediate answers (e.g., long hex tables, multi-line strings, and `sha256` hashes from earlier records) were truncated with `...` in stdout during solving; all exact solver scripts that deterministically reproduce them (`rec9.py`–`rec41.py`, `auto_solve.py`) are preserved in `scratch/`.
6. **Screenshots:** No screenshots exist in this conversation; verification relies on terminal outputs, CRC32/SHA-256 checks, and sequential `zlib` decryption across all 61 records.
