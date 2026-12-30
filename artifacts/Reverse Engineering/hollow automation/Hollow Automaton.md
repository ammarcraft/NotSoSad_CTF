# Reverse Engineering

## Hollow Automaton

### Challenge Description

Original platform flavor text was not included in the handoff prompt; available metadata:

- **Challenge:** Hollow Automaton
- **Points:** 200
- **Author:** `jasuskixd`
- **Category:** Reverse Engineering / custom VM / chained archive
- **Flag format:** `BYPASS_CTF{...}`

**Provided Resources:**

- `Hollow_Automaton.cvm` (staged at `/home/gulshan/.gemini/antigravity/brain/02280178-10d5-4ed1-8192-7c09ccd5297a/.user_uploaded/media_1798289200302_4a8292ef.cvm`)
  - Size: `1,652,222` bytes
  - SHA-256: `e5a325ed1089b3e9e2927204c48e75c6ab91757819d1a756479a1d3731184ecd`
- Reverse-engineering handoff document summarizing prior progress through record 20 and partial record 21.

### Solution

#### Challenge Overview

`Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds:
1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string.
2. A 55-record chained archive (`ARCI` manifest and `ARCV` ciphertext stream). Records 1–54 each decrypt to a `zlib`-compressed multi-TLV `CVM4` bundle containing two `SPEC`/`DATA` puzzle pairs; record 55 decrypts directly to the UTF-8 flag.

The key for record $n$ (1-based) is generated from `SHAKE-256("HA" || u32be(n) || previous_utf8)`, where `previous` is the recovered dispatch string for record 1 and the canonical answer of record $n-1$ (its two puzzle answers joined by a single LF) for subsequent records.

> **Important implementation discovery:** The `ARCI` manifest description stated `previous` as "canonical record answers in printed order, joined by LF, no trailing LF", and during reproduction we confirmed that the decryption key uses the **single immediately preceding record's** canonical answer (`p1\np2`) rather than the concatenation of all prior records' answers. Each `CVM4` container also holds two repeated `SPEC`/`DATA` TLV pairs rather than one.

#### Tools Used

- `python3` (standard library: `hashlib`, `json`, `struct`, `zlib`, `base64`, `wave`, `fractions`, `heapq`, `itertools`, `collections`, `random`)
- Python packages: `numpy`, `sympy`, `networkx`
- `gcc` (Debian 16.2.0-5) with `-O3` for exact combinatorial search kernels (`qap.c`, `kp.c`, `bisect.c`, `bisect50.c`, `color.c`)
- `sha256sum`

#### Initial Observations

Parsing `Hollow_Automaton.cvm` yielded the following section layout:

| Section | Offset | Payload Length | Notes |
|---|---:|---:|---|
| `DESC` | 8 | 383 | ASCII format specification (80 cells, mod 256, opcodes) |
| `ASMB` | 395 | 288 | 48 rows of `logical[3], physical[3]` |
| `TRCE` | 691 | 17,165 | 100 trace records |
| `PROG` | 17,864 | 19,500 | 6,500 physical 3-byte instructions |
| `TERM` | 37,372 | 80 | Exported terminal cell state |
| `ARCI` | 37,460 | 418 | JSON manifest (`edition: "4"`, `count: 55`, `domain: "HA"`) |
| `ARCV` | 37,886 | 1,614,328 | 55 `u32be`-length-prefixed ciphertext records |

End offset matched total file size exactly (`1,652,222` bytes).

#### Technical Analysis

1. **Primary VM decoding:**
   Physical instructions map to logical `(opcode, a, b)` via:
   - `logical_opcode = physical[2] ^ 0x5C`
   - `logical_a = physical[1] ^ 0xA3`
   - `logical_b = physical[0] ^ 0x9F`

   Of the 48 `ASMB` rows, 5 rows contain single-byte mismatches (rows 0, 11, 22, 33, 44) and 43 match exactly. The 7 logical opcodes are `0: ROL`, `1: ADD`, `2: MUL (2*b+1)`, `3: MIX (cell[a] += cell[b])`, `4: XOR`, `5: XORMIX (cell[a] ^= cell[b])`, and `6: SWAP`.

2. **Export permutation and XOR mask:**
   Direct forward execution of `TRCE` did not match `export[80]` because the VM applies a fixed permutation and per-slot XOR mask on export (`after[j] = cells[src[j]] ^ mask[j]`). Checking untouched cells across all 100 traces recovered all 80 `(src[j], mask[j])` pairs uniquely.

3. **Archive key schedule & CVM4 framing:**
   Each `ARCV` ciphertext blob is XORed with `SHAKE-256(b"HA" + struct.pack(">I", seq) + previous.encode("utf-8")).digest(len(ct))` and then `zlib.decompress`ed. Every record 1–54 produces `b"CVM4"` followed by two `(SPEC, DATA)` TLV pairs. Every sub-puzzle answer is serialized in exact canonical format; wrong formatting fails `zlib` decompression on the very next record, giving cryptographic verification at every step.

4. **Notable puzzle mechanisms encountered in the chain:**
   - **Record 1 (`Ivory Mosaic: Missing Runs` / `Blackout Timetable`):** 24×24 nonogram with erased run lengths, quadrant/diagonal sums (DP line propagation + backtracking, unique solution matching SHA-256 `7e57a56466b944dcafbe5ed8715fa41e0ce3ec7046d6fae0411ac33cbf5628ac`) and constrained shortest path with 9 gate schedules.
   - **Record 9 (`Textile Codec`):** BWT + move-to-front + run-length encoding; key detail discovered during recovery was that each RLE `(count, index)` pair repeatedly applies MTF lookup/move-to-front `count` times rather than emitting `count` copies after a single move.
   - **Record 21 (`Feedback Cell` / `Mutual Preference`):** Note that the handoff described record 21's second puzzle as a quadratic assignment problem; inspecting the decrypted `SPEC` directly showed it was actually a 9×9 min-cost stable matching (`Mutual Preference`, 3 stable bijections, unique optimum `2203|2,1,7,3,6,4,8,5,0`). The 11×11 quadratic assignment problem (`Coupled Placement`) appeared in **Record 22**.
   - **Record 22 (`Coupled Placement` / `Parity Cathedral: Twin Choirs`):** Solved the 11×11 QAP to proven unique optimality (`7,8,5,2,9,1,3,10,6,0,4|6493`, 433 nodes) using a C (`-O3`) branch-and-bound solver with an exact integer-scaled Gilmore–Lawler Hungarian lower bound. Solved `Twin Choirs` by RANSAC interpolation of the symmetric sum $S(x)$ and product $P(x)$ over $\mathbb{F}_{65537}$ followed by coefficient-by-coefficient polynomial square root of $S(x)^2 - 4P(x)$.
   - **Records 23–54:** Covered diverse reverse-engineering, cryptography, signal-processing, and combinatorial optimization sub-puzzles including GF(2) affine/quadratic recovery, `Archive of Echoes` (dual-revision XOR-whitened RLE/delta block chain), 15-node precedence-constrained TSP (Held–Karp), 56-gon min-weight triangulation, 22-vertex `Balanced Severance` (C `-O3`), 11-state `State Echo` Mealy FSM, 8×8 Killer Latin square, 21-vertex min-cost 4-coloring (C `-O3`), dual-tone (`Spectrum Card`) and stereo differential (`Phantom Choir`) WAV demodulation, `Packed Oracle` VM, `Stripe Morgue` polynomial shard recovery, `Field of Mirrors`, `Reversible Loom` cellular automaton, `Locked Circuit` labyrinth, `Relative Datum` 3-D frame registration, `Glass Orchard` BMP lattice extraction, and exact-integer `Fractional Press` arithmetic decoding.

#### Solution Walkthrough

1. **Inspect artifact and parse sections:** Verified SHA-256 and walked the binary tags (`ASMB`, `TRCE`, `PROG`, `TERM`, `ARCI`, `ARCV`).
2. **Recover export transform and primary dispatch:** Built `ha/chain.py`, recovered all 80 `(src[j], mask[j])` export pairs from untouched cells in `TRCE`, verified all **100/100** traces, reversed all **6,500** `PROG` instructions from `TERM`, and verified the recovered initial frame CRC32 (`708401F5`):
   ```text
   VM OK: 100 traces, 6500 insns, CRC=708401F5
   Dispatch: DISPATCH-152035707A662EA746BBDF89044EC6E2688DB81D7845FC40
   ARCV count: 55
   ```
3. **Rebuild canonical answers for records 1–20:** Re-derived every missing canonical string from the unwrapped `CVM4` data and verified each record by successfully decompressing the next record:
   - `ha/solve_01.py`, `ha/solve_02.py`, `ha/solve_04.py`, `ha/solve_06.py`, `ha/solve_07.py`, `ha/solve_09.py`, plus inline scripts for records 3, 5, 8, 10–20.
4. **Solve record 21 (`Feedback Cell` / `Mutual Preference`):**
   - Verified `Feedback Cell` answer `43821` against `answer_sha256`.
   - Enumerated all stable bijections for the 9×9 `Mutual Preference` instance (`3` found), yielding unique minimum-cost vector:
     ```text
     2203|2,1,7,3,6,4,8,5,0
     ```
5. **Solve record 22 (`Coupled Placement` / `Parity Cathedral: Twin Choirs`):**
   - Compiled and ran `ha/solve_22_0.py` → `ha/qap.c` → `ha/qap`:
     ```text
     cost=6493 count=1 nodes=433
     7,8,5,2,9,1,3,10,6,0,4
     ```
   - Interpolated and factored the twin degree-7 polynomials over $\mathbb{F}_{65537}$ from the 36 surviving rows (27 clean, 9 corrupted).
6. **Solve records 23–54 sequentially:** Solved every remaining record using preserved scripts (`ha/solve_23.py`, `ha/solve_24.py`, `ha/solve_32.py`, `ha/solve_35.py`, `ha/solve_36.py`, `ha/solve_37.py`, `ha/solve_40.py`, `ha/solve_45.py`, `ha/solve_46.py`, C kernels `kp.c`, `bisect.c`, `bisect50.c`, `color.c`, and inline Python solvers for records 25–31, 33–34, 38–39, 41–44, 47–54).
7. **Unwrap terminal record 55:** Using `ha/answers/54.txt`, derived the SHAKE-256 keystream for sequence 55, XOR-decrypted `ARCV[54]`, and `zlib`-decompressed the plaintext directly to the flag.

#### Solution Record Index

| Seq | Puzzle 1 | Puzzle 2 | Key Script / Solver |
|---:|---|---|---|
| 01 | Ivory Mosaic: Missing Runs | Blackout Timetable | `ha/solve_01.py` |
| 02 | Copper Ledger: Split Settlement | Exponent Ledger | `ha/solve_02.py` |
| 03 | Physical Instruction Bus | Sparse Quadratic Instrument | Inline Python |
| 04 | Last Logbook: Anonymous Media | Network Projection | `ha/solve_04.py` |
| 05 | Adjacent Powers | Reservoir Relay | Inline Python (`networkx`) |
| 06 | Causal Order | Mosaic of Salt: Damaged Tesserae | `ha/solve_06.py` |
| 07 | Polyform Foundry | Overlapping Export | `ha/solve_07.py` |
| 08 | Hidden Dendrite | Residue Chronicle | Inline Python |
| 09 | Textile Codec | Projection Calc | `ha/solve_09.py` |
| 10 | Two Half-Rounds | Rational Refraction | Verified handoff values |
| 11 | Quiet Carrier: Overlapping Frames | Black Pendulum: Phantom Clock | Verified handoff values |
| 12 | Broken Telegraph: Lost Codebook | Trellis Echo | Inline Python (Viterbi) |
| 13 | Unwritten Parities | Triangular Function | Inline Python (GF(2) GE) |
| 14 | Circular Multiplication | Postfix Scriptorium | Verified handoff values |
| 15 | Drift Register | State Bus | Inline Python |
| 16 | Serial Operators | Serpentine Film | Verified handoff values |
| 17 | Root Register | Frozen Recurrence | Inline Python (RANSAC mod 65537) |
| 18 | Residue Mirror | Trajectory Forge | Verified handoff values |
| 19 | Fractional Press | Twofold Inventory | Verified handoff values |
| 20 | Glass Orchard: False Plates | Sable Grammar: Fractured Dialects | Inline Python |
| 21 | Feedback Cell (`43821`) | Mutual Preference (`2203\|2,1,7,3,6,4,8,5,0`) | Inline Python |
| 22 | Coupled Placement (`7,8,5,2,9,1,3,10,6,0,4\|6493`) | Parity Cathedral: Twin Choirs | `ha/solve_22_0.py` (`ha/qap.c`), Inline Python |
| 23 | Scarred Inscription | Binary Lattice | `ha/solve_23.py` |
| 24 | Carry Cipher | Nonlinear Parity | `ha/solve_24.py` |
| 25 | Integer Lifts | Archive of Echoes: Broken Directory | Inline Python |
| 26 | Composite Register | Congruence Matrix | Inline Python |
| 27 | Mixed Radix | Single-Pass Itinerary | Inline Python (Held–Karp) |
| 28 | Weighted Syntax | Phase Mesh | Inline Python (CYK + 2-hop vote) |
| 29 | Unglossed Register | Split Codeword | Inline Python |
| 30 | Threefold Budget (`1331\|B00,B01,B04,B05,B06,B07,B10,B11,B12`) | Fracture Plane (`43328\|...`) | Inline Python (`ha/kp.c`) |
| 31 | Column Cipher | Predicate Machine | Inline Python |
| 32 | Feedback Alphabet | Ghost Instrument: Coupled Sensors | `ha/solve_32.py` |
| 33 | Sequence Alignment | Clockwork Oracle: Scrambled Register Bus | Inline Python |
| 34 | Sheared Codebook | Balanced Severance (`1744\|0,1,3,4,5,6,8,12,17,19,21`) | Inline Python (`ha/bisect.c`) |
| 35 | Subset Transcript | State Echo | `ha/solve_35.py` |
| 36 | Cipher Cages | Interference Spectrum (`1010\|333023112020210131203`) | `ha/solve_36.py` (`ha/color.c`) |
| 37 | Spectrum Card | Halfword Machine | Inline Python (Goertzel WAV) |
| 38 | Factory Interlock (`30\|0,1,2,2,2,3,0,4,0,3,3,4,1,1,4`) | Noncommuting Operations | Inline Python (A*) |
| 39 | Resonance Kernel | Anonymous Scans | Inline Python |
| 40 | Numbered Shares | Packed Oracle | `ha/solve_40.py` |
| 41 | Rotated Bit Bus | Stripe Morgue | Inline Python |
| 42 | Projective Alphabet | Field of Mirrors | Inline Python |
| 43 | Latent Channel | Reversible Loom | Inline Python |
| 44 | Fragmented Seating | Red Dispatch: Shared Rig (`...\|10605`) | Inline Python |
| 45 | Relative Datum | Locked Circuit: Clockwork Labyrinth | `ha/solve_45.py` |
| 46 | Phantom Choir: Detuned Pilot | Interaction Ghost | `ha/solve_46.py` |
| 47 | Matching Vault | Prism Matrix | Inline Python |
| 48 | Causal Order | Circular Multiplication | Inline Python |
| 49 | Ghost Instrument: Coupled Sensors | Stripe Morgue | Inline Python |
| 50 | Balanced Severance (`1382\|0,1,3,5,6,8,9,10,12,13,14`) | Two Half-Rounds | Inline Python (`ha/bisect50.c`) |
| 51 | Parity Cathedral: Twin Choirs | Factory Interlock (`25\|0,1,2,3,4,0,1,2,4,0,1,3,3,4,2`) | Inline Python |
| 52 | Projective Alphabet | Glass Orchard: False Plates | Inline Python |
| 53 | Split Codeword | Overlapping Export | Inline Python |
| 54 | Copper Ledger: Split Settlement | Fractional Press | Inline Python |

#### Solution Script / Proof of Concept

Core harness preserved at `ha/chain.py`:

```python
# Key derivation & record unwrapping from ha/chain.py
def unwrap_record(seq, previous, arcv_list=None):
    if arcv_list is None:
        arcv_list = parse_arcv(parse_sections()["ARCV"])
    ct = arcv_list[seq - 1]
    h_in = b"HA" + struct.pack(">I", seq) + previous.encode("utf-8")
    ks = hashlib.shake_256(h_in).digest(len(ct))
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(pt_comp)
    items = parse_cvm4(raw)
    return items
```

Exact terminal check executed:

```bash
python3 ha/chain.py
# VM OK: 100 traces, 6500 insns, CRC=708401F5
# Dispatch: DISPATCH-152035707A662EA746BBDF89044EC6E2688DB81D7845FC40
# ARCV count: 55
```

#### Result

Re-running the final record decryption against the saved canonical answers (`ha/answers/01.txt`–`54.txt`) deterministically yields the flag:

```text
=== RECORD 55 UNWRAPPED! ===
BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}
```

**Flag:**

`BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}`
