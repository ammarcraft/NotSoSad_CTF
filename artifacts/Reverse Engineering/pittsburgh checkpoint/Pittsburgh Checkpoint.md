# BYPASS CTF 2026 Online Round — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Pittsburgh Checkpoint | Unavailable (inferred: Reverse Engineering / Custom VM) | Solved — Complete Documentation | Yes (`BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}`) | Terminal outputs, CRC-32/SHA-256 verifications, saved scripts (`solve_cvm.py`, `arcv_lib.py`), extracted intermediate files |

---

## B. Category-wise Technical Writeups

# Reverse Engineering (Category Label Unavailable in Prompt)

## 1. Pittsburgh Checkpoint

**Points:** 150  
**Author:** jasuskixd

### Challenge Description

> Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. The controller seems to have been used for something beyond ordinary checkpoint operations. Its final output may still be recoverable if the behavior of the machine can be reconstructed from the surviving records.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**

- `Pittsburgh_Checkpoint.cvm` (522,128 bytes; uploaded as `media_1798380722508_f25e2b7b.cvm`)

---

### Solution

#### Challenge Overview

`Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles:

1. **Layer 1 (`CVM9`)**: Nine independent 16-bit register VM modules, each with permuted physical registers and opcodes. Recovering each module's register and opcode mappings, executing all 27 embedded programs, and hashing their terminal states derives a key to decrypt an embedded `CVM3` image.
2. **Layer 2 (`CVM3`)**: An 80-byte-cell reversible VM with obfuscated 3-byte instructions (`ASMB`), execution traces with an unknown export permutation and XOR mask (`TRCE`), and a 6,500-instruction program (`PROG`) culminating in `TERM`. Reversing the program recovers a CRC-32-verified dispatch token.
3. **Layer 3 (`ARCV` / `CVM4` chain)**: A sequence of 17 `SHAKE256`-XOR-masked, zlib-compressed records. Entry 1 is unlocked by the dispatch token; each subsequent entry is unlocked by the LF-joined canonical answers of the previous entry's two records. Entry 17 decrypts directly to the flag.

#### Tools Used

- Linux shell utilities: `ls`, `file`, `head`
- Python 3 standard library: `struct`, `json`, `hashlib`, `hmac`, `zlib`, `base64`, `io`, `wave`, `math`, `random`, `itertools`, `collections`, `heapq`, `fractions`, `os`, `sys`

#### Initial Observations

Inspecting the uploaded file revealed a 522,128-byte binary starting with the magic `CVM9`, followed by a 4-byte little-endian header length (`0x0003233e` = `205630` bytes) and a UTF-8 JSON header describing:

- `format`: `CVM9 fabricated 16-bit register controller, no executable system calls`
- `operations`: 16-bit unsigned instruction set (`MOV`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROL`, `MUL`, `LOADI`, `LOAD`, `STORE`, `SWAP`, `JNZ`, `CMPLT`, `ADC`, `NOT`) operating modulo `65536` over 8 registers and 16 memory cells.
- `modules`: 9 modules, each with 64 calibration snapshots and 3 programs (27 programs total).
- `bytecode_length`: `15552` bytes (immediately following the JSON header).
- `archive`: Encrypted payload of `300938` bytes (`304122` bytes inflated), nonce `e896f9d29a9c3b45d65799d48eb64243`, expected plaintext SHA-256 `ff38d8f1565bdfe6aab97fc8d312244dd4bdb5365c46619f3c4934266c962aca`, filename `Pittsburgh Checkpoint.cvm`.

#### Technical Analysis

- **Layer 1 (`CVM9`)**: Each module publishes `logical_register_fingerprints` and `physical_probe` pairs, which immediately establish a unique bijection between physical and logical register indices. Grouping the 64 calibration snapshots by opcode byte and simulating each of the 16 candidate operations narrows each opcode down to valid candidates; backtracking with MRV (minimum remaining values) yields the unique opcode bijection per module. The `token` is the lowercase hex SHA-256 of the compact ASCII JSON array of all 27 terminal `[registers, memory, pc]` states. The archive key is `SHA256(token)` used with `HMAC-SHA256(key, nonce || uint32_be(counter))` as an XOR keystream prior to `zlib.decompress`.
- **Layer 2 (`CVM3`)**: `CVM3HEAD` defines an 80-cell (mod 256) reversible VM with 7 operations (`XOR`, `ADD`, `ROL`, `SWAP`, `MIX`, `MUL`, `XORMIX`). The `ASMB` chunk holds 48 `(logical[3], physical[3])` pairs, of which 5 have single-byte anomalies (at indices `0`, `11`, `22`, `33`, `44`). The remaining 43 clean pairs obey:
  - `logical[0] = physical[2] ^ 0xca`
  - `logical[1] = physical[0] ^ 0x84`
  - `logical[2] = physical[1] ^ 0xf8`

  `TRCE` stores 100 variable-length trace records (`count:u8 | before[80] | physical[3*count] | export[80]`, with `count` in `{2, 3, 4, 5}`). Tracking untouched cells across traces recovers both the 80-cell export-to-internal bijection and a per-slot XOR mask. Testing all `7!` = `5040` opcode permutations yields the exact mapping: `('ROL', 'XOR', 'XORMIX', 'MUL', 'MIX', 'SWAP', 'ADD')`. Inverting all 6,500 instructions of `PROG` starting from unmapped/un-XORed `TERM` recovers the initial frame `CV|length:u8|data|crc32be|padding`.
- **Layer 3 (`ARCV` / `CVM4`)**: `ARCI` specifies `domain = "SE"`, `sequence = 1-based`, keystream `SHAKE256("SE" || uint32_be(seq) || prev_utf8)`, XOR decryption, and `zlib.decompress`. Every intermediate entry (1–16) is self-contained as two `SPEC`/`DATA` TLV pairs and provides built-in integrity checks (CRC-32 or SHA-256) on its record answers.

#### Solution Walkthrough

##### Step 1 — Initial file inspection and header parsing

Inspected file metadata and parsed the little-endian JSON header length (`205630` bytes) to map out the `CVM9` structure:

```bash
ls -la "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/.user_uploaded/media_1798380722508_f25e2b7b.cvm" \
  && file "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/.user_uploaded/media_1798380722508_f25e2b7b.cvm"
```

```text
-rw-r--r-- 1 gulshan-yadav gulshan-yadav 522128 Dec 27 19:42 .../media_1798380722508_f25e2b7b.cvm
.../media_1798380722508_f25e2b7b.cvm: data
```

Parsing the header confirmed `Magic: b'CVM9>#\x03\x00'`, `hdr_len_le: 205630`, `modules: 9` (each with `64` calibrations and `3` programs), `bytecode_length: 15552`, and `316490` bytes remaining after the JSON header (`15552` bytecode + `300938` ciphertext).

##### Step 2 — Solving the `CVM9` layer and extracting `CVM3`

Wrote and executed `solve_cvm.py` to recover the register and opcode maps for all 9 modules, execute all 27 bytecode programs, compute the SHA-256 token, and decrypt/inflate the embedded `CVM3` binary:

```bash
python3 "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/scratch/solve_cvm.py"
```

```text
Magic: b'CVM9', size: 522128
Title: 'Pittsburgh Checkpoint', format: 'CVM9 fabricated 16-bit register controller, no executable system calls'
Bytecode len: 15552, ciphertext len: 300938
Programs executed: 27
Computed token: 2b8810c49ae0c9006777d5cf3a5b588e5004806e125e67a5b79ff304282f1de2
Decrypted size: 304122 (expected 304122)
SHA256 match: True (ff38d8f1565bdfe6aab97fc8d312244dd4bdb5365c46619f3c4934266c962aca)
Saved to .../scratch/extracted_Pittsburgh_Checkpoint.cvm
First 64 bytes: b'CVM3HEAD\x00\x00\x01\x7fCV3; 80 unsigned byte cells; mod 256.\nASMB: logical['
```

##### Step 3 — Inspecting `CVM3` chunks and recovering `ASMB` instruction decoding

Enumerated the TLV chunks inside `extracted_Pittsburgh_Checkpoint.cvm`:

| Chunk | Position | Length (bytes) |
|---|---|---:|
| `CVM3HEAD` | 0 | 383 |
| `ASMB` | 395 | 288 (48 pairs) |
| `TRCE` | 691 | 17201 |
| `PROG` | 17900 | 19500 (6500 instructions) |
| `TERM` | 37408 | 80 |
| `ARCI` | 37496 | 418 |
| `ARCV` | 37922 | 266192 |

Checking the 48 `ASMB` pairs confirmed `(p[2] ^ l[0], p[0] ^ l[1], p[1] ^ l[2]) == (0xca, 0x84, 0xf8)` on 43 pairs, with single-byte faults at indices 0, 11, 22, 33, and 44:

```text
Mismatch at  0: L=(0, 50, 11) P=(182, 168, 202) xors=(ca,84,a3)
Mismatch at 11: L=(1, 7, 61) P=(51, 197, 203) xors=(ca,34,f8)
Mismatch at 22: L=(5, 71, 51) P=(195, 160, 207) xors=(ca,84,93)
Mismatch at 33: L=(2, 22, 45) P=(146, 213, 223) xors=(dd,84,f8)
Mismatch at 44: L=(6, 35, 32) P=(167, 216, 203) xors=(cd,84,f8)
Total pairs: 48
```

##### Step 4 — Parsing `TRCE`, recovering the `CVM3` opcode map, and inverting `PROG`

Initial parsing assumed a fixed `count=4` across `TRCE`; checking the distribution of opcode bytes (`{200, 201, 202, 203, 204, 206, 207}`) in `PROG` revealed that `TRCE` entries are variable-length (`count` in `{2, 3, 4, 5}`), yielding exactly 100 records totaling `17201` bytes.

Comparing untouched cells across all 100 traces produced a bijective 80-cell export mapping and constant per-slot XOR mask. Brute-forcing all `7!` opcode permutations matched all 100 traces uniquely, and inverting all 6,500 instructions on `TERM` yielded the CRC-32-verified dispatch frame:

```text
Export mapping is a valid bijection of 80 cells!
FOUND OPCODE MAPPING: ('ROL', 'XOR', 'XORMIX', 'MUL', 'MIX', 'SWAP', 'ADD')
Inverting 6500 instructions...
Initial frame: b'CV9DISPATCH-83A816B536DFDD9B5F1E01B16335DFB5E8C015769C961B9D8|\xff\xc3\x03l\xc6\x16k\x81\xdb\xc8\xe5\x1d}n\xc9\x00\x89\xfb'
Magic: b'CV', len=57, payload=b'DISPATCH-83A816B536DFDD9B5F1E01B16335DFB5E8C015769C961B9D'
CRC stored=387cffc3, calc=387cffc3, match=True
```

##### Step 5 — Parsing `ARCV` and solving the 17-entry `CVM4` chain

The `ARCV` chunk contained 17 length-prefixed entries with sizes:
`[5082, 3135, 4849, 3967, 18390, 17720, 148465, 20525, 857, 9871, 5933, 2359, 1401, 6752, 998, 15775, 45]`.

Using helper module `arcv_lib.py` (which applies `SHAKE256(b"SE" + struct.pack(">I", seq) + prev_str.encode("utf-8"))`, XORs with the ciphertext, inflates with `zlib.decompress`, and extracts `SPEC`/`DATA` TLVs), each entry 1–16 was solved sequentially using inline Python scripts:

| Entry | Record 0 | Record 1 | Key Verified Outputs |
|---:|---|---|---|
| **1** | **Weighted Syntax**: CYK DP over 22 terminals, 4 symbols, 45 rules | **Ghost Instrument**: Feature permutation `[3, 1, 4, 2, 5, 0, 7, 6]` (13/16 agree), gain `3`, bias `14` (5 faults), RANSAC over exact rational solver for 9-coeff model (`bad_count` A=25, B=37) | Cost `92`; genuine model `26,9,-9,-9,11,25,12,23,4` |
| **2** | **Postfix Scriptorium**: Brute-forced `6!` operator permutations allowing 5 faults (`ez:SUB,ko:ROL,mi:XOR,ra:MUL,su:MIX,ve:ADD`) | **Nonlinear Parity**: GF(2) degree-2 ANF regression (37 monomials) via RANSAC on 195 noisy examples per output bit | Both records verified by CRC-32; R0: `QTZ685JRDPSZBJ6EW9YAHFTKDPGA6WG75MJVUBLKFT965PYYJUBVZLWH2WRC`; R1: `3SJUNKZTT9Y7YAUW7YW3JWYRVNJEMQZTU29RP99CCWPME8E9W957EARR4KP5CP3G87BWYELTB4JRE2LM` |
| **3** | **Rational Refraction**: RANSAC linear solve mod `65537` (`num_deg=5`, `den_deg=4`, `faults=12`) | **Textile Codec**: Majority-vote 95-char MTF table; discovered RLE+MTF updates the MTF table **per element** of a run (Variant B) rather than once per run; combined with valid-byte tie-breaking and inverse BWT primary row search across 16 hash-chained blocks | R0: `5448,46454,25291,27192,56279,9092\|9807,46633,42182,30646,1\|4344,7329,24963,33722,37268,39161,44250,45392,51774,53348,61519,64732`; R1 verified by terminal CRC-32 and archive SHA-256 |
| **4** | **Sheared Codebook**: Hamming(7,4) serializer perm `[2,4,1,0,6,5,3]`, polarity `0011000`, plane-tag reordering, error correction | **Feedback Alphabet**: Mod `251` search over period `5..10`, multiplier `a` (allowing 2–3 affected equations since one wrong calibration cell affects two adjacent differences) | R0 CRC-32 `143883d0` match; R1 `period=6, a=47, bad=2`, SHA-256-verified `X5KYVN58JCGQAS928TUT28XDREXUY5ZZ` |
| **5** | **Triangular Function**: Bit-by-bit GF(2) overdetermined solve testing all `(j, k)` quadratic pairs for `i >= 2` | **Packed Oracle**: Field order `[2,0,1]`, masks `[134,245,148]` (28/32 agreement), 16-reg export order `[7,9,2,0,14,6,12,11,5,1,3,13,8,4,10,15]`, 7-op bijection (`30:MIX,84:ROL,99:XOR,133:SWAP,138:ADD,145:MUL,195:XORMIX`), reversed 3,200 instructions | R0 SHA-256-verified `U9D79DXU3VTPGSLBDWN7WZEDUNAMKE7W`; R1 init `fb19b6cebe0c3c08b87b405c5e8322d8` |
| **6** | **Clockwork Oracle**: 20-reg export perm recovery, 7-op bijection (`50:MIX,130:XOR,136:XORMIX,177:SWAP,205:ROL,213:MUL,239:ADD`), reversed 2,600 instructions | **Interaction Ghost**: Exhaustive search over `C(6,2)=15` interaction pairs with RANSAC exact rational solver (`bound=15`, `corrupt_rows=14`) | R0 init `ab63bec80d6a07b4d2bdf38633763a209b257c12`; R1 `1,5\|10,13,10,-8,-3,9,6,-7\|I00,I02,I08,I13,I14,I15,I16,I20,I22,I27,I28,I34,I41,I42` |
| **7** | **Spectrum Card**: WAV training calibration (`D_act=624.0`, `clock_factor=0.975`, `sr=8000`), Hann-windowed DFT tone-pair detection (32/32 unique), alternating duration decoding (`start=193`, `delta=78`, short-first) | **Frozen Recurrence**: Order-11 linear recurrence mod `65537` via RANSAC ensuring exactly 1 altered observation per trace across all 70 traces; 32-step forecast | R0 sync `JFK3LT`, CRC-32 `c331de42` match, msg `2G33EBFF7MDXSNWR5XSAT9W9XHLRTM5C4YF6DKLRB8JWDDG5WBT6U7BHWND5ZSXZ`; R1 coeffs `30778,35915,44418,34973,8250,56830,14918,28122,2621,1358,28682` |
| **8** | **Physical Instruction Bus**: 4-byte slot order `[3,0,1,2]`, masks `[202,205,8,17]`, 4-op bijection, reversed 1,700 instructions | **Halfword Machine**: 16-bit 7-op bijection (`[18,40,49,91,115,176,210]`), reversed 2,400 instructions | R0 SHA-256-verified `c6079e71031270b8d23a2656566b675a`; R1 SHA-256-verified `60320,64317,27845,11139,3807,33514,41521,37520,21417,33852,38574,10625` |
| **9** | **Integer Lifts**: Exact arbitrary-precision reversal of 16 quadratic-lift updates | **Adjacent Powers**: Direct inversion map from `(p^k(x), p^(k+1)(x))` probes | R0 SHA-256-verified `25,-15,6,-17,14,-3,7,22`; R1 SHA-256-verified `42,37,9,39,37,25,11,5,40,32,20,33,36,23,12,7,38,22,2,3,36,5,12` |
| **10** | **State Echo**: 11-state Mealy output map from trusted 1st emissions (44/44), transitions by majority vote on 2nd emissions (704/704 end states matched) | **Trellis Echo**: Brute-force 5-bit masks and polarities (`ch0:23/0`, `ch1:29/0`, `ch2:25/0`) followed by Viterbi decoding (final error count `39`) | R0 CRC-32 match, table SHA-256 `9eb8c6b929edee6e55d5d5a10220526c3dbfdce0ce38e279cd34b6e8ac7c4a43`; R1 CRC-32 `3b17061f` match, `4T4F5X42HT5B3ARCXPBH77QKWF7DFZBNRDCZRLJJP9NZX5AJ7KQD7JT55G53UHB5P5UHMWBPQTWKEXDKAWLKJY5JF7\|23,29,25\|000` |
| **11** | **Noncommuting Operations**: Pairwise slope voting mod `65537` per label (allowing sparse faults), reversed program | **Circular Multiplication**: Linear solve mod `257` for 17-tap kernel, verified on all 25 probes, inverted 2 target blocks | R0 SHA-256-verified `29016,17020,2662,19185,61078`; R1 SHA-256-verified `5GESQDYLVPF2AX4GUPQN9X453UM4SU3A` |
| **12** | **Projection Calc**: 6×6 grid (values `0..3`) via trusted row/col equations + RANSAC over 26 sampled projections mod `1000000007` (found on attempt 5) | **Serial Operators**: Affine bijection recovery mod `65537` per letter, reversed program | R0 `031130013221132200022233023120122112\|H11,H18,H19,H22,H23,H37,H58`; R1 SHA-256-verified `18602` |
| **13** | **Two Half-Rounds**: Direct recovery of 16-entry nibble functions `F` and `G` (16/16 each), inverted 32 bytes | **Interference Spectrum**: Bitmask branch-and-bound minimum-cost 4-coloring on 21 vertices / 82 edges | R0 SHA-256-verified `WFQDNF2BAK3BDUACLGJD6JUMJ9339K59`; R1 `1022\|001231332103221003233` |
| **14** | **Network Projection**: 25-node export perm majority vote + per-node RANSAC mod `1000000007` (verified symmetric, 65 edges) | **Resonance Kernel**: 9-tap FIR + bias RANSAC mod `1000000007` (`[1,-2,2,-3,-3,3,-3,2,1]`, bias `-17`), tested all 96 circular rotations | R0 65 edges recovered; R1 rotation `57`, CRC-32 match, msg `V8CEGYBMF3PYUKZ4GFJM8MN3P7G49ZGQJNAYF5FDNUGRU9RVF4ZMWQZ2T7AZB5V2KBF8MCQ996SWZXYD96SCC9P8X4UKYS6J` |
| **15** | **Latent Channel**: Minimum-cost Viterbi DP over 8 states and 180 observations with lexicographic tie-breaking | **State Bus**: Direct Mealy inverse table lookup from state `0` | R0 cost `941`; R1 SHA-256-verified `2212203033022001323013103220012100101331030333120220130210130310023122322310123212311` |
| **16** | **Clockwork Labyrinth**: A* found `min_t = 94` (309,322 pops); exact Dijkstra ordered by `(t, path)` with plain backward-distance heuristic pruning found the lex-smallest route in 285,035 pops | **Predicate Machine**: 4-opcode-to-modulus bijection (`{41:11, 52:7, 140:5, 162:3}`), reversed 4,200 instructions | R0 `94\|DLLUUUDLLLDDDDDLDULLUUULLLLUUUUUULUUURUDLDDDRDDDDDDDDDRRDRRURRRUUUUUUULRUURRUULLLULU`; R1 SHA-256-verified `80dc5354e0c7a480` |

*Notable debugging pivots retained for accuracy:*
- In **Entry 3 (Textile Codec)**, decoding RLE+MTF by updating the MTF list once per run caused 12/16 blocks to fail CRC; updating the MTF table **per emitted element** within a run immediately resolved 13/16 blocks, and valid-byte tie-breaking across replicas resolved the remaining 3.
- In **Entry 4 (Feedback Alphabet)**, a single corrupted calibration cell affects more than one difference equation; relaxing the threshold from `bad_total <= 1` to `bad_total <= 3` recovered the unique SHA-256-verified answer (`bad=2`).
- In **Entry 16 (Clockwork Labyrinth)**, an initial `(key, t)` Dijkstra search timed out and was cancelled; switching to a plain `visited` set over packed `(r, c, picked, opened, sw, t % 5)` states ordered by `(t, path)` with exact `plain_dist` pruning finished cleanly in `285035` pops.

##### Step 6 — Decrypting Entry 17 (Terminal Flag)

Passing the LF-joined Entry 16 answers into `arcv_lib.save_entry_records(17, prev, ...)` produced the terminal payload:

```text
Found lex-best ANS0 in 285035 pops: 94|DLLUUUDLLLDDDDDLDULLUUULLLLUUUUUULUUURUDLDDDRDDDDDDDDDRRDRRURRRUUUUUUULRUURRUULLLULU
=== ENTRY 17 (TERMINAL) ===
BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}
```

#### Solution Script / Proof of Concept

**1. `CVM9` Layer Solver (`solve_cvm.py`)**

```python
import hashlib
import hmac
import json
import os
import struct
import zlib

MASK = 0xFFFF

OPS = [
    "MOV", "ADD", "SUB", "XOR", "AND", "OR", "ROL", "MUL",
    "LOADI", "LOAD", "STORE", "SWAP", "JNZ", "CMPLT", "ADC", "NOT",
]


def rol16(val, shift):
    s = shift % 16
    return ((val << s) | (val >> (16 - s))) & MASK


def exec_op(op, regs, mem, pc, a, b, c, imm):
    regs = list(regs)
    mem = list(mem)
    next_pc = pc + 1
    if op == "MOV":
        regs[a] = regs[b]
    elif op == "ADD":
        regs[a] = (regs[b] + regs[c]) & MASK
    elif op == "SUB":
        regs[a] = (regs[b] - regs[c]) & MASK
    elif op == "XOR":
        regs[a] = regs[b] ^ regs[c]
    elif op == "AND":
        regs[a] = regs[b] & regs[c]
    elif op == "OR":
        regs[a] = regs[b] | regs[c]
    elif op == "ROL":
        regs[a] = rol16(regs[b], regs[c] + imm)
    elif op == "MUL":
        regs[a] = (regs[b] * regs[c]) & MASK
    elif op == "LOADI":
        regs[a] = imm & MASK
    elif op == "LOAD":
        regs[a] = mem[(regs[b] + imm) % 16]
    elif op == "STORE":
        mem[(regs[b] + imm) % 16] = regs[a]
    elif op == "SWAP":
        regs[a], regs[b] = regs[b], regs[a]
    elif op == "JNZ":
        if regs[a] != 0:
            next_pc = imm
    elif op == "CMPLT":
        regs[a] = 1 if regs[b] < regs[c] else 0
    elif op == "ADC":
        regs[a] = (regs[b] + regs[c] + (imm & 1)) & MASK
    elif op == "NOT":
        regs[a] = (~regs[b]) & MASK
    else:
        raise ValueError(f"Unknown op: {op}")
    return regs, mem, next_pc


def solve_module(m):
    fps = m["logical_register_fingerprints"]
    fp_to_logical = {}
    for idx, fp in enumerate(fps):
        assert fp not in fp_to_logical, f"Duplicate fingerprint {fp}"
        fp_to_logical[fp] = idx

    phys_to_logical = {}
    for phys, fp in m["physical_probe"]:
        phys_to_logical[phys] = fp_to_logical[fp]
    assert len(phys_to_logical) == 8

    by_opcode = {}
    for cal in m["calibrations"]:
        opcode, pa, pb, pc_r, imm = cal["word"]
        by_opcode.setdefault(opcode, []).append(cal)

    opcode_candidates = {}
    for opcode, cals in by_opcode.items():
        cands = []
        for op in OPS:
            ok = True
            for cal in cals:
                _, pa, pb, pc_r, imm = cal["word"]
                a = phys_to_logical[pa]
                b = phys_to_logical[pb]
                c = phys_to_logical[pc_r]
                before_r, before_m, before_pc = cal["before"]
                after_r, after_m, after_pc = cal["after"]
                nr, nm, npc = exec_op(op, before_r, before_m, before_pc, a, b, c, imm)
                if nr != after_r or nm != after_m or npc != after_pc:
                    ok = False
                    break
            if ok:
                cands.append(op)
        opcode_candidates[opcode] = cands

    op_map = {}
    used_ops = set()

    for opc, cands in opcode_candidates.items():
        assert len(cands) >= 1, f"Module {m['module']} opcode {opc} has no matching op!"

    def assign():
        unassigned = [opc for opc in opcode_candidates if opc not in op_map]
        if not unassigned:
            return True
        best = min(
            unassigned,
            key=lambda opc: len([o for o in opcode_candidates[opc] if o not in used_ops]),
        )
        choices = [o for o in opcode_candidates[best] if o not in used_ops]
        for o in choices:
            op_map[best] = o
            used_ops.add(o)
            if assign():
                return True
            del op_map[best]
            used_ops.remove(o)
        return False

    assert assign(), f"Module {m['module']} failed to assign unique opcodes: {opcode_candidates}"
    return phys_to_logical, op_map


def stream_xor(ciphertext, key_bytes, nonce_bytes):
    out = bytearray(len(ciphertext))
    counter = 0
    pos = 0
    n = len(ciphertext)
    while pos < n:
        block = hmac.new(
            key_bytes, nonce_bytes + struct.pack(">I", counter), hashlib.sha256
        ).digest()
        counter += 1
        take = min(32, n - pos)
        for i in range(take):
            out[pos + i] = ciphertext[pos + i] ^ block[i]
        pos += take
    return bytes(out)


def solve_layer(data, out_dir):
    hdr_len = struct.unpack("<I", data[4:8])[0]
    hdr = json.loads(data[8 : 8 + hdr_len].decode("utf-8"))
    bc_len = hdr["bytecode_length"]
    bc_start = 8 + hdr_len
    bytecode = data[bc_start : bc_start + bc_len]
    ciphertext = data[bc_start + bc_len :]

    terminal_states = []
    for m in hdr["modules"]:
        phys_to_logical, op_map = solve_module(m)
        for prog in m["programs"]:
            offset = prog["offset"]
            words_count = prog["words"]
            regs = list(prog["initial_registers"])
            mem = list(prog["initial_memory"])
            prog_bytes = bytecode[offset : offset + words_count * 6]
            decoded = []
            for i in range(words_count):
                opc, pa, pb, pc_r, imm = struct.unpack_from("<BBBBH", prog_bytes, i * 6)
                op = op_map[opc]
                decoded.append(
                    (op, phys_to_logical[pa], phys_to_logical[pb], phys_to_logical[pc_r], imm)
                )
            pc = 0
            steps = 0
            while pc < words_count:
                op, a, b, c, imm = decoded[pc]
                regs, mem, pc = exec_op(op, regs, mem, pc, a, b, c, imm)
                steps += 1
                if steps > 10_000_000:
                    raise RuntimeError(f"Possible infinite loop in module {m['module']}")
            terminal_states.append([regs, mem, pc])

    compact_json = json.dumps(terminal_states, separators=(",", ":")).encode("ascii")
    token = hashlib.sha256(compact_json).hexdigest()

    arch = hdr["archive"]
    key = hashlib.sha256(token.encode("ascii")).digest()
    nonce = bytes.fromhex(arch["nonce"])
    compressed = stream_xor(ciphertext, key, nonce)
    plain = zlib.decompress(compressed)
    got_sha = hashlib.sha256(plain).hexdigest()
    assert got_sha == arch["sha256"], "SHA256 mismatch!"

    out_path = os.path.join(out_dir, f"extracted_{arch['filename'].replace(' ', '_')}")
    with open(out_path, "wb") as f:
        f.write(plain)
    return plain, arch
```

**2. `ARCV` / `CVM4` Chain Helper (`arcv_lib.py`)**

```python
import hashlib
import json
import os
import struct
import zlib

CVM3_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/scratch/extracted_Pittsburgh_Checkpoint.cvm"
DISPATCH = "DISPATCH-83A816B536DFDD9B5F1E01B16335DFB5E8C015769C961B9D"


def load_arcv_entries():
    data = open(CVM3_PATH, "rb").read()
    pos = 8 + 4 + struct.unpack(">I", data[8:12])[0]
    while pos < len(data):
        tag = data[pos : pos + 4]
        length = struct.unpack(">I", data[pos + 4 : pos + 8])[0]
        if tag == b"ARCV":
            arcv = data[pos + 8 : pos + 8 + length]
            break
        pos += 8 + length
    p = 0
    entries = []
    while p < len(arcv):
        l = struct.unpack(">I", arcv[p : p + 4])[0]
        p += 4
        entries.append(arcv[p : p + l])
        p += l
    return entries


def decrypt_entry(seq, prev_str, ct):
    seed = b"SE" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)


def parse_cvm4(raw):
    assert raw[:4] == b"CVM4", f"Unexpected magic: {raw[:8]!r}"
    p = 4
    tlvs = []
    while p < len(raw):
        tag = raw[p : p + 4]
        length = struct.unpack(">I", raw[p + 4 : p + 8])[0]
        val = raw[p + 8 : p + 8 + length]
        tlvs.append((tag, val))
        p += 8 + length
    records = []
    i = 0
    while i < len(tlvs):
        assert tlvs[i][0] == b"SPEC"
        assert tlvs[i + 1][0] == b"DATA"
        spec = tlvs[i][1].decode("utf-8")
        data = json.loads(tlvs[i + 1][1].decode("utf-8"))
        records.append((spec, data))
        i += 2
    return records
```

*Note:* The `CVM3` solver and the 16 individual `ARCV` entry solvers were executed as inline `python3 -c` commands rather than saved standalone `.py` files.

#### Result

After decrypting `CVM9` → `CVM3` → `ARCV` Entries 1–16 (each validated by its embedded CRC-32 or SHA-256 checksum), decrypting Entry 17 yielded the plaintext UTF-8 flag. Platform acceptance is not recorded in this conversation.

**Flag:**

`BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}`

---

## C. Missing Information

The following items are unavailable in this conversation history and should be filled in manually if required for the final team submission:

1. **Official Challenge Category**: The challenge prompt provided the title (`Pittsburgh Checkpoint`), point value (`150`), and author (`jasuskixd`), but did not specify the platform's category label (classified above as Reverse Engineering / Custom VM by inference).
2. **Reference PDF**: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but not attached to this conversation, so formatting followed the explicit structure in the prompt.
3. **Platform Acceptance Proof**: No scoreboard screenshot or confirmation that `BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}` was accepted by the competition platform exists in this conversation.
4. **Screenshots**: No screenshots exist in this conversation; documentation relies on exact terminal outputs and saved scripts.
5. **Truncated Full Answers for Entries 1, 3, 7, 10, and 14**: The full serialized canonical answers for a few long records (e.g., Entry 1 Record 0 parse tree, Entry 3 Record 1 16-chunk string, Entry 7 Record 0 tone-pair list and Record 1 32-value forecast, Entry 10 Record 0 220-symbol input stream, Entry 14 Record 0 65-edge list) were truncated in terminal previews (`[:80]`, `[:90]`, `[:100]`). If full standalone reproduction scripts are desired, the raw extracted JSON records remain in the scratch directory `recs/e01_r0.json` through `recs/e16_r1.json`.
6. **Other Challenges**: Only **Pittsburgh Checkpoint** appears in this conversation; any other challenges solved in separate conversations/tools must be consolidated separately.
