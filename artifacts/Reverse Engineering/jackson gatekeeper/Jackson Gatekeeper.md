# Reverse Engineering

## Jackson Gatekeeper

### Challenge Description

> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered.
>
> Flag format: BYPASS_CTF{...}

Metadata: 100 points, Author: `jasuskixd`.

**Provided Resources:**

- `Jackson_Gatekeeper.bin` (staged at `/home/gulshan/.gemini/antigravity/brain/02280178-10d5-4ed1-8192-7c09ccd5297a/.user_uploaded/media_1798292167469_2eea87b1.bin`)
  - Size: `223,083` bytes
  - SHA-256: `3fb12de83dc32dc2c4e8b365288de2172f8d942a3291f33219722003d68baeaa`

### Solution

#### Challenge Overview

`Jackson_Gatekeeper.bin` is a `JGATE4` container combining:
1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROT`, `DUP`, `SWAP`, `DROP`, `MUL`, `NEG`, `SELECT`, `JNZ`).
2. A 21-page encrypted notebook (`notebook.pages`). Pages 1–20 are single-puzzle JSON payloads verified by per-page SHA-256; page 21 is the literal flag.

#### Tools Used

- `python3` (standard library: `base64`, `hashlib`, `hmac`, `json`, `struct`, `zlib`, `itertools`, `collections`, `random`)
- Python packages: `numpy`
- `gcc` (Debian 16.2.0-5) with `-O3` for exact search kernels (`jg/color8.c`, `jg/pend.c`)
- `sha256sum`

#### Initial Observations

Inspecting the header revealed:
- Magic bytes `4a 47 41 54 45 34 00` (`JGATE4\x00`), followed by a little-endian `uint32` length (`215,872`).
- JSON manifest at offsets `11..215,883` containing `possible_operations`, `rule`, `token`, `modules` (5 modules, 20 total programs), `program_bytes` (`7200`), and `notebook` (`salt: 392618473b3b71b7cd9200c40c6c9268`, 21 pages).
- Trailing raw bytecode of exactly `7,200` bytes (`215,883..223,083`).

#### Technical Analysis

1. **Primary VM token recovery:**
   Each instruction is 3 bytes: `opcode:u8`, `arg:u16le`. Arithmetic is modulo `65536` with 8 registers (`0..7`). Every operation except `JNZ` advances PC by 1. Calibration entries `[before_stack, before_regs, before_pc] -> [after_stack, after_regs, after_pc]` uniquely identify the 16-opcode bijection for each of the 5 modules. Executing all 20 programs to `pc == words`, serializing the terminal `[stack, registers, pc]` triples as compact ASCII JSON, and taking lowercase SHA-256 produces the initial token:
   ```text
   36a03859e1ba77603d20912c10459768954a942d8751f89c2588959d49616e21
   ```

2. **Notebook chaining:**
   For 1-based page $n$:
   - `key = SHA-256(previous_answer.encode("utf-8") + salt_bytes)`
   - Keystream blocks: `HMAC-SHA256(key, struct.pack(">HI", n, counter))` for `counter = 0, 1, ...`
   - XOR keystream with base64-decoded `body`, `zlib.decompress`, and verify the decompressed bytes against the page's manifest `sha256`.

#### Solution Walkthrough

1. **Parse `JGATE4`, calibrate all 5 modules, and compute token:** Executed `jg/chain.py`, which verified unique opcode bijections across all 5 modules, ran all 20 programs, and decrypted page 1 (`SHA-256` verified).
2. **Solve pages 1–20 sequentially** (each verified by its own manifest `sha256` upon unwrapping the next page):

   | Page | Puzzle Type | Key Method / Result |
   |---:|---|---|
   | 01 | Scrambled Register Bus VM (20 byte regs) | Untouched-cell export perm recovery + opcode search + reverse exec |
   | 02 | State Echo (Mealy FSM) | First-emission table + majority transition voting (`704/704` traces) |
   | 03 | Packed Oracle VM (3-byte packed) | Field perm/mask recovery + export perm + opcode search |
   | 04 | Projection Calc (6×6 grid, 0–3) | Exact row/col sums + RANSAC lstsq (246 trials, 7 faults) |
   | 05 | Network Projection | Label calibration perm + RANSAC row solve |
   | 06 | Nonlinear Parity (8-bit deg-2 S-box) | GF(2) ANF RANSAC + CRC32 verification |
   | 07 | Postfix Scriptorium | 6! permutation search + CRC32 verification |
   | 08 | Interference Spectrum (21-vertex 4-coloring) | C `-O3` branch-and-bound (`jg/color8.c`): `918\|301222221011033301221` |
   | 09 | State Bus | Bijective Mealy inversion + SHA-256 check |
   | 10 | Feedback Cell ($\mathbb{F}_{65537}$) | 2×2 linear solve + backward state reversal + SHA-256 check |
   | 11 | Integer Lifts | Exact reverse execution + SHA-256 check |
   | 12 | Rotated Bit Bus (32-bit) | Per-bit correlation + polarity recovery + SHA-256 check |
   | 13 | Serial Operators ($\mathbb{F}_{65537}$) | Affine inversion per label + backward exec + SHA-256 check |
   | 14 | Halfword Machine VM (mod 65536) | Opcode search + backward exec + SHA-256 check |
   | 15 | Predicate Machine VM (mod 3,5,7,11) | 4! opcode map search + backward exec + SHA-256 check |
   | 16 | Black Pendulum (fixed-point physics) | C `-O3` search (`jg/pend.c`): `-139,-42,17,123,-1,2,64\|16,52,72,88,108,116` |
   | 17 | Ghost Instrument (coupled sensors) | Feature perm + gain/bias + RANSAC 9-coeff model |
   | 18 | Reversible Loom (cellular automaton) | Rule/rotation search + 3,612-step rewind: `80,2,38001934046985,104447893547368` |
   | 19 | Weighted Syntax | CYK DP with exact lexicographic tie-breaking |
   | 20 | Physical Instruction Bus VM (4-byte) | Field perm/mask (`[0,3,1,2]`, `[255,92,217,99]`) + 4! opmap (`{29:'SWAP',87:'ADD',184:'ROL',193:'XOR'}`) → `32c34bab76f620f51ce1a8ba7446ba80` (SHA-256 verified) |

3. **Unwrap page 21:** Decrypting page 21 with `jg/answers/20.txt` matched its manifest `sha256` and returned the literal flag.

#### Solution Script / Proof of Concept

Core harness preserved at `jg/chain.py`:

```python
# Key derivation & page decryption from jg/chain.py
def unwrap_page(doc, num, prev_answer):
    salt = bytes.fromhex(doc["notebook"]["salt"])
    page = doc["notebook"]["pages"][num - 1]
    ct = base64.b64decode(page["body"])
    key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
    ks = bytearray()
    ctr = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack(">HI", num, ctr), hashlib.sha256).digest())
        ctr += 1
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks[: len(ct)])))
    assert hashlib.sha256(pt).hexdigest() == page["sha256"]
    return pt.decode("utf-8")
```

Execution:

```bash
python3 jg/chain.py
# VM SOLVED! 20 programs, token=36a03859e1ba77603d20912c10459768954a942d8751f89c2588959d49616e21
```

#### Result

After solving page 20 (`32c34bab76f620f51ce1a8ba7446ba80`), page 21 decrypted cleanly with matching SHA-256:

```text
=== PAGE 21 (FLAG) ===
BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}
```

**Flag:**

`BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`
