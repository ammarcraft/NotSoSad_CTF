# Digital Logic Reconstruction / Cryptography / Constraint Satisfaction *(Category not explicitly stated in source)*

## 1. Firefly Infected Trials

### Challenge Description

- **Challenge:** Firefly Infected Trials
- **Category:** Unavailable in source (inferred: Digital Logic Reconstruction / Cryptography / Constraint Satisfaction)
- **Points:** 150
- **Objective:** Solve `L01` and sequentially decrypt/solve `L02`–`L34` to recover the archive token, decrypt the `sealed_archive` (`Firefly Infected Trials.json`), then recover a GF(2) dispatch and solve 19 multi-case batches (`R01`–`R19`) to decrypt `R20` containing the final `BYPASS_CTF` flag.

**Provided Resources:**
- `Firefly_Infected_Trials.json` (310,588 bytes, `sha256: 9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa`)

---

### Solution

#### Challenge Overview

The artifact contains two chained stages:
1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token.
2. **Sealed Archive:** `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`).
3. **Set 2 (`R01`–`R20`):** A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256("IL" || u32be(seq) || prev) + zlib`. `R20` decrypts to the flag.

#### Tools Used

- Python 3 (`base64`, `hashlib`, `hmac`, `heapq`, `itertools`, `json`, `math`, `random`, `struct`, `zlib`, `collections`, `pathlib`, `numpy`, `scipy`)

#### Solution Walkthrough

1. **Set 1 (`L01`–`L34`)** via `solve_ff.py`:
   - `L01` (`Anonymous gate bench`): `["OR","NOR","NOR","NOR","NAND","NAND","XNOR","NAND","OR","NOR","AND","XOR","AND","NOR","NAND","OR","OR"]`
   - `L04` (`Unordered reversible gates`): meet-in-the-middle (4+5) over 9 self-inverse gates on 12-bit states → unique terminal input `[1,0,1,0,0,0,0,1,0,1,0,0]`
   - `L02`–`L34`: all 33 SHA-256 digests verified (see consolidated writeup for full digest table).
   - `L34` archive token: `29f14f58e2172cf056fd421ac309230a2667ddba48e239d087505d3788d1dbbd`
2. **Sealed Archive** via `ff_lib.py` / `verify_all.py`:
   - Decrypted `245156` bytes, SHA-256 matched `36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`.
3. **Set 2 (`R01`–`R20`)** via `s2_start.py` and `s2_solve.py`:
   - Recovered GF(2) dispatch: `DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA` (`CRC32=1603412823`).
   - Solved all 19 batches (`R01`–`R19`) covering cellular automata, GF(2) decoding, Berlekamp–Welch + polynomial square root, Viterbi, reversible VM reverse engineering, 24×24 nonogram, meet-in-the-middle, Gilmore–Lawler QAP, bin packing, 2D lattice CRT list-decoding, L1 LP/MILP tomography, CYK parsing, GF(257) sparse quadratic RANSAC, triangular Boolean inversion, graph coloring, stable matching, exact-cover polyforms, polygon triangulation, balanced graph cut, ANF recovery, and bit-bus inversion.
   - `R20` decrypted to `BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}`.

#### Solution Script / Proof of Concept

```bash
python3 /home/gulshan/.gemini/antigravity/brain/66f41621-3e87-4776-b701-43fc4e10ac70/scratch/firefly/verify_complete.py
```

#### Result

```text
Original Firefly_Infected_Trials.json untouched: sha256=9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa
Set 1 verified: L02..L34 all 33 SHA-256 digests OK
Sealed archive verified: 245156 bytes, sha256=36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df
Set 2 dispatch verified: DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA (CRC32=1603412823)
Set 2 verified: R01..R20 all 20 SHAKE256+zlib records OK
FINAL FLAG: BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```

**Flag:**

`BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}`
