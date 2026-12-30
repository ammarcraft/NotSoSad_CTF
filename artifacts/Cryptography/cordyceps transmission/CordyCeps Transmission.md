# BYPASS CTF 2026 — Recovered Technical Writeups

> **Note:** Platform submission/acceptance status is not present in the available conversation history. The referenced formatting guide (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was not attached in the available session data; this document follows the required structure specified in the recovery request.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Cordyceps Transmission | Unavailable (not specified in prompt; Cryptography / Coding Theory / Misc-style) | Solved — Complete Documentation | Yes (`BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}`) | Yes (terminal outputs, Python solver scripts, SHA-256/CRC-32 verifications, final Stage 20 output) |

---

## B. Category-wise Technical Writeups

# [Category Unavailable — Not Specified in Prompt]

## 1. Cordyceps Transmission

### Challenge Description

> **Cordyceps Transmission**  
> **Points:** 150  
> **Author:** `jasuskixd`
>
> A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. The sender anticipated some of these failures and built protective measures into the dispatch. Enough of the original information may still survive to recover the report.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**

- `Cordyceps_Transmission.dat` (uploaded as `media_1798292312106_925c7f3f.dat`, 92,750 bytes, binary data)

### Solution

#### Challenge Overview

`Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container:

1. **Outer `SPC9` container:** An ASCII/JSON metadata header describing 11 distinct error-correcting / channel-coding records whose concatenated decoded bytes form a hex token. That token derives a key stream (`SHA256` + `HMAC-SHA256` counter mode) used to XOR-decrypt and `zlib`-decompress an embedded 109,567-byte JSON archive.
2. **Inner 20-stage chained archive:** Eight corrupted/erased polynomial evaluation blocks over $\mathbb{F}_{257}$ yield a 57-byte initial dispatch string. Using `SHAKE256("SC" || uint32be(seq) || previous_utf8)` + `zlib`, the archive unlocks 19 sequential folios, each containing 2 independent coding, signal-processing, algebraic, or combinatorial cryptograms (38 sub-problems total). Solving Folio 19 decrypts Stage 20, which contains the flag.

#### Tools Used

- `ls`, `file`, `head` (initial file inspection)
- `python3` (Python 3.14 standard library only: `struct`, `json`, `hashlib`, `hmac`, `zlib`, `base64`, `itertools`, `random`, `math`, `collections.Counter`)
- Solver scripts created during the session:
  - `solve_tape.py`
  - `inspect_stage1.py`
  - `solve_folios.py`

#### Initial Observations

Running `file` and inspecting the leading bytes of `media_1798292312106_925c7f3f.dat` revealed a custom binary format beginning with the magic bytes `SPC9` followed by a 4-byte little-endian unsigned integer (`8482`) and an 8,482-byte JSON document, with 84,260 bytes of binary ciphertext immediately following:

```text
Total len: 92750
Header repr: b'SPC9"!\x00\x00{"format'
Header len: 8482
Rest len: 84260
Rest head: c92d2f3b63721a2ff55ab2acf5739d8bd6e711aa49d921fbdd13f13146a3cb6c...
```

The JSON header declared:

- `format`: `"Spore laboratory channel tape 9"`
- `title`: `"Cordyceps Transmission"`
- `records`: 11 records with self-contained decoding specifications
- `serialization`: Decode each record in order, concatenate raw bytes, and encode as lowercase hex ASCII token
- `archive`:
  - `key`: `SHA256(token)`
  - `nonce`: `1d0f42fedf34ac3aa2710e469fb4de85`
  - `stream`: `HMAC-SHA256(key, nonce || uint32 big-endian counter starting at zero)`, concatenated and truncated
  - `operation`: XOR ciphertext with stream; `zlib` inflate
  - `sha256`: `8ab3dcc5c6620ac22b1a7fd756e170e586fa17bc1f6ab835d7c7678522a2270a`
  - `bytes`: `109567`

#### Technical Analysis

Every layer in the challenge pairs a damaged/corrupted observation set with exact integrity verification (distance bounds, CRC-32, SHA-256, or exact fault counts):

- **Outer layer:** Linear block codes (Extended Hamming, BCH-like cyclic, Binary Golay, first-order Reed–Muller, unstructured linear code) are decoded by exact nearest-codeword Hamming distance over their codebooks. The convolutional stream is decoded with Viterbi dynamic programming (zero initial state, two zero tail bits, lexicographic tie-break). The $\mathbb{F}_{257}$ evaluation table is decoded with Berlekamp–Welch linear solving ($k = 14$, $t = 5$, $n = 27 \ge k + 2t = 24$). The remaining four records use majority voting, 5×5 even-parity error localization, canonical prefix decoding, and brute-force 8-bit punctured parity matching.
- **Inner layer:** The chain enforces strict sequential dependency via `SHAKE256("SC" || uint32be(seq) || prev_text)`, where `prev_text` is the initial dispatch for Stage 1 and the canonical answers of Folio $i$ joined by `\n` (no trailing newline) for Stage $i+1$. Each sub-problem's output is uniquely verifiable before moving to the next folio.

#### Solution Walkthrough

1. **Inspect the uploaded binary file**  
   Checked file size, type, and leading bytes to identify the container structure.

   ```bash
   ls -la /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/.user_uploaded/media_1798292312106_925c7f3f.dat && file /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/.user_uploaded/media_1798292312106_925c7f3f.dat && head -c 2000 /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/.user_uploaded/media_1798292312106_925c7f3f.dat
   ```

   This revealed the `SPC9` magic header and embedded JSON metadata describing the 11 records and archive decryption scheme.

2. **Parse the `SPC9` header and decode all 11 outer records (`solve_tape.py`)**  
   Implemented decoders for all 11 outer record types, derived the lowercase hex token, decrypted the trailing 84,260-byte ciphertext using `HMAC-SHA256` counter-mode XOR, and inflated the `zlib` payload into `recovered_payload.bin`.

   ```bash
   python3 /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/scratch/solve_tape.py
   ```

   Relevant output:

   ```text
   [0: Extended Hamming] OK: 9 bytes, max_d=1, dists=[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
   [1: BCH-like cyclic] OK: 9 bytes, max_d=2, dists=[1, 1, 1, 1, 2, 1, 2, 1, 1, 2, 1]
   [2: Binary Golay] OK: 9 bytes, max_d=3, dists=[3, 2, 2, 3, 1, 3]
   [3: Reed Muller] OK: 9 bytes, max_d=7, dists=[5, 6, 5, 4, 5, 7, 4, 2, 1, 1, 6, 2]
   [4: Unstructured linear] OK: 9 bytes, max_d=3, dists=[2, 2, 3, 3, 2, 2, 1, 1]
   [5: Convolutional] OK: 18 bytes, cost=7, steps=146
   [6: F257] n=27, k=14, t=5, required>= 24
   [6: F257] OK: 14 bytes, errs=5
   [7: Quaternary majority] OK: 12 bytes, max_diff=2
   [8: Product parity tiles] OK: 12 bytes, flips=[(1, 1), (0, 0), (1, 2), (2, 3), (2, 0), (3, 3)]
   [9: Canonical prefix] OK: 12 bytes
   [10: Punctured parity] OK: 16 bytes

   Recovered 129 bytes total.
   Token: 1e0c6282174bf2487dbecff6bda7a8f1a667dcb8376a0231f5b236fd5500d26c8d2115560c9c2b897be02f8a93626c09b52f02e4d4509a016f0986cb094be7e315b18e8725264b5c71c5126792f01631e13548243f7528bef97a705bba559331ee3d12adf75360868b11f3887f559a7e409314e6efd0bb97e70f9ecdb95ea95272
   Decompressed size: 109567 (expected 109567)
   SHA256: 8ab3dcc5c6620ac22b1a7fd756e170e586fa17bc1f6ab835d7c7678522a2270a
   Match : True
   Saved to: /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/scratch/recovered_payload.bin
   ```

3. **Recover the initial dispatch and decrypt Folio 1 (`inspect_stage1.py`)**  
   Inspected `recovered_payload.bin` (JSON, edition 4, 20 stages, domain `"SC"`). Filtered out `null` erasures from each of the 8 evaluation blocks over $\mathbb{F}_{257}$, solved each degree-$\le 7$ polynomial with 5 errors via Berlekamp–Welch, concatenated the coefficients, and trimmed to `dispatch_bytes = 57`.

   ```bash
   python3 /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/scratch/inspect_stage1.py
   ```

   Relevant output:

   ```text
   Dispatch (57 bytes): b'DISPATCH-A836A0D8EB07744711BE21F4D29E8EC2E191732CFEA89A7B'
   CRC32: 3267155675 (expected 3267155675), match=True
   ```

4. **Iteratively solve Folios 1 through 19 (`solve_folios.py`)**  
   Built an incremental runner `solve_folios.py` that decrypts each stage using `SHAKE256("SC" || uint32be(seq) || prev_text)` + `zlib`, executes registered solvers for the folio's two cryptograms, joins their canonical answers with `\n`, and stops whenever it encounters an unimplemented record type so its specification can be inspected and solved next.

   A notable correction occurred on **Folio 10 (`Phase Mesh`)**: the initial voting relation used `+ duv` / `+ d` instead of `- duv` / `- d` for `delta = phase[b] - phase[a] mod p`, resulting in `AssertionError: Phase Mesh bad=1478 != expected 260`. Fixing the sign in both initialization and iterative majority voting immediately resolved all 55 node phases with the exact 260 faulty edges.

   Summary of all 19 solved folios and their methods:

   | Folio | Record 0 | Method | Record 1 | Method |
   |---|---|---|---|---|
   | 1 | `Projective Alphabet` | RANSAC 3-point Möbius map over $\mathbb{F}_{257}$ | `Interaction Ghost` | Pairwise feature search + mod-$10^9+7$ linear sampling |
   | 2 | `Unglossed Register` | Prefix-free constraint propagation + backtracking | `Eight-Lane Stegogram` | Per-bit permutation/XOR voting + Hamming(7,4) decode |
   | 3 | `Binary Lattice` | Per-bit $\text{GF}(2)$ RANSAC + matrix inversion | `Affine Transport` | Brute-force odd multiplier + bias mode + CBC inversion |
   | 4 | `Sheared Codebook` | Per-lane permutation/polarity voting + tagged plane reorder + Hamming(7,4) | `Projection Calc` | Trusted totals + mod-$10^9+7$ linear sampling |
   | 5 | `Exponent Ledger` | Odd discrete-exponent scan mod 65537 + modular inverse | `Rotated Bit Bus` | Per-bit 32-bit permutation/XOR majority voting |
   | 6 | `Textile Codec` | Witness majority MTF table + RLE + inverse BWT + CRC DFS chain | `Archive of Echoes: Broken Directory` | Dual-revision (A/B) header/RLE/XOR-delta + CRC DFS chain |
   | 7 | `Parity-Coupled Permutation` | Common-parity-canceling bit-vector correlation | `Latent Channel` | Viterbi DP with lexicographic tie-breaking |
   | 8 | `Feedback Alphabet` | Brute-force $(a, \text{period})$ with bucketed key majority mod 251 | `Column Cipher` | All $7!$ column permutations + bijection consistency check |
   | 9 | `Prism Matrix` | Channel label vote + RANSAC $6\times 6$ affine map mod 31 + feedback inversion | `Root Register` | Cantor–Zassenhaus polynomial splitting over $\mathbb{F}_{1000003}$ |
   | 10 | `Anonymous Erasure Rows` | Lane calibration mapping + $\mathbb{F}_{257}$ linear interpolation | `Phase Mesh` | Triangle 2-edge initialization + iterative majority voting mod 257 |
   | 11 | `Carry Cipher` | Closed-form linear solve for $(a, b, S_0)$ over $\mathbb{F}_{257}$ | `Field of Mirrors` | Prime scan + affine tag recovery + Berlekamp–Welch on $(S, Q)$ + polynomial square root |
   | 12 | `Broken Telegraph: Lost Codebook` | Permuted erased lengths + dual burst-window XOR repair + 4-lane deinterleave + canonical Huffman | `Extension Field Bus` | RANSAC affine solve over $\text{GF}(2^8)$ mod `0x11b` |
   | 13 | `Residue Chronicle` | Pairwise affine calibration per prime channel + random-subset CRT + SHA-256 check | `Circular Multiplication` | Circulant matrix linear solve over $\mathbb{F}_{257}$ |
   | 14 | `Weighted Syntax` | Weighted CYK DP with lexicographic tree tie-breaking | `Unwritten Parities` | $\text{GF}(2)$ Gaussian elimination on 63 missing cells |
   | 15 | `Triangular Function` | Sequential bit-by-bit quadratic $\text{GF}(2)$ solve + inversion | `Scarred Inscription` | Edit-distance alignment consensus Refinement + CRC-32 check |
   | 16 | `Stripe Morgue` | Grouped $\mathbb{F}_{257}$ Berlekamp–Welch per column + CRC-32 chunk reorder | `Sequence Alignment` | Backward DP with exact lexicographic tie-breaking (`D < I < M`) |
   | 17 | `Parity Cathedral: Twin Choirs` | Berlekamp–Welch on $(S, Q)$ mod 65537 + polynomial square root | `Fractional Press` | Exact rational arithmetic decoding with `gcd` reduction |
   | 18 | `Resonance Kernel` | RANSAC 9-tap FIR filter + circular rotation search with CRC-32 | `Frozen Recurrence` | Mod-65537 linear solve + full-trace 1-fault verification + forecast |
   | 19 | `Numbered Shares` | Position map $(x^2+17x+9, x^3+3x)$ + Berlekamp–Welch mod 65537 | `Mixed Radix` | Mixed-radix digit conversion + unique lane assignment |

5. **Run the complete solver chain to decrypt Stage 20**  
   ```bash
   python3 /home/gulshan/.gemini/antigravity/brain/300abda6-cd06-4f1e-9e5c-6866f1dad869/scratch/solve_folios.py
   ```

   Key output lines (Folio 1–19 verified, terminal Stage 20 decrypted):

   ```text
   === Folio 1 (seq 1): ['Projective Alphabet', 'Interaction Ghost'] ===
     [0] Projective Alphabet -> RUXCFG43E7RZ92MSBJMTYTK8VQQBRS4F
     [1] Interaction Ghost -> 3,5|3,9,11,-1,12,6,-1,5|I00,I02,I04,I08,I13,I14,I17,I20,I23,I29,I38,I39,I40,I42
   ...
   === Folio 19 (seq 19): ['Numbered Shares', 'Mixed Radix'] ===
     [0] Numbered Shares -> 56199,8267,13338,35950,47358,39667,58460,35393,21132,36892,25112,24605
     [1] Mixed Radix -> 1604938689835

   *** STAGE 20 TERMINAL FLAG: BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35} ***
   ```

#### Solution Script / Proof of Concept

The complete working scripts used during the solve are stored in the conversation scratch directory:

- `solve_tape.py` — Outer `SPC9` container parser, 11-record channel decoder, and `HMAC-SHA256` archive decryptor.
- `inspect_stage1.py` — $\mathbb{F}_{257}$ Berlekamp–Welch dispatch recovery and Stage 1 inspector.
- `solve_folios.py` — Full 20-stage `SHAKE256` + `zlib` chain runner containing all 38 record solvers.

Core decryption and chaining functions from `solve_folios.py`:

```python
def decrypt_stage(seq, prev_text):
    b64_ct = ARCHIVE[seq - 1]
    ct = base64.b64decode(b64_ct)
    seed = DOMAIN.encode("ascii") + struct.pack(">I", seq) + prev_text.encode("utf-8")
    stream = hashlib.shake_256(seed).digest(len(ct))
    pt_z = bytes(a ^ b for a, b in zip(ct, stream))
    return zlib.decompress(pt_z).decode("utf-8")
```

#### Result

After recovering the 129-byte outer hex token (archive SHA-256 verified), decoding the 57-byte dispatch (CRC-32 verified), and solving all 38 sub-problems across Folios 1–19, decrypting Stage 20 directly yielded the flag.

**Flag:**

`BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}`

---

## C. Missing Information

The following items were not present in the available conversation history and may need to be added manually when consolidating the final team submission:

1. **Challenge Category:** The exact official category label for `Cordyceps Transmission` (e.g., Cryptography / Coding Theory / Misc) was not included in the challenge prompt.
2. **Official Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but was not attached to the conversation.
3. **Platform Acceptance Proof:** No screenshot or message confirming flag acceptance on the CTF scoreboard/platform exists in this conversation.
4. **Screenshots:** No screenshots exist in the conversation; verification relies on captured terminal outputs and cryptographic checksums.
5. **Other Challenges:** Only `Cordyceps Transmission` appears in this conversation history. Any other challenges solved in separate conversations or tools must be consolidated separately.
