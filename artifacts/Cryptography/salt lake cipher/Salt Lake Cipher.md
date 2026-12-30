# BYPASS CTF 2026 — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Salt Lake Cipher | Unavailable in prompt (Cryptography / Mathematical Cryptanalysis) | Solved — Complete Documentation | Yes (`BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}`) | Uploaded JSON file, Python solver scripts (`lib.py`, `solve.py`, `solve_ac.py`), solved state caches (`solved.json`, `ac_solved.json`), restored archive (`Salt Lake Cipher.json`), and terminal outputs with SHA-256 / CRC32 verification |

> **Note:** Only one challenge (`Salt Lake Cipher`) appears in the available conversation history. No evidence of flag submission or platform acceptance is present in the conversation.

---

## B. Category-wise Technical Writeups

# Cryptography

## 1. Salt Lake Cipher

### Challenge Description

> **Salt Lake Cipher**
> 150
> Author: jasuskixd
>
> In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence. The researcher never wrote the report openly, and the only way to uncover its contents is to understand the experiments they left behind.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**

- `media_1798292281281_f29710e7.json` (133,408 bytes) — Top-level JSON containing keys: `title`, `register`, `first_experiment`, `sealed_experiments` (44 entries, numbered 2–45), and `sealed_archive` (base64-encoded ciphertext with descriptor).
- Official challenge category label: **Unavailable** in the conversation prompt/metadata (categorized here under Cryptography based on challenge content).

### Solution

#### Challenge Overview

`Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle:

1. **Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45):** 44 sequential mathematical/cryptanalytic puzzles encrypted under an HMAC-SHA256 counter-mode stream cipher. Each page's key is `SHA256(canonical_json(prev_result))`. Page 45 reveals an ASCII archive token used to decrypt and zlib-inflate `sealed_archive` into `Salt Lake Cipher.json` (106,681 bytes).
2. **Stage 2 — FC9 Instrument Dispatch Recovery:** Inside `Salt Lake Cipher.json`, a noisy arithmetic bench and two noisy evaluation streams encode a symmetric sum $S(x)$ and product $M(x)$ of two degree-9 polynomials over an unknown prime field $\mathbb{F}_p$. Recovering the field, calibrating the affine `export` and `tag` maps, factoring $S(x)$ and $M(x)$ via polynomial square root, and unpacking the `u16be` coefficients with CRC32 validation yields a `DISPATCH-...` string.
3. **Stage 3 — Inner Sealed Archive (Folios 1–19):** 19 sequential entries encrypted with `SHAKE256("AC" || seq_u32be || prev_utf8)` XOR + zlib decompression. Folios 1–18 each contain two independent cryptograms (36 records total) whose canonical answers, joined by `\n` (no trailing newline), unlock the next folio. Folio 19 yields the plaintext flag.

#### Tools Used

- **Python 3** standard library: `json`, `hashlib`, `hmac`, `struct`, `zlib`, `base64`, `random`, `math`, `itertools`, `collections`
- **Third-party Python libraries** (confirmed present in the environment):
  - `sympy` (`sqrt_mod`, `crt`, `discrete_log`, `isprime`, `Poly`, `GF`, `Symbol`)
  - `numpy` (used in Folio 16.1 `Interaction Ghost` linear regression RANSAC)
- Local solver scripts created in scratch directory:
  - `lib.py` — HMAC-SHA256 CTR decryption, archive decryption, GF($p$) linear algebra (`mod_rref`, `mod_nullspace`, `mod_solve`, `mod_det`, `mod_matmul`), and `solve_A01`
  - `solve.py` — Sequential solver chain for `A01`–`A44` and archive restoration, caching results in `solved.json`
  - `solve_ac.py` — Sequential solver chain for Folios 1–19, caching results in `ac_solved.json`

#### Initial Observations

Inspecting `media_1798292281281_f29710e7.json` revealed:

- Top-level keys: `['title', 'register', 'first_experiment', 'sealed_experiments', 'sealed_archive']`
- `first_experiment`: `A01` (`Common conjugator`)
- `sealed_experiments`: 44 encrypted pages (numbers `2` through `45`), each with `number`, `nonce` (hex), `ciphertext` (hex), and `digest` (SHA-256 hex of plaintext)
- Key derivation specification:
  - `key`: `SHA256(canonical JSON of previous solved record result)` using compact separators `(',', ':')`, `ensure_ascii=true`, no trailing newline
  - `stream_block`: `HMAC-SHA256(key, nonce || counter:u32be)` starting at counter `0`
  - `ciphertext`: hex bytes XOR truncated keystream
  - `sealed_archive`: `key = SHA256(token_ascii)`, `nonce = a6e80a15675225779d0995e691f3e71c`, XOR keystream, then `zlib` inflate, expected filename `Salt Lake Cipher.json`, `bytes = 106681`, `sha256 = 2c8cbca4cab5f540c05d92cd1369e8055dec0e80f2334189f180895989cfa0db`

#### Technical Analysis

Every stage uses self-verifying integrity checks (per-page SHA-256 digests in Stage 1, CRC32 and archive SHA-256 in Stage 2, and per-record `answer_sha256` or CRC32 plus zlib decompression in Stage 3), guaranteeing that every intermediate recovered answer is exact before advancing.

The mathematical primitives required across all three stages fall into several recurring patterns:

- **Finite-field linear algebra & matrix equations:** RREF, nullspace, inversion, Sylvester equations ($AX - XB = C$ / $AX + XB = C$), conjugators ($BS = SA$), rank-one updates ($\det(M + X) = \det(M) + \mathrm{tr}(\mathrm{adj}(M)X)$), and GF(2) / $\mathbb{Z}_{2^{16}}$ affine map inversion.
- **Error-tolerant polynomial & regression recovery:** Berlekamp–Welch decoding over $\mathbb{F}_p$ and $\mathbb{F}_{257}[w]/(w^2 - 3)$, RANSAC over noisy linear/affine/quadratic/projective systems, and exact integer regression.
- **Algebraic & number-theoretic primitives:** Newton's identities (power sums to elementary symmetric polynomials), Prony's method for sparse moments, Chinese Remainder Theorem (with quadratic residues and error correction), discrete logarithms (prime field and elliptic curve), formal power series inversion, matrix square roots, and monic irreducible quadratic factorization.
- **Coding theory & combinatorial/sequence decoding:** Hamming(7,4) with unknown bit permutation/polarity, canonical Huffman with lane deinterleaving and burst-error repair, convolutional Viterbi decoding, arithmetic coding with arbitrary-precision rational arithmetic, prefix-free variable-length lexicon inference, CYK minimum-cost parse trees, Viterbi HMM decoding, and Killer-Latin-square constraint propagation.

#### Solution Walkthrough

##### Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Archive Token)

1. **Locate and inspect the puzzle JSON:** Located the uploaded JSON at `.user_uploaded/media_1798292281281_f29710e7.json` and confirmed installed libraries (`numpy`, `scipy`, `sympy`, `cryptography`).
2. **Implement decryption and GF($p$) helpers in `lib.py`:** Wrote `stream_xor`, `decrypt_page`, `decrypt_json_page`, `decrypt_archive`, modular linear algebra routines, and `solve_A01` (solving $BS - SA = 0$ over $\mathbb{F}_{257}$ across all $\binom{7}{5}$ subsets of pairs).
3. **Solve `A01` and decrypt Page 2:**
   ```text
   A01 result: [1, 241, 173, 170, 190, 15, 158, 128, 150]
   ```
4. **Iteratively solve `A02`–`A44` in `solve.py`:** Each page was decrypted using `solved.json` as cache, inspected, implemented in `SOLVERS`, and executed to unlock the next page.
   - *Key debugging fix retained:* In `A08` (`Noncommuting register`), the initial indexing of $AX - XB = C$ transposed the indices of $A$ and $B$ (`row[i*n+k] += A[i][k]` instead of `row[k*n+j] += A[i][k]`), causing an `AssertionError`. Swapping the indices resolved the equation and unlocked `A09`.

| # | ID | Record | Core Method |
|---|---|---|---|
| 01 | A01 | Common conjugator | Nullspace of $BS - SA = 0$ over $\mathbb{F}_{257}$ on 5/7 pairs |
| 02 | A02 | Common relabeling | DFS constraint propagation for permutation conjugacy $Q_i[S[x]] = S[P_i[x]]$ |
| 03 | A03 | Composed polynomial | Berlekamp–Welch ($d=15, e=7$) over $\mathbb{F}_{65537}$ + leading-term extraction for $g \circ h$ |
| 04 | A04 | Damaged Hermite tape | Subset enumeration ($\binom{13}{10}$) for degree-11 value+derivative interpolation over $\mathbb{F}_{257}$ |
| 05 | A05 | Spectral register | Newton's identities over $\mathbb{F}_{65537}$ + root scan in $[1, 19999]$ |
| 06 | A06 | Signed residue register | Modular square roots + CRT combinations filtered by `check_modulus` |
| 07 | A07 | Cyclic field witness | `sympy.ntheory.discrete_log` in $\mathbb{F}_{1000000007}$ |
| 08 | A08 | Noncommuting register | Vectorized linear system for $AX - XB = C$ over $\mathbb{F}_{65537}$ |
| 09 | A09 | Projective iteration | $\binom{12}{3}$ Möbius nullspace + binary matrix exponentiation over $\mathbb{F}_{257}$ |
| 10 | A10 | Curve witness | Elliptic curve point-addition scan ($k \in [0, 15999]$) over $\mathbb{F}_{65537}$ |
| 11 | A11 | Common monic factor | Euclidean polynomial GCD over $\mathbb{F}_{257}$ |
| 12 | A12 | Common subspace | Subspace intersection via $(U^\perp + V^\perp)^\perp$ and RREF |
| 13 | A13 | Unknown rank-one perturbation | Matrix determinant lemma $\det(M+X) = \det(M) + \mathrm{tr}(\mathrm{adj}(M)X)$ |
| 14 | A14 | Quadratic extension table | Berlekamp–Welch over $\mathbb{F}_{257}[w]/(w^2 - 3)$ ($d=6, e=3$) |
| 15 | A15 | Quotient-ring parcel | Multiplication matrix in $\mathbb{F}_{257}[t]/(t^{17} - t - 1)$ |
| 16 | A16 | Rational derivative tape | RANSAC (4 rows) on linearized $P/Q$ and $(P/Q)'$ over $\mathbb{F}_{257}$ |
| 17 | A17 | Projective plane calibration | RANSAC (4 points) on normalized $3 \times 3$ homography over $\mathbb{F}_{257}$ |
| 18 | A18 | Formal inverse | Term-by-term compositional inversion mod $t^{19}$ over $\mathbb{F}_{257}$ |
| 19 | A19 | Specified matrix root | Eigenspace decomposition + smaller modular square root of eigenvalues |
| 20 | A20 | Anonymous sum multiset | Greedy multiset peeling from `minimum` |
| 21 | A21 | Opposed matrix action | $X = A^{-1} U B^{-1}$, verified against $BXA = V$ |
| 22 | A22 | Intersecting cyclic witnesses | Brute-force subgroup dlog per row + CRT |
| 23 | A23 | Irreducible factor register | Trial division by all monic quadratics over $\mathbb{F}_{31}$ |
| 24 | A24 | Coupled polynomial observation | Exact interpolation of $A$ + Berlekamp–Welch on $B + kA$ + `B_anchor` |
| 25 | A25 | Triplet symmetric sampler | Berlekamp–Welch on $e_1, e_2, e_3$ + cubic roots + Vandermonde search |
| 26 | A26 | Translated coefficient register | Scan $s \in \mathbb{F}_{257}$ for $Q(t) = P(t + s)$ |
| 27 | A27 | Divisor residue | Polynomial GCD of $F$ and $Q - R$ over $\mathbb{F}_{257}$ |
| 28 | A28 | Different matrix observers | Exact solution space of $CX = D$ + RANSAC over $AXA = B$ (7 errors) |
| 29 | A29 | Weighted relabeling | Diagonal matching for permutation + row-0 weight ratio recovery |
| 30 | A30 | Affine sampler relabeling | Exact cubic interpolation + scan $a$ with `first_relabel` constraint |
| 31 | A31 | Projective equation deck | Linear solve over $\mathbb{F}_{101}$ |
| 32 | A32 | Scratched evaluation strip | Berlekamp–Welch ($d=7, e=6$) over $\mathbb{F}_{257}$ |
| 33 | A33 | Subset moment seal | Newton's identities mod $263$ + evaluation on `items` |
| 34 | A34 | Circular convolution field | Circulant linear solve over $\mathbb{F}_{257}$ |
| 35 | A35 | Sparse moment ledger | Prony's method (Hankel system + root search + Vandermonde weights) over $\mathbb{F}_{1009}$ |
| 36 | A36 | Unknown linear dynamical matrix | Linear solve per row from consecutive state vectors over $\mathbb{F}_{257}$ |
| 37 | A37 | Quadratic polynomial pair | Coefficient-by-coefficient recursion using $S=A+B$, $T=AB$, `A0` |
| 38 | A38 | Dilated coefficient register | $s = Q_1 / P_1$ mod $257$, verified on all coefficients |
| 39 | A39 | Interpolation functional | Vandermonde interpolation + eval, derivative, weighted coefficient sum |
| 40 | A40 | Sylvester matrix ledger | Vectorized linear solve for $AX + XB = C$ over $\mathbb{F}_{257}$ |
| 41 | A41 | Symmetric transport | Solve $D v = y$ where $D = AA^T$ over $\mathbb{F}_{257}$ |
| 42 | A42 | Shuffled abscissa check | Interpolate $F$, recover affine $(a, b)$ from two anchors, evaluate queries |
| 43 | A43 | Pairwise field balance | Linear solve for $x_i + x_j = s$ over $\mathbb{F}_{257}$ |
| 44 | A44 | Rank-one residual fingerprint | Factor $R = D - AB = u v^T$ normalized with $u_0 = 1$ |

5. **Recover Page 45 token and restore `Salt Lake Cipher.json`:**
   ```text
   [+] Solved 44 A44 (Rank-one residual fingerprint)

   [!!!] PAGE 45 TOKEN: '168da72a4b6efa03db08f3aa2f702b6edb52bb6542a130f52df0eb9a2c4a1c61'
   [!!!] Wrote archive to Salt Lake Cipher.json (106681 bytes)
   ```
   Both byte length (`106681`) and SHA-256 (`2c8cbca4cab5f540c05d92cd1369e8055dec0e80f2334189f180895989cfa0db`) matched `sealed_archive.descriptor`.

##### Stage 2 — FC9 Instrument Dispatch Recovery

1. **Recover field prime `p`:** Taking the global GCD of `a*b + c - r` across all 18 `bench` rows returned `1` because some rows are faulty. Computing **pairwise GCDs** revealed the dominant prime:
   ```text
   Top pairwise GCDs: [(65539, 72), (131078, 14), (196617, 11), ...]
   p=65539, good rows: 15/18 -> [1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17]
   ```
2. **Calibrate `export(y)` and `tag(x)` for both streams via RANSAC mod `65539`:**
   - Stream 0: `export = 37961*y + 6369` (12/13 inliers), `tag = 45001*x + 41849` (11/13 inliers)
   - Stream 1: `export = 21037*y + 41746` (11/13 inliers), `tag = 44587*x + 60727` (12/13 inliers)
3. **Recover $S(x)$ and $M(x)$ via Berlekamp–Welch (`e=7` errors each):**
   - Stream 0: `S(x)` degree 9 (7 errors), `M(x)` degree 18 (7 errors)
   - Stream 1: `S(x)` degree 9 (7 errors), `M(x)` degree 18 (7 errors)
4. **Compute polynomial square root of $D(x) = S(x)^2 - 4M(x)$ mod `65539`:** Extracted factors $(P, Q)$ for each stream:
   - `s0Q`: `b'\x009DISPATCH-7273EA76C'` (length prefix `0x0039 = 57`)
   - `s0P`: `b'863A0149C0EB719A07BD'`
   - `s1P`: `b'38D95FB37F7FB16FD30\xb8'`
   - `s1Q`: `b'\x02\xfdr\xfcs...'`
5. **Unpack concatenated `s0Q + s0P + s1P + s1Q` and verify CRC32:**
   ```text
   s0Q+s0P+s1P+s1Q: len=57, crc_ok=True, pay=b'DISPATCH-7273EA76C863A0149C0EB719A07BD38D95FB37F7FB16FD30'
   next 4 bytes crc? b802fd72 expected: b802fd72
   ```

##### Stage 3 — Inner Sealed Archive (Folios 1–19)

Implemented `solve_ac.py` using `SHAKE256(b'AC' + struct.pack('>I', seq) + prev_str.encode('utf-8'))` XOR + `zlib.decompress`, caching each folio's answers in `ac_solved.json`. Key debugging adjustments retained:

- **Folio 01.1 (`Sheared Codebook`):** `plane_tags` entries were dicts (`{'actual_plane': ..., 'tag': ...}`) rather than plain strings; updated mapping to `item['tag']: item['actual_plane']`.
- **Folio 02.0 (`Residue Chronicle`):** Extended Euclidean Algorithm check did not locate `N`; switched to 16-channel CRT RANSAC verified against `captures.json`'s `sha256`, which immediately recovered `N` and the 5 corrupt channels.
- **Folio 06.0 (`Broken Telegraph: Lost Codebook`):** Total bit length was not divisible by 4 lanes; updated lane lengths to distribute remainder bits across the first `N % lanes` lanes.
- **Folio 11.1 (`Parity Cathedral: Twin Choirs`):** Filtered out erased rows where `unordered_pair` is `None` before running Berlekamp–Welch.

All 36 cryptograms across Folios 1–18 were solved and verified:

| Folio | Record | Core Method | Recovered Answer (truncated where long) |
|---|---|---|---|
| 01.0 | Composite Register | RANSAC affine inverse over $\mathbb{F}_{257}$ | `ZU79ZSJTJGRDVBR2GNWU9MF8AHN7H4JD` |
| 01.1 | Sheared Codebook | Noisy Hamming(7,4) perm/polarity + plane reassembly + CRC32 | `UAJLW8YKFTDGADM886JK8N4AATQJU3SY8V4YHHJM9VGCMD8YTQU4YWSRR...` |
| 02.0 | Residue Chronicle | Noisy affine channel calibration + 16-channel CRT RANSAC + SHA-256 | `434228668349598784573006374883939599167043645\|C00,C13,C14,C18,C23` |
| 02.1 | Two Half-Rounds | 2-round nibble Feistel table recovery | `SRCRA5CYJVS6DGE5PKSZZASK3GHCFNDH` |
| 03.0 | Unwritten Parities | GF(2) linear solve on $13\times 13$ grid + CRC32 | `001011101010111010011010011111001010111000011101111011000...` |
| 03.1 | Cipher Cages | Constraint propagation + backtracking on $8\times 8$ cage Latin square | `786215438576432131586472672438155387216442138657143572862...` |
| 04.0 | Binary Lattice | GF(2) bitmask RANSAC on $20\times 20$ affine map | `a6ea2,50c71,00174,198ab,64090,ce1ff,996a3,af927,03d08,087...` |
| 04.1 | Mixed Radix | Digit-position permutation inference | `199156199856` |
| 05.0 | Split Codeword | Berlekamp–Welch ($d=9, e=5$) over $\mathbb{F}_{257}$ + root scan | `39,43,47,85,103,115,166,179,216` |
| 05.1 | Adjacent Powers | Permutation inversion from $(p^k(x), p^{k+1}(x))$ | `10,23,15,33,5,9,0,5,15,40,13,26,21,15,17,33,27,27,5,8,8,1...` |
| 06.0 | Broken Telegraph: Lost Codebook | Canonical Huffman + 4-lane deinterleave + 2-burst repair + CRC32 | `ZQMA3UV4V9ZQZXY2NZENEGNAFG34MK4334RHARBNXW9A8BUT76LQHW5MP...` |
| 06.1 | Root Register | `sympy` polynomial factorization over $\mathbb{F}_{1000003}$ | `87809,323173,380583,505548,527597,544815,617452,790409,961079` |
| 07.0 | Orphan Recurrence | Order-9 recurrence search + reverse step to index 0..8 | `196,239,196,83,219,240,210,10,205` |
| 07.1 | Weighted Syntax | CYK minimum-cost, lex-min binary parse tree DP | `101\|A(B(0),D(B(D(2),C(A(1),A(B(0),...` |
| 08.0 | Unglossed Register | Prefix-free lexicon CSP propagation/backtracking + CRC32 | `N9QJSYJTE79YURXRV85QSJBZ9C26N9K6JNDPQFMJFTJ2GHWZB7GLKF3F7...` |
| 08.1 | Parity-Coupled Permutation | GF(2) bitmask RANSAC on $32\times 32$ affine map | `NJ2MNF38VQR9TEXFNRRLPRZMT9HF4NF2MECDPGWRWF4FVDYP` |
| 09.0 | Residue Mirror | Quadratic roots filtered by quadratic/cubic tags + CRT | `14263334592964408938225452658114` |
| 09.1 | Serial Operators | Affine bijection inference + reverse program execution | `9497` |
| 10.0 | Sparse Quadratic Instrument | RANSAC over 29-feature quadratic basis (no squares) mod $257$ | `17,136,24,80,158,68,254,80,0,33,0,0,0,82,0,0,0,0,219,0,36...` |
| 10.1 | Fractional Press | Exact rational arithmetic coding decoder + CRC32 | `3U229LDBWLD6ZCZMN4GAGEH4FU45TYJCCE57QQPF5JX2EP2MC696ABLRN...` |
| 11.0 | Rotated Bit Bus | Per-bit best `(source_bit, polarity)` matching over 32-bit words | `JMX735EK9LTTG2629BJD2VU4GB3JVLH8` |
| 11.1 | Parity Cathedral: Twin Choirs | Berlekamp–Welch on $S, M$ (skipping `None`) + poly sqrt mod $65537$ | `31736,200,20139,48294,21430,27587,18477,38824\|57104,...` |
| 12.0 | Prism Matrix | Label-fault permutation + RANSAC affine over $\mathbb{F}_{31}$ + CBC decrypt | `YDTMKQVPPILZ3THIKBZVCXCCW56EIPOVJKP2OVILDNFBBTBSGRPVKSX5J...` |
| 12.1 | Field of Mirrors | Prime scan in $[65000,66000]$ + affine tag + BW + poly sqrt | `65543,829,54736\|1790,52385,47222,13933,51264,54896,32233,...` |
| 13.0 | Numbered Shares | Precompute $(x^2+17x+9, x^3+3x)$ + Berlekamp–Welch ($d=11, e=9$) | `63855,31591,61542,25197,19208,21347,5152,9999,18298,36596,34928,18482` |
| 13.1 | Exponent Ledger | Lookup table dlog base 3 mod $65537$ + exponent inversion | `GNMWHM6WFAURQ25LJWQCXTSW2T7GYJEE` |
| 14.0 | Triangular Function | GF(2) triangular affine + single-quadratic-pair recovery (24-bit) | `TLDXY9R4HNHSYRYQPYZM23C3CBLGFGEW` |
| 14.1 | Projective Alphabet | RANSAC Möbius transform over $\mathbb{F}_{257}$ | `SW3XC9CSSXJXHGS845JKCSR7B7GNRYUX` |
| 15.0 | Frozen Recurrence | RANSAC order-11 recurrence mod $65537$ + 32-step forecast | `19301,38767,47965,64892,7926,60073,10952,32143,26159,2379...` |
| 15.1 | Composite-Ring Cipher | RANSAC invertible affine solve mod $2^{16}$ | `5TW5VSFXGP2QMS83T9XN25HWMDZFEHG9JN3BJXQ7NSYPA2RJ` |
| 16.0 | Column Cipher | Exhaustive $7!$ block permutation + bijection check | `ZECH3T9VSEF22GAKPXPVPWPGU6TR8YS4` |
| 16.1 | Interaction Ghost | `numpy` RANSAC exact integer regression over $\binom{6}{2}$ pairs | `1,5\|13,-5,0,14,-6,2,-15,9\|I05,I08,I09,I11,I13,I18,I22,I25...` |
| 17.0 | Carry Cipher | Linear solve for $(a, b, S_0)$ over $\mathbb{F}_{257}$ + stateful decrypt | `EVERTY387KV9MPEG92FDHBHFDWL2WNK2` |
| 17.1 | Trellis Echo | Best 5-bit parity masks + Viterbi decoding + CRC32 | `Q57FLBTZSYBTMMGMH2QGH6V8G94HPKJBHW4D6WDHPVT49M2SWZQCDTPDE...` |
| 18.0 | Integer Lifts | Reverse exact integer updates $c_i \leftarrow c_i - k \cdot c_j^2$ | `22,-24,29,20,-4,-1,10,-11` |
| 18.1 | Latent Channel | Viterbi HMM minimum-cost, lex-min path DP | `789\|GAGDCDEAGCGAEAGDDCGAGCGAEGAGCBDAGCGAGCBFFCDAEAAGCGGAE...` |

#### Solution Script / Proof of Concept

The complete, runnable solver scripts remain saved in the scratch workspace:

- `lib.py` — Outer decryption and modular linear algebra primitives
- `solve.py` — Stage 1 (`A01`–`A44`) solver and `Salt Lake Cipher.json` extractor
- `solve_ac.py` — Stage 3 (Folios 1–19) solver

Exact execution commands used:

```bash
python3 solve.py
python3 solve_ac.py
```

#### Result

Executing `solve_ac.py` after completing Folio 18 decrypted Folio 19 directly to the flag:

```text
[+] Folio 18.0 (Integer Lifts): 22,-24,29,20,-4,-1,10,-11
[+] Folio 18.1 (Latent Channel): 789|GAGDCDEAGCGAEAGDDCGAGCGAEGAGCBDAGCGAGCBFFCDAEAAGCGGAEGAGAEGAGAEEAGAGAEGEAEGAAEDCDAEEGAGAEEAGCBAEGAEEGGCHCDEAGAEHBFGC

[!!!] FOLIO 19 (TERMINAL FLAG):
BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}
```

**Flag:**

`BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}`

---

## C. Missing Information

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Referenced in the prompt, but not present in `.user_uploaded/` or the scratch directory. Formatting followed the exact Markdown template provided in the prompt instructions.
2. **Official Challenge Category:** Not explicitly stated in the original user request or uploaded JSON; inferred as Cryptography / Mathematical Cryptanalysis.
3. **Platform Acceptance Evidence:** No screenshot, score update, or platform confirmation of flag submission exists in the conversation history.
4. **Full Script Inline Listings:** `solve.py` (37 KB) and `solve_ac.py` (61 KB) are preserved verbatim on disk in the scratch directory rather than pasted inline in full to keep the writeup readable.
5. **Other CTF Challenges:** No other BYPASS CTF 2026 challenges appear in this conversation.
