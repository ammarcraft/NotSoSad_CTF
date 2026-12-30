# BYPASS CTF 2026 (Online Round) — Recovered Technical Writeups

> **Note:** This document recovers and documents the challenge solved during the recorded AI-assisted session. It is intended for consolidation into the official team submission. No unverified platform acceptance claims or fabricated evidence are included.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Obsidian Lattice | Unspecified (Crypto / Miscellaneous — multi-stage archive; official category not stated in conversation) | Solved — Complete Documentation | Yes | Terminal outputs, extracted challenge JSON (`Obsidian_Lattice.json`), full solver script (`solve.py`), folio cache (`cache.json`), and final decrypted entry (`seq 55`) |

---

## B. Category-wise Technical Writeups

# Unspecified Category (Crypto / Miscellaneous)

## 1. Obsidian Lattice

### Challenge Description

> **Obsidian Lattice**
> **Points:** 200
> **Author:** jasuskixd
>
> The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- `Obsidian_Lattice.zip` (946 KB; uploaded as `media_1798378753569_2c312f86.zip`)
  - Contains `Obsidian_Lattice.json` (1,704,484 bytes, SHA-256: `97d7b22cb11d69231cd8966a990bca9e0dce7096f7e56183b6fedb6895bc0907`)

*(No URLs, remote services, or additional files were provided.)*

---

### Solution

#### Challenge Overview

`Obsidian_Lattice.json` encodes a **55-entry chained encrypted archive** (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypted using a stream cipher keyed by the domain tag `"OL"`, the big-endian 32-bit sequence number, and the previous entry's plaintext output, then compressed with `zlib`.

The challenge proceeds in two major phases:

1. **Bootstrap (`DISPATCH` recovery):** Recover an unknown prime modulus $p$, reverse corrupted affine calibration maps on two data streams, interpolate noisy sum and product polynomials $S(x)$ and $R(x)$ over $\mathbb{F}_p$, factor them back into the original polynomials $P(x)$ and $Q(x)$, unpack their coefficients, and verify the CRC32 to obtain the initial dispatch string.
2. **Chained Archive (Folios 1–54 → Entry 55):** Use the dispatch string to decrypt Folio 1. Each of Folios 1–54 contains two independent technical cryptograms whose canonical answers (joined by `\n`, no trailing LF) form the key input to decrypt the next entry. Decrypting Entry 55 yields the UTF-8 flag.

#### Tools Used

- Linux bash shell with `unzip`, `find`, `wc`, `ls`, `sha256sum`
- `python3` (standard library: `json`, `math`, `hashlib`, `struct`, `zlib`, `base64`, `re`, `random`, `itertools`, `heapq`, `fractions`, `collections`, `os`, `sys`)
- `numpy` (version `2.5.4`) — used for vectorized grid simulation (`Black Pendulum: Phantom Clock`), spread-spectrum correlation (`Quiet Carrier: Overlapping Frames`), and root evaluation (`Root Register`)
- *(Note: `gcc` was checked at `/usr/bin/gcc` during solving, though the final solver ran entirely in Python + NumPy.)*

#### Initial Observations

Extracting `Obsidian_Lattice.zip` produced a single JSON file with the following top-level keys:

| Key | Value / Summary |
|---|---|
| `instrument` | `"FC9"` |
| `bench_format` | `"a,b,c,(ab+c) mod p"` |
| `bench` | 18 rows of `[a, b, c, r]` (max value `63402`) |
| `degree` | `9` |
| `calibration_format` | `"x,tag,y,export"` |
| `sample_format` | `"tag,export(sum),export(product)"` |
| `packing` | `"u16be coefficients; u16be length, data, crc32be, padding"` |
| `streams` | 2 streams, each with 13 `calibration` rows and 44 `samples` rows |
| `archive` | Dict containing `control` metadata and `entries` (55 hex-encoded ciphertexts) |

The `archive.control` specification defined the exact decryption chain:

```json
{
  "edition": "4",
  "count": 55,
  "transport": "JSON archive.entries: hexadecimal ciphertext in order; inflated UTF-8 JSON.",
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "domain": "OL",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag"
}
```

#### Technical Analysis

1. **Modulus recovery with outliers:** Computing $\gcd$ across all 18 rows of `ab + c - r` directly returned `1` due to corrupted bench rows. Computing pairwise GCDs revealed `65539` occurring 66 times (matching $\binom{12}{2}$ or subsets of the 15 clean rows). Verifying `65539` confirmed it is prime and matches 15 of 18 rows (corrupted rows: indices `0`, `6`, `12`).
2. **Corrupted affine calibrations:** For each stream, Gaussian elimination over subsets of calibration rows recovered two exact affine relations modulo $p = 65539$:
   - Export map: $\text{export} \equiv c_0 + c_1 y \pmod{65539}$ (11/13 rows matched per stream)
     - Stream 0: $c_0 = 29412,\; c_1 = 5787$ (outliers: indices `9, 12`)
     - Stream 1: $c_0 = 18135,\; c_1 = 57495$ (outliers: indices `7, 8`)
   - Tag map: $\text{tag} \equiv a + b x \pmod{65539}$ (12/13 rows matched per stream)
     - Stream 0: $a = 15766,\; b = 28084$ (outlier: index `4`)
     - Stream 1: $a = 5544,\; b = 11323$ (outlier: index `12`)
3. **Noisy polynomial recovery and quadratic factorization:** Inverting the affine maps gave 44 `(x, S(x))` and `(x, R(x))` samples per stream, where $S = P + Q$ (degree 9) and $R = PQ$ (degree 18). Using RANSAC with Lagrange interpolation over $\mathbb{F}_{65539}$ recovered exact polynomials matching **37/44** samples in every case (7 corrupted samples per stream).
   Because $p = 65539 \equiv 3 \pmod 4$, computing the discriminant polynomial $D(x) = S(x)^2 - 4R(x)$ and taking its polynomial square root $W(x)$ from highest degree downward (using $a^{(p+1)/4} \bmod p$ for the leading coefficient) factored the polynomials into:
   $$P(x) = \frac{S(x) + W(x)}{2}, \qquad Q(x) = \frac{S(x) - W(x)}{2}$$
4. **Payload unpacking and CRC32 check:** Serializing the low-to-high coefficients as big-endian `u16` values yielded:
   - Stream 0 $P$: `003944495350415443482d354138463743343344` (`length = 57`, ASCII `DISPATCH-5A8F7C43D`)
   - Stream 0 $Q$: `4635464142364234413142353536304546443537` (`F5FAB6B4A1B5560EFD57`)
   - Stream 1 $Q$: `33424246434234413334383832373630363242e3` (`3BBFCB4A3488276062B`, followed by first byte of CRC32: `e3`)
   - Stream 1 $P$: `cdb31d...` (remaining CRC32 bytes: `cdb31d`)
   - Concatenated 57-byte dispatch string: `DISPATCH-5A8F7C43DF5FAB6B4A1B5560EFD573BBFCB4A3488276062B`
   - Verified CRC32: `0xe3cdb31d` (exact match).
5. **Sequential archive chain:** Decrypting each folio required solving two independent cryptograms and joining their canonical answers with `\n` (no trailing newline). Because each folio's key depends on `SHAKE256(b"OL" + struct.pack(">I", seq) + prev.encode("utf-8"))` followed by `zlib.decompress`, any single-character error immediately fails zlib header/checksum validation — providing strict verification at every step.

#### Solution Walkthrough

1. **Extract and inspect the archive:**
   Unzipped `Obsidian_Lattice.zip` into the scratch working directory and inspected the JSON schema, bench rows, streams, and `archive.control`.

   ```bash
   mkdir -p "/home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/scratch/obsidian" && \
   unzip -o "/home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/.user_uploaded/media_1798378753569_2c312f86.zip" \
     -d "/home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/scratch/obsidian"
   ```

2. **Recover the prime modulus $p$:**
   Pairwise GCD of `a*b + c - r` over `bench` produced `65539` with frequency `66`:

   ```text
   max value in bench: 63402
   Pairwise gcds > max_v: [(65539, 66), (262156, 15), (196617, 5), (131078, 4), ...]
   p = 65539, is_prime = True
   ```

   15 of 18 bench rows satisfied `(a*b + c) % 65539 == r` (corrupted rows: `0`, `6`, `12`).

3. **Recover affine export and tag calibrations:**
   Tested linear models over subsets of calibration rows modulo `65539`:

   ```text
   Stream 0: export = 29412 + 5787*y (11/13);  tag = 15766 + 28084*x (12/13)
   Stream 1: export = 18135 + 57495*y (11/13); tag = 5544  + 11323*x (12/13)
   ```

4. **Interpolate $S(x), R(x)$ with RANSAC and factor into $P(x), Q(x)$:**
   Recovered degree-9 `S(x)` and degree-18 `R(x)` for both streams (each with `37/44` inliers):

   ```text
   Stream 0:
     S(x) = [18030, 35466, 38278, 33672, 33913, 28522, 30318, 30332, 35192, 26747]
     R(x) = [41376, 34107, 44339, 52532, 45296, 61381, 20797, 29912, 47508, 42420, 62227, 15355, 64378, 36321, 55772, 25739, 39897, 5662, 63399]
   Stream 1:
     S(x) = [242, 24519, 49615, 53021, 22170, 13739, 52687, 2047, 40799, 3073]
     R(x) = [13721, 444, 59069, 21883, 44588, 57015, 7552, 11333, 26475, 41596, 65325, 48857, 7525, 22456, 27518, 38142, 32571, 18735, 15519]
   ```

   Computing $W = \sqrt{S^2 - 4R} \pmod{65539}$ and extracting $(S \pm W)/2$ yielded the 57-byte dispatch string and verified its CRC32:

   ```text
   Length: 57 Expected: 57
   Message: DISPATCH-5A8F7C43DF5FAB6B4A1B5560EFD573BBFCB4A3488276062B
   CRC32: e3cdb31d
   ```

5. **Decrypt Folio 1 and iteratively build `solve.py` through Folio 54:**
   Built `solve.py` (6,566 lines total) with one solver per cryptogram record type, verifying each step by decrypting and zlib-inflating the subsequent folio. Progress was cached in `cache.json` after Folio 26 so later runs resumed cleanly.

   *(Notable debugging adjustment that resolved a chain failure:)* On **Folio 4 (`Black Pendulum: Phantom Clock`)**, the initial simulation indexed `xs` with the initial position at `xs[0]` (producing `k = 0`), which failed zlib decompression on Entry 5. Indexing `xs[t]` as the position **after** tick `t`'s update shifted the clock offset to `k = -1` and immediately unlocked Entry 5.

   Complete list of all **54 folios** solved in sequence (**94 distinct cryptogram types**; Folios 48–54 repeated previously implemented types):

   | Folio | Cryptogram 1 | Cryptogram 2 |
   |---|---|---|
   | 1 | Differential Stream | Residue Chronicle |
   | 2 | State Bus | Network Projection |
   | 3 | Split Codeword | Adjacent Powers |
   | 4 | Black Pendulum: Phantom Clock | Stripe Morgue |
   | 5 | Transposed Bitplanes | Reversible Loom |
   | 6 | Serpentine Film | Ivory Mosaic: Missing Runs |
   | 7 | Subset Transcript | Overlapping Export |
   | 8 | Glass Orchard: False Plates | Matching Vault |
   | 9 | Composite Register | Resonance Kernel |
   | 10 | State Echo | Orphan Recurrence |
   | 11 | Column Cipher | Threefold Budget |
   | 12 | Erased Stripes | Parity Cathedral: Twin Choirs |
   | 13 | Calibration Film | Reservoir Relay |
   | 14 | Projection Calc | Unglossed Register |
   | 15 | Interaction Ghost | Frozen Recurrence |
   | 16 | Archive of Echoes: Broken Directory | Rational Refraction |
   | 17 | Interference Spectrum | Binary Lattice |
   | 18 | Clockwork Oracle: Scrambled Register Bus | Balanced Severance |
   | 19 | Congruence Matrix | Packed Oracle |
   | 20 | Triangular Function | Carry Cipher |
   | 21 | Prism Matrix | Composite-Ring Cipher |
   | 22 | Polyform Foundry | Perspective Survey |
   | 23 | Circular Multiplication | Weighted Syntax |
   | 24 | Trellis Echo | Locked Circuit: Clockwork Labyrinth |
   | 25 | Integer Lifts | Textile Codec |
   | 26 | Parity-Coupled Permutation | Twofold Inventory |
   | 27 | Sable Grammar: Fractured Dialects | Field of Mirrors |
   | 28 | Exponent Ledger | Mosaic of Salt: Damaged Tesserae |
   | 29 | Signed Road Register | Unwritten Parities |
   | 30 | Phase Mesh | Hidden Dendrite |
   | 31 | Feedback Cell | Feedback Alphabet |
   | 32 | Circular Bloom: Repeated Islands | Affine Transport |
   | 33 | Lane Permutation | Nonlinear Parity |
   | 34 | Sequence Alignment | Numbered Shares |
   | 35 | Ghost Instrument: Coupled Sensors | Sheared Codebook |
   | 36 | Rotated Bit Bus | Latent Channel |
   | 37 | Causal Order | Mixed Radix |
   | 38 | Residue Mirror | Two Half-Rounds |
   | 39 | Reordered Alphabet | Sparse Quadratic Instrument |
   | 40 | Scarred Inscription | Cipher Cages |
   | 41 | Drifted Public Clocks | Mutual Preference |
   | 42 | Postfix Scriptorium | Coupled Placement |
   | 43 | Extension Field Bus | Broken Telegraph: Lost Codebook |
   | 44 | Serial Operators | Projective Alphabet |
   | 45 | Fragmented Seating | Fracture Plane |
   | 46 | Quiet Carrier: Overlapping Frames | Fractional Press |
   | 47 | Root Register | Sealed Cargo |
   | 48 | State Bus | Locked Circuit: Clockwork Labyrinth |
   | 49 | Affine Transport | Drifted Public Clocks |
   | 50 | Sheared Codebook | Orphan Recurrence |
   | 51 | Matching Vault | Serial Operators |
   | 52 | Sequence Alignment | Residue Mirror |
   | 53 | Packed Oracle | Extension Field Bus |
   | 54 | Mosaic of Salt: Damaged Tesserae | Stripe Morgue |

   Summary of solving techniques implemented across the 94 cryptogram types:
   - **Algebra, fields & rings:** Gaussian elimination and matrix inversion over $\mathbb{F}_p$, $\mathbb{F}_{2^8}$ (mod $x^8+x^4+x^3+x+1$), $\mathbb{Z}/2^{16}\mathbb{Z}$, and GF(2); CRT with outlier-tolerant RANSAC; Tonelli–Shanks & polynomial square roots; Möbius/projective maps; discrete log inversion; quadratic/linear congruence fitting; sparse quadratic regression; mixed-radix decoding.
   - **Coding theory & error correction:** Berlekamp–Welch decoding (`Split Codeword`, `Stripe Morgue`, `Parity Cathedral`, `Field of Mirrors`, `Numbered Shares`); Hamming(7,4) decoding with permuted/inverted bit planes (`Sheared Codebook`); Viterbi trellis decoding (`Trellis Echo`); canonical Huffman burst-error repair (`Broken Telegraph: Lost Codebook`); RAID-style XOR stripe recovery (`Erased Stripes`); BWT + MTF + RLE recovery (`Textile Codec`); delta/XOR framing with replica filtering (`Differential Stream`, `Archive of Echoes`).
   - **Reverse engineering, automata & VMs:** Mealy machine inference (`State Bus`, `State Echo`); reversible register VM bus/opcode/packing recovery (`Clockwork Oracle`, `Packed Oracle`); postfix expression VM inference (`Postfix Scriptorium`); reversible cellular automaton rewinding (`Reversible Loom`); GF(2) ANF degree-2 S-box recovery (`Nonlinear Parity`).
   - **Signal processing, images & geometry:** Fixed-point pendulum simulation with clock shift (`Black Pendulum`); FIR kernel deconvolution with circular rotation (`Resonance Kernel`); DSSS chip-timing & pilot despreading (`Quiet Carrier`); 24-bit BMP fiducial lattice alignment & LSB XOR extraction (`Glass Orchard`); PPM tile assembly (`Mosaic of Salt`); PPM calibration nibbles (`Calibration Film`); rational homography (`Perspective Survey`).
   - **Combinatorial optimization & DP:** 3D knapsack branch-and-bound (`Threefold Budget`); weighted graph coloring (`Interference Spectrum`); balanced min-cut with quotas (`Balanced Severance`); meet-in-the-middle (`Subset Transcript`, `Twofold Inventory`); nonogram solver (`Ivory Mosaic`); polyform exact cover (`Polyform Foundry`); Killer-Sudoku-like cages (`Cipher Cages`); minimum-cost flow with Johnson potentials (`Reservoir Relay`); minimum-weight polygon triangulation (`Fracture Plane`); QAP placement (`Coupled Placement`); stable matching (`Mutual Preference`); CYK parse tree (`Weighted Syntax`); sequence alignment (`Sequence Alignment`); Viterbi HMM (`Latent Channel`); state-space Dijkstra (`Clockwork Labyrinth`); bin packing with incompatibilities (`Sealed Cargo`); precedence + moment chronology (`Causal Order`).
   - **Linguistics, graphs & assembly:** Morphological segmentation & gloss alignment (`Sable Grammar`); prefix-free variable-length lexicon inference (`Unglossed Register`); circular de Bruijn assembly with paired bridges (`Circular Bloom`); ultrametric hierarchical clustering (`Hidden Dendrite`); phase/offset recovery with outliers (`Signed Road Register`, `Phase Mesh`); edit-distance consensus (`Scarred Inscription`).

6. **Decrypt final entry (`seq 55`):**
   Running the completed solver produced:

   ```text
   [folio 47] OK (2 cryptograms)
   [folio 48] OK (2 cryptograms)
   [folio 49] OK (2 cryptograms)
   [folio 50] OK (2 cryptograms)
   [folio 51] OK (2 cryptograms)
   [folio 52] OK (2 cryptograms)
   [folio 53] OK (2 cryptograms)
   [folio 54] OK (2 cryptograms)

   === FINAL (seq 55) ===
   BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
   ```

#### Solution Script / Proof of Concept

The complete solver script used in this session is saved at:
`/home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/scratch/obsidian/solve.py` (6,566 lines, containing all 94 solver functions in `SOLVERS` plus the archive chaining driver).

Key decryption primitive used for every entry `seq` (`1..55`):

```python
def decrypt_entry(entries, seq_1based, previous_str):
    ct = bytes.fromhex(entries[seq_1based - 1])
    ks = hashlib.shake_256(
        b"OL" + struct.pack(">I", seq_1based) + previous_str.encode("utf-8")
    ).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")
```

To reproduce from scratch using the saved script (with cached intermediate folio keys in `cache.json`):

```bash
python3 /home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/scratch/obsidian/solve.py
```

#### Result

Entry 55 decrypted cleanly via `SHAKE256("OL" || 0x00000037 || folio_54_answers)` and `zlib.decompress` to the exact UTF-8 flag below. Every folio from 1 through 54 passed strict downstream zlib decompression, and individual cryptograms verified their embedded SHA-256 / CRC32 checks where provided.

*(No competition platform submission/acceptance confirmation is present in this conversation history.)*

**Flag:**

`BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}`

---

## C. Missing Information

The following items are not present in this conversation and should be added manually if required for the final team submission:

1. **Official challenge category:** The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the official CTF category label.
2. **Last year's reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the instructions but was not attached to this conversation, so formatting followed Section 3 of the prompt directly.
3. **Platform acceptance evidence:** No screenshot or confirmation of flag acceptance on the CTF scoreboard exists in this conversation.
4. **Screenshots:** No screenshots were captured or attached during solving; all verification evidence consists of terminal outputs, `Obsidian_Lattice.json`, `cache.json`, and `solve.py`.
5. **Other challenges:** No other BYPASS CTF 2026 challenges appear in this conversation history. (If other challenges were solved in separate conversations or tools, they should be merged separately.)
