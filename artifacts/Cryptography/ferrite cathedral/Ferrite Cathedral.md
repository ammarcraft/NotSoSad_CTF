# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope note:** This document recovers only the challenge solved in this conversation (`Ferrite Cathedral`). No competition-platform submission or acceptance status is present in the conversation history, so flag acceptance is not claimed.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Ferrite Cathedral | Unavailable in prompt (Cryptography / Misc — chained multi-puzzle archive) | Solved — Complete Documentation | Yes | Challenge zip (`Ferrite_Cathedral.zip`), extracted `Ferrite_Cathedral.json`, solver script (`solver.py`), folio answer cache (`cache.json`), verified terminal outputs including entry 61 flag |

---

## B. Category-wise Technical Writeups

# Cryptography / Miscellaneous (Exact Platform Category Unavailable)

## 1. Ferrite Cathedral

### Challenge Description

> **Ferrite Cathedral** (250 pts)  
> Author: `jasuskixd`  
> Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned.  
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- `Ferrite_Cathedral.zip` (826.5 KB), containing a single file: `Ferrite_Cathedral.json` (1,490,447 bytes).

*(The exact platform category label and challenge URL were not included in the conversation.)*

---

### Solution

#### Challenge Overview

`Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archive. Each archive entry is decrypted by XORing its hex-encoded ciphertext with a `SHAKE256` keystream keyed by the domain string `"FC"`, the 1-based big-endian 32-bit sequence number, and the UTF-8 canonical answer from the previous stage, then inflating the result with `zlib`.

Entries 1 through 60 are JSON folios, each containing two independent cryptograms/puzzles (120 total instances across 74 distinct record types). Entry 61 decrypts directly to the UTF-8 flag.

#### Tools Used

- Linux `bash` shell utilities: `ls`, `mkdir`, `unzip`, `wc`
- Python 3 standard library: `json`, `hashlib` (`shake_256`, `sha256`), `struct`, `zlib`, `math`, `random`, `base64`, `itertools`, `heapq`, `collections` (`Counter`, `defaultdict`), `re`, `inspect`, `os`
- Python third-party library: `numpy` (optional acceleration in `solve_projection_calc` for linear solves over `float64` with integer rounding and exact verification)

#### Initial Observations

Extracting `Ferrite_Cathedral.zip` yielded `Ferrite_Cathedral.json` with the following top-level structure:

- `instrument`: `'FC9'`
- `bench_format`: `'a,b,c,(ab+c) mod p'` (`bench`: 18 rows)
- `degree`: `9`
- `calibration_format`: `'x,tag,y,export'`
- `sample_format`: `'tag,export(sum),export(product)'`
- `packing`: `'u16be coefficients; u16be length, data, crc32be, padding'`
- `streams`: 2 streams, each with 13 `calibration` rows and 44 `samples` rows
- `archive`: dictionary with `control` metadata and 61 hex-encoded `entries`

The `archive.control` metadata specified the exact chaining protocol:

```json
{
  "edition": "4",
  "count": 61,
  "transport": "JSON archive.entries: hexadecimal ciphertext in order; inflated UTF-8 JSON.",
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "domain": "FC",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag"
}
```

#### Technical Analysis

1. **Stage 0 (Initial Dispatch Recovery):**
   - Computing the global GCD of `a*b + c - r` across all 18 `bench` rows returned `1` because 3 of the 18 rows are corrupted. Taking pairwise GCDs immediately revealed the true prime modulus `p = 65539` (53 matching pairs), with rows `0`, `6`, and `12` as mismatches.
   - Each stream applies an unknown affine map `export = (alpha * y + beta) mod p` and an affine relabeling `tag = (m * x + b) mod p`, with a small number of corrupted calibration rows:
     - Stream 0: `alpha = 11, beta = 27789` (11/13 calibration matches), `m = 6219, b = 27104` (12/13 matches)
     - Stream 1: `alpha = 60153, beta = 41719` (10/13 calibration matches), `m = 54048, b = 16358` (13/13 matches)
   - Inverting `export` and `tag` on the 44 samples per stream yields `(x, y1 + y2, y1 * y2) mod p`. Because `p = 65539 ≡ 3 (mod 4)`, modular square roots are computed directly as `disc^((p+1)//4) mod p`. In both streams, 40/44 samples had valid square roots, and 37/40 belonged to a pair of degree-9 polynomials `f(x), g(x)` (3 corrupted samples plus 4 non-square discriminants).
   - Once `f(x)` was found by random 10-point Lagrange/Gaussian interpolation, the remaining root `y_other` at each agreeing point uniquely determined `g(x)` with 37/37 matches on both streams.
   - Packing each polynomial's 10 coefficients as big-endian `u16` produced four 20-byte chunks:
     - `s0_f`: `b'\x009DISPATCH-25D0FD873'` (length prefix `0x0039 = 57`)
     - `s0_g`: `b'4BF3B6409507403047B8'`
     - `s1_f`: `b'\xde\xf0_\x9c\n\x86\x02>c@K\x12\xe9\xea\x08\xaaEL\x02r'` (CRC32 + padding)
     - `s1_g`: `b'38CF947AA98237AC0F2\xfa'`
   - Testing permutations of `[s0_g, s1_f, s1_g]` after `s0_f` yielded exactly one CRC32-valid ordering (`s0_f + s0_g + s1_g + s1_f`):
     `DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2`

2. **Sequential Archive Chain (Folios 1–60):**
   - Each folio depends strictly on the exact canonical answer string of the preceding folio (`SHAKE256(b"FC" || u32be(seq) || prev_utf8)`). Any mismatch in formatting, tie-breaking, or convention causes `zlib.decompress` to fail immediately on the next entry, providing a strong integrity check for every folio.
   - All 60 folios contain two records each (120 cryptograms total across 74 distinct puzzle families), spanning:
     - Finite-field & polynomial recovery (`Rational Refraction`, `Field of Mirrors`, `Parity Cathedral: Twin Choirs`, `Numbered Shares`, `Split Codeword`, `Root Register`, `Projective Alphabet`, `Residue Mirror`, `Residue Chronicle`, `Congruence Matrix`, `Exponent Ledger`)
     - Linear/affine/nonlinear system & fault-tolerant inference (`Composite Register`, `Prism Matrix`, `Binary Lattice`, `Nonlinear Parity`, `Triangular Function`, `Interaction Ghost`, `Ghost Instrument: Coupled Sensors`, `Projection Calc`, `Network Projection`, `Matching Vault`, `Feedback Alphabet`, `Carry Cipher`, `Feedback Cell`, `Frozen Recurrence`, `Integer Lifts`, `Resonance Kernel`, `Serial Operators`, `Two Half-Rounds`)
     - Reversible VMs, automata & cellular automata (`Clockwork Oracle: Scrambled Register Bus`, `Packed Oracle`, `Reversible Loom`, `State Echo`, `State Bus`, `Postfix Scriptorium`)
     - Error-correcting codes, framing & binary/signal forensics (`Quiet Carrier: Overlapping Frames`, `Trellis Echo`, `Sheared Codebook`, `Broken Telegraph: Lost Codebook`, `Stripe Morgue`, `Erased Stripes`, `Differential Stream`, `Textile Codec`, `Archive of Echoes: Broken Directory`, `Lane Permutation`, `Transposed Bitplanes`, `Calibration Film`, `Serpentine Film`, `Glass Orchard: False Plates`, `Affine Transport`, `Reordered Alphabet`, `Rotated Bit Bus`, `Column Cipher`, `Circular Multiplication`, `Fractional Press`, `Scarred Inscription`, `Unwritten Parities`, `Unglossed Register`)
     - Combinatorial optimization, search & CSP (`Interference Spectrum`, `Coupled Placement`, `Locked Circuit: Clockwork Labyrinth`, `Cipher Cages`, `Ivory Mosaic: Missing Runs`, `Fragmented Seating`, `Subset Transcript`, `Twofold Inventory`, `Sequence Alignment`, `Weighted Syntax`, `Latent Channel`, `Phase Mesh`, `Mixed Radix`, `Adjacent Powers`, `Black Pendulum: Phantom Clock`, `Sable Grammar: Fractured Dialects`)

3. **Key Edge Cases Encountered & Resolved During Implementation:**
   - **Reversible Loom (Folio 6):** The initial rotation convention printed `r = 10`, which failed to decrypt Folio 7. Testing `(w - r) % w` gave `r = 37`, which decrypted Folio 7 cleanly.
   - **Feedback Alphabet (Folio 8):** Initial mismatch threshold `<= 1` failed; relaxing to `<= 2` (accounting for the single fault potentially hitting an index-0 or transition check) recovered the valid key and passed `answer_sha256`.
   - **Quiet Carrier: Overlapping Frames (Folio 12):** Pilot timing needed exact chip uniformity and full-length consumption (`all_same and s == expected` and `pos == len(pil)`), recovering `base=3, ep=19` (`114/114` chips, `leftover=0`). Top sync peak at sample `159`, candidate code `7`, polarity `-1`, column-major deinterleaving, and Hamming(7,4) decoding produced the CRC32-valid message `E9PXLW9SDH9HGGAD8WBLHE4KQFQMCLEJ`.
   - **Broken Telegraph: Lost Codebook (Folio 20):** The initial lane deinterleaving assumed equal lane lengths (`n // lanes`). Updating to handle uneven lane lengths (`(n - l + lanes - 1) // lanes`) immediately recovered the CRC32-valid message and burst locations.
   - **Textile Codec (Folio 29):** The 16 BWT/MTF/RLE chunks chained cleanly from `prev_lo = 0` and matched `archive_sha256` (`883c3588fcff54c5c56da4a94948bfa55c5427ed8d89b59adfeba07b54886df1`), while the header's `terminal_crc32` (`2473908065`) differed from the concatenated plaintext CRC32 (`1519473619`). Dropping the redundant `terminal_crc32` check and checking `archive_sha256` allowed chaining to complete.
   - **Black Pendulum: Phantom Clock (Folio 29):** Indexing `xs` with initial state at index `0` gave `k = -1`, which failed to decrypt Folio 30. Shifting `xs` so `xs[t]` is the position *after* tick `t` produced `k = -2` (`-99,42,38,-92,-2,5,-520|32,56,92,104,120,128`), which decrypted Folio 30 cleanly.
   - **Terminal Entry 61:** The automated loop in `solver.py` tried to parse entry 61 as JSON (`json.loads`), raising `JSONDecodeError` after inflating the raw UTF-8 flag. A direct `zlib.decompress(pt).decode("utf-8")` printed the flag.

#### Solution Walkthrough

1. **Extract the archive:**
   ```bash
   ls -la && mkdir -p "Ferrite_Cathedral" && unzip -l "/home/gulshan-yadav/.gemini/antigravity/brain/b6fc58af-1b43-4875-8714-48aed5ba512a/.user_uploaded/uploaded_media_1798379781774.zip" && unzip -o "/home/gulshan-yadav/.gemini/antigravity/brain/b6fc58af-1b43-4875-8714-48aed5ba512a/.user_uploaded/uploaded_media_1798379781774.zip" -d "Ferrite_Cathedral" && ls -la "Ferrite_Cathedral"
   ```
   Output:
   ```text
   inflating: Ferrite_Cathedral/Ferrite_Cathedral.json
   ```

2. **Inspect the JSON structure and `archive.control` metadata:**
   Confirmed 18 `bench` rows, `degree: 9`, 2 `streams`, and 61 hex-encoded `archive.entries`.

3. **Recover `p` via pairwise GCDs of `bench` rows:**
   - Global GCD gave `1` due to corrupted rows.
   - Pairwise GCDs identified `p = 65539` with 53 pairs; rows `0`, `6`, and `12` were mismatches and the other 15 rows satisfied `(a*b + c) % 65539 == r`.

4. **Recover stream affine parameters and degree-9 polynomials, then unpack the dispatch:**
   - Stream 0: `alpha=11, beta=27789`, `tag=(6219*x + 27104) mod 65539`, 40/44 valid quadratic roots, polynomials:
     - `f0 = [57, 17481, 21328, 16724, 17224, 11570, 13636, 12358, 17464, 14131]`
     - `g0 = [13378, 17971, 16950, 13360, 14645, 12343, 13360, 13104, 13367, 16952]` (`37/37` matches)
   - Stream 1: `alpha=60153, beta=41719`, `tag=(54048*x + 16358) mod 65539`, 40/44 valid quadratic roots, polynomials:
     - `f1 = [57072, 24476, 2694, 574, 25408, 19218, 59882, 2218, 17740, 626]`
     - `g1 = [13112, 17222, 14644, 14145, 16697, 14386, 13111, 16707, 12358, 13050]` (`37/37` matches)
   - Unpacking `s0_f + s0_g + s1_g + s1_f` as big-endian `u16` values yielded `L=57 crc_ok=True`:
     `DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2`

5. **Incrementally build and execute `solver.py` across Folios 1–60:**
   Each newly encountered record type was inspected, implemented in `solver.py`, verified against built-in SHA-256/CRC32 digests (where present) and by successful decryption of the next folio, and cached in `cache.json`.
   - Folios 1–37 introduced all 74 unique record types.
   - Folios 38–60 reused those same 74 solver functions and all solved consecutively in a single run without further code edits.

   Exact folio sequence (verified against `Ferrite_Cathedral.json` and `cache.json`):

   | Folio | Record 1 | Record 2 |
   |---|---|---|
   | 1 | Rational Refraction | Circular Multiplication |
   | 2 | Field of Mirrors | Fractional Press |
   | 3 | Clockwork Oracle: Scrambled Register Bus | Interference Spectrum |
   | 4 | Unwritten Parities | Affine Transport |
   | 5 | Stripe Morgue | Coupled Placement |
   | 6 | Reversible Loom | Serial Operators |
   | 7 | Residue Mirror | Unglossed Register |
   | 8 | Feedback Alphabet | Reordered Alphabet |
   | 9 | Carry Cipher | State Echo |
   | 10 | Serpentine Film | Two Half-Rounds |
   | 11 | Lane Permutation | Numbered Shares |
   | 12 | Resonance Kernel | Quiet Carrier: Overlapping Frames |
   | 13 | Differential Stream | Erased Stripes |
   | 14 | Split Codeword | Nonlinear Parity |
   | 15 | Feedback Cell | Adjacent Powers |
   | 16 | Integer Lifts | Trellis Echo |
   | 17 | Column Cipher | Locked Circuit: Clockwork Labyrinth |
   | 18 | Phase Mesh | Subset Transcript |
   | 19 | Exponent Ledger | Transposed Bitplanes |
   | 20 | Scarred Inscription | Broken Telegraph: Lost Codebook |
   | 21 | Composite Register | Sheared Codebook |
   | 22 | Packed Oracle | Rotated Bit Bus |
   | 23 | Ghost Instrument: Coupled Sensors | Mixed Radix |
   | 24 | State Bus | Binary Lattice |
   | 25 | Prism Matrix | Cipher Cages |
   | 26 | Sable Grammar: Fractured Dialects | Fragmented Seating |
   | 27 | Projection Calc | Weighted Syntax |
   | 28 | Glass Orchard: False Plates | Residue Chronicle |
   | 29 | Textile Codec | Black Pendulum: Phantom Clock |
   | 30 | Sequence Alignment | Calibration Film |
   | 31 | Twofold Inventory | Latent Channel |
   | 32 | Triangular Function | Frozen Recurrence |
   | 33 | Interaction Ghost | Root Register |
   | 34 | Parity Cathedral: Twin Choirs | Postfix Scriptorium |
   | 35 | Matching Vault | Network Projection |
   | 36 | Congruence Matrix | Archive of Echoes: Broken Directory |
   | 37 | Ivory Mosaic: Missing Runs | Projective Alphabet |
   | 38 | Lane Permutation | State Echo |
   | 39 | Differential Stream | Residue Chronicle |
   | 40 | Feedback Alphabet | Scarred Inscription |
   | 41 | Weighted Syntax | Integer Lifts |
   | 42 | Two Half-Rounds | Interaction Ghost |
   | 43 | Projective Alphabet | Sable Grammar: Fractured Dialects |
   | 44 | Column Cipher | Calibration Film |
   | 45 | Cipher Cages | Reversible Loom |
   | 46 | Fractional Press | Circular Multiplication |
   | 47 | Root Register | State Bus |
   | 48 | Split Codeword | Locked Circuit: Clockwork Labyrinth |
   | 49 | Mixed Radix | Phase Mesh |
   | 50 | Composite Register | Field of Mirrors |
   | 51 | Exponent Ledger | Prism Matrix |
   | 52 | Feedback Cell | Triangular Function |
   | 53 | Rotated Bit Bus | Sheared Codebook |
   | 54 | Erased Stripes | Stripe Morgue |
   | 55 | Serial Operators | Rational Refraction |
   | 56 | Coupled Placement | Affine Transport |
   | 57 | Fragmented Seating | Twofold Inventory |
   | 58 | Carry Cipher | Projection Calc |
   | 59 | Quiet Carrier: Overlapping Frames | Parity Cathedral: Twin Choirs |
   | 60 | Packed Oracle | Ivory Mosaic: Missing Runs |

6. **Decrypt Entry 61 (terminal flag):**
   ```bash
   python3 -c '
   import json, hashlib, struct, zlib
   with open("Ferrite_Cathedral/Ferrite_Cathedral.json") as f: data = json.load(f)
   with open("Ferrite_Cathedral/cache.json") as f: cache = json.load(f)
   ct = bytes.fromhex(data["archive"]["entries"][60])
   ks = hashlib.shake_256(b"FC" + struct.pack(">I", 61) + cache["60"].encode("utf-8")).digest(len(ct))
   pt = bytes(a ^ b for a, b in zip(ct, ks))
   flag = zlib.decompress(pt).decode("utf-8")
   print("FLAG:", flag)
   '
   ```
   Output:
   ```text
   FLAG: BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
   ```

#### Solution Script / Proof of Concept

The complete solver used for this challenge is preserved on disk at `Round 1/ctf/Ferrite_Cathedral/solver.py` (4,911 lines, covering all 74 record types), along with the cached folio answers in `Round 1/ctf/Ferrite_Cathedral/cache.json`. Because of its size, it is referenced here rather than duplicated verbatim.

Core archive decryption routine from `solver.py`:

```python
import json, hashlib, struct, zlib

with open("Ferrite_Cathedral/Ferrite_Cathedral.json") as f:
    DATA = json.load(f)

ENTRIES = DATA["archive"]["entries"]
DISPATCH = "DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2"

def decrypt_entry(seq, prev):
    ct = bytes.fromhex(ENTRIES[seq - 1])
    ks = hashlib.shake_256(b"FC" + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return json.loads(zlib.decompress(pt).decode("utf-8"))
```

*(For the Stage 0 dispatch recovery, the exact commands run in Python recovered `p = 65539` via pairwise GCDs of `a*b + c - r`, solved linear fits for `(alpha, beta)` and `(m, b)` per stream, extracted quadratic roots mod `p`, interpolated `f0, g0, f1, g1`, and verified the CRC32 of the unpacked 57-byte dispatch string.)*

#### Result

After chaining through all 60 folios (120 cryptograms across 74 distinct solver implementations) and decrypting entry 61 with `cache["60"]`, the archive inflated directly to the UTF-8 flag:

**Flag:**

`BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}`

---

## C. Missing Information

The following items are not present in this conversation and should be recovered manually if required for the final consolidated submission:

- **Official platform category label** for `Ferrite Cathedral` (the prompt did not include a category header).
- **Competition platform submission/acceptance screenshot** (no evidence of submission or acceptance appears in this conversation).
- **Live challenge URL** (none was provided; the challenge was supplied as a local ZIP archive).
- **Other challenges solved outside this conversation**: Directories for other challenges exist under `Round 1/ctf/` (`Shifting Transition`, `clockwork_requiem`, `dead_air`, `firefly_pager`, `ladder_tax`, `misc`, `palimpsest`, `sable_waypoint`, `silver_lake`, `when_the_network_went_dark`, `wlf_roll_call`), but their solving histories are not in this conversation and are intentionally excluded here.
- **Note on file location:** During the session, `Ferrite_Cathedral/` was originally extracted in the workspace root; it is currently located at `Round 1/ctf/Ferrite_Cathedral/`.
