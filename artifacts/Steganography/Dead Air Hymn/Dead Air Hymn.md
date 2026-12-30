# BYPASS CTF 2026 — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Dead Air Hymn | Steganography / Audio Cryptography | Solved — Partial Documentation | Yes (`BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}`) | Full RIFF/archive extraction, Records 1–55 verified in Python (`arc.py`, `solve_01.py`–`solve_54.py`, `chain_state.json`); initial audio DTMF dispatch seed was supplied via handoff from prior session; no platform submission confirmation present |

---

## B. Category-wise Technical Writeups

# Steganography / Audio Cryptography

## 1. Dead Air Hymn

### Challenge Description

Original competition platform description text is **unavailable** in this conversation. From the challenge handoff metadata:

- **Author:** `jasuskixd`
- **Category:** Steganography / Audio Cryptography
- **Points:** 200

**Provided Resources:**
- `Dead_Air_Hymn.wav` (6,391,070 bytes; PCM signed 16-bit, stereo, 8,000 Hz, 421,349 frames, 52.668625 s; uploaded in this session as `uploaded_media_1798289236337.wav`)

---

### Solution

#### Challenge Overview

`Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds:

1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers (`DABCA1`), and CRC verification (documented via `nrly` chunk; recovered prior to this session as `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762`).
2. A 55-record encrypted archive stored in the low nibbles of little-endian 16-bit samples inside a custom RIFF chunk (`nARC`), indexed by JSON metadata in the `nIDX` chunk.

Each record `1..54` contains two independent computational, mathematical, signal-processing, or combinatorial tasks whose canonical serialized answers must be joined with `\n` (no trailing LF) to derive the `SHAKE256` keystream for record `seq + 1`. Record `55` (66 bytes) decrypts and inflates to the UTF-8 flag.

#### Tools Used

- Python `3.14.10`
- Standard library: `struct`, `zlib`, `hashlib`, `json`, `base64`, `wave`, `io`, `itertools`, `fractions`, `collections`, `random`, `math`, `os`
- Third-party Python libraries actually used: `numpy`, `scipy` (`scipy.optimize.linprog`, `scipy.optimize.milp`), `sympy`

*(Note: `z3`, `ortools`, `pulp`, and `cvxpy` were checked and were not installed in the environment.)*

#### Initial Observations

Parsing the RIFF/WAVE header of `Dead_Air_Hymn.wav` revealed five chunks:

| Chunk | Offset | Size (bytes) | Purpose |
|---|---:|---:|---|
| `fmt ` | 20 | 16 | Standard PCM WAV format header |
| `nrly` | 44 | 256 | JSON metadata describing the differential DTMF radio protocol |
| `data` | 308 | 1,685,396 | Stereo 16-bit PCM audio samples |
| `nIDX` | 1,685,712 | 497 | JSON archive transport and key-derivation specification |
| `nARC` | 1,686,218 | 4,704,852 | Encrypted 55-record archive payload |

**`nrly` chunk JSON:**

```json
{"model":"NR2","pilot":"0123456789ABCDEF","nominal_samples":600,"packet_samples":[480,600],"sync":"DABCA1","length_digits":3,"line":"DTMF","fec":"Hamming(7,4)/column/MSB","packet":"NR|idx:u8|total:u8|stream_crc:u32be|len:u8|data|crc:u32be","stream":"zlib"}
```

**`nIDX` chunk JSON:**

```json
{
  "edition": "4",
  "count": 55,
  "transport": "RIFF nARC payload: little-endian u16 samples; low nibble each; high nibble first; reconstructed stream of u32le length | ciphertext in order. Inflated NRC4 + repeated u32le length | UTF-8 JSON.",
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "domain": "DH",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag"
}
```

#### Technical Analysis

1. **`nARC` Extraction:** Reading the 4,704,852-byte `nARC` payload as little-endian unsigned 16-bit integers (`<u2`) and masking the low nibble (`& 0xF`) yields 2,352,426 nibbles. Packing consecutive nibble pairs (high nibble first) reconstructs a `1,176,213`-byte stream consisting of 55 length-prefixed (`u32le`) ciphertexts with **zero leftover bytes**.
2. **Chained Key Derivation:** For 1-based record number `seq`, the decryption keystream is:
   ```text
   seed = b"DH" + struct.pack(">I", seq) + prev_str.encode("utf-8")
   keystream = SHAKE256(seed).digest(len(ciphertext))
   ```
   XORing `ciphertext` with `keystream` yields a `zlib` stream (header `78da` on all verified records). Inflating produces either:
   - For records `1..54`: `b"NRC4"` followed by repeated `(u32le length, UTF-8 JSON)` task items.
   - For record `55`: the UTF-8 flag string.
3. **Key Dependency & Strict Canonicalization:** Any single mismatch in a record's canonical answer serialization (ordering, separators, or inclusion/exclusion of IDs) breaks the entire downstream chain because `SHAKE256` acts as a cryptographic PRF.
4. **Critical Debugging Finding (Record 19 → Record 20):**
   - When Record 19 was first solved, **Item 0 (`Relative Datum`)** yielded:
     - True beacon: `(505, -335, -299)` (17 matching stations)
     - Coherent false beacon: `(798, -110, -11)` (15 matching stations, directly verified against `F0` stations `S03` and `S14`)
     - 18 corrupted ties (`01T02,01T07,01T11,03T02,03T07,03T11,12T02,12T07,12T11,14T02,14T07,14T11,23T02,23T07,23T11,34T02,34T07,34T11`)
     - 3 individually altered readings (`S01`, `S12`, `S19`)
   - Supplying only the 3 altered readings (`S01,S12,S19`) produced decrypted header `4d43` and failed zlib inflation.
   - Auditing the station groups showed that **all 18 non-true-beacon stations** (the 15 false-beacon stations plus the 3 altered readings) must be included in the `corrupted range IDs` field:
     `S01,S02,S03,S04,S09,S10,S11,S12,S14,S16,S17,S18,S19,S26,S27,S29,S31,S32`.
   - Item 1 (`Spectrum Card`) was exact on the first attempt (624/640 = 0.975 clock ratio, 32 tone pairs recovered via Goertzel/FFT with max error 0.266 Hz, payload `SGGYQZEP856HNJ2VUCAYC5SEPFPKCNZ4SRVGSDQ4GL7JSGHBRL5H38Y7BAGM2369` verified by sync `SEPDXP` and CRC32 at `start=234, d0=624, d1=702`).
   - Switching Item 0's range ID list from 3 to 18 immediately yielded zlib header `78da` for Record 20 (1,723 bytes ciphertext → 4,039 bytes inflated `NRC4`).

#### Solution Walkthrough

1. **Inspect RIFF chunks and verify environment:**
   Parsed `fmt `, `nrly`, `data`, `nIDX`, and `nARC` chunks from `Dead_Air_Hymn.wav`. Verified `numpy`, `scipy`, and `sympy` availability.
2. **Extract all 55 ciphertexts and confirm exact framing:**
   Implemented `extract_records()` and `decrypt_record()` in `arc.py` and verified exact consumption of all `1,176,213` reconstructed bytes (`0` leftover bytes).
3. **Independently reproduce Records 1–18 from the dispatch seed:**
   Using `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762` (recovered in the prior session from the differential DTMF stream), solved Records 1–18 sequentially via `solve_01.py`–`solve_18.py`, confirming each matched handoff checkpoints (e.g., Record 3 initial cell `60789`, Record 6 prime `65543`, Record 7 QAP optimum `7272`, Record 9 coloring cost `998`, Record 10 FIR kernel `[1, 1, 2, -2, -3, -3, 3, 3, -3]`, bias `-20`, rotation `22`, Record 15 `9T65VWS9A3QEL84LRCXEU4657Q25C8CW`, Record 16 `XKR4UMP9WCK5562QC4JSTB8DXS2TSW4YJB3NLNMXBJGZZHXQ`, Record 17 `a=118, b=103, S0=189`, Record 18 optimum `1326, period=10, a=151, IV=165`).
4. **Solve Record 19 and resolve the Record 20 decryption failure:**
   - Instrumented Records 18, 19, and 20 key derivation to confirm `decrypt_record()` matched `nIDX` literally (`b"DH" || u32be(seq) || prev_utf8`).
   - Audited all 35 stations in `Relative Datum` against the recovered global frame transforms:
     - `true (17): S00,S05,S06,S07,S08,S13,S15,S20,S21,S22,S23,S24,S25,S28,S30,S33,S34`
     - `false (15): S02,S03,S04,S09,S10,S11,S14,S16,S17,S18,S26,S27,S29,S31,S32`
     - `bad (3): S01,S12,S19`
   - Confirmed `false+bad(18)` produced valid zlib header `78da` and decompressed Record 20 (`4,039` bytes, `NRC4`).
5. **Solve Records 20–54 sequentially:**
   Wrote dedicated solvers `solve_20.py` through `solve_54.py` reusing shared finite-field helpers in `gf.py` (Gaussian elimination, polynomial division, Berlekamp–Welch decoding, interpolation). Notable task families included:
   - **Signal Processing & Audio:** `Spectrum Card`, `Phantom Choir: Detuned Pilot`, `Quadrature Watermark`, `Chirp Alphabet`, `Differential Phase`, `Quiet Carrier: Overlapping Frames` (spread-spectrum despreading + Hamming(7,4) FEC).
   - **Image & Bioinformatics:** `Mosaic of Salt: Damaged Tesserae`, `Three-Plane Watermark`, `Glass Orchard: False Plates` (BMP fiducial lattice), `Cold Constellation: Twin Plates` (2D similarity alignment), `Circular Bloom: Repeated Islands` (de Bruijn graph assembly from 17-mer reads with paired-read bridges), `Scarred Inscription`.
   - **Crypto / Algebra / Coding:** Berlekamp–Welch & rational reconstruction over `F_65537`/`F_65543`/`F_257`, `Field of Mirrors` / `Parity Cathedral: Twin Choirs` (factoring `S(x)^2 - 4M(x)`), `Textile Codec` (BWT + MTF + RLE), `Archive of Echoes: Broken Directory`, `Stripe Morgue`, `Binary Lattice` (GF(2) affine with noise), `Nonlinear Parity` (degree-2 ANF over GF(2)), `Packed Oracle` & `Clockwork Oracle` (reversible VM reversing + bus/opcode recovery), `Reversible Loom` (cellular automaton rewinding), `Trellis Echo` (Viterbi convolutional decoding), `Residue Chronicle` / `Residue Mirror` / `Congruence Matrix` (CRT).
   - **Combinatorial & Formal Systems:** `Polyform Foundry`, `Cipher Cages`, `Ivory Mosaic: Missing Runs` (24×24 nonogram), `Coupled Placement` (QAP), `Balanced Severance`, `Sealed Cargo`, `Twofold Inventory` / `Subset Transcript` (meet-in-the-middle), `Causal Order`, `Fragmented Seating`, `Weighted Syntax` (CYK), `Sequence Alignment`, `Latent Channel` (Viterbi), `Sable Grammar: Fractured Dialects`, `Unglossed Register`, `Postfix Scriptorium`.
   - **Verification:** Each record's answer list was validated by decrypting, inflating, and checking `NRC4` framing of the next record before saving to `chain_state.json`.
6. **Decrypt Record 55 (Terminal Flag):**
   Solving Record 54 (`Perspective Survey`: `7,3`; `Sequence Alignment`: optimal cost `165`, 102 operations) produced the keystream for Record 55 (66 bytes), which decrypted and inflated directly to the UTF-8 flag.

#### Complete 55-Record Archive Summary

| Record | Ciphertext (B) | Task Items |
|---:|---:|---|
| 1 | 1,840 | Polyform Foundry \| Interaction Ghost |
| 2 | 1,338 | Numbered Shares \| Rational Refraction |
| 3 | 88,634 | Serial Operators \| Mosaic of Salt: Damaged Tesserae |
| 4 | 1,473 | Cipher Cages \| Broken Telegraph: Lost Codebook |
| 5 | 2,027 | Serpentine Film \| Column Cipher |
| 6 | 3,484 | Field of Mirrors \| Lane Permutation |
| 7 | 8,570 | Coupled Placement \| State Echo |
| 8 | 1,006 | Exponent Ledger \| Interference Spectrum |
| 9 | 2,562 | Fractional Press \| Matching Vault |
| 10 | 2,144 | Resonance Kernel \| Ivory Mosaic: Missing Runs |
| 11 | 5,307 | Unwritten Parities \| Mixed Radix |
| 12 | 619 | Integer Lifts \| Root Register |
| 13 | 1,775 | Sequence Alignment \| Masked Parity Volume |
| 14 | 11,527 | Split Codeword \| Shifted Scanlines |
| 15 | 196,779 | Triangular Function \| Phantom Choir: Detuned Pilot |
| 16 | 1,184 | Perspective Survey \| Weighted Syntax |
| 17 | 2,349 | Projection Calc \| Carry Cipher |
| 18 | 2,744 | Threefold Budget \| Feedback Alphabet |
| 19 | 147,210 | Relative Datum \| Spectrum Card |
| 20 | 1,723 | Eight-Lane Stegogram \| Signed Road Register |
| 21 | 1,905 | Erased Stripes \| Adjacent Powers |
| 22 | 1,180 | Two Half-Rounds \| Projective Alphabet |
| 23 | 14,144 | Phase Mesh \| Nonlinear Parity |
| 24 | 8,929 | Three-Plane Watermark \| Textile Codec |
| 25 | 2,680 | Drifted Public Clocks \| Rotated Bit Bus |
| 26 | 1,457 | Causal Order \| Fragmented Seating |
| 27 | 1,399 | Black Pendulum: Phantom Clock \| Sealed Cargo |
| 28 | 15,774 | Packed Oracle \| Twofold Inventory |
| 29 | 20,925 | Quadrature Watermark \| Archive of Echoes: Broken Directory |
| 30 | 13,945 | Frozen Recurrence \| Cold Constellation: Twin Plates |
| 31 | 61,072 | Reversible Loom \| Quiet Carrier: Overlapping Frames |
| 32 | 3,451 | Residue Chronicle \| Balanced Severance |
| 33 | 17,574 | Clockwork Oracle: Scrambled Register Bus \| Composite Register |
| 34 | 1,202 | Feedback Cell \| Residue Mirror |
| 35 | 17,531 | Chirp Alphabet \| Latent Channel |
| 36 | 3,208 | Reordered Alphabet \| Subset Transcript |
| 37 | 11,992 | Prism Matrix \| Sable Grammar: Fractured Dialects |
| 38 | 12,607 | Hidden Dendrite \| Parity Cathedral: Twin Choirs |
| 39 | 3,972 | Circular Multiplication \| Trellis Echo |
| 40 | 2,082 | Overlapping Export \| Binary Lattice |
| 41 | 357,311 | Glass Orchard: False Plates \| Unglossed Register |
| 42 | 20,363 | Circular Bloom: Repeated Islands \| Scarred Inscription |
| 43 | 27,749 | Differential Phase \| Drift Register |
| 44 | 1,447 | State Bus \| Congruence Matrix |
| 45 | 7,066 | Network Projection \| Sheared Codebook |
| 46 | 9,847 | Ghost Instrument: Coupled Sensors \| Stripe Morgue |
| 47 | 4,273 | Anonymous Scans \| Postfix Scriptorium |
| 48 | 4,377 | Drift Register \| Cipher Cages |
| 49 | 1,926 | Eight-Lane Stegogram \| Masked Parity Volume |
| 50 | 12,271 | State Echo \| Frozen Recurrence |
| 51 | 6,368 | Stripe Morgue \| Congruence Matrix |
| 52 | 4,917 | Residue Mirror \| Unwritten Parities |
| 53 | 15,503 | Packed Oracle \| Reversible Loom |
| 54 | 1,185 | Perspective Survey \| Sequence Alignment |
| 55 | 66 | **Terminal Flag** |

#### Solution Script / Proof of Concept

Core extraction and decryption library (`arc.py`):

```python
import struct, zlib, hashlib, json, os, numpy as np

WAV_PATH = "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/.user_uploaded/uploaded_media_1798289236337.wav"
DISPATCH = "DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762"

def extract_records():
    with open(WAV_PATH, "rb") as f:
        f.seek(1686218)
        raw = f.read(4704852)
    arr = np.frombuffer(raw, dtype="<u2")
    nibbles = (arr & 0xF).astype(np.uint8)
    data = ((nibbles[0::2] << 4) | nibbles[1::2]).tobytes()
    recs = []
    off = 0
    while off < len(data) and len(recs) < 55:
        (ln,) = struct.unpack_from("<I", data, off)
        off += 4
        recs.append(data[off:off+ln])
        off += ln
    assert len(recs) == 55
    return recs

def decrypt_record(recs, seq, prev_str):
    ct = recs[seq - 1]
    seed = b"DH" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt_z = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(pt_z)
    if pt[:4] == b"NRC4":
        off = 4
        items = []
        while off < len(pt):
            (ln,) = struct.unpack_from("<I", pt, off)
            off += 4
            raw_item = pt[off:off+ln]
            off += ln
            try:
                items.append(json.loads(raw_item.decode("utf-8")))
            except Exception:
                items.append(raw_item)
        return items if len(items) > 1 else items[0]
    return pt.decode("utf-8")
```

All 54 individual record solvers (`solve_01.py` through `solve_54.py`), finite-field helper (`gf.py`), record dumper (`dump_rec.py`), and persisted state (`chain_state.json`) are stored locally in:
`/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch/`

#### Result

After solving Record 54 and running `solve_54.py`, Record 55 decrypted and inflated cleanly to the terminal UTF-8 flag:

```text
Item 0: 7,3
Item 1 cost: 165 ops len: 102

===========================================
FINAL FLAG (RECORD 55):
'BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}'
===========================================
```

*(Note: Competition platform submission and acceptance were not performed or recorded in this conversation.)*

**Flag:**

`BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}`

---

## C. Missing Information

The following items are unavailable in this conversation and should be recovered manually if required for the final team submission:

1. **Original challenge description:** The verbatim competition portal prompt for `Dead Air Hymn` was not provided.
2. **Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but was not attached in the uploaded files directory.
3. **Initial audio DTMF recovery scripts/outputs:** The differential stereo DTMF decoding, Hamming(7,4) column-interleaved recovery, and 61-byte zlib decompression yielding `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762` were performed in an earlier session prior to this handoff; no audio-stage script is present in this workspace.
4. **Screenshots:** No screenshots exist in this conversation; all verification evidence consists of Python scripts, `chain_state.json`, and terminal outputs.
5. **Platform acceptance proof:** No submission or scoreboard acceptance confirmation is present in this conversation.
