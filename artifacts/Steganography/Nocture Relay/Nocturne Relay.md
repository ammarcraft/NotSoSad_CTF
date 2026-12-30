# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope Note:** This document recovers only the challenge solved within this conversation session (`7b7411a9-b6aa-45bf-8713-e317e5b20446`). Formatting and tone follow the attached reference PDF (`Round 1/Writeup/BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`). No competition platform submission or acceptance confirmation exists in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Nocturne Relay | Unavailable in prompt (Misc / Forensics / Signal Analysis / Crypto) | Solved — Complete Documentation | Yes (`BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}`) | Local WAV file (`Nocturne_Relay.wav`), RIFF chunk dumps (`nrly`, `nIDX`, `nARC`), decoded `NR2` dispatch token, decrypted `chunk_01.json`–`chunk_61.json`, `nrc4.py` helper, terminal outputs |

---

## B. Category-wise Technical Writeups

# Miscellaneous / Forensics (Official Category Unavailable)

## 1. Nocturne Relay

**Points:** 250  
**Solves:** 81 Solves  
**Author:** `jasuskixd`

### Challenge Description

> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Uploaded audio file: `uploaded_media_1798356944553.wav` (local copy at `/home/gulshan-yadav/Downloads/Nocturne_Relay.wav`, `8,549,346` bytes)

### Solution

#### Challenge Overview

`Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages:

1. **Stage 1 (`NR2` DTMF Relay):** Decode a clock-stretched, differential-stereo DTMF transmission inside the `data` chunk using a 16-tone pilot, alternating symbol durations, and column-major Hamming(7,4) FEC to recover a `DISPATCH-...` seed token.
2. **Stage 2 (`NRC4` Chained Archive):** Extract 61 encrypted records from the low nibbles of little-endian `u16` samples in the `nARC` chunk. Each record `seq` is decrypted with `SHAKE256("NR" || u32be(seq) || prev_utf8)` and zlib-inflated into two JSON sub-challenges (120 sub-challenges total across chunks 1–60, spanning 73 distinct problem types). The canonical answers joined by `\n` unlock the next chunk, culminating in the plaintext flag at chunk 61.

#### Tools Used

- Linux shell commands: `ls`, `find`, `file`, `which`
- Python 3 standard library: `wave`, `struct`, `os`, `zlib`, `hashlib`, `json`, `pickle`, `base64`, `io`, `math`, `random`, `itertools`, `fractions`, `collections`
- Python packages: `numpy`

#### Initial Observations

1. Audio format inspection via `file` and `wave`:

```text
RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 8000 Hz
channels: 2 sampwidth: 2 framerate: 8000 nframes: 421695 duration: 52.711875
min/max/mean/std: -13267 13173 20.383964713833457 4712.885645870452
```

2. Channel comparison showed Left and Right are not identical (`L==R? False`, `max|L-R|: 9274`).
3. Parsing the RIFF container revealed three non-standard chunks alongside `fmt ` and `data`:

```text
File size: 8549346
Header: b'RIFF\xdas\x82\x00WAVE' RIFF size: 8549338
Chunk b'fmt ' at 12, size 16, next=36
Chunk b'nrly' at 36, size 256, next=300
Chunk b'data' at 300, size 1686780, next=1687088
Chunk b'nIDX' at 1687088, size 497
Chunk b'nARC' at 1687594, size 6861744
Total chunks: 5, end pos: 8549346, file size: 8549346
```

4. Dumping `nrly` and `nIDX` gave the exact specifications for both stages:

```json
// nrly (256 bytes)
{"model":"NR2","pilot":"0123456789ABCDEF","nominal_samples":600,"packet_samples":[480,600],"sync":"DABCA1","length_digits":3,"line":"DTMF","fec":"Hamming(7,4)/column/MSB","packet":"NR|idx:u8|total:u8|stream_crc:u32be|len:u8|data|crc:u32be","stream":"zlib"}
```

```json
// nIDX (497 bytes, 1-byte RIFF pad)
{"edition":"4","count":61,"transport":"RIFF nARC payload: little-endian u16 samples; low nibble each; high nibble first; reconstructed stream of u32le length | ciphertext in order. Inflated NRC4 + repeated u32le length | UTF-8 JSON.","stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib","domain":"NR","sequence":"1-based","initial":"recovered dispatch","previous":"canonical record answers in printed order, joined by LF, no trailing LF","terminal":"UTF-8 flag"}
```

#### Technical Analysis

- **Differential Stereo & Clock Stretch (Stage 1):** Taking `S = (L - R) / 2` cancels common-mode decoy tones. FFT peak analysis across the file showed every DTMF frequency was scaled by approximately `0.97561` (`1 / 1.025`), indicating a `1.025×` sample-clock stretch. Multiplying the nominal durations `[480, 600]` by `1.025` gives exact integer symbol durations `[492, 615]`.
- **DTMF Keymap & Packet Framing:** Segment 0 (`230..10082`, 16 symbols of length `615`) encodes the pilot `0123456789ABCDEF` on a permuted 4×4 DTMF grid. Each of the 8 subsequent segments (`seg 1..8`) begins with sync `DABCA1`, a 3-digit hex length, and column-major MSB-first Hamming(7,4)-encoded packet bytes formatted as `NR|idx:u8|total:u8|stream_crc:u32be|len:u8|data|crc:u32be`. Duplicate packet indices (`idx=1` and `idx=4`) exist with valid per-packet CRCs; selecting the combination whose concatenated payload matches `stream_crc = 0x3ce58395` isolates the genuine zlib stream.
- **NRC4 Chained Archive (Stage 2):** Reading the low 4 bits of each little-endian `u16` sample in `nARC` (high nibble first) reconstructs exactly `1,715,436` bytes, which split into 61 length-prefixed ciphertexts (`u32le length | ct`). Decrypting record `seq` uses `hashlib.shake_256(b"NR" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(ct))`. Inflating yields `b"NRC4"` followed by two repeated `u32le length | UTF-8 JSON` entries (chunks 1–60). Chunk 61 decrypts to the UTF-8 flag.

#### Solution Walkthrough

##### Step 1: Extract the RIFF Chunk Specifications

Scanned the WAV header and dumped `nrly` and `nIDX` to discover the `NR2` DTMF protocol and the `nARC` (`NRC4`) 61-chunk archive format.

##### Step 2: Recover the `NR2` DTMF Pilot Keymap

Computed `S = (L - R) / 2`, scaled the standard DTMF row/column frequencies `[697, 770, 852, 941]` and `[1209, 1336, 1477, 1633]` by `1 / 1.025`, segmented `S` by energy envelope (9 segments: 1 pilot + 8 packets), and decoded the 16-tone pilot using step `615`:

```text
Pilot unique keys: 16
Keymap grid (row x col):
  row 0 : ['0', '8', '7', '1']
  row 1 : ['A', '2', 'F', '4']
  row 2 : ['3', 'C', 'E', '5']
  row 3 : ['9', '6', 'B', 'D']
```

##### Step 3: Decode DTMF Packets, Correct Hamming(7,4), and Recover Dispatch

Decoded all 8 packet segments using alternating `492`/`615`-sample symbol durations (aligning each segment to `sync == "DABCA1"` and residual `< 20` samples), deinterleaved the 7-row column-major bit matrices, applied Hamming(7,4) syndrome correction, and verified packet CRCs:

```text
seg=0 idx=3/6 dlen=12 stream_crc=3ce58395 crc=ca159f82 ok=True
seg=1 idx=1/6 dlen=12 stream_crc=3ce58395 crc=c0fb443d ok=True
seg=2 idx=2/6 dlen=12 stream_crc=3ce58395 crc=db9ac29d ok=True
seg=3 idx=4/6 dlen=12 stream_crc=3ce58395 crc=3faf3c5e ok=True
seg=4 idx=5/6 dlen= 1 stream_crc=3ce58395 crc=03c78187 ok=True
seg=5 idx=1/6 dlen=12 stream_crc=3ce58395 crc=4006552d ok=True
seg=6 idx=4/6 dlen=12 stream_crc=3ce58395 crc=8087fa9c ok=True
seg=7 idx=0/6 dlen=12 stream_crc=3ce58395 crc=66a5f929 ok=True
```

Because indices `1` and `4` each had two CRC-valid candidates, tested combinations against `stream_crc = 0x3ce58395`:

```text
MATCH! segs = [7, 1, 2, 0, 6, 4]
DISPATCH-8BCA4C20891185CEC89E713653528083E810976A49B54148
```

##### Step 4: Extract `nARC` and Decrypt All 61 `NRC4` Chunks

Reconstructed `1,715,436` bytes from the `6,861,744`-byte `nARC` chunk, parsed all 61 records (`consumed 1715436/1715436 bytes`), and solved each chunk's two JSON sub-challenges sequentially using `nrc4.py`.

**Notable Debugging Findings:**
- **Chunk 1 (`NRC4` framing):** The initial parser assumed one JSON object per chunk (`ln == len(pt) - 8`). Inspecting the trailing bytes revealed `NRC4` packs *multiple* repeated `u32le length | JSON` objects per chunk (2 sub-records per chunk across chunks 1–60).
- **Chunk 30 (`Black Pendulum: Phantom Clock`):** Initial reverse simulation indexed `xs[tk + k]` and produced `k = -1`, which failed to decrypt chunk 31. Because the specification notes the sensor samples *after* updates, adjusting the index to `xs[tk + k + 1]` yielded `k = -2` (`150,-30,40,220,-2,3,-298|16,20,44,88,100,120`) and unlocked chunk 31 immediately. The same `xs[tk + k + 1]` indexing solved chunk 40 on the first try.
- **Chunk 32 (`Scarred Inscription`):** Initial prefix/suffix majority consensus stalled on record `4` (`LTQCPXUUQ2GKSUA2GGU3WKA`). Seeding iterative alignment from single-edit variants of each copy resolved every inscription uniquely against CRC32.

**Complete 60-Chunk Chain Map (120 Sub-Challenges, 73 Unique Types):**

| Chunks | Sub-Challenges |
|---|---|
| 01–05 | Unwritten Parities \| Carry Cipher; Cold Constellation: Twin Plates \| Circular Bloom: Repeated Islands; Broken Telegraph: Lost Codebook \| Nonlinear Parity; Two Half-Rounds \| Sheared Codebook; Residue Chronicle \| Polyform Foundry |
| 06–10 | Unglossed Register \| Trellis Echo; Reordered Alphabet \| Serpentine Film; Triangular Function \| Column Cipher; Serial Operators \| Sequence Alignment; Fractional Press \| Affine Transport |
| 11–15 | Mixed Radix \| Sable Grammar: Fractured Dialects; Projection Calc \| Weighted Syntax; State Echo \| Lane Permutation; Stripe Morgue \| Projective Alphabet; Phase Mesh \| Textile Codec |
| 16–20 | Resonance Kernel \| Anonymous Scans; Calibration Film \| Quiet Carrier: Overlapping Frames; Rational Refraction \| Circular Multiplication; Differential Stream \| Glass Orchard: False Plates; Ivory Mosaic: Missing Runs \| Integer Lifts |
| 21–25 | Overlapping Export \| Reversible Loom; Frozen Recurrence \| State Bus; Binary Lattice \| Composite Register; Feedback Alphabet \| Ghost Instrument: Coupled Sensors; Transposed Bitplanes \| Exponent Ledger |
| 26–30 | Archive of Echoes: Broken Directory \| Phantom Choir: Detuned Pilot; Congruence Matrix \| Field of Mirrors; Split Codeword \| Mosaic of Salt: Damaged Tesserae; Feedback Cell \| Numbered Shares; Black Pendulum: Phantom Clock \| Postfix Scriptorium |
| 31–35 | Prism Matrix \| Erased Stripes; Scarred Inscription \| Interaction Ghost; Residue Mirror \| Spectrum Card; Rotated Bit Bus \| Cipher Cages; Network Projection \| Relative Datum |
| 36–40 | Parity Cathedral: Twin Choirs \| Adjacent Powers; Latent Channel \| Field of Mirrors; Phantom Choir: Detuned Pilot \| Triangular Function; Glass Orchard: False Plates \| Feedback Cell; Resonance Kernel \| Black Pendulum: Phantom Clock |
| 41–45 | Overlapping Export \| Trellis Echo; Feedback Alphabet \| Unwritten Parities; Rotated Bit Bus \| Frozen Recurrence; Latent Channel \| Sable Grammar: Fractured Dialects; Relative Datum \| Ghost Instrument: Coupled Sensors |
| 46–50 | Polyform Foundry \| Two Half-Rounds; Network Projection \| Sheared Codebook; Residue Chronicle \| Circular Multiplication; Sequence Alignment \| Phase Mesh; Adjacent Powers \| Mixed Radix |
| 51–55 | Serial Operators \| Binary Lattice; Textile Codec \| Projection Calc; Carry Cipher \| Exponent Ledger; Differential Stream \| Interaction Ghost; Residue Mirror \| Scarred Inscription |
| 56–60 | Numbered Shares \| Integer Lifts; Ivory Mosaic: Missing Runs \| Archive of Echoes: Broken Directory; State Bus \| Congruence Matrix; Lane Permutation \| Reordered Alphabet; Parity Cathedral: Twin Choirs \| Quiet Carrier: Overlapping Frames |

**Problem Families & Methods Used:**
- **Error-correcting / linear & GF(2) algebra:** Gaussian elimination over GF(2) and GF(p), Hamming(7,4), Vandermonde/Lagrange interpolation, CRT, Möbius/rational-function recovery, polynomial square roots via Tonelli–Shanks, circular convolution inversion, Feistel/triangular/affine/modular-exponent inversion.
- **Fault-tolerant estimation & signal processing:** RANSAC and IRLS L1 regression, Goertzel tone detection with clock-stretch compensation, differential stereo cancellation, DSSS spread-spectrum despreading with periodic extra-sample timing.
- **Combinatorial & dynamic programming:** 24×24 nonogram propagation + backtracking, 8×8 Killer Sudoku MRV backtracking, 9×9 anchored polyomino exact cover, 7×7 rotated PPM mural jigsaw, Viterbi decoding, CYK weighted syntax parsing, lexicographically minimal edit-distance alignment.
- **Coding, compression & forensics:** Canonical Huffman burst repair, exact arbitrary-precision arithmetic decoding, BWT + MTF + RLE, broken-directory RLE/XOR-delta chain recovery, 3D signed-axis cloud alignment and multi-frame trilateration, differential BMP fiducial extraction, striped XOR parity reconstruction, prefix-free lexicon & synthetic-grammar inference.

##### Step 5: Unlock Terminal Chunk 61

Solving chunk 60 (`Parity Cathedral: Twin Choirs` and `Quiet Carrier: Overlapping Frames`) and decrypting chunk 61 yielded the flag:

```text
=== TERMINAL CHUNK 61 ===
BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}
```

#### Solution Script / Proof of Concept

Reusable `NRC4` decryption helper (`scratch/nrc4.py`):

```python
import struct, hashlib, zlib, json, pickle, os

SCRATCH = '/home/gulshan-yadav/.gemini/antigravity/brain/7b7411a9-b6aa-45bf-8713-e317e5b20446/scratch'
INIT = 'DISPATCH-8BCA4C20891185CEC89E713653528083E810976A49B54148'

def load_records():
    with open(os.path.join(SCRATCH, 'records.pkl'), 'rb') as f:
        return pickle.load(f)

def decrypt_chunk(seq, prev_str, records=None):
    if records is None:
        records = load_records()
    ct = records[seq - 1]
    seed = b'NR' + struct.pack('>I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    raw = bytes(a ^ b for a, b in zip(ct, ks))
    if seq == len(records):
        try:
            pt = zlib.decompress(raw)
            return pt.decode('utf-8')
        except Exception:
            return raw.decode('utf-8')
    pt = zlib.decompress(raw)
    assert pt[:4] == b'NRC4', f'bad magic at seq {seq}: {pt[:8]!r}'
    pos = 4
    items = []
    while pos + 4 <= len(pt):
        ln = struct.unpack('<I', pt[pos:pos+4])[0]
        items.append(json.loads(pt[pos+4:pos+4+ln].decode('utf-8')))
        pos += 4 + ln
    assert pos == len(pt), f'leftover bytes at seq {seq}: {pos} != {len(pt)}'
    return items
```

#### Result

Decrypting chunk 61 with the canonical answers to chunk 60 produced the plaintext flag. Platform submission/acceptance was not recorded in this conversation.

**Flag:**

`BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}`

---

## C. Missing Information

1. **Official Challenge Category:** The prompt for *Nocturne Relay* did not state the competition category (only title, `250` points, `81 Solves`, author `jasuskixd`, and description).
2. **Platform Acceptance Evidence:** No screenshot or confirmation message showing that `BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}` was accepted by the scoreboard exists in this conversation.
3. **Standalone Per-Chunk Scripts:** The 60 chunk solvers were executed inline via `python3 - << 'EOF'` commands during the session rather than saved as individual `.py` files; all decrypted chunk inputs (`chunk_01.json`–`chunk_61.json`) and `records.pkl` remain in the conversation scratch directory.
4. **Other Challenges:** This conversation covers only *Nocturne Relay*. Other challenge files/folders in the workspace belong to separate conversations and are not included here.
