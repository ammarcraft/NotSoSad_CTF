# BYPASS CTF 2026 — Solution Recovery and Technical Writeup

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Seattle Subway Echo | Misc / Forensics (exact platform label unavailable) | Solved — Complete Documentation | Yes | Complete terminal outputs, SHA-256/CRC32 verifications, recovered inner WAV, and helper/state artifacts |

*Note:* Only **Seattle Subway Echo** was present and solved in this conversation. No evidence of flag submission/acceptance by the competition platform appears in the conversation history.

---

## B. Category-wise Technical Writeups

# Misc / Forensics

## 1. Seattle Subway Echo

- **Points:** 150
- **Author:** `jasuskixd`
- **Flag Format:** `BYPASS_CTF{...}`

### Challenge Description

> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. The message itself remains buried in the recording, waiting for someone to recover its original form.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**

- Uploaded audio file: `Seattle Subway Echo.wav` (saved in the session as `uploaded_media_1798378870676.wav`, 425,414 bytes, RIFF WAVE, Microsoft PCM 16-bit, stereo, 16,000 Hz)

### Solution

#### Challenge Overview

**Seattle Subway Echo** is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks:

1. **Stage 1 (Outer WAV):** Deconvolve 14 stereo PCM segments across an unknown causal integer 2×2 MIMO impulse response using isolated calibration impulses to recover a 392-character hex token, then decrypt and inflate the `bDAT` chunk.
2. **Stage 2 (Inner WAV):** Demodulate a dual-tone FSK signal using a 32-symbol Base32 pilot to recover a dispatch string (`DISPATCH-...`) verified by CRC32.
3. **Stage 3 (`ecAR` 18-Layer `LNP3` Chain):** Iteratively decrypt 19 SHAKE256 + zlib layers where each layer contains two independent JSON-encoded (`LNP3`) sub-puzzles whose newline-joined canonical answers unlock the next layer, culminating in the final UTF-8 flag at layer 19.

#### Tools Used

- Python 3 (standard library: `struct`, `json`, `hashlib`, `hmac`, `zlib`, `base64`, `io`, `wave`, `itertools`, `random`, `math`, `collections`)
- `numpy`
- `scipy` (`scipy.io.wavfile`, `scipy.signal.hilbert`)
- Shell utilities: `ls`, `find`, `file`

#### Initial Observations

Running `file` and inspecting the uploaded WAV showed it was only 0.098 seconds long (1,568 stereo frames) despite being 425,414 bytes. `scipy.io.wavfile.read` also emitted:

```text
WavFileWarning: Chunk (non-data) not understood, skipping it.
```

Manual RIFF chunk parsing revealed two custom chunks after `fmt ` and `data`:

```text
Total size: 425414
Header: b'RIFF\xbe}\x06\x00WAVE'
Chunk at 12: id=b'fmt ', size=16 (0x10)
Chunk at 36: id=b'data', size=6272 (0x1880)
Chunk at 6316: id=b'bCFG', size=3145 (0xc49)
Chunk at 9470: id=b'bDAT', size=415936 (0x658c0)
Remaining bytes after loop: 0
```

#### Technical Analysis

1. **Outer WAV (`bCFG` / `bDAT`):**
   - `bCFG` contained JSON specifying 14 independent stereo segments of 112 frames each (14 × 112 = 1,568 frames).
   - Within each segment, `y[t] = sum_d H[d] x[t-d]` with exact integer arithmetic, causal `2×2` impulse response `H[d]` (max delay ≤ 13), and zero initial history.
   - Calibration impulses: `x[0] = (100, 0)` and `x[20] = (0, 100)`, isolated before the next impulse, so columns 0 and 1 of `H[d]` are read directly from `y[d] // 100` and `y[20 + d] // 100`.
   - Because `H[0]` is invertible over `Q` with exact integer solutions `x[t]`, forward substitution from `t = 40..111` using the adjugate and determinant of `H[0]` recovers `x[t]` losslessly.
   - At `t = 40 + 4i` (`i = 0..13`), both restored values are multiples of 70; computing `v // 70 + 8` gives the high and low nibbles of each byte. Concatenating all 14 segments yields a 392-character lowercase hex token.
   - `bDAT` is decrypted with `key = SHA256(token_ascii)`, `nonce = ca26c3edd276b073833012aa735cdf72`, keystream `HMAC-SHA256(key, nonce || u32be(counter))` starting at counter 0, XORed and zlib-inflated. Expected size: `427694` bytes, SHA-256: `9df08e898addb6499b80a567375f9656dfa08002516e3be275ea3f88a6ed2a62`.

2. **Inner WAV (`ecOR` / `ecAR`):**
   - Mono PCM16, 8,000 Hz, 47,616 samples (5.952 s), divided into 124 nonoverlapping 384-sample blocks.
   - Each block carries one spectral bin in `12–19` and one in `32–39`.
   - First 32 blocks are pilot symbols `A–Z2–7` in order; remaining 92 blocks encode the Base32 dispatch (`dispatch_crc = 2144538797`).
   - `ecAR` holds 19 `u32be` length-prefixed ciphertexts: `[1813, 2604, 1927, 27912, 8258, 17117, 2981, 5595, 2488, 4157, 12747, 17360, 61840, 4836, 2505, 2415, 9706, 145324, 42]`.
   - Each layer `seq` (1-based) is decrypted with `SHAKE256(b"EC" || u32be(seq) || prev_utf8)` XOR + zlib inflate. Layers 1–18 use `LNP3` framing (`b'LNP3'` followed by repeated `u32le length | UTF-8 JSON`). Layer 19 is the raw UTF-8 flag.

#### Solution Walkthrough

##### Step 1: Deconvolve the Outer WAV and Decrypt `bDAT`

Parsed `bCFG` and `data`, extracted each segment's `2×2` impulse response `H[d]`, performed exact integer forward substitution using `det(H[0])` and `adj(H[0])`, verified divisibility by 70, and decrypted `bDAT`.

```text
Seg  0: max_d=11, det=  31, bytes=4dc8799bf5e18b0102a6f523c4eb
Seg  1: max_d=13, det=  21, bytes=c37b11a89cfc15efeccaca5d4130
Seg  2: max_d= 6, det=  31, bytes=17ad4d69b3cb97bc3905c18de692
Seg  3: max_d= 5, det=  21, bytes=6d6db66eea5432e946fa4aa64060
Seg  4: max_d= 9, det=  31, bytes=1641ac33adcc4b02b1494c08af35
Seg  5: max_d=13, det=  21, bytes=12a756f7b337a2e84b2a4291b29b
Seg  6: max_d=10, det=  31, bytes=87de56bfb02f7d01d2566609fcbb
Seg  7: max_d=13, det=  21, bytes=27dfd1323b13226e905499f12c7f
Seg  8: max_d=12, det=  31, bytes=497478e43c9f14f77c10d9075833
Seg  9: max_d=13, det=  21, bytes=484c64a2b7e1ef050cb2880a8b83
Seg 10: max_d=13, det=  31, bytes=8bf510c66a0a68141da3403885fe
Seg 11: max_d=11, det=  21, bytes=90bd9a66b71d338926190029539d
Seg 12: max_d=11, det=  31, bytes=4510a6a24c665a654b446d39d46e
Seg 13: max_d=13, det=  21, bytes=d7da565ab78e5c58d3aa88b87319

Recovered token: 4dc8799bf5e18b0102a6f523c4ebc37b11a89cfc15efeccaca5d413017ad4d69b3cb97bc3905c18de6926d6db66eea5432e946fa4aa640601641ac33adcc4b02b1494c08af3512a756f7b337a2e84b2a4291b29b87de56bfb02f7d01d2566609fcbb27dfd1323b13226e905499f12c7f497478e43c9f14f77c10d9075833484c64a2b7e1ef050cb2880a8b838bf510c66a0a68141da3403885fe90bd9a66b71d338926190029539d4510a6a24c665a654b446d39d46ed7da565ab78e5c58d3aa88b87319
Token len: 392
Decompressed len: 427694 expected: 427694
SHA256: 9df08e898addb6499b80a567375f9656dfa08002516e3be275ea3f88a6ed2a62
Match: True
```

The recovered inner WAV was saved to `scratch/Seattle_Subway_Echo_recovered.wav`.

##### Step 2: Demodulate the Inner WAV Dispatch

Computed `np.fft.rfft` over each 384-sample block, mapped the 32 pilot `(low_bin, high_bin)` pairs to `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`, decoded the remaining 92 blocks, and padded with `====`:

```text
Total samples: 47616 blocks: 124
Pilot unique mappings: 32
Base32 len: 92
Base32: IREVGUCBKRBUQLJQGU3EGM2BGVBEGQ2CHAYECRRUIY2DIOBSGAZEENRQGAZDGQRQII3UGMSCIQ3DCQZUIVATMRBRIU3A
pad=4: len=57, crc=2144538797 (expected 2144538797), text=b'DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6'
MATCHED DISPATCH: DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6
ecAR count: 19 lens: [1813, 2604, 1927, 27912, 8258, 17117, 2981, 5595, 2488, 4157, 12747, 17360, 61840, 4836, 2505, 2415, 9706, 145324, 42]
```

##### Step 3: Solve the 18-Layer `LNP3` Chain

Using `scratch/lib.py` to decrypt each layer and parse `LNP3` records, each layer's two sub-puzzles were solved in sequence and stored in `scratch/state.json`:

| Layer | Record 0 | Record 1 | Key Method / Verification |
|---|---|---|---|
| **1** | Rational Refraction (`F_65537`, deg 5/4, 12 faults) | Rotated Bit Bus (32-bit perm + XOR, 9 noisy probes) | Welch-Berlekamp rational recovery (nullity 1); bit-correlation bijection (`sha256` match) |
| **2** | Prism Matrix (mod-31 affine + perm + chaining, 9 bad samples) | Broken Telegraph: Lost Codebook (canonical Huffman, 4 lanes, 2 bursts) | Majority perm `(4, 2, 3, 0, 5, 1)` + RANSAC affine (27/36 inliers, CRC32 match); exact uneven lane sizes `[113, 113, 113, 112]` + burst/length search (CRC32 match) |
| **3** | Resonance Kernel (9-tap FIR + bias, 9 faults, ring rotated) | Fractional Press (exact arithmetic coding, `2^709`) | RANSAC kernel `[1, 2, -2, 2, 3, 2, 1, -3, 2]`, bias `-27`, rotation `50` (CRC32 match); exact integer interval subdivision (CRC32 match) |
| **4** | Differential Phase (QPSK differential phase) | Unwritten Parities (13×13 binary image, 63 missing) | FFT bin 5 quarter-turn phase diff map `{2:'0', 3:'1', 0:'2', 1:'3'}` (`sha256` match); GF(2) Gauss-Jordan elimination (rank 63/63) |
| **5** | Numbered Shares (`F_65537`, deg 11, 9 faults) | State Echo (11-state Mealy machine, noisy 2nd emissions) | Position map `(x²+17x+9, x³+3x)` + Welch-Berlekamp (`sha256` match); 1st-step exact output map (44/44) + majority next-state + backtracking (unique match, CRC32 verified) |
| **6** | Chirp Alphabet (32 linear chirps in `[-16,16]`, 79 samples) | Reordered Alphabet (permuted Base32, damaged retransmissions) | Matched chirp slope filter + Hilbert phase-invariant check (`sha256` match); CRC32-filtered record reassembly (`sha256` match) |
| **7** | Lane Permutation (8 byte lanes + XOR masks, 4 bad cal vectors) | Black Pendulum: Phantom Clock (fixed-point sim, 6 corrupt readings) | Majority column `(src, mask)` (`sha256` match); backward sim over `(d, fv)` + shift/gain/bias consensus (`k=0` unlocked L8; `k=1` also matched under 1-based indexing test) |
| **8** | Binary Lattice (20-bit GF(2) affine, sparse faults) | Textile Codec (BWT + MTF + RLE + CRC chain) | GF(2) RANSAC (min 94/95 inliers); majority MTF table + RLE/MTF/inverse-BWT over all 16 chunks (`sha256` + terminal CRC32 match) |
| **9** | Eight-Lane Stegogram (8-bit perm + XOR + Hamming(7,4)) | Circular Multiplication (17-cell circulant conv mod 257) | Bit correlation + Hamming(7,4) (`sha256` match); mod-257 linear solve + circulant inversion (`sha256` match) |
| **10** | Residue Chronicle (24 prime mod channels, affine + 5 faults) | Field of Mirrors (unknown prime + affine tag + unordered eval pair) | Per-channel affine recovery + RANSAC CRT over 16/24 channels (trial 611, `sha256` match); prime `65543`, gain `4169`, bias `47242`, Welch-Berlekamp on `S` and `P` + Tonelli-Shanks poly sqrt |
| **11** | Differential Stream (XOR-delta frames, parent CRC chaining) | Quadrature Watermark (8-bin single/pair tone FSK) | Frame CRC32 + chain (`sha256` match); FFT peak set bijection (32/32, `sha256` match) |
| **12** | Frozen Recurrence (11-tap LFSR mod 65537, 1 fault/trace) | Phase Mesh (55 nodes, mod-257 phase diffs, 260 bad edges) | RANSAC mod-65537 linear solve (trial 1); 2-hop triangle voting + iterative majority consensus (1 iter, min 38/54 inliers) |
| **13** | Column Cipher (7-col transposition + 32-char sub) | Quiet Carrier: Overlapping Frames (31-chip DSSS + Hamming(7,4)) | Deterministic column mapping + full sub; prefix-sum sync despread (`ci=7, pol=-1, start=51`, `base=3, p=19`) + column-major deinterleave (CRC32 match) |
| **14** | Unglossed Register (prefix-free 2–4 char lexemes, 3-sym glosses) | Trellis Echo (4-bit memory, 3-ch conv code, sparse errors) | Constraint propagation to unique dictionary (140 syms, CRC32 match); brute-forced masks `[23, 21, 29]`, polarities `110` + Viterbi decoding (CRC32 match) |
| **15** | Carry Cipher (affine + state recurrence mod 257) | Sheared Codebook (Hamming(7,4) bit-plane perm + polarity) | Exact algebraic solve `a=29, b=231, S0=115` (`sha256` match); noisy training recovery `perm=[0,6,2,3,4,5,1], pols=0111001` + search of all 5,040 plane orders (`(4, 3, 0, 6, 1, 5, 2)`, 120/120 printable, CRC32 match) |
| **16** | Nonlinear Parity (8-bit deg-2 ANF bijection, sparse bit flips) | Interaction Ghost (intercept + 6 linear + 1 pairwise term, 14 faults) | 37-monomial GF(2) RANSAC (190–194/195 inliers); pair `(2, 4)` RANSAC linear regression (30/44 inliers) |
| **17** | Archive of Echoes: Broken Directory (dual rev A/B RLE+XOR-delta) | Parity Cathedral: Twin Choirs (`F_65537`, 2× deg-7, 4 erasures, 9 bad) | Dual-revision decode (93 unique blocks) + DFS chain to terminal CRC & SHA-256; Welch-Berlekamp on `S, P` + Tonelli-Shanks poly sqrt |
| **18** | Scarred Inscription (12× 23-char, 1 sub + 1 indel/copy) | Spectrum Card (clock-scaled dual-tone FSK, alternating short/long) | Iterative indel alignment consensus + CRC32; `clock_factor=0.975`, `dur_train=624`, `delta=78`, `d0=624, d1=702, start=6` (base-32 CRC match) |

Notable debugging insights that led directly to the working solution:
- **Layer 2 (Broken Telegraph):** Initially assumed equal lane lengths (`451 // 4`). Handling uneven lane sizes `[113, 113, 113, 112]` with starts `[0, 113, 226, 339]` fixed deinterleaving and matched the CRC32.
- **Layer 6 (Chirp Alphabet):** Direct waveform correlation failed (min corr `0.182`) due to phase differences in the recording. Using both linear-chirp matched filters and Hilbert quadrature correlation recovered the exact string (`sha256` match).
- **Layer 7 (Black Pendulum):** Both `(k=0, base=0)` and `(k=1, base=1)` satisfied the readings; testing against Layer 8 decryption confirmed `k=0`.
- **Layer 15 (Sheared Codebook):** The `bits` planes were reordered independently of the exported-bit permutation recovered from training; searching all 5,040 plane permutations yielded the unique CRC32-valid order `(4, 3, 0, 6, 1, 5, 2)`.

##### Step 4: Decrypt Layer 19 (Final Flag)

Passing the Layer 18 answers (`prev18`) to `get_layer_records(19, prev18)` produced the final plaintext flag:

```text
EXACT MATCH! delta=78, d0=624, d1=702, start=6, msg=3FVY6W3EYBMEKFJCVD4E6FLTV76M3DP9RWA2R6QYQ2TEANYRV4QBMKH62HJHS4ME

========================================
FINAL FLAG: BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
========================================
```

#### Solution Script / Proof of Concept

Core layer decryption helper actually saved and used in `scratch/lib.py`:

```python
import struct, json, zlib, hashlib

WAV_PATH = '/home/gulshan-yadav/.gemini/antigravity/brain/008ef0f0-3998-44ca-b8ed-d1a3d4301d98/scratch/Seattle_Subway_Echo_recovered.wav'
DISPATCH = 'DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6'

def load_cts():
    with open(WAV_PATH, 'rb') as f:
        raw = f.read()
    chunks = {}
    pos = 12
    while pos + 8 <= len(raw):
        cid = raw[pos:pos+4]
        csize = struct.unpack('<I', raw[pos+4:pos+8])[0]
        chunks[cid] = raw[pos+8:pos+8+csize]
        pos += 8 + csize + (csize & 1)
    ecar = chunks[b'ecAR']
    cts = []
    p = 0
    while p < len(ecar):
        ln = struct.unpack('>I', ecar[p:p+4])[0]
        p += 4
        cts.append(ecar[p:p+ln])
        p += ln
    return cts

def decrypt_layer(ct, seq, prev):
    seed = b'EC' + struct.pack('>I', seq) + prev.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(comp)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f'Bad magic: {data[:4]!r}'
    p = 4
    recs = []
    while p < len(data):
        ln = struct.unpack('<I', data[p:p+4])[0]
        p += 4
        recs.append(json.loads(data[p:p+ln].decode('utf-8')))
        p += ln
    return recs

def get_layer_records(seq, prev):
    cts = load_cts()
    pt = decrypt_layer(cts[seq - 1], seq, prev)
    if seq == len(cts):
        return pt
    return parse_lnp3(pt)
```

All canonical answers for layers 1–18 used to unlock layer 19 are preserved verbatim in `scratch/state.json`.

#### Result

Every intermediate layer decrypted cleanly via zlib and SHAKE256, with individual SHA-256 and CRC32 checks passing at each stage. Layer 19 decoded directly to the UTF-8 flag.

**Flag:**

`BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}`

---

## C. Missing Information

The following items were not available in this conversation and should be added manually if needed for the final team submission:

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Referenced in the prompt, but not attached or present in the workspace directory.
2. **Official platform category:** The exact CTFd/platform category name for *Seattle Subway Echo* was not included in the prompt (documented here as `Misc / Forensics`).
3. **Platform acceptance evidence:** No screenshot or confirmation message showing the flag was accepted by the scoreboard exists in this conversation.
4. **Screenshots:** No screenshots exist in this conversation; verification is documented via terminal outputs and SHA-256/CRC32 matches.
