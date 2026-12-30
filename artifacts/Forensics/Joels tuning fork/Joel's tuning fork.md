# BYPASS CTF 2026 — Recovered Technical Writeups

> **Note:** Only one challenge (`Joel's Tuning Fork`) appears in the available conversation history. No screenshots exist in this conversation; actual terminal outputs and SHA-256/CRC32 verifications are included as evidence. Competition platform acceptance of the recovered flag is not evidenced in this conversation and should be confirmed manually.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Joel's Tuning Fork | Unavailable in conversation (provisional: Forensics / Signal Processing / Misc) | Solved — Complete Documentation | Yes (`BYPASS_CTF{qu137_57r1n95_571ll_51n9}`) | Yes (terminal outputs, Python scripts, CRC32 and SHA-256 verifications, `common.py`, uploaded WAV file) |

---

## B. Category-wise Technical Writeups

# [Category Unavailable — Provisional: Forensics / Signal Processing]

## 1. Joel's Tuning Fork

### Challenge Description

**Points:** 100  
**Author:** `jasuskixd`  
**Flag format:** `BYPASS_CTF{...}`

> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.

**Provided Resources:**
- Uploaded audio file: `uploaded_media_1798320723993.wav` (397,358 bytes; original challenge filename unavailable in conversation)

### Solution

#### Challenge Overview

The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag requires two stages:

1. **Audio calibration and deconvolution:** Extract the 5-tap causal FIR filter impulse response from the first 32 calibration samples, deconvolve 6 modulated bursts (`two-tone`, `phase`, `chirp`, `position`, `amplitude`, `parallel`), invert each burst's affine nibble mapping, and assemble a 48-byte lowercase-hex native token.
2. **Chained sealed notebook:** Use the native token to unlock Page 1 of a 19-page HMAC-SHA256 + zlib-sealed notebook embedded in `qCFG`. Each page contains a self-contained signal processing, coding theory, finite-field linear algebra, or binary forensics puzzle whose exact canonical answer decrypts the next page. Page 19 contains the literal flag.

#### Tools Used

- Linux shell (`ls`, `file`, `python3`)
- Python 3 standard library: `wave`, `struct`, `json`, `hashlib`, `hmac`, `base64`, `zlib`, `io`, `random`, `itertools`, `collections`
- `numpy`

#### Initial Observations

- `file` identified the uploaded file as `RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 16000 Hz`.
- The audio metadata reported `nframes: 13104` (duration `0.819 s`, `data` chunk size `26,208` bytes), leaving ~371 KB unaccounted for compared to the total file size of `397,358` bytes.
- Parsing RIFF chunks revealed an undocumented chunk:

```text
RIFF=b'RIFF', size=397350 (expected 397350), WAVE=b'WAVE'
chunk at 12: id=b'fmt ', size=16
chunk at 36: id=b'data', size=26208
chunk at 26252: id=b'qCFG', size=371097
```

- The `qCFG` chunk contained valid JSON with top-level keys: `format`, `calibration`, `bursts`, `symbols`, `templates`, `token`, and `notebook`.

#### Technical Analysis

1. **Filter calibration and burst demodulation (`qCFG`)**
   - Calibration rule: the first 32 frames contain a single source impulse of amplitude `100` at frame `0`. Each burst resets prior source history to zero and passes through a fixed causal FIR filter: `y[t] = sum_{d=0..4} h[d] * x[t-d]`.
   - The first 16 PCM samples were `[400, 0, -100, 0, 200, 0, ...]`, yielding exact integer impulse response `h = [4.0, 0.0, -1.0, 0.0, 2.0]` with `0.0` residual across samples `5..31`.
   - Each of the 6 bursts uses a distinct 16-symbol modulation template (`amplitude = 1200`, `t = sample_index / symbol_samples`) and its own affine label map `k = (a * x + b) mod 16` with `a` odd and known prefix `x = [1, 4, 10]`.
   - Because `h[0] = 4.0`, exact time-domain deconvolution (`x[t] = (y[t] - sum_{d=1..4} h[d]*x[t-d]) / h[0]`) recovers the transmitted symbol waveforms with RMSE `<= 0.32` (int16 rounding noise only) and minimum template separation `>= 105.56`.

2. **Notebook decryption scheme (`qCFG.notebook`)**
   - Salt: `c91d279d24c00d131424a0a7ac4c57bf` (hex).
   - For record `n` (1-based):
     - `key = SHA256(UTF-8(previous_answer) || salt_bytes)`
     - Keystream: concatenation of `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` starting at `counter = 0`.
     - Plaintext: `zlib.decompress(base64_decode(body) XOR keystream)`.
     - Verified against the page's stored `sha256`.

3. **Notebook puzzle chain (Pages 1–18)**
   - Every puzzle embeds internal redundancy (CRC32, SHA-256, or exact algebraic residuals) allowing unambiguous verification before chaining into the next page.
   - Note: Two minor adjustments during solving are retained because they determined the exact parsing logic:
     - **Page 3:** The alternating symbol durations in `recording.wav` were `L` and `L + delta` (not `L - delta` and `L + delta`), identified from the total sample count (`51,709` vs. `48,048` nominal) and verified by CRC32.
     - **Page 14 / Page 15:** The canonical field key names in evidence JSON were `recording` (Page 14) and `order`/`content`/`crc32` (Page 12), and Page 6 used `training` instead of `examples`.

#### Solution Walkthrough

1. **Inspect the uploaded WAV file and extract `qCFG`.**  
   Command executed:
   ```bash
   ls -la /home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded && file /home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded/*
   ```
   Output:
   ```text
   -rw-r--r-- 1 gulshan gulshan 397358 Dec 27 03:02 uploaded_media_1798320723993.wav
   /home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded/uploaded_media_1798320723993.wav: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 16000 Hz
   ```
   RIFF chunk enumeration revealed `qCFG` at offset `26252` (payload at bytes `26260..397357`).

2. **Parse `qCFG` JSON.**  
   Confirmed 6 bursts:
   | Burst | Mode | `frame_start` | `frame_count` | `symbol_samples` | `known_prefix` |
   |---:|---|---:|---:|---:|---|
   | 0 | `two-tone` | 32 | 2432 | 128 | `[1, 4, 10]` |
   | 1 | `phase` | 2464 | 1824 | 96 | `[1, 4, 10]` |
   | 2 | `chirp` | 4288 | 2432 | 128 | `[1, 4, 10]` |
   | 3 | `position` | 6720 | 2432 | 128 | `[1, 4, 10]` |
   | 4 | `amplitude` | 9152 | 2128 | 112 | `[1, 4, 10]` |
   | 5 | `parallel` | 11280 | 1824 | 96 | `[1, 4, 10]` |

3. **Deconvolve all 6 bursts and recover the native token.**  
   Output:
   ```text
   First 16 samples: [ 400.    0. -100.    0.  200.    0.    0.    0.    0.    0.    0.    0.
       0.    0.    0.    0.]
   Estimated h: [ 4.  0. -1.  0.  2.]
   Remaining cal samples (5..32) max abs: 0.0
   Burst 0 (two-tone ): a= 3 b= 8 worst_rmse=0.31 min_gap=599.64 ks=[11, 4, 6] bytes=320f4b2765286139
   Burst 1 (phase    ): a= 5 b=10 worst_rmse=0.29 min_gap=330.79 ks=[15, 14, 12] bytes=53d8a6f4e8dd1b69
   Burst 2 (chirp    ): a= 7 b= 0 worst_rmse=0.30 min_gap=949.15 ks=[7, 12, 6] bytes=a866d29fc01c840e
   Burst 3 (position ): a= 9 b= 1 worst_rmse=0.00 min_gap=487.90 ks=[10, 5, 11] bytes=24f1b6bacaeefd10
   Burst 4 (amplitude): a= 7 b=14 worst_rmse=0.32 min_gap=105.56 ks=[5, 10, 4] bytes=cf3a8e4231bdbe26
   Burst 5 (parallel ): a= 7 b= 6 worst_rmse=0.29 min_gap=423.90 ks=[13, 2, 12] bytes=2bddca1a0f8779b3
   TOKEN: 320f4b276528613953d8a6f4e8dd1b69a866d29fc01c840e24f1b6bacaeefd10cf3a8e4231bdbe262bddca1a0f8779b3
   ```
   Using `TOKEN` as `previous_answer` decrypted Page 1 and passed its SHA-256 check.

4. **Solve Pages 1–18 sequentially to reach Page 19.**  
   Each decrypted page passed `common.decrypt_page`'s SHA-256 integrity check. Summary of recovered parameters and canonical answers:

   - **Page 1 — Spread-spectrum frame with irregular chip timing & Hamming(7,4)**
     - From `pilot.i16` run lengths: `base = 3`, extra sample period `p = 19`.
     - Sync correlation hit: `start = 57`, `code = 7`, `pol = -1`, `sync_err = 0`, `crc_ok = True`.
     - Canonical answer: `URKR848YYC6TEQS8M28AQGMRGFR2VENW`

   - **Page 2 — 9-tap biased discrete filter with 9 faulty calibration rows & circular rotation**
     - RANSAC found exact integer model with `32/41` inliers: `coeffs = [1, -1, -3, 3, -2, -1, 2, -1, 2]`, `bias = -23`.
     - Circular rotation `rot = 83` matched `message_crc32` (`3970807508`).
     - Canonical answer: `YUS4328Q7VUGXKUET6F37KQFSGBV94CTDXDV8E54G57LCCZDECWMQVNUN6QHYT9687XUHS3TLU2VCNA46BT767RHWWYL9RCY|1,-1,-3,3,-2,-1,2,-1,2,-23`

   - **Page 3 — Dual-tone terminal with clock factor & alternating symbol durations**
     - From `training.wav`: `act_dur = 624.0`, `factor = 0.97500000`; all 32 tone pairs uniquely separated.
     - From `recording.wav`: first nonzero sample `197`, alternating durations `L` and `L + 78` (`first_long = True`), `crc_ok = True`.
     - Canonical answer: `88BAELJG52YFL34QA4VTQYV5Y42ENKJ8C4TYSJY4QF2SL5UPDSGGMZ9LT6B98HKA|600/1125,600/1875,600/1350,825/2250,375/1350,825/1425,450/1125,600/1425,450/1725,825/1350,600/1725,600/1950,450/1350,375/1950,375/1425,825/1950,375/1125,450/1875,450/1950,375/1725,375/2250,825/1875,375/1875,825/1500,825/1125,450/2250,375/1500,450/1425,600/1500,600/2250,450/1500,825/1725`

   - **Page 4 — Permuted & inverted Hamming(7,4) serializer across shuffled bit planes**
     - Majority match over 224 noisy training samples recovered `perm = [5, 0, 2, 4, 1, 3, 6]` and polarities `1000110` (203–209/224 matches per bit).
     - After unshuffling planes by tag, correcting single-bit errors, and verifying big-endian CRC32:
     - Canonical answer: `JSHDG2TJQA86SXVEV6JLEQQZPQWN5XZACCAZ3FAT5XWD7HRG8LCPA9WWALLSRL4BYGZGN8LN5EN38GU3LE9XBY5F7ASJ9KRZCQBHUX8KNUJPJ2MCZYKVXXN8|5,0,2,4,1,3,6|1000110`

   - **Page 5 — Affine model with one pairwise interaction and 14 corrupt rows**
     - Tested all $\binom{6}{2} = 15$ feature pairs with RANSAC (`n = 44`, expected inliers `30`).
     - Found pair `(1, 4)`, weights `[-15, 5, -12, 10, -15, -5, 0, 6]`, bad IDs `I00,I06,I07,I08,I11,I17,I18,I24,I25,I33,I35,I36,I38,I39`.
     - Canonical answer: `1,4|-15,5,-12,10,-15,-5,0,6|I00,I06,I07,I08,I11,I17,I18,I24,I25,I33,I35,I36,I38,I39`

   - **Page 6 — Rate-1/3 convolutional code (memory 4) with unknown masks & polarities**
     - Over `1,680` calibration transitions: channel 0 `mask=19 (10011), pol=0 (1633/1680)`, channel 1 `mask=31 (11111), pol=1 (1627/1680)`, channel 2 `mask=23 (10111), pol=0 (1624/1680)`.
     - Viterbi decoding finished at state `0` with `39` bit errors and `crc_ok = True`.
     - Canonical answer: `DULA3J9DA4L3AN4TJH8KTBP3TMV4U9G8U9EHVHEJKMBPBGZXPV4TLWB7XR8Q34WGL6CBU92G2CSZQ3YGYG2E2QT82X|19,31,23|010`

   - **Page 7 — Invertible affine map over $\mathbb{F}_{257}$ (dimension 6, 5 noisy probes)**
     - Solved each row independently with RANSAC over $\mathbb{F}_{257}$ (29–30/30 inliers per row).
     - Canonical answer (SHA-256 verified): `EG79U8GTFUCZQSEFHSHWTMMXQBJMZKRG`

   - **Page 8 — 17-tap circular convolution over $\mathbb{F}_{257}$**
     - Solved kernel from probe 0 (`25/25` probes matched): `k = [0, 119, 20, 119, 248, 111, 134, 6, 33, 153, 186, 125, 231, 52, 140, 96, 240]`.
     - Inverted circulant matrix over $\mathbb{F}_{257}$.
     - Canonical answer (SHA-256 verified): `5RTLZ2RBC5YXGR22KVAXTZDCBQYPBWSJ`

   - **Page 9 — 7-symbol block substitution-permutation cipher**
     - Brute-forced all `7! = 5040` permutations; unique bijective solution at `perm = (4, 3, 2, 6, 1, 5, 0)` with 32-symbol map.
     - Canonical answer (SHA-256 verified): `R8BAVZ2ECT5TY9YG7N88MXCR7NM9G3HT`

   - **Page 10 — 32-bit permutation & XOR mask (9 noisy probe outputs)**
     - Bitwise majority matching recovered the 32-bit permutation `[3, 7, 13, 26, 21, 16, 22, 8, 5, 12, 28, 20, 23, 6, 17, 30, 4, 19, 10, 27, 2, 29, 11, 24, 14, 9, 0, 15, 18, 25, 31, 1]` and mask `0xaeb1ae7f`.
     - Canonical answer (SHA-256 verified): `85JCW9FZPYRMDTSL752ES4X69FATT96D`

   - **Page 11 — 8-lane byte permutation & XOR masks (4 damaged calibration rows)**
     - Recovered lane mapping (`34/38` matches per lane):
       - `lane 0 -> orig 5 (0x82)`, `lane 1 -> orig 0 (0x4b)`, `lane 2 -> orig 6 (0xbc)`, `lane 3 -> orig 7 (0x94)`, `lane 4 -> orig 1 (0xdb)`, `lane 5 -> orig 2 (0x63)`, `lane 6 -> orig 3 (0x32)`, `lane 7 -> orig 4 (0x4f)`.
     - Reconstructed 491-byte archive matched `archive_sha256`. Offset `256..304`:
     - Canonical answer: `R63HZOJAEAACS65XSROWBGMYSY6UZCVSJRWXONO43PDIYMX5`

   - **Page 12 — Permuted base32 alphabet & CRC-filtered records**
     - Recovered all 32 alphabet mappings from calibration hex/encoded pairs; retained CRC-valid records `[0, 1, 2, 3, 4]`.
     - Restored padding and verified 491-byte `archive_sha256`. Offset `256..304`:
     - Canonical answer: `PZHN6LLXE4DF7M2POJBPNGQ2OJ4KJRTYFQKCT2TWQ6X5344T`

   - **Page 13 — Differential QPSK phase increments (bin 5, `block_samples = 48`)**
     - Correlated against `exp(-2j * pi * 5 * t)` to extract quarter-turn phase differences.
     - Pilot yielded `sign = +1`, `dmap = {1: 0, 3: 1, 2: 2, 0: 3}` (100% agreement over 35 transitions).
     - Canonical answer (SHA-256 verified): `LSQ6ZHMB3TE76AE53NZGSCE877US8KLUQLDW9Q5F6YC2NAPP`

   - **Page 14 — Chirp-slope modulation (base bin 14, integer slopes `[-16, 16]`)**
     - Derived exact symbol length `N = 89` (`pilot` length / 32), matched complex chirp bases across pilot in alphabet order (32 unique slopes; slope `7` unused).
     - Canonical answer (SHA-256 verified): `K7DZWRB32DWGU5VCFXBR9A2Y4U36CLD547XG5NHR6SBZQSZ8`

   - **Page 15 — Anonymous binary fragment chain (Rev A & Rev B headers)**
     - Decoded `158` fragments under both little-endian Rev A and big-endian Rev B layouts, undoing XOR whitening `(parent_tag ^ (ordinal * 29)) & 255`, RLE expansion, and bytewise XOR-delta coding; `93` valid CRC32 decodings survived.
     - DFS over `(parent_tag, pos % 8)` found `1` unique 29-block chain matching `terminal_crc32` (`1622988891`) and `archive_sha256` (`913701f089fbf12f9671b3f60757f51414be61c7eb9acf148efcf2729a1de67a`).
     - Canonical answer: 920-byte concatenated plaintext (starts with `XYYU8XBW7Q8BDSXMM5MNX5NRWWJXP5HNXCAJAJM27BQ4C7QDJN68KC8W6L2KGTL4R64UCF3WAZ3C8J7CKGNQ42YDNJXTUVZ9NT5XR72JVG92ZX29K9JNLR7D3CY8NH6DMWVXART2533B2P9XCP4U3JWWJ852DYP7F95H8NM23D9HL7PX9YADPZWGH7SKWDU822JCRCZT`; full output was truncated in terminal log — see Missing Information).

   - **Page 16 — Canonical Huffman coding with 4 erased lengths, 4-lane interleaving, and 2 bit-flip bursts**
     - Searched `4! = 24` assignments of erased lengths `[4, 5, 6, 7]` to `['3', 'B', 'G', 'K']` and `48 × 48` burst placements in `[39, 57)` and `[234, 252)`.
     - Matched `plaintext_length = 86` and `crc32 = 269521947` with bursts `39:3,237:2` and lengths `3:5,B:7,G:4,K:6`.
     - Canonical answer: `3MM2YBVXJGRL6K74PAHL8XGU5G52NJXFCSWSQEFJ62QDZQQ6HGN6CZQ6KSDTNX5MQHZZCYXXXRMQBKT26WWL5Q|39:3,237:2|3:5,B:7,G:4,K:6`

   - **Page 17 — Degree-7 polynomial-coded stripes over $\mathbb{F}_{257}$ (8 groups, 2 corrupt shards/group)**
     - Found the 10 good shards per group (out of 12) via degree-7 interpolation on column 0 and verified all 20 columns and chunk CRCs:
       - Group `PDSU7PKAK4` (chunk 0): bad `ASFNJNASM, D2XDEAZTT`
       - Group `7J27BWK6AM` (chunk 1): bad `A8GFHZM8S, R22LPB4PH`
       - Group `MV78SEGKST` (chunk 2): bad `GMMM8XN5D, R7PZV586P`
       - Group `MV5RPAHZP3` (chunk 3): bad `PS4WALFFW, YSKW5FHQ5`
       - Group `YDWWWRQ7YS` (chunk 4): bad `3JSTHXB2M, 9C4DCYNMB`
       - Group `S8UG7X9MMT` (chunk 5): bad `EL9L45NRN, W93KLS52D`
       - Group `WHW9A5XQ54` (chunk 6): bad `556CU5S64, DPQWY27AM`
       - Group `Q3JJRW2L9F` (chunk 7): bad `4RDM97AG7, A6P8W7NUG`
     - Canonical answer: `YHMF3KFBUF9SDXC4AALB6W362U9XFWUU2ABPAV2C42Y45C62PRQWXEJ7PVJLCL3LA97MGHB5H7M9M7SLDFPA9FRULRRA2TUDUWE3U4LTMB26XWE36D3NC5P6TZBUGX537JQVD8CAG67948KRFLSDGS48MGK3M8LTBTHXCDNVSHSDPDVZM7XMC55ZQPUJ79CVR2U7KEYHCWZDQ92J2W3K5UQKBP567TAM562MS4SR4UBWHE59VGCZGKSNSCQGTHSDNG5RLYAPMRDXXBJD7YVYC3A2TLE398UF7AWSSYNKD9CM7APJF3DQGNSKCWGYNVJX8P6VAMFUFX6846DZRUD437D8XJLPH62KNKWK4NHXJZ3ADUAQFTVKYX5GNY5EZDJ3XVKFEMQWAEQNG2MALADZRJR5JHE722SBLBSP7S6KT7FDFQMZSHDCGJTDR6592DYZUDN728AUU8G9JMFRTW2D6V3G5LU9G6VV7YWJWAZ255UPSRL3SF5V2VZQ32JRQ8LNCA4XTTRYY7PRFMEXW5BPV3YKYQHUA7M9PCS9BMWH2ND6NJCV2CWXFBUZJ53ZMPYDEJQGNZR6DKWU884CB6FWQSB5ZNLCSBXTKZYTQN45QTQGAED5TX23RAJG7ZUSU67RGLUZAV398FDEKQQWWFPVQML94FE3EYAJWD5H6EQFQCQP3ZGMVCCVEEHSY2TX9GPGVRQSK3F7TXH4AD3VP3UCD33EBW4TER4YETK6P9N6GUJUMX8CD6HR2R2XVJLLDV8RJ6LU7GBXQRDVFFSC68U8TZQFLNAYZE6F8G82XK32CQJEMQGY545VNZWQWMP7J82NVDDBPFCJKPB22GS3TDTTJQFK6PDTB9YGQ5EZEG4L9FBYT2NXJSMMR5P8MMNM89SA5K464VEVNN24WVS5MCY338N96372SUC8LZ89X6ZEVE5HBAW3FJDQR6D3DQK64JGPAUSAZWMNRS9LZF6XE7GDY7DXVN7GE9JQSTXA9RBV3DQ3CW7B7RNJ5A7EL9AR737XSDFLLK868SE7DWSRNF8FERGKV8XBPK8WUQCD4BB32VTWTJYNT7N8YDAZKCZLKPGBTRX2QCFSUG9AGAS9C527UMTX3BEJTTFL|3JSTHXB2M,4RDM97AG7,556CU5S64,9C4DCYNMB,A6P8W7NUG,A8GFHZM8S,ASFNJNASM,D2XDEAZTT,DPQWY27AM,EL9L45NRN,GMMM8XN5D,PS4WALFFW,R22LPB4PH,R7PZV586P,W93KLS52D,YSKW5FHQ5`

   - **Page 18 — PPM 4-bit symbol film with cyclically shifted rows**
     - Parsed P6 `400×3` PPM image, undid cyclic left shifts `[253, 267, 250]` per row, mapped red channel to the nearest of 16 prototype means, and packed nibbles high-then-low.
     - Verified 491-byte `archive_sha256` (`2fb956c4ac03b93551f1138df79336c5bc6a44069ce1b67a74639146dd1c537a`). Offset `256..304`:
     - Canonical answer: `OLHC6XLHT7ZRMKL77BZAP46E6AR3XAWSH6OSOV2LT2BXFCAJ`

5. **Decrypt Page 19 (final flag).**  
   Passing Page 18's answer to `decrypt_page(cfg, 19, ans)` produced the SHA-256-verified plaintext flag.

#### Solution Script / Proof of Concept

Reusable helper saved at `scratch/common.py`:

```python
import json, hashlib, hmac, base64, zlib, struct, wave
import numpy as np

WAV_PATH = '/home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded/uploaded_media_1798320723993.wav'
TOKEN = '320f4b276528613953d8a6f4e8dd1b69a866d29fc01c840e24f1b6bacaeefd10cf3a8e4231bdbe262bddca1a0f8779b3'

def load_cfg():
    raw = open(WAV_PATH, 'rb').read()
    return json.loads(raw[26260:26260+371097])

def decrypt_page(cfg, page_num, prev_answer):
    salt = bytes.fromhex(cfg['notebook']['salt'])
    page = cfg['notebook']['pages'][page_num - 1]
    assert page['number'] == page_num
    ct = base64.b64decode(page['body'])
    key = hashlib.sha256(prev_answer.encode('utf-8') + salt).digest()
    ks = bytearray()
    counter = 0
    while len(ks) < len(ct):
        msg = struct.pack('>HI', page_num, counter)
        ks.extend(hmac.new(key, msg, hashlib.sha256).digest())
        counter += 1
    z = bytes(c ^ k for c, k in zip(ct, ks[:len(ct)]))
    pt = zlib.decompress(z)
    hval = hashlib.sha256(pt).hexdigest()
    assert hval == page['sha256'], f'SHA256 mismatch on page {page_num}'
    return pt.decode('utf-8')
```

#### Result

After deconvolving the 6 audio bursts from the WAV file and solving all 18 chained notebook puzzles (each verified by CRC32 and/or SHA-256), decrypting Page 19 yielded:

```text
sha_ok: True
ANSWER: 'OLHC6XLHT7ZRMKL77BZAP46E6AR3XAWSH6OSOV2LT2BXFCAJ'

=== PAGE 19 (FLAG) ===
BYPASS_CTF{qu137_57r1n95_571ll_51n9}
```

**Flag:**

`BYPASS_CTF{qu137_57r1n95_571ll_51n9}`

---

## C. Missing Information

The following items were not present in the available conversation history and should be recovered or confirmed manually before final team submission:

1. **Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the request but is not attached to this conversation or present in `.user_uploaded/`.
2. **Official Challenge Category:** Not specified in the original challenge prompt for `Joel's Tuning Fork` (marked provisionally as Forensics / Signal Processing / Misc).
3. **Original Challenge Filename:** Stored locally as `uploaded_media_1798320723993.wav`; the original scoreboard download filename is unavailable.
4. **Full Printed Output for Page 15:** The 920-byte canonical answer for Page 15 was truncated after the first 200 characters in the printed terminal log, though it was recomputed verbatim in memory during the Page 16 script and verified by SHA-256.
5. **Platform Acceptance Evidence:** No scoreboard screenshot or confirmation message showing that `BYPASS_CTF{qu137_57r1n95_571ll_51n9}` was accepted exists in this conversation.
6. **Other Challenges:** No other BYPASS CTF 2026 challenges appear in this conversation. If other challenges were solved in separate conversations or tools, they must be recovered separately.
