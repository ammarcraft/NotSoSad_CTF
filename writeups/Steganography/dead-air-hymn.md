# Dead Air Hymn

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> `Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Dead%20Air%20Hymn)

## Triage & Core Vulnerability Summary
`Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers (`DABCA1`), and CRC verification (documented via `nrly` chunk; recovered prior to this session as `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762`). 2. A 55-record encrypted archive stored in the low nibbles of little-endian 16-bit samples inside a custom RIFF chunk (`nARC`), indexed by JSON metadata in the `nIDX` chunk.

Parsing the RIFF/WAVE header of `Dead_Air_Hymn.wav` revealed five chunks: **`nrly` chunk JSON:** **`nIDX` chunk JSON:**

**Core Mechanism:** 1. **`nARC` Extraction:** Reading the 4,704,852-byte `nARC` payload as little-endian unsigned 16-bit integers (`<u2`) and masking the low nibble (`& 0xF`) yields 2,352,426 nibbles. Packing consecutive nibble pairs (high nibble first) reconstructs a `1,176,213`-byte stream consisting of 55 length-prefixed (`u32le`) ciphertexts with **zero leftover bytes**. 2. **Chained Key Derivation:** For 1-based record number `seq`, the decryption keystream is: XORing `ciphertext` with `keystream` yields a `zlib` stream (header `78da` on all verified records).

## Chronological Investigation & Execution
### Step 1: Inspect RIFF chunks and verify environment
Parsed `fmt `, `nrly`, `data`, `nIDX`, and `nARC` chunks from `Dead_Air_Hymn.wav`. Verified `numpy`, `scipy`, and `sympy` availability.

```python
import struct, zlib, hashlib, json, os, numpy as np

WAV_PATH = "uploaded_media_1798289236337.wav"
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

### Step 2: Extract all 55 ciphertexts and confirm exact framing
Implemented `extract_records()` and `decrypt_record()` in `arc.py` and verified exact consumption of all `1,176,213` reconstructed bytes (`0` leftover bytes).

*Output (Terminal Output 1):*
```text
seed = b"DH" + struct.pack(">I", seq) + prev_str.encode("utf-8")
   keystream = SHAKE256(seed).digest(len(ciphertext))
```

### Step 3: Independently reproduce Records 1–18 from the dispatch seed
Using `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762` (recovered in the prior session from the differential DTMF stream), solved Records 1–18 sequentially via `solve_01.py`–`solve_18.py`, confirming each matched handoff checkpoints (e.g., Record 3 initial cell `60789`, Record 6 prime `65543`, Record 7 QAP optimum `7272`,...

*Output (Terminal Output 2):*
```text
Item 0: 7,3
Item 1 cost: 165 ops len: 102

===========================================
FINAL FLAG (RECORD 55):
'BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}'
===========================================
```

### Step 4: Solve Record 19 and resolve the Record 20 decryption failure
- Instrumented Records 18, 19, and 20 key derivation to confirm `decrypt_record()` matched `nIDX` literally (`b"DH" || u32be(seq) || prev_utf8`). - Audited all 35 stations in `Relative Datum` against the recovered global frame transforms: - `true (17): S00,S05,S06,S07,S08,S13,S15,S20,S21,S22,S23,S24,S25,S28,S30,S33,S34` - `false (15):...

### Step 5: Solve Records 20–54 sequentially
Wrote dedicated solvers `solve_20.py` through `solve_54.py` reusing shared finite-field helpers in `gf.py` (Gaussian elimination, polynomial division, Berlekamp–Welch decoding, interpolation).

### Step 6: Decrypt Record 55 (Terminal Flag)
Solving Record 54 (`Perspective Survey`: `7,3`; `Sequence Alignment`: optimal cost `165`, 102 operations) produced the keystream for Record 55 (66 bytes), which decrypted and inflated directly to the UTF-8 flag.

## Verified Flag
```text
BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}
```

## Takeaway
Deterministic verification across all Steganography stages recovered Dead Air Hymn.
