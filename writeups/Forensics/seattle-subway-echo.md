# Seattle Subway Echo

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/seattle%20subway)

## Triage & Core Vulnerability Summary
**Seattle Subway Echo** is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. **Stage 1 (Outer WAV):** Deconvolve 14 stereo PCM segments across an unknown causal integer 2×2 MIMO impulse response using isolated calibration impulses to recover a 392-character hex token, then decrypt and inflate the `bDAT` chunk. 2. **Stage 2 (Inner WAV):** Demodulate a dual-tone FSK signal using a 32-symbol Base32 pilot to recover a dispatch string (`DISPATCH-...`) verified by CRC32. 3.

Running `file` and inspecting the uploaded WAV showed it was only 0.098 seconds long (1,568 stereo frames) despite being 425,414 bytes. `scipy.io.wavfile.read` also emitted: Manual RIFF chunk parsing revealed two custom chunks after `fmt ` and `data`:

**Core Mechanism:** 1. **Outer WAV (`bCFG` / `bDAT`):** - `bCFG` contained JSON specifying 14 independent stereo segments of 112 frames each (14 × 112 = 1,568 frames). - Within each segment, `y[t] = sum_d H[d] x[t-d]` with exact integer arithmetic, causal `2×2` impulse response `H[d]` (max delay ≤ 13), and zero initial history. - Calibration impulses: `x[0] = (100, 0)` and `x[20] = (0, 100)`, isolated before the next impulse, so columns 0 and 1 of `H[d]` are read directly from `y[d] // 100` and `y[20 + d] // 100`.

## Chronological Investigation & Execution
### Step 1: 1. Seattle Subway Echo
- **Points:** 150 - **Author:** `jasuskixd` - **Flag Format:** `BYPASS_CTF{...}`

*Script (`inspect_audio.py`):*
```python
import wave
import struct
import json
import hashlib
from pathlib import Path

p = Path("Seattle_Subway_Echo.wav")
raw = p.read_bytes()

print("=== ORIGINAL WAV ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate())
    print("Bit depth:", w.getsampwidth()*8)
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate())

print("\n=== RIFF CHUNKS ===")

pos = 12
while pos+8 <= len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)
    print(f"{tag.decode():5s} Offset={pos:6d} Size={n}")

    if tag == b"bCFG":
        cfg = json.loads(raw[pos+8:pos+8+n])
        Path("replay/bCFG.json").write_text(json.dumps(cfg,indent=2))

    pos += 8+n+(n%2)

print("\n=== HIDDEN CAPTURE CONFIGURATION ===")
print("Segments:",len(cfg["capture"]["segments"]))
print("Frames per segment:",cfg["capture"]["segments"][0]["frames"])
print("Archive chunk:",cfg["archive_chunk"])
print("Expected inner WAV size:",cfg["archive"]["bytes"])
print("Metadata extraction: PASSED")
```

- Screenshot: Wav Hidden Chunks (`./evidence/seattle-subway-echo/01-wav-hidden-chunks.png`)

### Step 2: Challenge Overview
**Seattle Subway Echo** is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1.

*Script (`recover_inner.py`):*
```python
import struct
import json
import hashlib
import hmac
import zlib
import numpy as np
from pathlib import Path

raw = Path("Seattle_Subway_Echo.wav").read_bytes()

chunks = {}
pos = 12

while pos+8 <= len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)
    chunks[tag] = raw[pos+8:pos+8+n]
    pos += 8+n+(n%2)

cfg = json.loads(chunks[b"bCFG"])
audio = np.frombuffer(chunks[b"data"],dtype="<i2")
audio = audio.astype(np.int64).reshape(-1,2)

token = bytearray()

print("=== INTEGER MIMO DECONVOLUTION ===")

for q in cfg["capture"]["segments"]:
    start = q["start_frame"]
    y = audio[start:start+q["frames"]]

    H = np.zeros((14,2,2),dtype=np.int64)

    assert np.all(y[:14]%100==0)
    assert np.all(y[20:34]%100==0)

    H[:,:,0] = y[:14]//100
    H[:,:,1] = y[20:34]//100

    a,b = H[0,0]
    c,d = H[0,1]

    det = int(a*d-b*c)
    adj = np.array([[d,-b],[-c,a]],dtype=np.int64)

    assert det != 0

    x = np.zeros_like(y)

    for t in range(len(y)):
        r = y[t].copy()

        for delay in range(1,min(t,13)+1):
            r -= H[delay] @ x[t-delay]

        v = adj @ r
        assert np.all(v%det==0)
        x[t] = v//det

    recovered = bytearray()

    for i in range(q["symbol_pairs"]):
        t = q["readout_start"]+i*q["symbol_stride"]
        assert np.all(x[t]%70==0)

        hi,lo = x[t]//70+8

        assert 0<=hi<16 and 0<=lo<16
        recovered.append(int(hi*16+lo))

    token.extend(recovered)

    max_d = max(i for i in range(14) if H[i].any())

    print(f'Seg {q["segment"]:02d}: delay={max_d:2d} det={det:2d} bytes={recovered.hex()}')

token_ascii = token.hex().encode()
key = hashlib.sha256(token_ascii).digest()
nonce = bytes.fromhex(cfg["archive"]["nonce"])
ct = chunks[b"bDAT"]

stream = b"".join(
    hmac.digest(key,nonce+struct.pack(">I",i),"sha256")
    for i in range((len(ct)+31)//32)
)

inner = zlib.decompress(bytes(a^b for a,b in zip(ct,stream)))
digest = hashlib.sha256(inner).hexdigest()

assert len(inner)==cfg["archive"]["bytes"]
assert digest==cfg["archive"]["sha256"]

Path("replay/native_token.txt").write_bytes(token_ascii)
Path("replay/Seattle_Subway_Echo_recovered.wav").write_bytes(inner)

print("\n=== INNER WAV RECOVERY ===")
print("Token length:",len(token_ascii))
print("Decompressed bytes:",len(inner))
print("SHA256:",digest)
print("Archive integrity: VERIFIED")
```

*Output (dispatch-output.txt):*
```text
=== DUAL-TONE FSK DEMODULATION ===
Audio samples: 47616
Symbol blocks: 124
Unique pilot mappings: 32
Base32 symbols: 92
Dispatch CRC32: 2144538797
CRC32 verification: PASSED

=== ENCRYPTED ARCHIVE ===
Encrypted layers: 19
Encrypted payload bytes: 331627

=== RECOVERED DISPATCH ===
DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6
```

- Screenshot: Mimo Inner Wav Recovery (`./evidence/seattle-subway-echo/02-mimo-inner-wav-recovery.png`)

### Step 3: Initial Observations
Running `file` and inspecting the uploaded WAV showed it was only 0.098 seconds long (1,568 stereo frames) despite being 425,414 bytes. `scipy.io.wavfile.read` also emitted: Manual RIFF chunk parsing revealed two custom chunks after `fmt ` and `data`:

*Script (`recover_dispatch.py`):*
```python
import wave
import base64
import zlib
import struct
import numpy as np
from pathlib import Path

p = Path("replay/Seattle_Subway_Echo_recovered.wav")

with wave.open(str(p),"rb") as w:
    y = np.frombuffer(w.readframes(w.getnframes()),dtype="<i2")

assert len(y)%384==0

pairs = []

for block in y.reshape(-1,384):
    spec = np.abs(np.fft.rfft(block))
    low = int(np.argmax(spec[12:20]))+12
    high = int(np.argmax(spec[32:40]))+32
    pairs.append((low,high))

alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
mapping = dict(zip(pairs[:32],alphabet))

assert len(mapping)==32

encoded = "".join(mapping[p] for p in pairs[32:])
dispatch = base64.b32decode(encoded+"="*((-len(encoded))%8))

crc = zlib.crc32(dispatch)

assert crc==2144538797

print("=== DUAL-TONE FSK DEMODULATION ===")
print("Audio samples:",len(y))
print("Symbol blocks:",len(pairs))
print("Unique pilot mappings:",len(mapping))
print("Base32 symbols:",len(encoded))
print("Dispatch CRC32:",crc)
print("CRC32 verification: PASSED")

raw = p.read_bytes()
pos = 12

while pos+8<=len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)

    if tag==b"ecAR":
        archive = raw[pos+8:pos+8+n]

    pos += 8+n+(n%2)

lengths = []
pos = 0

while pos<len(archive):
    n = struct.unpack_from(">I",archive,pos)[0]
    lengths.append(n)
    pos += 4+n

assert pos==len(archive)
assert len(lengths)==19

print("\n=== ENCRYPTED ARCHIVE ===")
print("Encrypted layers:",len(lengths))
print("Encrypted payload bytes:",sum(lengths))

print("\n=== RECOVERED DISPATCH ===")
print(dispatch.decode())

Path("replay/dispatch.txt").write_bytes(dispatch)
```

*Output (mimo-output.txt):*
```text
=== INTEGER MIMO DECONVOLUTION ===
Seg 00: delay=11 det=31 bytes=4dc8799bf5e18b0102a6f523c4eb
Seg 01: delay=13 det=21 bytes=c37b11a89cfc15efeccaca5d4130
Seg 02: delay= 6 det=31 bytes=17ad4d69b3cb97bc3905c18de692
Seg 03: delay= 5 det=21 bytes=6d6db66eea5432e946fa4aa64060
Seg 04: delay= 9 det=31 bytes=1641ac33adcc4b02b1494c08af35
Seg 05: delay=13 det=21 bytes=12a756f7b337a2e84b2a4291b29b
Seg 06: delay=10 det=31 bytes=87de56bfb02f7d01d2566609fcbb
Seg 07: delay=13 det=21 bytes=27dfd1323b13226e905499f12c7f
Seg 08: delay=12 det=31 bytes=497478e43c9f14f77c10d9075833
Seg 09: delay=13 det=21 bytes=484c64a2b7e1ef050cb2880a8b83
Seg 10: delay=13 det=31 bytes=8bf510c66a0a68141da3403885fe
Seg 11: delay=11 det=21 bytes=90bd9a66b71d338926190029539d
Seg 12: delay=11 det=31 bytes=4510a6a24c665a654b446d39d46e
Seg 13: delay=13 det=21 bytes=d7da565ab78e5c58d3aa88b87319

=== INNER WAV RECOVERY ===
Token length: 392
Decompressed bytes: 427694
SHA256: 9df08e898addb6499b80a567375f9656dfa08002516e3be275ea3f88a6ed2a62
Archive integrity: VERIFIED
```

- Screenshot: Fsk Dispatch Recovery (`./evidence/seattle-subway-echo/03-fsk-dispatch-recovery.png`)

### Step 4: Technical Analysis
1. **Outer WAV (`bCFG` / `bDAT`):** - `bCFG` contained JSON specifying 14 independent stereo segments of 112 frames each (14 × 112 = 1,568 frames).

*Script (`lib.py`):*
```python
import struct, json, zlib, hashlib
import numpy as np

WAV_PATH = 'Seattle_Subway_Echo_recovered.wav'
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

*Output (solver-output.txt):*
```text
=== ENCRYPTED ARCHIVE REPLAY ===
Encrypted layers: 19
Mode: cached canonical answers

Layers 1-01: DECRYPTED | Records: 2
Layers 1-03: DECRYPTED | Records: 6
Layers 1-06: DECRYPTED | Records: 12
Layers 1-09: DECRYPTED | Records: 18
Layers 1-12: DECRYPTED | Records: 24
Layers 1-15: DECRYPTED | Records: 30
Layers 1-18: DECRYPTED | Records: 36

Technical records recovered: 36
Layers decrypted: 19/19

=== FINAL FLAG ===
BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
```

- Screenshot: Archive Flag Recovery (`./evidence/seattle-subway-echo/04-archive-flag-recovery.png`)

### Step 5: Solution Walkthrough
Step 1: Deconvolve the Outer WAV and Decrypt `bDAT` Parsed `bCFG` and `data`, extracted each segment's `2×2` impulse response `H[d]`, performed exact integer forward substitution using `det(H[0])` and `adj(H[0])`, verified divisibility by 70, and decrypted...

### Step 6: Solution Script / Proof of Concept
Core layer decryption helper actually saved and used in `scratch/lib.py`: All canonical answers for layers 1–18 used to unlock layer 19 are preserved verbatim in `scratch/state.json`.

## Verified Flag
```text
BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Seattle Subway Echo.
