# Seattle Subway Echo

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving e

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Forensics/seattle subway/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/seattle%20subway)
- **Key Artifacts:** `Seattle_Subway_Echo.wav`, `dispatch-output.txt`, `inspect_audio.py`, `mimo-output.txt`, `recover_dispatch.py`

## Challenge Overview & Key Insight
Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. The message itself remains buried in the recording, waiting for someone to recover its original form.

**Recon & Observations:** Analyzed provided Forensics artifacts.

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview Seattle Subway Echo is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. Stage 1 (Outer WAV): Deconvolve 14 stereo PCM segments across an unknown causal integer 2×2 MIMO impulse response using isolated calibration impulses to recover a 392-character hex token, then decrypt and inflate the `bDAT` chunk. 2.

1. 1. Seattle Subway Echo: - Points: 150 - Author: `jasuskixd` - Flag Format: `BYPASS_CTF{...}`
2. Challenge Description: > Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths,
3. Solution: #### Challenge Overview Seattle Subway Echo is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1.
4. C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the workspace directory. 2. Official platform ca

## Key Commands / Script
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
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
```

## Takeaway
1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the prompt, but not attached or present in the workspace directory. 2.
