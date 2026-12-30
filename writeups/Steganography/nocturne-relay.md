# Nocturne Relay

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Nocture%20Relay)

## Triage & Core Vulnerability Summary
`Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages: 1. **Stage 1 (`NR2` DTMF Relay):** Decode a clock-stretched, differential-stereo DTMF transmission inside the `data` chunk using a 16-tone pilot, alternating symbol durations, and column-major Hamming(7,4) FEC to recover a `DISPATCH-...` seed token. 2. **Stage 2 (`NRC4` Chained Archive):** Extract 61 encrypted records from the low nibbles of little-endian `u16` samples in the `nARC` chunk.

1. Audio format inspection via `file` and `wave`: 2. Channel comparison showed Left and Right are not identical (`L==R? False`, `max|L-R|: 9274`). 3. Parsing the RIFF container revealed three non-standard chunks alongside `fmt ` and `data`: 4. Dumping `nrly` and `nIDX` gave the exact specifications for both stages:

**Core Mechanism:** - **Differential Stereo & Clock Stretch (Stage 1):** Taking `S = (L - R) / 2` cancels common-mode decoy tones. FFT peak analysis across the file showed every DTMF frequency was scaled by approximately `0.97561` (`1 / 1.025`), indicating a `1.025×` sample-clock stretch. Multiplying the nominal durations `[480, 600]` by `1.025` gives exact integer symbol durations `[492, 615]`. - **DTMF Keymap & Packet Framing:** Segment 0 (`230..10082`, 16 symbols of length `615`) encodes the pilot `0123456789ABCDEF` on a permuted 4×4 DTMF grid.

## Chronological Investigation & Execution
### Step 1: 1. Nocturne Relay
**Points:** 250 **Solves:** 81 Solves **Author:** `jasuskixd`

- Screenshot: Wav Riff Inspection (`./evidence/nocturne-relay/01-wav-riff-inspection.png`)

### Step 2: Challenge Overview
`Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages: 1.

*Output (Terminal Output 1):*
```text
RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 8000 Hz
channels: 2 sampwidth: 2 framerate: 8000 nframes: 421695 duration: 52.711875
min/max/mean/std: -13267 13173 20.383964713833457 4712.885645870452
```

- Screenshot: Dtmf Dispatch Recovery (`./evidence/nocturne-relay/02-dtmf-dispatch-recovery.png`)

### Step 3: Initial Observations
1. Audio format inspection via `file` and `wave`: 2. Channel comparison showed Left and Right are not identical (`L==R? False`, `max|L-R|: 9274`). 3. Parsing the RIFF container revealed three non-standard chunks alongside `fmt ` and `data`: 4.

*Output (Terminal Output 2):*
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

- Screenshot: Archive Payload Verification (`./evidence/nocturne-relay/03-archive-payload-verification.png`)

### Step 4: Technical Analysis
- **Differential Stereo & Clock Stretch (Stage 1):** Taking `S = (L - R) / 2` cancels common-mode decoy tones. FFT peak analysis across the file showed every DTMF frequency was scaled by approximately `0.97561` (`1 / 1.025`), indicating a `1.025×`...

*Output (Terminal Output 3):*
```text
Pilot unique keys: 16
Keymap grid (row x col):
  row 0 : ['0', '8', '7', '1']
  row 1 : ['A', '2', 'F', '4']
  row 2 : ['3', 'C', 'E', '5']
  row 3 : ['9', '6', 'B', 'D']
```

- Screenshot: Recovered Archive Checkpoints (`./evidence/nocturne-relay/04-recovered-archive-checkpoints.png`)

### Step 5: Solution Walkthrough
Step 1: Extract the RIFF Chunk Specifications Scanned the WAV header and dumped `nrly` and `nIDX` to discover the `NR2` DTMF protocol and the `nARC` (`NRC4`) 61-chunk archive format.

- Screenshot: Terminal Chunk61 Final Flag (`./evidence/nocturne-relay/05-terminal-chunk61-final-flag.png`)

### Step 6: Solution Script / Proof of Concept
Reusable `NRC4` decryption helper (`scratch/nrc4.py`):

*Script (`inspect_wav.py`):*
```python
import struct
import wave
import hashlib
from pathlib import Path

p = Path("Nocturne_Relay.wav")
b = p.read_bytes()

print("=== NOCTURNE RELAY ===")
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

with wave.open(str(p)) as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate(), "Hz")
    print("PCM resolution:", w.getsampwidth()*8, "bits")
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate(), "seconds")

print("\n=== RIFF CHUNK DIRECTORY ===")
print(f"{'Chunk':8} {'Offset':>10} {'Size':>10}")

pos = 12
while pos + 8 <= len(b):
    tag, n = struct.unpack_from("<4sI", b, pos)
    print(f"{tag.decode():8} {pos+8:10} {n:10}")
    pos += 8+n+(n%2)

print("\nTrailing bytes:", len(b)-pos)
```

## Verified Flag
```text
BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}
```

## Takeaway
Deterministic verification across all Steganography stages recovered Nocturne Relay.
