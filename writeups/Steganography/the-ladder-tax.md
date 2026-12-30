# The Ladder Tax

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn

## Challenge Description
> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording. fyi, these images are ai generated, we ran out of memes xD

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Ladder%20Tax)

## Triage & Core Vulnerability Summary
`The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a single 129-frame Animated PNG (APNG): 1. **Hadamard Exposure Unmixing (Frames 1–8):** Recover 8 binary planes hidden across 8 unordered `R = -B` exposure frames, revealing a plain-text specification banner and two SHA-256-verified JSON shards (`LDR0` and `LDR1`). 2.

- **Initial chat upload failure (significant diagnostic finding):** Inspecting `media_1798366135131_287f30ea.jpg` showed standard IJG quality-85 quantization tables (`scale = 30`), only markers `SOI → DQT → SOF0 → DHT → SOS → EOI` with `0` trailing bytes, no magic signatures, and normal JPEG ringing in contrast-stretched/YCbCr/FFT views. Switching to the unmodified original file (`The_Ladder_Tax.png`) revealed the APNG container.

**Core Mechanism:** 1. **Orthogonal Hadamard Exposures (Frames 1–8):** Differencing each frame `1..8` against Frame 0 crop `[300:476, 64:640]` showed exact `2×2`-uniform blocks with `G = 0`, `R = -B`, and `R ∈ {-8, -6, -4, -2, 0, 2, 4, 6, 8}` (so `R // 2 ∈ [-4, 4]`). All 8 frames had identical `R // 2` parity (`mod 2`). Testing all `128` sign vectors `w ∈ {±1}^8` (`w[0] = 1`) yielded exactly **8** orthogonal Hadamard vectors where `(stack * w).sum(axis=0)` collapsed to the binary set `{-4, 4}`.

## Chronological Investigation & Execution
### Step 1: Locate the intact APNG and parse chunk metadata
Copied `The_Ladder_Tax.png` into the workspace and parsed the PNG/APNG chunk sequence (`IHDR`, `acTL`, `fcTL`, `IDAT`, `fdAT`, `IEND`). Key output: Delay frequency check for frames `9–128`: `40` unique labels in `1..44`, each appearing exactly `3` times, missing `[17, 21, 32, 37]`.

*Output (Step Output):*
```text
IHDR: 960x960 bd=8 ct=2
   acTL: num_frames=129 num_plays=0
     frame   0: seq=  0 960x960 @(0,0) delay=100/100 dop=0 bop=0
     frame   1: seq=  1 576x176 @(64,300) delay=202/100 dop=0 bop=0
     ...
     frame   8: seq= 15 576x176 @(64,300) delay=203/100 dop=0 bop=0
     frame   9: seq= 17 72x264 @(64,128) delay=8/100 dop=0 bop=0
     ...
     frame 128: seq=255 72x264 @(64,128) delay=23/100 dop=0 bop=0
```

- Screenshot: Apng Container Inspection (`./evidence/the-ladder-tax/01-apng-container-inspection.png`)

### Step 2: Extract the 8 Hadamard planes and recover `spec.json`
Computed `diff = (frame - base)[::2, ::2, 0] // 2` for frames `1–8` sorted by delay `201..208`, checked all 128 sign vectors `w ∈ {±1}^8` (`w[0] = 1`), and extracted the 8 binary planes (`{-4, 4}`). - Plane 7 (`[1, 1, 1, 1, 1, -1, -1, -1]`) yielded the readable instruction image (`f18_combo1.png`).

*Output (Step Output):*
```text
FOUND LDR1 comb=(0, 3, 5, 6) inv=0 len=2141 sha256_ok=True
   FOUND LDR0 comb=(1, 2, 3, 4) inv=0 len=2141 sha256_ok=True
   Joined length: 4282
```

- Screenshot: Hadamard Exposure Recovery (`./evidence/the-ladder-tax/02-hadamard-exposure-recovery.png`)

### Step 3: Decode the filter log anchors and 120 rung projection frames
Decompressed `IDAT`/`fdAT` scanlines to extract the filter type byte of every scanline across Frame 0 and exposures `201..208`, decoded base-5 integers, and parsed the 120 `72×264` frames (`6×6` modules, polarity `R - B > 0`):

*Output (Step Output):*
```text
Filter log length: 2368 Anchor count: 250
   Parsed 250 anchors! First 5: [(10, 21, 43), (39, 18, 43), (20, 26, 62), (34, 32, 15), (14, 18, 52)]
   frame 9 diff R/G/B uniq: [-3, 3] [0] [-3, 3]
   frame 9 6x6 block std max: 0.0
   Anchor labels check (polarity d>0):
     lbl= 1: bad=0, total=58551
     lbl= 2: bad=0, total=58551
     lbl= 3: bad=0, total=58551
     lbl= 4: bad=0, total=58551
     lbl= 5: bad=0, total=58551
     lbl= 6: bad=0, total=58551
     lbl= 7: bad=0, total=58551
     lbl=44: bad=0, total=58551
```

- Screenshot: Tomographic Reconstruction (`./evidence/the-ladder-tax/03-tomographic-reconstruction.png`)

### Step 4: Repair projections, match shuffled slopes, and reconstruct `M`
Repaired all 32 unanchored labels uniquely using exact total `58551`, saved `data.npz`, and ran Hungarian assignment + 2-opt swaps against the anchor residual: Solved the `250 × 168` linear least-squares system for the 4 missing slopes `[9, 17, 25, 36]` and reconstructed `M`: Saved the exact matrix to `grid.txt`.

*Output (Step Output):*
```text
Uniquely repaired: 40/40, ambiguous: 0
   Initial std(av-mu): 17.63474252718196 After subtracting 8 known slopes: 16.080920176335844 expected: 15.951224791959906
   After subtracting Hungarian 32 slopes, residual std: 9.96867529248867 expected for TRUE match: 5.317074930653302
   Initial err=24844.82
   Iter 0: err=13859.87, std=7.413, missing=[9, 20, 25, 36]
   Iter 1: err=8867.81, std=5.955, missing=[9, 17, 25, 42]
   Iter 2: err=6633.52, std=5.150, missing=[9, 17, 25, 36]
   Iter 3: err=6633.52, std=5.150, missing=[9, 17, 25, 36]
```

- Screenshot: Optimal Route Verification (`./evidence/the-ladder-tax/04-optimal-route-verification.png`)

### Step 5: Solve the constrained shortest-path DP and decrypt the outer envelope
Compiled and executed `solve_dp.cpp` (`g++ -O3`): Recovered optimal route (`path.json`, length `65`): Independently verified all constraints and decrypted `spec['sealed']` using `key = SHA256(compact_path_json)` and HMAC-SHA256 CTR stream: The decrypted JSON (`inner.json`) specified the HNP register over `p = 2^61 - 1` with 36 quantized...

*Output (Step Output):*
```text
BEST primary=237 secondary=31603 best_d=1
     d=0: 1022202248735 (238, 32287)
     d=1: 1017907280755 (237, 31603)
```

- Screenshot: Final Flag Verification (`./evidence/the-ladder-tax/05-final-flag-verification.png`)

### Step 6: Recover `z` via LLL lattice reduction and decrypt the flag
Executed `solve_hnp.py` using a 27-dimensional Kannan embedding lattice (`m = 20`, `S_u = 2^25`, `K = 2^61`). Output from `task-105.log`:

*Script (`inspect_apng.py`):*
```python
import struct
import hashlib
from pathlib import Path
from collections import Counter

b = Path("The_Ladder_Tax.png").read_bytes()
assert b[:8] == b"\x89PNG\r\n\x1a\n"

print("=== APNG CONTAINER ===")
print("Size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

p = 8
frames = []
chunks = 0

while p + 12 <= len(b):
    n, tag = struct.unpack_from(">I4s", b, p)
    raw = b[p+8:p+8+n]
    chunks += 1

    if tag == b"IHDR":
        w,h,bd,ct = struct.unpack_from(">IIBB", raw)
        print(f"Dimensions: {w}x{h}, depth={bd}, color type={ct}")

    elif tag == b"acTL":
        count, plays = struct.unpack(">II", raw)
        print("Declared frames:", count)

    elif tag == b"fcTL":
        frames.append(struct.unpack(">IIIIIHHBB", raw))

    p += n + 12
    if tag == b"IEND":
        break

print("PNG chunks:", chunks)
print("Actual frames:", len(frames))
print("Trailing bytes:", len(b)-p)

print("\n=== FRAME GROUPS ===")
print("Baseline frames:", len(frames[:1]))
print("Exposure frames:", len(frames[1:9]))
print("Projection frames:", len(frames[9:]))

labels = Counter(f[5] for f in frames[9:])
print("Unique projection labels:", len(labels))
print("Copies per label:", sorted(set(labels.values())))
print("Missing labels:", sorted(set(range(1,45))-labels.keys()))
```

*Output (Step Output):*
```text
Trial 1: FOUND z=[35900510938410147, 1710646391533624967, 737954183725865737, 1497640478797869895, 938270050401056517, 2177549792023700243], good=34/36!
   Outlier indices (1-based): [20, 27]
   SHA256 match: True (ffed46d5df098cd3c67a12f312b05e5304870d9b7c8ff1210a6bc3e18e412444)
   FLAG: BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}
```

## Verified Flag
```text
BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}
```

## Takeaway
Deterministic verification across all Steganography stages recovered The Ladder Tax.
