# The Brick Tax

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/the-brick-tax)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages: 1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png). 2.

## Chronological Investigation & Execution
### Step 1: The Brick Tax
Approach-First Steganography & Combinatorial Optimization: D4 Tile Normalization, Hamming(15,11) Edge Jigsaw, Broken-Profile Domino DP & 50-Bit Simulated Annealing

*Script (`inspect1.py`):*
```python
import struct, zlib, hashlib
from collections import Counter
from PIL import Image
import numpy as np

p = r"The_Brick_Tax (1).png"
data = open(p, "rb").read()
print("File size:", len(data))
print("SHA256:", hashlib.sha256(data).hexdigest())
print("Magic:", data[:8])

pos = 8
chunks = []
while pos < len(data):
    length = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+length]
    crc = struct.unpack(">I", data[pos+8+length:pos+12+length])[0]
    calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
    ok = (crc == calc_crc)
    chunks.append((ctype, length, ok, pos))
    if ctype != b"IDAT":
        print(f"  [{pos}] {ctype!r} len={length} crc_ok={ok} data={cdata[:300]!r}")
    pos += 12 + length
    if ctype == b"IEND":
        break

print(f"Total chunks up to IEND: {len(chunks)}, IEND end pos: {pos}, trailing bytes: {len(data)-pos}")
if len(data) - pos > 0:
    tail = data[pos:]
    print("Trailing len:", len(tail))
    print("Trailing first 300:", tail[:300])
    print("Trailing last 200:", tail[-200:])

cc = Counter(c[0] for c in chunks)
print("Chunk counts:", dict(cc))
bad = [c for c in chunks if not c[2]]
print("Bad CRCs:", bad)

im = Image.open(p)
print("PIL:", im.format, im.mode, im.size)
print("info keys:", list(im.info.keys()))
for k, v in im.info.items():
    print(f"  {k}: {repr(v)[:300]}")

arr = np.array(im)
print("Array shape:", arr.shape, arr.dtype)
for i in range(arr.shape[2]):
    ch = arr[:, :, i]
    print(f"Channel {i}: min={ch.min()} max={ch.max()} mean={ch.mean():.4f} std={ch.std():.4f} bit0_mean={(ch&1).mean():.5f}")

if arr.shape[2] >= 3:
    r = arr[:, :, 0].astype(np.int16)
    g = arr[:, :, 1].astype(np.int16)
    b = arr[:, :, 2].astype(np.int16)
    for name, d in [("R-G", r-g), ("R-B", r-b), ("G-B", g-b)]:
        print(f"{name}: min={d.min()} max={d.max()} mean={d.mean():.4f} std={d.std():.4f} nonzero={(d!=0).sum()}")
        if (d != 0).sum() > 0:
            vals, cnts = np.unique(d.ravel(), return_counts=True)
            order = np.argsort(-cnts)[:15]
            print("  top vals:", [(int(vals[k]), int(cnts[k])) for k in order])
```

### Step 2: Step-by-Step Technical Walkthrough
3.1 Workspace Triage, Stone Normalization & Hamming(15,11) Edges In , SOLVED_xor.png isolates the 240×240 tile region at pixel offset (56, 72) in 4 grayscale levels (0, 85, 170, 255 -> 0..3), while top_text.png (upscaled 6× nearest-neighbor) preserves the specification header.

*Script (`inspect2.py`):*
```python
import numpy as np
from PIL import Image

p = r"The_Brick_Tax (1).png"
arr = np.array(Image.open(p), dtype=np.int16)
H, W, _ = arr.shape
N = H // 6
print(f"Image: {W}x{H}, Grid: {N}x{N} cells of 6x6")

R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
RG = R - G
RB = R - B
GB = G - B

# Check if R-G, R-B, G-B are constant within each 6x6 block
for name, d in [("R-G", RG), ("R-B", RB), ("G-B", GB)]:
    blocks = d.reshape(N, 6, N, 6).transpose(0, 2, 1, 3)
    const = (blocks == blocks[:, :, 0:1, 0:1]).all(axis=(2, 3))
    print(f"{name}: constant in {const.sum()}/{N*N} 6x6 cells")

# Check if R, G, B themselves are constant within 6x6 blocks
for name, ch in [("R", R), ("G", G), ("B", B)]:
    blocks = ch.reshape(N, 6, N, 6).transpose(0, 2, 1, 3)
    const = (blocks == blocks[:, :, 0:1, 0:1]).all(axis=(2, 3))
    print(f"{name}: constant in {const.sum()}/{N*N} 6x6 cells")

# Extract 353x353 cell values
rg_c = RG[::6, ::6]
rb_c = RB[::6, ::6]
gb_c = GB[::6, ::6]

# Find the registration marks (outliers where R-G > 0 or G-B < 0)
ys, xs = np.where((rg_c > 0) | (gb_c < 0))
print(f"\nOutlier cells ({len(ys)}):")
for y, x in zip(ys, xs):
    print(f"  cell (row={y}, col={x}) px=({x*6},{y*6}): R-G={rg_c[y,x]}, R-B={rb_c[y,x]}, G-B={gb_c[y,x]}, RGB=({R[y*6,x*6]},{G[y*6,x*6]},{B[y*6,x*6]})")

# Print distributions of (G-R)//2 and (G-B)//2
print("\nUnique pairs of (R-G, G-B) and counts:")
pairs = np.stack([rg_c.ravel(), gb_c.ravel()], axis=1)
u, c = np.unique(pairs, axis=0, return_counts=True)
for (a, b), cnt in zip(u, c):
    print(f"  (R-G={a:+d}, G-B={b:+d}): {cnt}")

# Check symmetry/correlation of G-R and G-B
print("\nMin/max of R, G, B relative to (R+G+B)/3 or G:")
print("G - R unique:", np.unique(G - R))
print("G - B unique:", np.unique(G - B))
```

## Verified Flag
```text
BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}
```

## Takeaway
Systematic Steganography analysis and verification resolved The Brick Tax.
