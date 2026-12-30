import numpy as np
from PIL import Image

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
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
