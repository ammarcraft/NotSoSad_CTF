import numpy as np
from PIL import Image

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
arr = np.array(Image.open(p), dtype=np.int16)
R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
A = ((G - R) // 2)[::6, ::6]
C = ((G - B) // 2)[::6, ::6]
N = 353

A_c = np.where((A >= 0) & (A <= 3), A, 0).astype(np.int32)
C_c = np.where((C >= 0) & (C <= 3), C, 0).astype(np.int32)

a1, c1 = (68, 5), (301, 73)
M = [[303, 266], [19, 238]]
det = (M[0][0]*M[1][1] - M[0][1]*M[1][0]) % N
print(f"M = {M}, det mod {N} = {det}")

rr, cc = np.meshgrid(np.arange(N, dtype=np.int32), np.arange(N, dtype=np.int32), indexing="ij")
drv = (rr - a1[0]) % N
dcv = (cc - a1[1]) % N
rp = (c1[0] + M[0][0] * drv + M[0][1] * dcv) % N
cp = (c1[1] + M[1][0] * drv + M[1][1] * dcv) % N
Cv = C_c[rp, cp]

X = A_c ^ Cv
D = (A_c - Cv) & 3
S = (A_c + Cv) & 3

for name, img in [("xor", X), ("sub", D), ("add", S)]:
    u, cnt = np.unique(img, return_counts=True)
    print(f"{name}: {list(zip(u.tolist(), cnt.tolist()))}")
    Image.fromarray((img * 85).astype(np.uint8)).save(rf"D:\CTF\BypassCTF\brick_tax\SOLVED_{name}.png")
    # Also inverted
    Image.fromarray(((3 - img) * 85).astype(np.uint8)).save(rf"D:\CTF\BypassCTF\brick_tax\SOLVED_{name}_inv.png")

# Check where X != 0
ys, xs = np.where(X != 0)
print(f"X != 0 count: {len(ys)}, bbox: row=[{ys.min()},{ys.max()}], col=[{xs.min()},{xs.max()}]")
# Check ASCII rendering if small or print zoomed regions
# Wait: also check if X is a 1-bit or 2-bit image!
print("Bit0 of X nonzero:", (X & 1).sum(), "Bit1 of X nonzero:", ((X >> 1) & 1).sum())
Image.fromarray(((X & 1) * 255).astype(np.uint8)).save(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor_b0.png")
Image.fromarray((((X >> 1) & 1) * 255).astype(np.uint8)).save(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor_b1.png")
