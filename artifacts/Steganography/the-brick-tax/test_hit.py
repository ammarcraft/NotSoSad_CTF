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
M = [[318, 266], [185, 238]]

rr, cc = np.meshgrid(np.arange(N, dtype=np.int32), np.arange(N, dtype=np.int32), indexing="ij")
drv = (rr - a1[0]) % N
dcv = (cc - a1[1]) % N
rp = (c1[0] + M[0][0] * drv + M[0][1] * dcv) % N
cp = (c1[1] + M[1][0] * drv + M[1][1] * dcv) % N
Cv = C_c[rp, cp]

for name, X in [("xor", A_c ^ Cv), ("sub", (A_c - Cv) & 3), ("add", (A_c + Cv) & 3)]:
    hx = (X[:, :-1] == X[:, 1:]).mean()
    hy = (X[:-1, :] == X[1:, :]).mean()
    u, cnt = np.unique(X, return_counts=True)
    print(f"{name}: h_eq={hx:.5f} v_eq={hy:.5f} counts={list(zip(u.tolist(), cnt.tolist()))}")
    Image.fromarray((X * 85).astype(np.uint8)).save(rf"D:\CTF\BypassCTF\brick_tax\test_{name}.png")
