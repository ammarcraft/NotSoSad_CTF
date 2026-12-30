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

a1, a2 = (68, 5), (68, 347)
c1, c2 = (301, 73), (199, 279)

def inv(x):
    return pow(int(x) % N, N - 2, N)

# Wait! In our previous sim_dir test:
# M = [[238, 266], [87, 238]] det=320 t=(84, 27)
# WAIT A MINUTE!
# 87^2 + 115^2 = 7569 + 13225 = 20794
# 20794 mod 353 = 320!
# What about (A + C) % 4 for sim_dir, ref_dir, sim_swap, ref_swap?
# Check ALL 4 similarity transforms + ALL 4 ops (xor, sub, add, rsub) + ALL 353 SL(2) matrices!

best = []
for label, p1, p2, q1, q2 in [("dir", a1, a2, c1, c2), ("swap", a1, a2, c2, c1)]:
    dc = (p2[1] - p1[1]) % N
    vr = (q2[0] - q1[0]) % N
    vc = (q2[1] - q1[1]) % N
    di = inv(dc)
    m01 = (vr * di) % N
    m11 = (vc * di) % N
    inv_m01 = inv(m01)

    rows = np.linspace(0, N - 1, 20, dtype=np.int32)
    rr = np.repeat(rows, N)
    cc = np.tile(np.arange(N, dtype=np.int32), 20)
    a_val = A_c[rr, cc]
    drv = (rr - p1[0]) % N
    dcv = (cc - p1[1]) % N
    base_r = (q1[0] + m01 * dcv) % N
    base_c = (q1[1] + m11 * dcv) % N

    for det in [1, N - 1]:
        for m00 in range(N):
            m10 = ((m11 * m00 - det) * inv_m01) % N
            rp = (base_r + m00 * drv) % N
            cp = (base_c + m10 * drv) % N
            cv = C_c[rp, cp]
            xv = (a_val ^ cv).reshape(20, N)
            dv = ((a_val - cv) & 3).reshape(20, N)
            sv = ((a_val + cv) & 3).reshape(20, N)
            # Check max horizontal equal-neighbor rate across xor, sub, add
            # AND check non-uniformity of histogram (chi-square) of xor, sub, add
            hx = np.sum(xv[:, :-1] == xv[:, 1:])
            hd = np.sum(dv[:, :-1] == dv[:, 1:])
            hs = np.sum(sv[:, :-1] == sv[:, 1:])
            # Histogram max deviation
            c_x = np.bincount(xv.ravel(), minlength=4)
            c_d = np.bincount(dv.ravel(), minlength=4)
            c_s = np.bincount(sv.ravel(), minlength=4)
            mx = max(np.max(np.abs(c_x - 1765)), np.max(np.abs(c_d - 1765)), np.max(np.abs(c_s - 1765)))
            mh = max(hx, hd, hs)
            score = max((mh - 1760) / 36.3, mx / 36.3)
            if score > 3.5:
                best.append((score, label, det if det==1 else -1, m00, m01, m10, m11, int(hx), int(hd), int(hs), c_x.tolist(), c_d.tolist(), c_s.tolist()))

best.sort(reverse=True)
print(f"Top hits ({len(best)} total with score > 3.5):")
for b in best[:15]:
    print(" ", b)
