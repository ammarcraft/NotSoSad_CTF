import numpy as np
from PIL import Image

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
arr = np.array(Image.open(p), dtype=np.int16)
R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
A = ((G - R) // 2)[::6, ::6]  # 353x353
C = ((G - B) // 2)[::6, ::6]  # 353x353
N = 353

A_c = np.where((A >= 0) & (A <= 3), A, 0)
C_c = np.where((C >= 0) & (C <= 3), C, 0)

# Marks as (r, c)
a1, a2 = (68, 5), (68, 347)
c1, c2 = (301, 73), (199, 279)

def inv(x):
    return pow(int(x) % N, N - 2, N)

def test_transform(name, M, t):
    # (r', c') = M @ (r, c) + t (mod N)
    rr, cc = np.meshgrid(np.arange(N), np.arange(N), indexing="ij")
    rp = (M[0][0] * rr + M[0][1] * cc + t[0]) % N
    cp = (M[1][0] * rr + M[1][1] * cc + t[1]) % N
    Cv = C_c[rp, cp]
    eq = (A_c == Cv).mean()
    corr = np.corrcoef(A_c.ravel(), Cv.ravel())[0, 1]
    xor_vals = A_c ^ Cv
    diff_vals = (A_c - Cv) % 4
    sum_vals = (A_c + Cv) % 4
    u_x, c_x = np.unique(xor_vals, return_counts=True)
    u_d, c_d = np.unique(diff_vals, return_counts=True)
    print(f"{name}: eq={eq:.5f} corr={corr:+.5f}")
    print(f"  XOR counts: {list(zip(u_x.tolist(), c_x.tolist()))}")
    print(f"  SUB counts: {list(zip(u_d.tolist(), c_d.tolist()))}")
    # Neighbor correlation of XOR and SUB
    x_nc = np.corrcoef(xor_vals[:, :-1].ravel(), xor_vals[:, 1:].ravel())[0, 1]
    d_nc = np.corrcoef(diff_vals[:, :-1].ravel(), diff_vals[:, 1:].ravel())[0, 1]
    print(f"  XOR h-corr={x_nc:+.5f}, SUB h-corr={d_nc:+.5f}")
    if abs(eq - 0.25) > 0.01 or abs(x_nc) > 0.02 or abs(d_nc) > 0.02 or c_x.max() > 35000 or c_d.max() > 35000:
        print("  *** HIT! Saving images! ***")
        Image.fromarray((xor_vals * 85).astype(np.uint8)).save(rf"D:\CTF\BypassCTF\brick_tax\hit_{name}_xor.png")
        Image.fromarray((diff_vals * 85).astype(np.uint8)).save(rf"D:\CTF\BypassCTF\brick_tax\hit_{name}_sub.png")
        Image.fromarray((sum_vals * 85).astype(np.uint8)).save(rf"D:\CTF\BypassCTF\brick_tax\hit_{name}_add.png")

for label, p1, p2, q1, q2 in [
    ("dir", a1, a2, c1, c2),
    ("swap", a1, a2, c2, c1),
]:
    dr = (p2[0] - p1[0]) % N
    dc = (p2[1] - p1[1]) % N
    vr = (q2[0] - q1[0]) % N
    vc = (q2[1] - q1[1]) % N

    # 1) Similarity (rotation+scale): M = [[a, -b], [b, a]]
    #    [dr, -dc; dc, dr] @ [a; b] = [vr; vc]
    det = (dr*dr + dc*dc) % N
    if det != 0:
        di = inv(det)
        a = (dr * vr + dc * vc) * di % N
        b = (-dc * vr + dr * vc) * di % N
        M = [[a, (-b) % N], [b, a]]
        t = ((q1[0] - M[0][0]*p1[0] - M[0][1]*p1[1]) % N, (q1[1] - M[1][0]*p1[0] - M[1][1]*p1[1]) % N)
        test_transform(f"sim_{label}", M, t)
        print(f"   M={M} det={(M[0][0]*M[1][1]-M[0][1]*M[1][0])%N} t={t}")

    # 2) Orientation-reversing similarity: M = [[a, b], [b, -a]]
    #    [dr, dc; -dc, dr] @ [a; b] = [vr; vc]
    #    actually M@[dr;dc] = [a*dr + b*dc; b*dr - a*dc] = [vr; vc]
    #    so [dr, dc; -dc, dr] @ [a; b] = [vr; vc] -> wait row 2 is -dc*a + dr*b = vc
    det2 = (dr*dr + dc*dc) % N
    if det2 != 0:
        di = inv(det2)
        a = (dr * vr - dc * vc) * di % N
        b = (dc * vr + dr * vc) * di % N
        M2 = [[a, b], [b, (-a) % N]]
        t2 = ((q1[0] - M2[0][0]*p1[0] - M2[0][1]*p1[1]) % N, (q1[1] - M2[1][0]*p1[0] - M2[1][1]*p1[1]) % N)
        test_transform(f"ref_{label}", M2, t2)
        print(f"   M={M2} det={(M2[0][0]*M2[1][1]-M2[0][1]*M2[1][0])%N} t={t2}")
