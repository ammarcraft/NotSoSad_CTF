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

# Check what M[:, 1] is in both (r, c) and (c, r) conventions!
for label, p1, p2, q1, q2 in [("dir", a1, a2, c1, c2), ("swap", a1, a2, c2, c1)]:
    dc = (p2[1] - p1[1]) % N
    vr = (q2[0] - q1[0]) % N
    vc = (q2[1] - q1[1]) % N
    di = inv(dc)
    m01 = (vr * di) % N
    m11 = (vc * di) % N
    print(f"{label}: col2 of M = ({m01}, {m11}) [signed: ({m01 if m01<N//2 else m01-N}, {m11 if m11<N//2 else m11-N})]")

# Also check the inverse direction: C -> A!
# Wait: for A marks, dr=0, so M_CA @ (c2 - c1) = (0, -11) -> gives a linear constraint on row 0 of M_CA!
# Search ALL det=1 (and det=-1) matrices M_AC mapping a1->q1, a2->q2!
# Fast check: only check 1000 points first (e.g. a grid or first 5 rows) for non-uniform XOR or SUB or correlation!
# If the hidden image is smooth or structured, neighbor correlation of (A ^ C_mapped) on a 50x50 patch or 10 rows is HUGE!

rr_s = np.arange(N, dtype=np.int32)
# Use a horizontal strip of 10 adjacent rows to test h-corr of A^Cv and (A-Cv)%4!
best = []
for label, p1, p2, q1, q2 in [("dir", a1, a2, c1, c2), ("swap", a1, a2, c2, c1)]:
    dc = (p2[1] - p1[1]) % N
    vr = (q2[0] - q1[0]) % N
    vc = (q2[1] - q1[1]) % N
    di = inv(dc)
    m01 = (vr * di) % N
    m11 = (vc * di) % N
    # Sample 40 adjacent rows (r, c) and (r, c+1)
    # Wait: better to sample 20 rows across the image, pairs (r, c) and (r, c+1)
    rows = np.linspace(0, N - 1, 20, dtype=np.int32)
    rr = np.repeat(rows, N)
    cc = np.tile(np.arange(N, dtype=np.int32), 20)
    a_val = A_c[rr, cc]
    # Precompute base term: m01*c + ...
    # Actually we only need to loop m00 in 0..N-1 for det=+1 and det=-1
    # Since m11*m00 - m01*m10 = det, solve for m10 = (m11*m00 - det) * inv(m01)
    inv_m01 = inv(m01)
    # Precompute dr_v = (rr - p1[0]) % N, dc_v = (cc - p1[1]) % N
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
            xv = a_val ^ cv
            dv = (a_val - cv) & 3
            # Check count of 0s (if structured image has lots of background/foreground) OR horizontal correlation!
            eq = np.sum(xv == 0)
            # Quick horizontal correlation: compare adjacent elements inside each row
            xv2 = xv.reshape(20, N)
            dv2 = dv.reshape(20, N)
            hx = np.sum(xv2[:, :-1] == xv2[:, 1:])
            hd = np.sum(dv2[:, :-1] == dv2[:, 1:])
            score = max(abs(eq - len(xv) / 4) / (len(xv)**0.5), (hx - 20 * 352 / 4) / ((20*352)**0.5), (hd - 20 * 352 / 4) / ((20*352)**0.5))
            if score > 4.5:
                print(f"HIT! {label} det={det if det==1 else -1} M=[[{m00},{m01}],[{m10},{m11}]] eq={eq}/{len(xv)} hx={hx} hd={hd} score={score:.2f}")
                best.append((score, label, det, m00, m01, m10, m11))

print(f"Done. Total hits: {len(best)}")
best.sort(reverse=True)
for b in best[:10]:
    print(" ", b)
