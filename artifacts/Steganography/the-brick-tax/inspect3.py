import numpy as np
from PIL import Image
import math

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
arr = np.array(Image.open(p), dtype=np.int16)
R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]

A = ((G - R) // 2)[::6, ::6]  # 353x353
C = ((G - B) // 2)[::6, ::6]  # 353x353 (using C for B-pass)
N = A.shape[0]
print(f"Grid N={N} (is prime? {all(N % i for i in range(2, int(N**0.5)+1))})")

# Check if A and C have any structure directly (FFT, row/col means, autocorrelation)
A_clean = np.where((A >= 0) & (A <= 3), A, 0)
C_clean = np.where((C >= 0) & (C <= 3), C, 0)

# Registration marks (row, col)
a1 = (68, 5)     # R-G = +2 => A = -1
a2 = (68, 347)   # R-G = +4 => A = -2
c1 = (301, 73)   # G-B = -2 => C = -1
c2 = (199, 279)  # G-B = -4 => C = -2

print(f"A marks: -1 at {a1}, -2 at {a2}, vec={((a2[0]-a1[0]), (a2[1]-a1[1]))}")
print(f"C marks: -1 at {c1}, -2 at {c2}, vec={((c2[0]-c1[0]), (c2[1]-c1[1]))}")
dA = math.hypot(a2[0]-a1[0], a2[1]-a1[1])
dC = math.hypot(c2[0]-c1[0], c2[1]-c1[1])
print(f"dist A = {dA:.4f}, dist C = {dC:.4f}, ratio C/A = {dC/dA:.6f}, A/C = {dA/dC:.6f}")

angA = math.atan2(a2[0]-a1[0], a2[1]-a1[1])
angC = math.atan2(c2[0]-c1[0], c2[1]-c1[1])
print(f"angle A = {math.degrees(angA):.4f} deg, angle C = {math.degrees(angC):.4f} deg, diff = {math.degrees(angC-angA):.4f} deg")

# Check mod 353 vector differences!
for name, p1, p2 in [("A", a1, a2), ("C", c1, c2)]:
    dr = (p2[0] - p1[0]) % N
    dc = (p2[1] - p1[1]) % N
    print(f"{name} mod {N}: dr={dr} ({dr-N}), dc={dc} ({dc-N})")

# Check if A or C has any correlation with itself or with each other!
# First check direct correlation between A and C
print("Direct corr(A, C):", np.corrcoef(A_clean.ravel(), C_clean.ravel())[0, 1])

# Save A_clean and C_clean as grayscale images (scaled 0..255)
Image.fromarray((A_clean * 85).astype(np.uint8)).save(r"D:\CTF\BypassCTF\brick_tax\passA.png")
Image.fromarray((C_clean * 85).astype(np.uint8)).save(r"D:\CTF\BypassCTF\brick_tax\passC.png")

# Check correlation of A_clean with rotated/scaled C_clean using nearest neighbor similarity transform
# Map (r, c) in A frame -> (r', c') in C frame
va = complex(a2[1]-a1[1], a2[0]-a1[0])  # (dx + i*dy)
vc = complex(c2[1]-c1[1], c2[0]-c1[0])
ratio = vc / va  # complex scale+rot

# Compute both forward (a1->c1, a2->c2) and swapped (a1->c2, a2->c1)
for label, s1, s2 in [("direct (-1->-1,-2->-2)", c1, c2), ("swapped (-1->-2,-2->-1)", c2, c1)]:
    v_s = complex(s2[1]-s1[1], s2[0]-s1[0])
    m = v_s / va
    rr, cc = np.meshgrid(np.arange(N), np.arange(N), indexing="ij")
    z = (cc - a1[1]) + 1j * (rr - a1[0])
    zp = m * z + (s1[1] + 1j * s1[0])
    xp = np.rint(zp.real).astype(int)
    yp = np.rint(zp.imag).astype(int)
    valid = (xp >= 0) & (xp < N) & (yp >= 0) & (yp < N)
    # Match rate & corr on valid pixels
    a_v = A_clean[valid]
    c_v = C_clean[yp[valid], xp[valid]]
    corr = np.corrcoef(a_v, c_v)[0, 1]
    eq = (a_v == c_v).mean()
    print(f"{label}: valid={valid.sum()}/{N*N}, eq={eq:.5f}, corr={corr:.5f}")
    # Also try modulo N wrap!
    xp_m = xp % N
    yp_m = yp % N
    c_m = C_clean[yp_m, xp_m]
    print(f"  mod wrap: eq={(A_clean == c_m).mean():.5f}, corr={np.corrcoef(A_clean.ravel(), c_m.ravel())[0,1]:.5f}")
