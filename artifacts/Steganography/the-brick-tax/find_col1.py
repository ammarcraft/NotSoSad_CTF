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

# Check row 68 match rate directly!
m01, m11 = 266, 238
cc = np.arange(N, dtype=np.int32)
dcv = (cc - a1[1]) % N
r68 = (c1[0] + m01 * dcv) % N
c68 = (c1[1] + m11 * dcv) % N
print("Row 68 exact match rate (A == C_mapped):", (A_c[68, :] == C_c[r68, c68]).mean())
print("Row 68 mismatches:", np.where(A_c[68, :] != C_c[r68, c68])[0].tolist())
print("Row 68 A ^ C_mapped unique:", np.unique(A_c[68, :] ^ C_c[r68, c68], return_counts=True))

# Now search ALL (m00, m10) in [0..N-1]^2 using row 69 (dr = 1) vs A_c[69, :]!
# Wait: for row 69, (r', c') = (r68 + m00, c68 + m10) mod N!
# Even faster: check 25 values of c? Or just use numpy vectorized loop over m00!
# Better: precompute C_row for all (m00, m10)? No, check exact match with A_c[69, :30] first, or all 353 cols!
# Let's check match count with A_c[69, :] AND A_c[70, :] (maybe row 69 is all 0 or mostly 0)
a69 = A_c[69, :]
a70 = A_c[70, :]
a0 = A_c[0, :]
best = []
for m00 in range(N):
    # r' for all m10 doesn't depend on m10!
    r_idx = (r68 + m00) % N  # (353,)
    # C_c[r_idx, (c68 + m10) % N] for all m10
    # Vectorize across m10 in chunks or all at once: (353, 353)
    c_idx = (c68[None, :] + np.arange(N, dtype=np.int32)[:, None]) % N
    block = C_c[r_idx[None, :], c_idx]  # (353, 353): axis 0 is m10, axis 1 is col
    eq = (block == a69[None, :]).sum(axis=1)
    mx_i = int(np.argmax(eq))
    if eq[mx_i] > 140:
        print(f"STRONG HIT m00={m00} m10={mx_i}: row69 eq={eq[mx_i]}/353")
        best.append((int(eq[mx_i]), m00, mx_i))
    # Also check anti-match / constant xor on row 69!
    # Wait: what if row 69 is all xor=1, 2, or 3?
    if m00 % 50 == 0:
        pass
    if eq[mx_i] > 120:
        best.append((int(eq[mx_i]), m00, mx_i))

# Also check if row 69 is mostly constant (xor = any constant k in 0..3)
if not best:
    print("No eq>120 hits on row 69; checking max eq for any constant xor in 0..3 on row 69:")
    top = []
    for m00 in range(N):
        r_idx = (r68 + m00) % N
        c_idx = (c68[None, :] + np.arange(N, dtype=np.int32)[:, None]) % N
        block = C_c[r_idx[None, :], c_idx] ^ a69[None, :]
        # count of most frequent value along axis 1
        mx = max(int((block == v).sum(axis=1).max()) for v in range(4))
        if mx > 130:
            for v in range(4):
                cnts = (block == v).sum(axis=1)
                j = int(np.argmax(cnts))
                if cnts[j] > 130:
                    top.append((int(cnts[j]), v, m00, j))
    top.sort(reverse=True)
    for t in top[:15]:
        print(" ", t)
