from PIL import Image
from collections import Counter

img = Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")
px = img.load()
grid = [[px[56 + c, 72 + r] // 85 for c in range(240)] for r in range(240)]
def fliplr(a): return [row[::-1] for row in a]
def rot90(a, k):
    for _ in range(k % 4):
        n = len(a)
        a = [[a[c][n - 1 - r] for c in range(n)] for r in range(n)]
    return a
def apply_d4(a, flip, k): return rot90(fliplr(a) if flip else a, k)
D4 = [(f, k) for f in (False, True) for k in range(4)]

cores = {}
meta = {}
for sid in range(100):
    sr, sc = divmod(sid, 10)
    t = [grid[sr*24 + r][sc*24:(sc + 1)*24] for r in range(24)]
    bg = t[2][2]
    ep = ([t[0][c] for c in range(4, 20)] + [t[r][0] for r in range(4, 20)] +
          [t[23][c] for c in range(4, 20)] + [t[r][23] for r in range(4, 20)])
    ei = [x for x in ep if x != bg][0]
    for f, k in D4:
        u = apply_d4(t, f, k)
        if u[22][1] == bg and u[1][1] == ei:
            p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
            cores[sid] = [[p_inv[x] for x in row[4:20]] for row in u[4:20]]
            meta[sid] = (bg, ei, f, k, p_inv)
            break

# 1. Inspect ALL 10 non-receipt columns across all 100 stones
special = [
    (0, 14), (0, 15),
    (4, 14), (4, 15),
    (8, 13), (8, 14), (8, 15),
    (12, 13), (12, 14), (12, 15),
]
print("=== ALL 10 non-receipt columns ===")
for br, c in special:
    qs = [(cores[s][br][c], cores[s][br+1][c], cores[s][br+2][c], cores[s][br+3][c]) for s in range(100)]
    u = [len({q[i] for q in qs}) for i in range(4)]
    bs = [(q[0]<<6)|(q[1]<<4)|(q[2]<<2)|q[3] for q in qs]
    print(f"band{br//4} c={c:2d}: uniq_q={u}  byte_uniq={len(set(bs)):3d}  min=0x{min(bs):02x} max=0x{max(bs):02x}  "
          f"q3_cnt={[sum(1 for q in qs if q[3]==v) for v in range(4)]}")

# 2. Check if the 4 special cols (band1 c=14,15; band3 c=13,14) relate to each other or to stone metadata!
print("\n=== Correlation check for band1 c=14,15 and band3 c=13,14 ===")
for br, c in [(4, 14), (4, 15), (12, 13), (12, 14)]:
    # Check if q[2] (in {0,2,3}) depends on bg, ei, f, k
    for m_idx, m_name in [(0, "bg"), (1, "ei"), (2, "flip"), (3, "rot")]:
        tbl = {}
        for s in range(100):
            key = meta[s][m_idx]
            tbl.setdefault(key, Counter())[cores[s][br+2][c]] += 1
        # only print if skewed
        if any(len(v) < 3 for v in tbl.values()):
            print(f"  band{br//4} c={c} q2 vs {m_name}: {tbl}")

# 3. WAIT: Check the FULL 16-value table of (q1, q2) in band1 c=14,15 and band3 c=13,14
# AND check if `b = (q[0]<<6)|(q[1]<<4)|(q[2]<<2)|q[3]` has a fixed ASCII range under XOR
print("\n=== Testing `q2 in {0,2,3}` with q[0..3] ===")
# Notice: if a column is `1 byte`, the 10-value (q1,q2) set is:
# {(0,0),(0,2),(0,3),(1,0),(1,3),(2,0),(2,3),(3,0),(3,2),(3,3)}
# Check if `band 1 c=14` is related to `band 0 c=14` or `band 1 c=13`!
for label, (br1, c1), (br2, c2) in [
    ("b0c14 vs b1c14", (0,14), (4,14)),
    ("b0c15 vs b1c15", (0,15), (4,15)),
    ("b1c14 vs b1c15", (4,14), (4,15)),
    ("b3c13 vs b3c14", (12,13), (12,14)),
    ("b1c14 vs b3c13", (4,14), (12,13)),
    ("b2c13 vs b3c13", (8,13), (12,13)),
    ("b2c14 vs b3c14", (8,14), (12,14)),
]:
    b1s = [(cores[s][br1][c1]<<6)|(cores[s][br1+1][c1]<<4)|(cores[s][br1+2][c1]<<2)|cores[s][br1+3][c1] for s in range(100)]
    b2s = [(cores[s][br2][c2]<<6)|(cores[s][br2+1][c2]<<4)|(cores[s][br2+2][c2]<<2)|cores[s][br2+3][c2] for s in range(100)]
    xors = Counter(a ^ b for a, b in zip(b1s, b2s))
    eq = sum(1 for a, b in zip(b1s, b2s) if a == b)
    print(f"  {label}: eq={eq}, top_xor={[(hex(k),v) for k,v in xors.most_common(3)]}")

# 4. WAIT A SECOND! Check if `band 1 c=14` (q[2]=0,2,3; q[3]=0) IS `XOR` OF `bg` OR `ei`!
# Already checked skew; no skew printed means independent of bg, ei, f, k!
# 5. NOW CHECK: In ALL 100 stones, check the 54 receipt columns (band 0 c=0..13, band 1 c=0..13, band 2 c=0..12, band 3 c=0..12)
# Compare row-by-row mean/freq of LEFT 37 vs RIGHT 63!
def b54(core):
    out = bytearray()
    for br, n in ((0,14),(4,14),(8,13),(12,13)):
        for c in range(n):
            out.append((core[br][c]<<6)|(core[br+1][c]<<4)|(core[br+2][c]<<2)|core[br+3][c])
    return bytes(out)

# Check if `band 0 c=14,15` (and the other 4 non-special) are uniform
print("\n=== Check row marginals of the 6 non-special leftover columns ===")
for br, c in [(0,14), (0,15), (8,13), (8,14), (8,15), (12,15)]:
    m = [[sum(1 for s in range(100) if cores[s][br+dr][c]==v) for v in range(4)] for dr in range(4)]
    print(f"  band{br//4} c={c:2d}: {m}")

# 6. Check if `(4..7, 14..15)` and `(12..15, 13..14)` have ANY correlation between `q[1]` and `q[2]` as `10` values in ALL 4 cols!
print("\n=== Checking (q[2], q[1]) byte values of ALL 4 special cols vs `b0..b1` of ANY other col ===")
# Also check `core[r][c]` of STONE 51, 36, 93 around the boundary c=12,13,14,15
for sid in [51, 36, 93]:
    print(f"\nstone {sid} cols 12..15:")
    for r in range(16):
        sep = "  ---" if r in (4,8,12) else ""
        if sep: print(sep)
        print(f"  r={r:2d}: {cores[sid][r][12:16]}")
