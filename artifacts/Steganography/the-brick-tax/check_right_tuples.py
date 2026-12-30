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

# Load all 100 cores
cores = {}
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
            break

# Identify the 64 striped stones directly (tot >= 95)!
rsids = []
lsids = []
for sid in range(100):
    c = cores[sid]
    s2 = sum(1 for r in (2,6,10,14) for col in range(12) if c[r][col] in (1,2))
    s3 = sum(1 for r in (3,7,11,15) for col in range(12) if c[r][col] in (0,3))
    if s2 + s3 >= 80:
        rsids.append(sid)
    else:
        lsids.append(sid)
print(f"Striped stones: {len(rsids)}, Noisy stones: {len(lsids)}")

# Check (q2, q3), (q1, q2, q3), (q0, q1, q2, q3) at band 0 c=0,1,13
for c in [0, 1, 13]:
    cnt = Counter((cores[s][2][c], cores[s][3][c]) for s in rsids)
    print(f"  band0 c={c:2d} (q2,q3): {sorted(cnt.items())}")

cnt123 = Counter((cores[s][1][0], cores[s][2][0], cores[s][3][0]) for s in rsids)
print(f"\nband0 c=0 (q1,q2,q3) uniq={len(cnt123)}:")
for k, v in sorted(cnt123.items()):
    print(f"  {k}: {v}")

cnt0123 = Counter((cores[s][0][0], cores[s][1][0], cores[s][2][0], cores[s][3][0]) for s in rsids)
print(f"\nband0 c=0 (q0,q1,q2,q3) uniq={len(cnt0123)}, top 10: {cnt0123.most_common(10)}")

# Check ALL 64 striped stones across ALL 54 positions (band 0 c0..13, band 1 c0..13, band 2 c0..12, band 3 c0..12)!
all_q = []
for s in rsids:
    for br, n in ((0,14),(4,14),(8,13),(12,13)):
        for c in range(n):
            all_q.append((cores[s][br][c], cores[s][br+1][c], cores[s][br+2][c], cores[s][br+3][c]))
print(f"\nALL 64x54 = {len(all_q)} quads:")
print("  (q2,q3):", sorted(Counter((q[2],q[3]) for q in all_q).items()))
print("  (q1,q2,q3) top 12:", Counter((q[1],q[2],q[3]) for q in all_q).most_common(12))
print("  (q1,q2,q3) bottom 6:", Counter((q[1],q[2],q[3]) for q in all_q).most_common()[-6:])

# WAIT! CHECK `q0..q3` IN `NOISY 36` TOO — IS THERE ANY SUBTLE BIAS?!
all_lq = []
for s in lsids:
    for br, n in ((0,14),(4,14),(8,13),(12,13)):
        for c in range(n):
            all_lq.append((cores[s][br][c], cores[s][br+1][c], cores[s][br+2][c], cores[s][br+3][c]))
print(f"\nNOISY 36x54 = {len(all_lq)} quads:")
print("  (q2,q3):", sorted(Counter((q[2],q[3]) for q in all_lq).items()))
print("  q[0..3] marginals:")
for i in range(4):
    print(f"    q[{i}]: {sorted(Counter(q[i] for q in all_lq).items())}")
