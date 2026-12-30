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

c36 = cores[36]
print("stone 36 core[0..3]:")
for r in range(4):
    print(f"  r={r}: raw={''.join(str(x) for x in c36[r])}  b1={''.join(str(x>>1) for x in c36[r])}  b0={''.join(str(x&1) for x in c36[r])}")

print("\nSpecial cols b1(q1..q3) and b0(q1..q3):")
for br, c in [(4, 14), (4, 15), (12, 13), (12, 14)]:
    b1_seq = [((cores[s][br+1][c]>>1), (cores[s][br+2][c]>>1), (cores[s][br+3][c]>>1)) for s in range(100)]
    b0_seq = [((cores[s][br+1][c]&1), (cores[s][br+2][c]&1), (cores[s][br+3][c]&1)) for s in range(100)]
    print(f"  band {br//4} c={c}: b1={sorted(Counter(b1_seq).items())}")
    print(f"              b0={sorted(Counter(b0_seq).items())}")
print("\nOH!! Check if (q1, q2, q3) at (br=4, c=14) as 3 pairs is related to `c=15` or ANY OTHER COLUMN!")
# Print first 15 stones' `cores[s][4..7][14]` and `[15]` as 6-bit ints!
print("sid  b1_q0..2  b0_q0..2  q0..3 (c=14)  q0..3 (c=15)")
for s in range(15):
    q14 = [cores[s][4+i][14] for i in range(4)]
    q15 = [cores[s][4+i][15] for i in range(4)]
    print(f" {s:2d}: {''.join(str(x>>1) for x in q14[:3])}       {''.join(str(x&1) for x in q14[:3])}       {q14}  {q15}")
