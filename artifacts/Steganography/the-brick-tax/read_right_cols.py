import sys, io, contextlib
from PIL import Image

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

sys.path.insert(0, r"d:\CTF\BypassCTF\brick_tax")
with contextlib.redirect_stdout(io.StringIO()):
    import solve_wall_fast as sw

sol = None
for ti, top in enumerate(sw.top_s):
    for bi, bot in enumerate(sw.bot_s):
        for li, left in enumerate(sw.left_s):
            for ri, right in enumerate(sw.right_s):
                s, n = sw.solve_fast(top, bot, left, right, max_nodes=10000)
                if s is not None:
                    sol = s
                    break
            if sol: break
        if sol: break
    if sol: break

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

PERM = (0, 3, 2, 1)

def decode_stone_54(core):
    # Exact 54 receipt bytes in band order (14,14,13,13)
    rec = bytearray()
    for br, n in ((0, 14), (4, 14), (8, 13), (12, 13)):
        for c in range(n):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            rec.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(rec)

# Print stone 99 (9,9) decoded as FULL 54B, AND reversed, AND transposed (reading 1st char of each band, 2nd char, etc.)!
r99 = decode_stone_54(cores[99])
print("stone 99 (9,9) raw 54B:", r99)
print("stone 99 reversed:     ", r99[::-1])

# ALSO print columns 9..3 (reversed!) of the wall!
print("\n=== ALL 54B receipts from stone 99.. (col 9 down to col 4) ===")
for c in (9, 8, 7, 6, 5, 4):
    print(f"--- COL {c} ---")
    for r in range(10):
        sid = sol[r][c]
        rec = decode_stone_54(cores[sid])
        print(f"  ({r},{c}) sid={sid:2d}: {rec!r}")
