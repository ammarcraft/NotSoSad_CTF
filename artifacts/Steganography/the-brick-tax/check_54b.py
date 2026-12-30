from PIL import Image
from collections import Counter
import sys
sys.path.insert(0, r"d:\CTF\BypassCTF\brick_tax")
import solve_wall_fast as sw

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

def band_bytes(core, br, n):
    return bytes((core[br][c] << 6) | (core[br+1][c] << 4) | (core[br+2][c] << 2) | core[br+3][c] for c in range(n))

rb = bytearray()
for r in range(10):
    for c in range(4, 10):
        core = cores[sol[r][c]]
        rb.extend(band_bytes(core, 0, 14))
        rb.extend(band_bytes(core, 4, 14))
        rb.extend(band_bytes(core, 8, 13))
        rb.extend(band_bytes(core, 12, 13))

print("RIGHT 60 (54B x 60 = 3240B) top 16 byte values (XOR 0x04):")
for k, v in Counter(x ^ 0x04 for x in rb).most_common(16):
    print(f"  0x{k:02x} ({k:08b}): {v}")

print("\nRIGHT 60 (q[0],q[1],q[2],q[3]) top 16 byte values (RAW):")
for k, v in Counter(rb).most_common(16):
    print(f"  0x{k:02x} ({k:08b}): {v}")

# WAIT! NOW CHECK `r=br+0` = bits 1..0, `r=br+1` = bits 3..2, `r=br+2` = bits 5..4, `r=br+3` = bits 7..6!
rb_rev = bytearray()
for r in range(10):
    for c in range(4, 10):
        core = cores[sol[r][c]]
        for br, n in ((0,14),(4,14),(8,13),(12,13)):
            for cc in range(n):
                rb_rev.append(core[br][cc] | (core[br+1][cc] << 2) | (core[br+2][cc] << 4) | (core[br+3][cc] << 6))
print("\nRIGHT 60 (REVERSED q[3..0]) top 16 byte values:")
for k, v in Counter(rb_rev).most_common(16):
    print(f"  0x{k:02x} ({k:08b}): {v}")
