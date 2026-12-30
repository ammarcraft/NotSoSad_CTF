from PIL import Image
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

# Also print the 4 bands of stone 51 and stone 36 as FULL 64 bytes (r=0..3 c=0..15, etc.)
# WAIT! Check if `c=0..13` of `r=2` (`1,2`) and `r=3` (`0,3`) in RIGHT 60 is ACTUALLY:
# A `2`-BIT `QUADS` OF `THE` *`FIRST`* `64` BYTES, *NO* — **IT IS `24×24` `STONE`, `4` `BANDS` OF `16`!**
# Check `b10` of 10 stones:
def b10(core):
    out = bytearray()
    for br, start in ((0,14),(4,14),(8,13),(12,13)):
        for c in range(start, 16):
            out.append((core[br][c]<<6)|(core[br+1][c]<<4)|(core[br+2][c]<<2)|core[br+3][c])
    return bytes(out)

for r in range(2):
    for c in [0, 1, 4, 5, 9]:
        sid = sol[r][c]
        x = b10(cores[sid])
        us = [int.from_bytes(x[i:i+2], "big") for i in range(0, 10, 2)]
        print(f"({r},{c}) sid={sid:2d}: {x.hex()}  u16be={us}")

# Check ALL 100 stones for min/max of `b` at EACH offset 0..63 in ROW-MAJOR `bs` (where 0..1=serial, 2..9=4 costs)
print("\nCHECK MIN/MAX OF U16 BE at every even offset 0..62 across all 100 stones (ROW-MAJOR bs):")
for o in range(0, 64, 2):
    vs = [int.from_bytes(sw.stones[sid]["bs"][o:o+2], "big") for sid in range(100)]
    if max(vs) < 10000 or min(vs) > 50000 or len(set(vs)) < 90:
        print(f"  off={o:2d}: min={min(vs):5d} max={max(vs):5d} uniq={len(set(vs))}")

# Check the 10-byte prefix `bs[0:10]` for `serial = 0..99` in LITTLE-endian too!
for o in range(0, 63):
    vs_be = [int.from_bytes(sw.stones[sid]["bs"][o:o+2], "big") for sid in range(100)]
    vs_le = [int.from_bytes(sw.stones[sid]["bs"][o:o+2], "little") for sid in range(100)]
    if set(vs_be) == set(range(100)):
        print(f"SERIAL BE AT OFFSET {o}!")
    if set(vs_le) == set(range(100)):
        print(f"SERIAL LE AT OFFSET {o}!")
