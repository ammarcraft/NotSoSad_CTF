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

# Extract bytes from 4-row bands in column order: (r=br+0, br+1, br+2, br+3)
def unpack_4row_col(core):
    out = bytearray()
    for br in (0, 4, 8, 12):
        for c in range(16):
            b = (core[br][c] << 6) | (core[br+1][c] << 4) | (core[br+2][c] << 2) | core[br+3][c]
            out.append(b)
    return bytes(out)

# Check low nibbles of RIGHT 60 band 0..3:
# Remember: (r=br+2, c) is {1, 2} (01, 10) and (r=br+3, c) is {0, 3} (00, 11)!
# So low nibble of byte is:
#   01 00 = 0x4
#   01 11 = 0x7
#   10 00 = 0x8
#   10 11 = 0xb
b36 = unpack_4row_col(cores[36])
print("stone 36 band 0 (c=0..15):", [f"{x:02x}" for x in b36[0:16]])
print("stone 93 band 0 (c=0..15):", [f"{x:02x}" for x in unpack_4row_col(cores[93])[0:16]])
print("stone  9 band 0 (c=0..15):", [f"{x:02x}" for x in unpack_4row_col(cores[9])[0:16]])
print("stone 51 band 0 (c=0..15):", [f"{x:02x}" for x in unpack_4row_col(cores[51])[0:16]])
print()
# Check ENTIRE 16x16 transposed (or column-major) of stone 51?
# Wait: CHECK IF `b36` `c=0..13` IS `b"...."`, OR `r=3, r=2, r=1, r=0`!
for sid in [36, 93, 9]:
    b = unpack_4row_col(cores[sid])
    print(f"sid={sid:2d} band1(c=14,15)={b[30]:02x},{b[31]:02x}  band3(c=13,14)={b[61]:02x},{b[62]:02x}")
print()
# Print the 4-row-col-major of stone 51 in ASCII?
# Wait: check `b0, b1, b2, b3` with `(core[br+2][c] ^ 1)` -> wait!
# WHAT IF WE READ THE 4-BIT / 2-BIT VALUES AS `b0, b1, b2, b3` = `b` = `0x00..0xFF`?
# No! Check `RIGHT 60` `r=0..3` AS `3-BYTE`? NO:
# Print `core[br+0..3]` of stone 36 side-by-side!
print("stone 36 core[0..3] transposed (16 rows of 4 quads):")
for c in range(16):
    q = [cores[36][r][c] for r in range(4)]
    b = (q[0]<<6)|(q[1]<<4)|(q[2]<<2)|q[3]
    print(f"  c={c:2d}: {q}  byte=0x{b:02x} ({b:3d})  chr={chr(b) if 32<=b<127 else '.'}")
