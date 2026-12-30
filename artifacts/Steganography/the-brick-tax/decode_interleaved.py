import sys, io, contextlib, json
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

def decode_stone_interleaved(core):
    # Read c=0..13, br=0,4,8,12 (only if c < n[br]) -> 14,14,13,13 = 54 bytes!
    # Also try br=0,4,8,12 reversed -> (12,8,4,0)
    out = bytearray()
    for c in range(14):
        for br, n in ((0, 14), (4, 14), (8, 13), (12, 13)):
            if c < n:
                q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
                out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out)

# Check stone 8, stone 99, stone 53!
for sid in [8, 99, 53, 36]:
    d = decode_stone_interleaved(cores[sid])
    print(f"sid={sid:2d}: {d!r}")

# Check ALL 100 stones in col-major order with interleaved!
print("\n=== ALL 100 stones (col-major, cols 4..9 -> print readable!) ===")
cm_inter = b"".join(decode_stone_interleaved(cores[sol[r][c]]) for c in range(10) for r in range(10))
# Check where BYPASS or CTF or { appears
for c in range(4, 10):
    print(f"\n--- COL {c} ---")
    for r in range(10):
        sid = sol[r][c]
        print(f"  ({r},{c}) sid={sid:2d}: {decode_stone_interleaved(cores[sid])!r}")

# Also check if we read `row-major` `54B` from the 16x16 core using PERM=(0,3,2,1), lsb_quads=True:
print("\n=== ALSO CHECK `full_64_row_lsb` OF STONE 8 (8,7) AND 99 (9,9) ===")
def full_64_row_lsb(core):
    flat = [PERM[core[r][c]] for r in range(16) for c in range(16)]
    return bytes(flat[i] | (flat[i+1]<<2) | (flat[i+2]<<4) | (flat[i+3]<<6) for i in range(0, 256, 4))
print("sid=8 :", full_64_row_lsb(cores[8])[:64])
print("sid=99:", full_64_row_lsb(cores[99])[:64])
