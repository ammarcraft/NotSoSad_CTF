import sys, io, contextlib, json, hashlib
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

PERM = (0, 3, 2, 1)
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

def full64(core):
    out = bytearray()
    for c in range(15, -1, -1):
        for br in (12, 8, 4, 0):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out)

sol0 = None
for ti, top in enumerate(sw.top_s):
    for bi, bot in enumerate(sw.bot_s):
        for li, left in enumerate(sw.left_s):
            for ri, right in enumerate(sw.right_s):
                s, n = sw.solve_fast(top, bot, left, right, max_nodes=10000)
                if s is not None:
                    sol0 = s
                    break
            if sol0: break
        if sol0: break
    if sol0: break
sol0[2][8], sol0[6][1] = sol0[6][1], sol0[2][8]

TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"

# Check the EXACT 10-byte header order in stone 51:
# Notice earlier in full64(cores[51]):
#   [0:2] = ce 13
#   [2:4] = 12 54
#   [4:6] = 10 4f
#   [6:8] = 0a 11
#   [8:10] = 0b 95
# Notice that if you reverse the FIRST 10 bytes of full64, the 4 costs are STILL 2-byte big-endian?
# Test EVERY pair (b[i], b[j]) with i, j in range(10) as serial, on the 8 D4 orientations of sol0!
found = False
hdrs = [full64(cores[s])[:10] for s in range(100)]
for flip in (False, True):
    for k in range(4):
        ww = apply_d4(sol0, flip, k)
        order = [ww[r][c] for r in range(10) for c in range(10)]
        for i in range(10):
            for j in range(10):
                if i == j: continue
                serials = [(hdrs[s][i] << 8) | hdrs[s][j] for s in order]
                h = hashlib.sha256(json.dumps(serials, separators=(",", ":")).encode()).hexdigest()
                if h == TARGET:
                    print(f"EXACT MATCH!! flip={flip} k={k} serial=(b[{i}], b[{j}])")
                    print("  first5 serials:", serials[:5])
                    found = True
if not found:
    print("No (b[i], b[j]) match on 8 D4 orientations of sol0.")
    # Also check the exact receipt order (c=9..0, r=9..0) explicitly
    # AND check if `full64` has serial as U16 BE/LE anywhere in 0..63!
    # Wait: check ALL 100 stones for byte values in hdr10:
    print("\nHeader byte ranges across all 100 stones (full64()[:10]):")
    for idx in range(10):
        vs = [hdrs[s][idx] for s in range(100)]
        print(f"  b[{idx}]: min=0x{min(vs):02x} max=0x{max(vs):02x} uniq={len(set(vs))}")
