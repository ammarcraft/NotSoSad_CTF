import sys, io, contextlib, json, hashlib, hmac, zlib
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

b64 = [full64(cores[s]) for s in range(100)]
ser_be = [int.from_bytes(b64[s][0:2], "big") for s in range(100)]
rec54 = [b64[s][10:64] for s in range(100)]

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

# Print the TRUE order of col 9!
print("=== COL 9 stone texts (current order r=9..0) ===")
for r in range(9, -1, -1):
    s = sol0[r][9]
    print(f"  r={r} sid={s:2d}: {rec54[s]!r}")

print("\n=== COL 8 stone texts (current order r=9..0) ===")
for r in range(9, -1, -1):
    s = sol0[r][8]
    print(f"  r={r} sid={s:2d}: {rec54[s]!r}")

# Check exact JSON reconstruction by putting (8,9)=21, (7,9)=44
sol1 = [row[:] for row in sol0]
sol1[8][9], sol1[7][9] = sol1[7][9], sol1[8][9]

# Also check if EVERY OTHER stone matches the seam text!
# Print the TRUE seam of col 9 with wall_sha256 check!
TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"
print("\n=== Check `wall_sha256` on sol1 (all 8 D4 orientations) ===")
for flip in (False, True):
    for k in range(4):
        ww = apply_d4(sol1, flip, k)
        arr = [ser_be[ww[r][c]] for r in range(10) for c in range(10)]
        h = hashlib.sha256(json.dumps(arr, separators=(",", ":")).encode()).hexdigest()
        if h == TARGET:
            print(f"  EXACT WALL_SHA256 MATCH!! flip={flip} k={k}")
# Also check exact `c=9..0, r=9..0` order!
arr = [ser_be[sol1[r][c]] for c in range(9, -1, -1) for r in range(9, -1, -1)]
h = hashlib.sha256(json.dumps(arr, separators=(",", ":")).encode()).hexdigest()
print(f"  c=9..0,r=9..0 match={h==TARGET} hash={h[:16]}...")

# Check which stones in ALL 100 are in the wrong spot in col 9 -> col 4!
print("\n=== Checking `sol1` full seams (H and V) ===")
for r in range(10):
    for c in range(10):
        s = sol1[r][c]
        if r < 9 and (sw.S_M[s] & sw.N_M[sol1[r+1][c]]) == 0:
            print(f"  V-MISMATCH ({r},{c})={s} vs ({r+1},{c})={sol1[r+1][c]}")
        if c < 9 and (sw.E_M[s] & sw.W_M[sol1[r][c+1]]) == 0:
            print(f"  H-MISMATCH ({r},{c})={s} vs ({r},{c+1})={sol1[r][c+1]}")
