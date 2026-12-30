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
TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"

# Exact JSON-verified cols 9, 8, and col 7 rows 8..9 + col 3 rows 6..9 + TOP + BOT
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
sol0[8][9], sol0[7][9] = sol0[7][9], sol0[8][9]

# Also print exact serials of sol1 in ALL 8 orientations to check if we missed a simple bug!
# OH!! Wait: check if ANY 2-swap inside the 100 cells of sol1 matches wall_sha256!
def check_wall(w):
    for flip in (False, True):
        for k in range(4):
            ww = apply_d4(w, flip, k)
            arr = [ser_be[ww[r][c]] for r in range(10) for c in range(10)]
            h = hashlib.sha256(json.dumps(arr, separators=(",", ":")).encode()).hexdigest()
            if h == TARGET:
                return (flip, k, ww)
    return None

# Wait! In `sol1`, the seams of `sol1` had ZERO mismatches.
# Check ALL `r, c` pairs where swapping (r1,c1) and (r2,c2) preserves ALL seams!
def check_local(w, r, c):
    s = w[r][c]
    if r > 0 and (sw.S_M[w[r-1][c]] & sw.N_M[s]) == 0: return False
    if r < 9 and (sw.N_M[w[r+1][c]] & sw.S_M[s]) == 0: return False
    if c > 0 and (sw.E_M[w[r][c-1]] & sw.W_M[s]) == 0: return False
    if c < 9 and (sw.W_M[w[r][c+1]] & sw.E_M[s]) == 0: return False
    return True

# Also check if there is a DIFFERENT `b[0:2]`? No, `b[0:2]` is 100% serial.
# WAIT! Check `TOP`, `BOT`, `LEFT`, `RIGHT` strips matching col 9 = [53,71,2,38,4,37,90,44,21,99]
# Note: we swapped (8,9) and (7,9), so let's print WHICH `r` matches `sol1` col 9!
col9 = tuple(sol0[r][9] for r in range(10))
print("col9:", col9)
print("Does col9 match any right_s?", [i for i, r in enumerate(sw.right_s) if r == col9])

# Check ALL valid 2-swaps across ENTIRE 10x10 sol0 (4950 pairs, takes < 0.2s!)
valid_swaps = []
for i in range(100):
    r1, c1 = divmod(i, 10)
    for j in range(i + 1, 100):
        r2, c2 = divmod(j, 10)
        sol0[r1][c1], sol0[r2][c2] = sol0[r2][c2], sol0[r1][c1]
        if check_local(sol0, r1, c1) and check_local(sol0, r2, c2):
            valid_swaps.append(((r1, c1), (r2, c2), sol0[r1][c1], sol0[r2][c2]))
            res = check_wall(sol0)
            if res:
                flip, k, ww = res
                print(f"EXACT WALL_SHA256 MATCH!! swap={((r1,c1),(r2,c2))} flip={flip} k={k}")
                with open(r"d:\CTF\BypassCTF\brick_tax\true_wall.json", "w") as f:
                    json.dump({"wall": ww, "flip": flip, "k": k}, f)
                sys.exit(0)
        sol0[r1][c1], sol0[r2][c2] = sol0[r2][c2], sol0[r1][c1]

print(f"Valid 2-swaps across all 100 cells: {len(valid_swaps)}")
for x in valid_swaps[:20]:
    print(" ", x)
