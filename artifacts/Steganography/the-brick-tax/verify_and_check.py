import sys, io, contextlib, json, hashlib, hmac, zlib, struct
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

sol[2][8], sol[6][1] = sol[6][1], sol[2][8]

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

TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"

# Check ALL 8 D4 orientations of `sol` and both big/little endian for serial = b[0:2]!
matched_wall = None
for flip in (False, True):
    for k in range(4):
        w = apply_d4(sol, flip, k)
        for endian in ("big", "little"):
            serials = [int.from_bytes(full64(cores[w[r][c]])[0:2], endian) for r in range(10) for c in range(10)]
            h = hashlib.sha256(json.dumps(serials, separators=(",", ":")).encode()).hexdigest()
            if h == TARGET:
                print(f"EXACT WALL_SHA256 MATCH!! flip={flip} k={k} endian={endian}")
                matched_wall = (w, endian, flip, k)

if matched_wall is None:
    print("No match yet - checking seam consistency of sol[2][8]<->sol[6][1] and cost sum!")
    for r in range(10):
        for c in range(10):
            s = sol[r][c]
            if r < 9 and (sw.S_M[s] & sw.N_M[sol[r+1][c]]) == 0:
                print(f"  V-SEAM MISMATCH ({r},{c})={s} vs ({r+1},{c})={sol[r+1][c]}")
            if c < 9 and (sw.E_M[s] & sw.W_M[sol[r][c+1]]) == 0:
                print(f"  H-SEAM MISMATCH ({r},{c})={s} vs ({r},{c+1})={sol[r][c+1]}")
    # Print receipt JSON text from the 64 stones after (9,9) to check if there are any other swaps!
    # Also check avg cost sum of 50 pairs
    all_costs = []
    for sid in range(100):
        b = full64(cores[sid])
        cs = [int.from_bytes(b[2+2*i:4+2*i], "big") for i in range(4)]
        all_costs.extend(cs)
    print(f"All 400 costs: min={min(all_costs)}, max={max(all_costs)}, avg={sum(all_costs)/len(all_costs):.1f}, 100*avg={100*sum(all_costs)/len(all_costs):.0f}")
    # Check if serial == b[0:2] is unique across all 100 stones
    s_be = [int.from_bytes(full64(cores[s])[0:2], "big") for s in range(100)]
    s_le = [int.from_bytes(full64(cores[s])[0:2], "little") for s in range(100)]
    print(f"serial BE uniq={len(set(s_be))}, LE uniq={len(set(s_le))}")
