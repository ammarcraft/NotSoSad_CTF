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

# Precompute serial BE/LE and 54B receipt for each stone
ser_be = [int.from_bytes(full64(cores[s])[0:2], "big") for s in range(100)]
ser_le = [int.from_bytes(full64(cores[s])[0:2], "little") for s in range(100)]
rec54 = [full64(cores[s])[10:64] for s in range(100)]

# Remember the TRUE wall has exact text order c=9..0, r=9..0 -> THAT means the TRUE wall orientation is:
# (9,9) is at index 0, (8,9) is at index 1, ..., (0,9) is at index 9, (9,8) is at index 10, ..., (0,0) is at index 99!
# Wait: that is `sol` rotated 180 deg and transposed! i.e. apply_d4(sol, True, 3) or similar!
# We will check ALL 8 D4 orientations of every valid wall against wall_sha256!
TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"

# Start from the exact known-good sol[2][8]<->sol[6][1] solution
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

# Also print the 4 strips of sol0 so we know how cols 4..9 and col 3 rows 6..9 look
print("Col 3 of sol0 (rows 0..9):")
for r in range(10):
    print(f"  ({r},3) sid={sol0[r][3]:2d}: {rec54[sol0[r][3]]!r}")

# Check SHA256 of ALL 64 JSON bytes!
# First check if `sol0` is ALREADY 100% right on cols 4..9 + col 3 rows 6..9, and test all 2-swaps / 3-swaps on the 36 noisy stones!
noisy_cells = [(r, c) for r in range(10) for c in range(3)] + [(r, 3) for r in range(6)]
def fits(r, c, sid):
    if r > 0 and (sw.S_M[sol0[r-1][c]] & sw.N_M[sid]) == 0: return False
    if r < 9 and (sw.N_M[sol0[r+1][c]] & sw.S_M[sid]) == 0: return False
    if c > 0 and (sw.E_M[sol0[r][c-1]] & sw.W_M[sid]) == 0: return False
    if c < 9 and (sw.W_M[sol0[r][c+1]] & sw.E_M[sid]) == 0: return False
    return True

# Find all valid 2-swaps among ALL 100 cells
print("\nChecking all valid 2-swaps in sol0 (against all 8 D4 orientations of wall_sha256):")
def check_wall(w):
    for flip in (False, True):
        for k in range(4):
            ww = apply_d4(w, flip, k)
            s = [ser_be[ww[r][c]] for r in range(10) for c in range(10)]
            h = hashlib.sha256(json.dumps(s, separators=(",", ":")).encode()).hexdigest()
            if h == TARGET:
                return (flip, k, "big")
            s = [ser_le[ww[r][c]] for r in range(10) for c in range(10)]
            h = hashlib.sha256(json.dumps(s, separators=(",", ":")).encode()).hexdigest()
            if h == TARGET:
                return (flip, k, "little")
    return None

# Wait: ALSO check the exact `wall_sha256` on `sol0` with `ser_be` in row-major `(0..9, 0..9)` AND `full64` header permutations!
# No, first check ALL 2-swaps among noisy_cells:
# Also check `wall_sha256` when `sol0` is NOT modified with `c=9..0, r=9..0`:
hit = check_wall(sol0)
print("sol0 direct hit:", hit)

# Count valid 2-swaps among noisy_cells
swaps = []
for i in range(len(noisy_cells)):
    r1, c1 = noisy_cells[i]
    for j in range(i + 1, len(noisy_cells)):
        r2, c2 = noisy_cells[j]
        s1, s2 = sol0[r1][c1], sol0[r2][c2]
        # Only skip adjacent conflict by actually swapping
        sol0[r1][c1], sol0[r2][c2] = s2, s1
        if fits(r1, c1, s2) and fits(r2, c2, s1):
            swaps.append(((r1, c1), (r2, c2)))
            hit = check_wall(sol0)
            if hit:
                print(f"MATCH AFTER 2-SWAP {((r1,c1),(r2,c2))}: {hit}")
                sys.exit(0)
        sol0[r1][c1], sol0[r2][c2] = s1, s2
print(f"Valid 2-swaps among noisy 36 cells: {len(swaps)}")
for swp in swaps[:20]:
    print(" ", swp)

# Also check valid border strips for left/bottom/top/right!
# Remember sol0 had T=2, B=0, L=0, R=2! Check ALL combinations of T, B, L, R where cols 4..9 are FIXED!
print("\nChecking which T, B, L, R strips preserve the known-good 64 JSON/hex stones:")
for i, t in enumerate(sw.top_s):
    if t[4:] == tuple(sol0[0][4:]):
        print(f"  TOP[{i}]: {t}")
for i, b in enumerate(sw.bot_s):
    if b[3:] == tuple(sol0[9][3:]):
        print(f"  BOT[{i}]: {b}")
for i, l in enumerate(sw.left_s):
    print(f"  LEFT[{i}]: {l}")
for i, r in enumerate(sw.right_s):
    if r == tuple(sol0[rr][9] for rr in range(10)):
        print(f"  RIGHT[{i}]: matches col 9")
