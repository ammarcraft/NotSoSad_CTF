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

ser_be = [int.from_bytes(full64(cores[s])[0:2], "big") for s in range(100)]
TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"

# Get base sol0 with (2,8)<->(6,1) fixed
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

# First check if serial in JSON uses `b[0:2]` BE in row-major order, OR if `sol0` already matches wall_sha256 with the 64 stones fixed
fixed_cells = {(r, c) for r in range(10) for c in range(4, 10)} | {(r, 3) for r in range(6, 10)}
# Also row 0 and row 9 are fixed!
fixed_cells |= {(0, c) for c in range(10)} | {(9, c) for c in range(10)}

def check_wall(w):
    # Check ALL 8 D4 orientations of w
    for flip in (False, True):
        for k in range(4):
            ww = apply_d4(w, flip, k)
            s = [ser_be[ww[r][c]] for r in range(10) for c in range(10)]
            h = hashlib.sha256(json.dumps(s, separators=(",", ":")).encode()).hexdigest()
            if h == TARGET:
                return (flip, k, ww)
    return None

# Enumerate ALL solutions for the remaining 28 interior-noisy cells with BOTH LEFT[0] and LEFT[1]
free_cells = [(r, c) for r in range(1, 9) for c in range(1, 4) if (r, c) not in fixed_cells]
print(f"Free cells to enumerate: {len(free_cells)}")

def enumerate_for_left(left_strip, max_sols=2000):
    board = [[-1]*10 for _ in range(10)]
    for r, c in fixed_cells:
        board[r][c] = sol0[r][c]
    for r in range(10):
        board[r][0] = left_strip[r]
    used = {board[r][c] for r in range(10) for c in range(10) if board[r][c] != -1}
    pool = [s for s in range(100) if s not in used]
    assert len(pool) == len(free_cells), (len(pool), len(free_cells))
    sols_checked = [0]
    found = [None]
    avail_all = (1 << len(pool)) - 1
    by_N = [0]*9; by_W = [0]*9; by_S = [0]*9; by_E = [0]*9
    for idx, s in enumerate(pool):
        bit = 1 << idx
        for v in range(9):
            if (sw.N_M[s] >> v) & 1: by_N[v] |= bit
            if (sw.W_M[s] >> v) & 1: by_W[v] |= bit
            if (sw.S_M[s] >> v) & 1: by_S[v] |= bit
            if (sw.E_M[s] >> v) & 1: by_E[v] |= bit
    def bt(avail):
        if found[0] is not None or sols_checked[0] >= max_sols:
            return
        br = bc = -1
        bm = 0
        bcnt = 99
        for r, c in free_cells:
            if board[r][c] != -1: continue
            m = avail
            if board[r-1][c] != -1: m &= sw.union_mask(by_N, sw.S_M[board[r-1][c]])
            if not m: return
            if board[r][c-1] != -1: m &= sw.union_mask(by_W, sw.E_M[board[r][c-1]])
            if not m: return
            if board[r+1][c] != -1: m &= sw.union_mask(by_S, sw.N_M[board[r+1][c]])
            if not m: return
            if board[r][c+1] != -1: m &= sw.union_mask(by_E, sw.W_M[board[r][c+1]])
            if not m: return
            cnt = m.bit_count()
            if cnt < bcnt:
                bcnt, br, bc, bm = cnt, r, c, m
                if cnt == 1: break
        if br == -1:
            sols_checked[0] += 1
            res = check_wall(board)
            if res is not None:
                found[0] = (res, [row[:] for row in board])
            return
        m = bm
        while m:
            lsb = m & -m
            k = lsb.bit_length() - 1
            m ^= lsb
            board[br][bc] = pool[k]
            bt(avail ^ lsb)
            if found[0] is not None or sols_checked[0] >= max_sols:
                break
        board[br][bc] = -1
    bt(avail_all)
    return sols_checked[0], found[0]

for li, lstrip in enumerate(sw.left_s):
    cnt, hit = enumerate_for_left(lstrip, max_sols=2000)
    print(f"LEFT[{li}]: checked {cnt} solutions, hit={hit is not None}")
    if hit is not None:
        (flip, k, ww), raw_board = hit
        print(f"EXACT WALL_SHA256 MATCH!! LEFT[{li}] flip={flip} k={k}")
        # Save matched wall!
        with open(r"d:\CTF\BypassCTF\brick_tax\true_wall.json", "w") as f:
            json.dump({"wall": ww, "flip": flip, "k": k}, f)
        break
