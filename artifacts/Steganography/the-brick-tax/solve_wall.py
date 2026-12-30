from PIL import Image
from collections import Counter

img = Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")
px = img.load()
grid = [[px[56 + c, 72 + r] // 85 for c in range(240)] for r in range(240)]

CODEBOOK = [0, 3, 5, 6, 8, 11, 13, 14, 17]

def encode_h15_11_lsb(data):
    cw = [0] * 15
    d_idx = 0
    for pos in range(1, 16):
        if pos & (pos - 1):
            cw[pos - 1] = (data >> d_idx) & 1
            d_idx += 1
    for p in (1, 2, 4, 8):
        s = 0
        for pos in range(1, 16):
            if pos & p:
                s ^= cw[pos - 1]
        cw[p - 1] = s
    val = 0
    for i, b in enumerate(cw):
        val |= b << i
    return val

CB_CW = [(m, encode_h15_11_lsb(m)) for m in CODEBOOK]

def edge_candidates(bits16):
    v = int("".join(str(b) for b in bits16), 2)
    dists = sorted(((v ^ cw).bit_count(), m) for m, cw in CB_CW)
    min_d = dists[0][0]
    return frozenset(m for d, m in dists if d == min_d)

def fliplr(a):
    return [row[::-1] for row in a]
def rot90(a, k):
    for _ in range(k % 4):
        n = len(a)
        a = [[a[c][n - 1 - r] for c in range(n)] for r in range(n)]
    return a
def apply_d4(a, flip, k):
    return rot90(fliplr(a) if flip else a, k)

D4 = [(f, k) for f in (False, True) for k in range(4)]

# Extract all 100 stones
stones = []
for sr in range(10):
    for sc in range(10):
        t = [grid[sr*24 + r][sc*24:(sc + 1)*24] for r in range(24)]
        bg = t[2][2]
        ep = ([t[0][c] for c in range(4, 20)] +
              [t[r][0] for r in range(4, 20)] +
              [t[23][c] for c in range(4, 20)] +
              [t[r][23] for r in range(4, 20)])
        ei = [x for x in ep if x != bg][0]
        for f, k in D4:
            u = apply_d4(t, f, k)
            if u[22][1] == bg and u[1][1] == ei:
                p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
                canon = [[p_inv[x] for x in row] for row in u]
                sides = [
                    [canon[0][c] for c in range(4, 20)],   # N = 0
                    [canon[r][0] for r in range(4, 20)],   # W = 1
                    [canon[23][c] for c in range(4, 20)],  # S = 2
                    [canon[r][23] for r in range(4, 20)],  # E = 3
                ]
                ec = [edge_candidates([1 if x != 0 else 0 for x in s]) for s in sides]
                core = [canon[r][4:20] for r in range(4, 20)]
                flat = [x for row in core for x in row]
                bs = bytes((flat[i] << 6) | (flat[i+1] << 4) | (flat[i+2] << 2) | flat[i+3]
                           for i in range(0, 256, 4))
                stones.append({
                    "id": sr * 10 + sc,
                    "pos": (sr, sc),
                    "ec": ec, # [N, W, S, E] sets
                    "bs": bs,
                })
                break

# Since we already proved definite 0 count on each side is [10, 10, 10, 10],
# remove 0 from any ambiguous edge (len > 1).
for s in stones:
    for i in range(4):
        if len(s["ec"][i]) > 1 and 0 in s["ec"][i]:
            s["ec"][i] = s["ec"][i] - {0}

# Partition stones by their exact border role:
top_cands = [s["id"] for s in stones if 0 in s["ec"][0] and 0 not in s["ec"][1] and 0 not in s["ec"][3]]
bot_cands = [s["id"] for s in stones if 0 in s["ec"][2] and 0 not in s["ec"][1] and 0 not in s["ec"][3]]
left_cands = [s["id"] for s in stones if 0 in s["ec"][1] and 0 not in s["ec"][0] and 0 not in s["ec"][2]]
right_cands = [s["id"] for s in stones if 0 in s["ec"][3] and 0 not in s["ec"][0] and 0 not in s["ec"][2]]
mid_cands = [s["id"] for s in stones if all(0 not in c for c in s["ec"])]

tl = [s["id"] for s in stones if 0 in s["ec"][0] and 0 in s["ec"][1]]
tr = [s["id"] for s in stones if 0 in s["ec"][0] and 0 in s["ec"][3]]
bl = [s["id"] for s in stones if 0 in s["ec"][2] and 0 in s["ec"][1]]
br = [s["id"] for s in stones if 0 in s["ec"][2] and 0 in s["ec"][3]]
print(f"Corners: TL={tl}, TR={tr}, BL={bl}, BR={br}")
print(f"Edges: T={len(top_cands)}, B={len(bot_cands)}, L={len(left_cands)}, R={len(right_cands)}, Mid={len(mid_cands)}")

# Precompute compatibility with bitmasks for speed!
# N=0, W=1, S=2, E=3
# For each stone, store 4 bitmasks of allowed seam values (using indices 0..8)
val_bit = {v: 1 << i for i, v in enumerate(CODEBOOK)}
N_MASK = [0]*100
W_MASK = [0]*100
S_MASK = [0]*100
E_MASK = [0]*100
for s in stones:
    i = s["id"]
    for v in s["ec"][0]: N_MASK[i] |= val_bit[v]
    for v in s["ec"][1]: W_MASK[i] |= val_bit[v]
    for v in s["ec"][2]: S_MASK[i] |= val_bit[v]
    for v in s["ec"][3]: E_MASK[i] |= val_bit[v]

# Check the 4 border strips FIRST (fast!)
# A cell (r, c) has a pool of candidate stones
cell_pool = [[None]*10 for _ in range(10)]
for r in range(10):
    for c in range(10):
        if (r, c) == (0, 0): cell_pool[r][c] = tl
        elif (r, c) == (0, 9): cell_pool[r][c] = tr
        elif (r, c) == (9, 0): cell_pool[r][c] = bl
        elif (r, c) == (9, 9): cell_pool[r][c] = br
        elif r == 0: cell_pool[r][c] = top_cands
        elif r == 9: cell_pool[r][c] = bot_cands
        elif c == 0: cell_pool[r][c] = left_cands
        elif c == 9: cell_pool[r][c] = right_cands
        else: cell_pool[r][c] = mid_cands

# Solve top row, left col, bottom row, right col independently first
def find_strips(pool_list, left_mask_arr, right_mask_arr, name):
    L = len(pool_list)
    res = []
    used = set()
    def bt(idx, prev_r):
        if idx == L:
            res.append(tuple(cur))
            return
        for s in pool_list[idx]:
            if s in used: continue
            if idx > 0 and (left_mask_arr[s] & prev_r) == 0:
                continue
            used.add(s)
            cur.append(s)
            bt(idx + 1, right_mask_arr[s])
            cur.pop()
            used.remove(s)
    cur = []
    bt(0, 0)
    print(f"Strip {name}: {len(res)} solutions")
    for r in res[:5]:
        print(" ", r)
    return res

top_strips = find_strips([cell_pool[0][c] for c in range(10)], W_MASK, E_MASK, "TOP")
bot_strips = find_strips([cell_pool[9][c] for c in range(10)], W_MASK, E_MASK, "BOT")
left_strips = find_strips([cell_pool[r][0] for r in range(10)], N_MASK, S_MASK, "LEFT")
right_strips = find_strips([cell_pool[r][9] for r in range(10)], N_MASK, S_MASK, "RIGHT")

# Also check if any strip has ambiguity
print("Checking stone serials/costs? Let's print the 10-stone top strip if unique!")
if len(top_strips) == 1 and len(bot_strips) == 1 and len(left_strips) == 1 and len(right_strips) == 1:
    print("ALL 4 BORDERS ARE UNIQUE!")
    board = [[-1]*10 for _ in range(10)]
    for c in range(10):
        board[0][c] = top_strips[0][c]
        board[9][c] = bot_strips[0][c]
    for r in range(10):
        board[r][0] = left_strips[0][r]
        board[r][9] = right_strips[0][r]
    # Solve interior 8x8 with backtracking
    used = {board[r][c] for r in range(10) for c in range(10) if board[r][c] != -1}
    interior_cells = [(r, c) for r in range(1, 9) for c in range(1, 9)]
    sols = []
    def solve_mid(idx):
        if len(sols) >= 5:
            return
        if idx == len(interior_cells):
            sols.append([row[:] for row in board])
            return
        r, c = interior_cells[idx]
        req_n = S_MASK[board[r-1][c]]
        req_w = E_MASK[board[r][c-1]]
        req_s = N_MASK[board[r+1][c]] if board[r+1][c] != -1 else 0x1ff
        req_e = W_MASK[board[r][c+1]] if board[r][c+1] != -1 else 0x1ff
        for s in mid_cands:
            if s in used: continue
            if (N_MASK[s] & req_n) and (W_MASK[s] & req_w) and (S_MASK[s] & req_s) and (E_MASK[s] & req_e):
                board[r][c] = s
                used.add(s)
                solve_mid(idx + 1)
                used.remove(s)
                board[r][c] = -1
    solve_mid(0)
    print(f"Full wall solutions found (capped at 5): {len(sols)}")
    for si, sol in enumerate(sols):
        print(f"Solution {si}:")
        for row in sol:
            print(" ", " ".join(f"{x:2d}" for x in row))
        # Check receipt length header (FIRST U16 BE RECEIPT LENGTH)
        rec = b"".join(stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
        rlen = int.from_bytes(rec[:2], "big")
        print(f"  First U16 BE of receipt: {rlen} (0x{rlen:04x}), rec[:32]={rec[:32]!r}")
