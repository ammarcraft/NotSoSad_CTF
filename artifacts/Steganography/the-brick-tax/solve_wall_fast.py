from PIL import Image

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

def fliplr(a): return [row[::-1] for row in a]
def rot90(a, k):
    for _ in range(k % 4):
        n = len(a)
        a = [[a[c][n - 1 - r] for c in range(n)] for r in range(n)]
    return a
def apply_d4(a, flip, k): return rot90(fliplr(a) if flip else a, k)
D4 = [(f, k) for f in (False, True) for k in range(4)]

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
                    [canon[0][c] for c in range(4, 20)],
                    [canon[r][0] for r in range(4, 20)],
                    [canon[23][c] for c in range(4, 20)],
                    [canon[r][23] for r in range(4, 20)],
                ]
                ec = [edge_candidates([1 if x != 0 else 0 for x in s]) for s in sides]
                for i in range(4):
                    if len(ec[i]) > 1 and 0 in ec[i]:
                        ec[i] = ec[i] - {0}
                core = [canon[r][4:20] for r in range(4, 20)]
                flat = [x for row in core for x in row]
                bs = bytes((flat[i] << 6) | (flat[i+1] << 4) | (flat[i+2] << 2) | flat[i+3]
                           for i in range(0, 256, 4))
                stones.append({"id": sr*10+sc, "ec": ec, "bs": bs})
                break

val_bit = {v: 1 << i for i, v in enumerate(CODEBOOK)}
N_M = [0]*100; W_M = [0]*100; S_M = [0]*100; E_M = [0]*100
for s in stones:
    i = s["id"]
    for v in s["ec"][0]: N_M[i] |= val_bit[v]
    for v in s["ec"][1]: W_M[i] |= val_bit[v]
    for v in s["ec"][2]: S_M[i] |= val_bit[v]
    for v in s["ec"][3]: E_M[i] |= val_bit[v]

# Check exact count of interior stones with each seam value
mid_cands = [s["id"] for s in stones if all(0 not in c for c in s["ec"])]
mid_idx = {sid: k for k, sid in enumerate(mid_cands)}
mid_n = [N_M[sid] for sid in mid_cands]
mid_w = [W_M[sid] for sid in mid_cands]
mid_s = [S_M[sid] for sid in mid_cands]
mid_e = [E_M[sid] for sid in mid_cands]

# For each interior stone, check how many stones match its N, W, S, E (sanity)
print(f"Mid stones: {len(mid_cands)}")

# Precompute bitmasks of mid stones compatible with each seam value on each side
by_N = [0]*9; by_W = [0]*9; by_S = [0]*9; by_E = [0]*9
for k in range(64):
    bit = 1 << k
    for v in range(9):
        if (mid_n[k] >> v) & 1: by_N[v] |= bit
        if (mid_w[k] >> v) & 1: by_W[v] |= bit
        if (mid_s[k] >> v) & 1: by_S[v] |= bit
        if (mid_e[k] >> v) & 1: by_E[v] |= bit

# Precompute union mask helper
def union_mask(arr, mask):
    res = 0
    m = mask
    while m:
        lsb = m & -m
        res |= arr[lsb.bit_length() - 1]
        m ^= lsb
    return res

ALL_MID = (1 << 64) - 1

top_cands = [s["id"] for s in stones if 0 in s["ec"][0] and 0 not in s["ec"][1] and 0 not in s["ec"][3]]
bot_cands = [s["id"] for s in stones if 0 in s["ec"][2] and 0 not in s["ec"][1] and 0 not in s["ec"][3]]
left_cands = [s["id"] for s in stones if 0 in s["ec"][1] and 0 not in s["ec"][0] and 0 not in s["ec"][2]]
right_cands = [s["id"] for s in stones if 0 in s["ec"][3] and 0 not in s["ec"][0] and 0 not in s["ec"][2]]

def get_strips(pool_list, lm, rm):
    L = len(pool_list)
    res, cur, used = [], [], set()
    def bt(idx, prev_r):
        if idx == L:
            res.append(tuple(cur))
            return
        for s in pool_list[idx]:
            if s in used: continue
            if idx > 0 and (lm[s] & prev_r) == 0: continue
            used.add(s); cur.append(s)
            bt(idx + 1, rm[s])
            cur.pop(); used.remove(s)
    bt(0, 0)
    return res

top_s = get_strips([[51]] + [top_cands]*8 + [[53]], W_M, E_M)
bot_s = get_strips([[43]] + [bot_cands]*8 + [[99]], W_M, E_M)
left_s = get_strips([[51]] + [left_cands]*8 + [[43]], N_M, S_M)
right_s = get_strips([[53]] + [right_cands]*8 + [[99]], N_M, S_M)

def solve_fast(top, bot, left, right, max_nodes=20000):
    board = [[-1]*10 for _ in range(10)]
    for c in range(10):
        board[0][c] = top[c]
        board[9][c] = bot[c]
    for r in range(10):
        board[r][0] = left[r]
        board[r][9] = right[r]
    # Use int bitmask for unused mid stones (0..63)
    cells = [(r, c) for r in range(1, 9) for c in range(1, 9)]
    nodes = [0]
    def bt(avail):
        nodes[0] += 1
        if nodes[0] > max_nodes:
            return None
        best_r = best_c = -1
        best_mask = 0
        best_cnt = 99
        for r, c in cells:
            if board[r][c] != -1:
                continue
            m = avail
            up = board[r-1][c]
            if up != -1: m &= union_mask(by_N, S_M[up])
            if not m: return None
            lf = board[r][c-1]
            if lf != -1: m &= union_mask(by_W, E_M[lf])
            if not m: return None
            dn = board[r+1][c]
            if dn != -1: m &= union_mask(by_S, N_M[dn])
            if not m: return None
            rt = board[r][c+1]
            if rt != -1: m &= union_mask(by_E, W_M[rt])
            if not m: return None
            cnt = m.bit_count()
            if cnt < best_cnt:
                best_cnt = cnt
                best_r, best_c = r, c
                best_mask = m
                if cnt == 1:
                    break
        if best_r == -1:
            return [row[:] for row in board]
        m = best_mask
        while m:
            lsb = m & -m
            k = lsb.bit_length() - 1
            m ^= lsb
            board[best_r][best_c] = mid_cands[k]
            ans = bt(avail ^ lsb)
            if ans is not None:
                return ans
        board[best_r][best_c] = -1
        return None
    sol = bt(ALL_MID)
    return sol, nodes[0]

found = 0
for ti, top in enumerate(top_s):
    for bi, bot in enumerate(bot_s):
        for li, left in enumerate(left_s):
            for ri, right in enumerate(right_s):
                sol, nodes = solve_fast(top, bot, left, right, max_nodes=10000)
                if sol is not None:
                    found += 1
                    print(f"SOLVED! T={ti} B={bi} L={li} R={ri} nodes={nodes}")
                    rec = b"".join(stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
                    rlen = int.from_bytes(rec[:2], "big")
                    print(f"  First U16 BE receipt length: {rlen} (0x{rlen:04x})")
                    print(f"  rec[:32]: {rec[:32].hex()}")
                    break
            if found: break
        if found: break
    if found: break
if not found:
    print("No solution found within node cap on any border combo.")
p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
