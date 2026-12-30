import sys, io, contextlib, json, hashlib, hmac, zlib, struct, itertools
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

with open(r"d:\CTF\BypassCTF\brick_tax\true_wall.json") as f:
    ww = json.load(f)["wall"]

b64 = [full64(cores[s]) for s in range(100)]
serials = [[int.from_bytes(b64[ww[r][c]][0:2], "big") for c in range(10)] for r in range(10)]
full_rec = b"".join(b64[ww[r][c]][10:64] for r in range(10) for c in range(10))
rlen = int.from_bytes(full_rec[:2], "big")
receipt = json.loads(full_rec[2:2+rlen].decode("utf-8"))
CIPHERTEXT = bytes.fromhex(receipt["sealed"]["ciphertext"])
EXPECTED_PT_SHA = receipt["sealed"]["sha256"]
MIN_COST = receipt["minimum_cost"]

costs_raw = [[tuple(int.from_bytes(b64[ww[r][c]][2+2*i:4+2*i], "big") for i in range(4)) for c in range(10)] for r in range(10)]

# Check if ANY perm has border costs ~0 or ~9999!
print("=== Check border cost averages for each cost index 0,1,2,3 ===")
for ci in range(4):
    t_avg = sum(costs_raw[0][c][ci] for c in range(10)) / 10
    b_avg = sum(costs_raw[9][c][ci] for c in range(10)) / 10
    l_avg = sum(costs_raw[r][0][ci] for r in range(10)) / 10
    r_avg = sum(costs_raw[r][9][ci] for r in range(10)) / 10
    all_avg = sum(costs_raw[r][c][ci] for r in range(10) for c in range(10)) / 100
    print(f"  cost[{ci}]: all={all_avg:.0f}  top={t_avg:.0f} left={l_avg:.0f} bot={b_avg:.0f} right={r_avg:.0f}")

# Check ALL 24 perms for `lb0` and check whether `perm=(0,1,2,3)` has a `valid_min == 340037` if we check `costs` with `top, left, bottom, right` = `(b[2:4], b[4:6], b[6:8], b[8:10])`!
# WAIT!! CHECK `cost = 338319` vs `340037`!
# Check the 4 exact `(r,c)` cost perms that failed to reach 340037 AND check if `perm=(0,1,2,3)` with `sm` and `st` using `0`-indexed vs `1`-indexed!
def ww_edge_masks(sid): return (sw.E_M[sid], sw.S_M[sid], sw.W_M[sid], sw.N_M[sid])
def bit_to_val(mask): return sw.CODEBOOK[mask.bit_length() - 1]
h_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[3] & ww_edge_masks(ww[r][c+1])[1]) for c in range(9)] for r in range(10)]
v_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[2] & ww_edge_masks(ww[r+1][c])[0]) for c in range(10)] for r in range(9)]

# Test if `min_cost == 340037` matches `sm == 7, st == 3` with `perm = (0, 1, 2, 3)` when `vc == 24` AND check `sum(cost)` with **NO** mod constraints!
# WAIT: check `lb0` for `perm = (0, 1, 2, 3)` with `vc` from 20..28!
print("\n=== Check `lb0` for `perm=(0,1,2,3)` across vertical counts 18..30 ===")
hc = [[costs_raw[r][c][3] + costs_raw[r][c+1][1] for c in range(9)] for r in range(10)]
dc = [[costs_raw[r][c][2] + costs_raw[r+1][c][0] for c in range(10)] for r in range(9)]
INF = 10**18
dp = {(0, 0): 0}
for pos in range(100):
    r, c = divmod(pos, 10); bit = 1 << c; bit_r = 1 << (c + 1); ndp = {}
    for (mask, vc), cst in dp.items():
        if mask & bit:
            k = (mask ^ bit, vc)
            if cst < ndp.get(k, INF): ndp[k] = cst
        else:
            if c < 9 and not (mask & bit_r):
                k = (mask | bit_r, vc); nc = cst + hc[r][c]
                if nc < ndp.get(k, INF): ndp[k] = nc
            if r < 9:
                k = (mask | bit, vc + 1); nc = cst + dc[r][c]
                if nc < ndp.get(k, INF): ndp[k] = nc
    dp = ndp
for vc in range(18, 31):
    print(f"  vc={vc:2d}: min_cost={dp.get((0, vc), INF)}")
print(f"\nCompare to target MIN_COST = {MIN_COST}")

# ALSO check all 24 perms where `valid_min == 340037`!
# Print the remaining 5 perms that had lb0 > 340037:
print("\n=== Perms with lb0 > 340037 ===")
for perm in itertools.permutations(range(4)):
    cg = [[tuple(costs_raw[r][c][i] for i in perm) for c in range(10)] for r in range(10)]
    hcp = [[cg[r][c][3] + cg[r][c+1][1] for c in range(9)] for r in range(10)]
    dcp = [[cg[r][c][2] + cg[r+1][c][0] for c in range(10)] for r in range(9)]
    dp2 = {(0, 0): 0}
    for pos in range(100):
        r, c = divmod(pos, 10); bit = 1 << c; bit_r = 1 << (c + 1); ndp = {}
        for (mask, vc), cst in dp2.items():
            if mask & bit:
                k = (mask ^ bit, vc)
                if cst < ndp.get(k, INF): ndp[k] = cst
            else:
                if c < 9 and not (mask & bit_r):
                    k = (mask | bit_r, vc); nc = cst + hcp[r][c]
                    if nc < ndp.get(k, INF): ndp[k] = nc
                if r < 9 and vc < 24:
                    k = (mask | bit, vc + 1); nc = cst + dcp[r][c]
                    if nc < ndp.get(k, INF): ndp[k] = nc
        dp2 = ndp
    v = dp2.get((0, 24), INF)
    if v > MIN_COST:
        print(f"  perm={perm}: lb0={v}")
