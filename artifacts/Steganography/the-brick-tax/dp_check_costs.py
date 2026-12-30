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

# In ww, flip=True, k=3 transformed stone edges:
# new_N=old_E, new_W=old_S, new_S=old_W, new_E=old_N
def ww_edge_masks(sid):
    return (sw.E_M[sid], sw.S_M[sid], sw.W_M[sid], sw.N_M[sid])
def bit_to_val(mask):
    return sw.CODEBOOK[mask.bit_length() - 1]

h_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[3] & ww_edge_masks(ww[r][c+1])[1]) for c in range(9)] for r in range(10)]
v_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[2] & ww_edge_masks(ww[r+1][c])[0]) for c in range(10)] for r in range(9)]

# Check cost orientation: in ww, (t, l, b, r) = (b[2:4], b[4:6], b[6:8], b[8:10])
# Wait: also test transformed cost order (e, b, w, n) -> (old_E, old_S, old_W, old_N) = (r, b, l, t)!
costs_raw = [[tuple(int.from_bytes(b64[ww[r][c]][2+2*i:4+2*i], "big") for i in range(4)) for c in range(10)] for r in range(10)]
# In broken-profile DP, precompute optimal (min_cost) for (mask, vcount) with NO mod constraints first!
def run_bp_dp(costs_grid):
    INF = 10**18
    # dp[mask] -> dict of vcount -> cost
    dp = {0: {0: 0}}
    for r in range(10):
        for c in range(10):
            ndp = {}
            bit = 1 << c
            bit_r = 1 << (c + 1)
            for mask, vc_map in dp.items():
                if mask & bit:
                    nmask = mask ^ bit
                    tgt = ndp.setdefault(nmask, {})
                    for vc, cst in vc_map.items():
                        if cst < tgt.get(vc, INF):
                            tgt[vc] = cst
                else:
                    # Try horizontal (right)
                    if c < 9 and not (mask & bit_r):
                        hc = costs_grid[r][c][3] + costs_grid[r][c+1][1]
                        nmask = mask | bit_r
                        tgt = ndp.setdefault(nmask, {})
                        for vc, cst in vc_map.items():
                            nc = cst + hc
                            if nc < tgt.get(vc, INF):
                                tgt[vc] = nc
                    # Try vertical (down)
                    if r < 9:
                        dc = costs_grid[r][c][2] + costs_grid[r+1][c][0]
                        nmask = mask | bit
                        tgt = ndp.setdefault(nmask, {})
                        for vc, cst in vc_map.items():
                            if vc < 24:
                                nc = cst + dc
                                if nc < tgt.get(vc + 1, INF):
                                    tgt[vc + 1] = nc
            dp = ndp
    return dp.get(0, {}).get(24, INF)

# Test both raw (t, l, b, r) and ww-rotated (e, b, w, n) cost mappings!
c_tlbr = costs_raw
c_ebwn = [[(costs_raw[r][c][3], costs_raw[r][c][2], costs_raw[r][c][1], costs_raw[r][c][0]) for c in range(10)] for r in range(10)]
print("Target MIN_COST:", MIN_COST)
print("BP-DP (t,l,b,r):", run_bp_dp(c_tlbr))
print("BP-DP (e,b,w,n):", run_bp_dp(c_ebwn))
