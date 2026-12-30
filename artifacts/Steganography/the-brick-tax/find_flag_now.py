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

def ww_edge_masks(sid):
    return (sw.E_M[sid], sw.S_M[sid], sw.W_M[sid], sw.N_M[sid])
def bit_to_val(mask):
    return sw.CODEBOOK[mask.bit_length() - 1]

h_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[3] & ww_edge_masks(ww[r][c+1])[1]) for c in range(9)] for r in range(10)]
v_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[2] & ww_edge_masks(ww[r+1][c])[0]) for c in range(10)] for r in range(9)]
costs_raw = [[tuple(int.from_bytes(b64[ww[r][c]][2+2*i:4+2*i], "big") for i in range(4)) for c in range(10)] for r in range(10)]

# Wait: also check `t,l,b,r` unconstrained optimal solution's sm%11 and st%7 AND cost!
def quick_bp_dp(costs_grid):
    INF = 10**18
    hc = [[costs_grid[r][c][3] + costs_grid[r][c+1][1] for c in range(9)] for r in range(10)]
    dc = [[costs_grid[r][c][2] + costs_grid[r+1][c][0] for c in range(10)] for r in range(9)]
    dp = {(0, 0): 0}
    for pos in range(100):
        r, c = divmod(pos, 10)
        bit = 1 << c
        bit_r = 1 << (c + 1)
        ndp = {}
        for (mask, vc), cst in dp.items():
            if mask & bit:
                k = (mask ^ bit, vc)
                if cst < ndp.get(k, INF): ndp[k] = cst
            else:
                if c < 9 and not (mask & bit_r):
                    k = (mask | bit_r, vc)
                    nc = cst + hc[r][c]
                    if nc < ndp.get(k, INF): ndp[k] = nc
                if r < 9 and vc < 24:
                    k = (mask | bit, vc + 1)
                    nc = cst + dc[r][c]
                    if nc < ndp.get(k, INF): ndp[k] = nc
        dp = ndp
    return dp.get((0, 24), INF)

def try_decrypt(chosen):
    chosen.sort(key=lambda d: (d[0], d[1]))
    mat = [[d[0], d[1], "D" if d[2] else "R", d[5], d[6], d[4]] for d in chosen]
    mat_b = json.dumps(mat, separators=(",", ":")).encode()
    key = hashlib.sha256(mat_b).digest()
    stream = bytearray()
    ctr = 0
    while len(stream) < len(CIPHERTEXT):
        stream.extend(hmac.new(key, struct.pack(">I", ctr), hashlib.sha256).digest())
        ctr += 1
    pt = bytes(a ^ b for a, b in zip(CIPHERTEXT, stream))
    if hashlib.sha256(pt).hexdigest() == EXPECTED_PT_SHA:
        dec = zlib.decompress(pt)
        print("\n=== VERIFIED PLAINTEXT (SHA-256 MATCH!) ===")
        print(dec.decode("utf-8", errors="replace"))
        return True
    return False

# Wait! In our previous run of (t, l, b, r), `cost == MIN_COST` was 340037 (exact),
# whereas the JSON says: "Find the minimum total cost among valid tilings."
# So if the true cost mapping has `lb0 <= MIN_COST`, let's check BOTH:
#   1) What is the `sm%11, st%7` of the FIRST optimal solutions?
#   2) Try running `solve_with_costs` for (t, l, b, r) checking `cost >= lb0` (finding the ACTUAL min cost!)
def solve_min_valid(costs_grid, label, max_nodes=300000):
    hc = [[costs_grid[r][c][3] + costs_grid[r][c+1][1] for c in range(9)] for r in range(10)]
    dc = [[costs_grid[r][c][2] + costs_grid[r+1][c][0] for c in range(10)] for r in range(9)]
    hsm = [[(h_seam[r][c]*(r+1) + 3*(c+1) + 1) % 11 for c in range(9)] for r in range(10)]
    dsm = [[(v_seam[r][c]*(r+1) + 3*(c+1) + 7) % 11 for c in range(10)] for r in range(9)]
    hst = [[((serials[r][c] ^ serials[r][c+1]) + h_seam[r][c]*(c+1) + 7*r) % 7 for c in range(9)] for r in range(10)]
    dst = [[((serials[r][c] ^ serials[r+1][c]) + v_seam[r][c]*(c+1) + 7*r) % 7 for c in range(9)] for r in range(9)]
    # Fix typo in dst row range (9 rows)
    dst = [[((serials[r][c] ^ serials[r+1][c]) + v_seam[r][c]*(c+1) + 7*r) % 7 for c in range(10)] for r in range(9)]

    INF = 10**18
    lb = [None] * 101
    lb[100] = {(0, 24): 0}
    for pos in range(99, -1, -1):
        r, c = divmod(pos, 10)
        bit = 1 << c
        bit_r = 1 << (c + 1)
        nxt = lb[pos + 1]
        cur = {}
        for (nmask, nvc), ncost in nxt.items():
            if not (nmask & bit):
                pm = nmask | bit
                k = (pm, nvc)
                if ncost < cur.get(k, INF): cur[k] = ncost
                if c < 9 and (nmask & bit_r):
                    pm = nmask ^ bit_r
                    k = (pm, nvc)
                    v = ncost + hc[r][c]
                    if v < cur.get(k, INF): cur[k] = v
            else:
                if r < 9 and nvc > 0:
                    pm = nmask ^ bit
                    k = (pm, nvc - 1)
                    v = ncost + dc[r][c]
                    if v < cur.get(k, INF): cur[k] = v
        lb[pos] = cur
    lb0 = lb[0].get((0, 0), INF)
    print(f"  {label}: lb0={lb0} (target={MIN_COST})")
    if lb0 > MIN_COST:
        return False

    chosen = []
    nodes = [0]
    found = [False]
    def dfs(pos, mask, vc, cost, sm, st):
        if found[0]: return
        nodes[0] += 1
        if nodes[0] > max_nodes: return
        if pos == 100:
            if cost == MIN_COST and sm == 7 and st == 3:
                print(f"    HIT {label}!! cost={cost} nodes={nodes[0]}")
                if try_decrypt(chosen[:]):
                    found[0] = True
            return
        r, c = divmod(pos, 10)
        bit = 1 << c
        bit_r = 1 << (c + 1)
        if mask & bit:
            nmask = mask ^ bit
            rem = lb[pos + 1].get((nmask, vc), INF)
            if cost + rem <= MIN_COST:
                dfs(pos + 1, nmask, vc, cost, sm, st)
        else:
            opts = []
            if c < 9 and not (mask & bit_r):
                nmask = mask | bit_r
                nc = cost + hc[r][c]
                rem = lb[pos + 1].get((nmask, vc), INF)
                if nc + rem <= MIN_COST:
                    opts.append((nc + rem, 0, nmask, vc, nc))
            if r < 9 and vc < 24:
                nmask = mask | bit
                nc = cost + dc[r][c]
                rem = lb[pos + 1].get((nmask, vc + 1), INF)
                if nc + rem <= MIN_COST:
                    opts.append((nc + rem, 1, nmask, vc + 1, nc))
            opts.sort()
            for _, is_d, nmask, nvc, nc in opts:
                if is_d:
                    chosen.append((r, c, True, dc[r][c], v_seam[r][c], serials[r][c], serials[r+1][c]))
                    dfs(pos + 1, nmask, nvc, nc, (sm + dsm[r][c]) % 11, (st + dst[r][c]) % 7)
                    chosen.pop()
                else:
                    chosen.append((r, c, False, hc[r][c], h_seam[r][c], serials[r][c], serials[r][c+1]))
                    dfs(pos + 1, nmask, nvc, nc, (sm + hsm[r][c]) % 11, (st + hst[r][c]) % 7)
                    chosen.pop()
                if found[0]: return
    dfs(0, 0, 0, 0, 0, 0)
    print(f"    done {label}: nodes={nodes[0]} found={found[0]}")
    return found[0]

# First check ALL 24 permutations' unconstrained lb0 (takes ~2s total!)
print(f"Target MIN_COST = {MIN_COST}")
for perm in [(0,1,2,3), (3,2,1,0), (2,3,0,1), (0,3,2,1), (1,0,3,2), (3,0,1,2)]:
    cg = [[tuple(costs_raw[r][c][i] for i in perm) for c in range(10)] for r in range(10)]
    if solve_min_valid(cg, f"perm={perm}", max_nodes=300000):
        break
