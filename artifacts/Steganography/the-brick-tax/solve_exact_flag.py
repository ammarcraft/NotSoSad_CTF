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

def ww_edge_masks(sid):
    return (sw.E_M[sid], sw.S_M[sid], sw.W_M[sid], sw.N_M[sid])
def bit_to_val(mask):
    return sw.CODEBOOK[mask.bit_length() - 1]

h_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[3] & ww_edge_masks(ww[r][c+1])[1]) for c in range(9)] for r in range(10)]
v_seam = [[bit_to_val(ww_edge_masks(ww[r][c])[2] & ww_edge_masks(ww[r+1][c])[0]) for c in range(10)] for r in range(9)]

costs_raw = [[tuple(int.from_bytes(b64[ww[r][c]][2+2*i:4+2*i], "big") for i in range(4)) for c in range(10)] for r in range(10)]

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

def solve_with_costs(costs_grid, label):
    print(f"\n=== Solving with {label} ===")
    # Precompute h_cost, d_cost, h_sm, d_sm, h_st, d_st
    hc = [[costs_grid[r][c][3] + costs_grid[r][c+1][1] for c in range(9)] for r in range(10)]
    dc = [[costs_grid[r][c][2] + costs_grid[r+1][c][0] for c in range(10)] for r in range(9)]
    hsm = [[(h_seam[r][c]*(r+1) + 3*(c+1) + 1) % 11 for c in range(9)] for r in range(10)]
    dsm = [[(v_seam[r][c]*(r+1) + 3*(c+1) + 7) % 11 for c in range(10)] for r in range(9)]
    hst = [[((serials[r][c] ^ serials[r][c+1]) + h_seam[r][c]*(c+1) + 7*r) % 7 for c in range(9)] for r in range(10)]
    dst = [[((serials[r][c] ^ serials[r+1][c]) + v_seam[r][c]*(c+1) + 7*r) % 7 for c in range(10)] for r in range(9)]

    INF = 10**18
    # Step 1: Backward DP to get exact lower bound lb[pos][mask][vc]
    # Use a list of 101 dicts: lb[pos] maps (mask, vc) -> min remaining cost
    lb = [None] * 101
    lb[100] = {(0, 24): 0}
    for pos in range(99, -1, -1):
        r, c = divmod(pos, 10)
        bit = 1 << c
        bit_r = 1 << (c + 1)
        nxt = lb[pos + 1]
        cur = {}
        # Build from nxt? Easier to just run forward? No, backward transitions:
        # We only have mask values <= 1024; iterate over nxt's masks!
        # If cell (r,c) was covered from above: prev_mask = nmask | bit (with (nmask & bit)==0)
        # If cell (r,c) started H: nmask has bit_r set, prev_mask = nmask ^ bit_r (with (prev_mask & bit)==0)
        # If cell (r,c) started D: nmask has bit set, prev_mask = nmask ^ bit
        for (nmask, nvc), ncost in nxt.items():
            if not (nmask & bit):
                # Option A: (r,c) was already covered from above
                pm = nmask | bit
                k = (pm, nvc)
                if ncost < cur.get(k, INF):
                    cur[k] = ncost
                # Option B: (r,c) started Horizontal (sets bit_r)
                if c < 9 and (nmask & bit_r):
                    pm = nmask ^ bit_r
                    k = (pm, nvc)
                    v = ncost + hc[r][c]
                    if v < cur.get(k, INF):
                        cur[k] = v
            else:
                # Option C: (r,c) started Vertical (sets bit)
                if r < 9 and nvc > 0:
                    pm = nmask ^ bit
                    k = (pm, nvc - 1)
                    v = ncost + dc[r][c]
                    if v < cur.get(k, INF):
                        cur[k] = v
        lb[pos] = cur
    lb0 = lb[0].get((0, 0), INF)
    print(f"  Unconstrained min cost (24 vert): {lb0} (target={MIN_COST})")
    if lb0 > MIN_COST:
        return False

    # Step 2: Forward DFS with exact lower bound pruning!
    # Enumerate all tilings with total cost == MIN_COST (and check sm%11==7, st%7==3)!
    # First check exact cost <= MIN_COST!
    chosen = []
    hits = [0]
    def dfs(pos, mask, vc, cost, sm, st):
        if hits[0] > 0:
            return
        if pos == 100:
            if cost == MIN_COST and vc == 24 and sm == 7 and st == 3:
                print(f"  FOUND EXACT TILING!! cost={cost} vc={vc} sm={sm} st={st}")
                if try_decrypt(chosen[:]):
                    hits[0] += 1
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
            # Order branches by lower bound (best first!)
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
                if hits[0] > 0:
                    return
    # Also note: we might visit a lot of states if gap is big; cap depth / print progress
    dfs(0, 0, 0, 0, 0, 0)
    return hits[0] > 0

solve_with_costs(costs_raw, "(t, l, b, r)")
