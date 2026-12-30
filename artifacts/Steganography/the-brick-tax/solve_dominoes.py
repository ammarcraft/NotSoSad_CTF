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

# Load verified wall
with open(r"d:\CTF\BypassCTF\brick_tax\true_wall.json") as f:
    tw = json.load(f)
ww = tw["wall"]
print(f"Loaded true_wall.json (flip={tw['flip']}, k={tw['k']})")

# Re-extract the EXACT receipt JSON from the verified wall (in exact reverse order of ww!)
# Note: in original sol0 coords, JSON was c=9..0, r=9..0.
# With flip=True, k=3, let's verify wall_sha256 AND read receipt!
b64 = [full64(cores[s]) for s in range(100)]
serials_grid = [[int.from_bytes(b64[ww[r][c]][0:2], "big") for c in range(10)] for r in range(10)]
TARGET_WALL = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"
h = hashlib.sha256(json.dumps([serials_grid[r][c] for r in range(10) for c in range(10)], separators=(",", ":")).encode()).hexdigest()
assert h == TARGET_WALL, f"wall hash mismatch: {h}"
print("VERIFIED wall_sha256 OK!")

# Extract receipt from ww in exact row-major order (r=0..9, c=0..9)!
full_rec = b"".join(b64[ww[r][c]][10:64] for r in range(10) for c in range(10))
rlen = int.from_bytes(full_rec[:2], "big")
receipt = json.loads(full_rec[2:2+rlen].decode("utf-8"))
print(f"Parsed receipt JSON OK! rlen={rlen}, minimum_cost={receipt['minimum_cost']}")
CIPHERTEXT = bytes.fromhex(receipt["sealed"]["ciphertext"])
EXPECTED_PT_SHA = receipt["sealed"]["sha256"]
MIN_COST = receipt["minimum_cost"]

# Get facing costs and seam_ids in the ww coordinate system!
# IMPORTANT: remember each stone's local canonical orientation was N=0, W=1, S=2, E=3!
# Let's double check whether `costs` (top, left, bottom, right) are in `ww` orientation or canonical stone orientation!
# Wait: `flip=True, k=3` maps `sol0` -> `ww`.
# Let's print the 10x10 `ww` corners first!
for r, c in [(0,0), (0,9), (9,0), (9,9)]:
    s = ww[r][c]
    print(f"  ww({r},{c}) sid={s:2d}: N={sw.stones[s]['ec'][0]} W={sw.stones[s]['ec'][1]} S={sw.stones[s]['ec'][2]} E={sw.stones[s]['ec'][3]}")

# Extract exact seam_id between every adjacent pair in `ww`!
# First check whether `ww` rotates the stone edges:
# Notice ww(0,0) = 99 (which had S=0, E=0 in canonical)!
# Apply flip=True, k=3 to a single edge direction:
# In apply_d4(a, flip=True, k=3): (r, c) -> (c, 9-r) -> transpose? Wait:
# fliplr(a)[r][c] = a[r][9-c]
# rot90(b, 3)[r][c] = b[9-c][r] = a[9-c][9-r] = transpose(rot180(a))!
# So in ww:
#   new_N (up)    = old_E (right)!
#   new_W (left)  = old_S (down)!
#   new_S (down)  = old_W (left)!
#   new_E (right) = old_N (up)!
def ww_edge_masks(sid):
    # Returns (N_mask, W_mask, S_mask, E_mask) in ww orientation!
    return (sw.E_M[sid], sw.S_M[sid], sw.W_M[sid], sw.N_M[sid])

def bit_to_val(mask):
    assert mask.bit_count() == 1, f"ambig seam mask: {bin(mask)}"
    return sw.CODEBOOK[mask.bit_length() - 1]

# Compute exact horizontal and vertical seam IDs in ww!
h_seam = [[None]*9 for _ in range(10)]
v_seam = [[None]*10 for _ in range(9)]
for r in range(10):
    for c in range(10):
        n1, w1, s1, e1 = ww_edge_masks(ww[r][c])
        if c < 9:
            n2, w2, s2, e2 = ww_edge_masks(ww[r][c+1])
            m = e1 & w2
            h_seam[r][c] = bit_to_val(m)
        if r < 9:
            n2, w2, s2, e2 = ww_edge_masks(ww[r+1][c])
            m = s1 & n2
            v_seam[r][c] = bit_to_val(m)
print("ALL 180 internal seams UNIQUELY resolved!")

# Verify seam/cost mapping: are costs in `b[2:10]` already in `ww` (top, left, bottom, right) order?
# Notice the JSON says: "Pair cost is sum of the two facing costs, in top,left,bottom,right order."
costs_ww = [[None]*10 for _ in range(10)]
for r in range(10):
    for c in range(10):
        b = b64[ww[r][c]]
        # (top, left, bottom, right)
        costs_ww[r][c] = tuple(int.from_bytes(b[2+2*i:4+2*i], "big") for i in range(4))

# Build domino list: (r, c, is_down, cost, seam_id, s1, s2, seam_mod11, stamp_mod7)
def build_dominoes(costs_grid):
    doms = []
    for r in range(10):
        for c in range(10):
            s1 = serials_grid[r][c]
            if c < 9:
                s2 = serials_grid[r][c+1]
                sid = h_seam[r][c]
                cost = costs_grid[r][c][3] + costs_grid[r][c+1][1] # right + left
                sm = (sid * (r + 1) + 3 * (c + 1) + 1) % 11
                st = ((s1 ^ s2) + sid * (c + 1) + 7 * r) % 7
                doms.append((r, c, False, cost, sid, s1, s2, sm, st))
            if r < 9:
                s2 = serials_grid[r+1][c]
                sid = v_seam[r][c]
                cost = costs_grid[r][c][2] + costs_grid[r+1][c][0] # bottom + top
                sm = (sid * (r + 1) + 3 * (c + 1) + 7) % 11
                st = ((s1 ^ s2) + sid * (c + 1) + 7 * r) % 7
                doms.append((r, c, True, cost, sid, s1, s2, sm, st))
    return doms

# Quick check if scipy.optimize.milp is available for instant exact solving!
try:
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    HAVE_SCIPY = True
except Exception as e:
    HAVE_SCIPY = False
    print("No scipy:", e)

print(f"HAVE_SCIPY = {HAVE_SCIPY}")

# Solve using min-cost flow / scipy MILP (just unconstrained min-cost with 24 vertical first to verify cost orientation!)
if HAVE_SCIPY:
    doms = build_dominoes(costs_ww)
    nd = len(doms)
    c_vec = np.array([d[3] for d in doms], dtype=float)
    # 100 cell coverage constraints + 1 vertical count constraint (== 24)
    A = np.zeros((101, nd), dtype=float)
    b = np.ones(101, dtype=float)
    b[100] = 24.0
    for idx, (r, c, is_d, cost, sid, s1, s2, sm, st) in enumerate(doms):
        A[r*10 + c, idx] = 1.0
        if is_d:
            A[(r+1)*10 + c, idx] = 1.0
            A[100, idx] = 1.0
        else:
            A[r*10 + c + 1, idx] = 1.0
    res = milp(c=c_vec, integrality=np.ones(nd), bounds=Bounds(0, 1), constraints=LinearConstraint(A, b, b))
    print(f"Unconstrained (24 vert) min cost with (t,l,b,r) = {round(res.fun)} (target = {MIN_COST})")
    if abs(round(res.fun) - MIN_COST) < 50000:
        # Check mod 11 and mod 7!
        chosen = [doms[i] for i in range(nd) if res.x[i] > 0.5]
        sm_tot = sum(d[7] for d in chosen) % 11
        st_tot = sum(d[8] for d in chosen) % 7
        print(f"  sm%11={sm_tot} (want 7), st%7={st_tot} (want 3)")
        if round(res.fun) == MIN_COST and sm_tot == 7 and st_tot == 3:
            print("  EXACT OPTIMAL SOLUTION HIT ON FIRST TRY!!")
            chosen.sort(key=lambda d: (d[0], d[1]))
            mat = [[d[0], d[1], "D" if d[2] else "R", d[5], d[6], d[4]] for d in chosen]
            mat_b = json.dumps(mat, separators=(",", ":")).encode()
            key = hashlib.sha256(mat_b).digest()
            stream = b""
            ctr = 0
            while len(stream) < len(CIPHERTEXT):
                stream += hmac.new(key, struct.pack(">I", ctr), hashlib.sha256).digest()
                ctr += 1
            pt = bytes(a ^ b for a, b in zip(CIPHERTEXT, stream))
            pt_sha = hashlib.sha256(pt).hexdigest()
            print(f"  pt sha256 match = {pt_sha == EXPECTED_PT_SHA}")
            if pt_sha == EXPECTED_PT_SHA:
                dec = zlib.decompress(pt)
                print("\n=== DECRYPTED RECORD ===")
                print(dec.decode("utf-8", errors="replace"))
