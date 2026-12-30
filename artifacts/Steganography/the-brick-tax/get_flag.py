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

def ww_edge_masks(sid): return (sw.E_M[sid], sw.S_M[sid], sw.W_M[sid], sw.N_M[sid])
def bit_to_idx(mask): return mask.bit_length() - 1
def bit_to_val(mask): return sw.CODEBOOK[mask.bit_length() - 1]

h_idx = [[bit_to_idx(ww_edge_masks(ww[r][c])[3] & ww_edge_masks(ww[r][c+1])[1]) for c in range(9)] for r in range(10)]
v_idx = [[bit_to_idx(ww_edge_masks(ww[r][c])[2] & ww_edge_masks(ww[r+1][c])[0]) for c in range(10)] for r in range(9)]
h_val = [[bit_to_val(ww_edge_masks(ww[r][c])[3] & ww_edge_masks(ww[r][c+1])[1]) for c in range(9)] for r in range(10)]
v_val = [[bit_to_val(ww_edge_masks(ww[r][c])[2] & ww_edge_masks(ww[r+1][c])[0]) for c in range(10)] for r in range(9)]
costs_raw = [[tuple(int.from_bytes(b64[ww[r][c]][2+2*i:4+2*i], "big") for i in range(4)) for c in range(10)] for r in range(10)]

hc = [[costs_raw[r][c][3] + costs_raw[r][c+1][1] for c in range(9)] for r in range(10)]
dc = [[costs_raw[r][c][2] + costs_raw[r+1][c][0] for c in range(10)] for r in range(9)]
INF = 10**18
lb = [None] * 101
lb[100] = {(0, 24): 0}
for pos in range(99, -1, -1):
    r, c = divmod(pos, 10); bit = 1 << c; bit_r = 1 << (c + 1)
    nxt = lb[pos + 1]; cur = {}
    for (nmask, nvc), ncost in nxt.items():
        if not (nmask & bit):
            k = (nmask | bit, nvc)
            if ncost < cur.get(k, INF): cur[k] = ncost
            if c < 9 and (nmask & bit_r):
                k = (nmask ^ bit_r, nvc); v = ncost + hc[r][c]
                if v < cur.get(k, INF): cur[k] = v
        elif r < 9 and nvc > 0:
            k = (nmask ^ bit, nvc - 1); v = ncost + dc[r][c]
            if v < cur.get(k, INF): cur[k] = v
    lb[pos] = cur

chosen = []
def dfs(pos, mask, vc, cost):
    if pos == 100:
        if cost == MIN_COST:
            chosen_sorted = sorted(chosen, key=lambda d: (d[0], d[1]))
            for label, use_idx in [("INDEX (0..8)", True), ("VALUE (codebook)", False)]:
                sm = sum(((d[4] if use_idx else d[7])*(d[0]+1) + 3*(d[1]+1) + (7 if d[2] else 1)) % 11 for d in chosen_sorted) % 11
                st = sum(((d[5]^d[6]) + (d[4] if use_idx else d[7])*(d[1]+1) + 7*d[0]) % 7 for d in chosen_sorted) % 7
                print(f"  {label}: sm%11={sm} (want 7), st%7={st} (want 3)")
                mat = [[d[0], d[1], "D" if d[2] else "R", d[5], d[6], (d[4] if use_idx else d[7])] for d in chosen_sorted]
                mat_b = json.dumps(mat, separators=(",", ":")).encode()
                key = hashlib.sha256(mat_b).digest()
                stream = bytearray()
                ctr = 0
                while len(stream) < len(CIPHERTEXT):
                    stream.extend(hmac.new(key, struct.pack(">I", ctr), hashlib.sha256).digest())
                    ctr += 1
                pt = bytes(a ^ b for a, b in zip(CIPHERTEXT, stream))
                if hashlib.sha256(pt).hexdigest() == EXPECTED_PT_SHA:
                    print(f"\n=== VERIFIED PLAINTEXT ({label}, SHA-256 MATCH!) ===")
                    print(zlib.decompress(pt).decode("utf-8", errors="replace"))
                    return True
        return False
    r, c = divmod(pos, 10); bit = 1 << c; bit_r = 1 << (c + 1)
    if mask & bit:
        nm = mask ^ bit
        if cost + lb[pos+1].get((nm, vc), INF) <= MIN_COST:
            if dfs(pos+1, nm, vc, cost): return True
    else:
        if c < 9 and not (mask & bit_r):
            nm = mask | bit_r; nc = cost + hc[r][c]
            if nc + lb[pos+1].get((nm, vc), INF) <= MIN_COST:
                chosen.append((r, c, False, hc[r][c], h_idx[r][c], serials[r][c], serials[r][c+1], h_val[r][c]))
                if dfs(pos+1, nm, vc, nc): return True
                chosen.pop()
        if r < 9 and vc < 24:
            nm = mask | bit; nc = cost + dc[r][c]
            if nc + lb[pos+1].get((nm, vc+1), INF) <= MIN_COST:
                chosen.append((r, c, True, dc[r][c], v_idx[r][c], serials[r][c], serials[r+1][c], v_val[r][c]))
                if dfs(pos+1, nm, vc+1, nc): return True
                chosen.pop()
    return False

ok = dfs(0, 0, 0, 0)
if not ok:
    print("Trying ALL 47 tilings <= 340037 with INDEX (0..8)!")
    def dfs_all(pos, mask, vc, cost):
        if pos == 100:
            cs = sorted(chosen, key=lambda d: (d[0], d[1]))
            sm = sum((d[4]*(d[0]+1) + 3*(d[1]+1) + (7 if d[2] else 1)) % 11 for d in cs) % 11
            st = sum(((d[5]^d[6]) + d[4]*(d[1]+1) + 7*d[0]) % 7 for d in cs) % 7
            if sm == 7 and st == 3:
                print(f"  INDEX HIT cost={cost} sm={sm} st={st}")
                mat = [[d[0], d[1], "D" if d[2] else "R", d[5], d[6], d[4]] for d in cs]
                key = hashlib.sha256(json.dumps(mat, separators=(",", ":")).encode()).digest()
                stream = bytearray()
                ctr = 0
                while len(stream) < len(CIPHERTEXT):
                    stream.extend(hmac.new(key, struct.pack(">I", ctr), hashlib.sha256).digest())
                    ctr += 1
                pt = bytes(a ^ b for a, b in zip(CIPHERTEXT, stream))
                if hashlib.sha256(pt).hexdigest() == EXPECTED_PT_SHA:
                    print("\n=== VERIFIED PLAINTEXT (SHA-256 MATCH!) ===")
                    print(zlib.decompress(pt).decode("utf-8", errors="replace"))
                    return True
            return False
        r, c = divmod(pos, 10); bit = 1 << c; bit_r = 1 << (c + 1)
        if mask & bit:
            nm = mask ^ bit
            if cost + lb[pos+1].get((nm, vc), INF) <= MIN_COST:
                if dfs_all(pos+1, nm, vc, cost): return True
        else:
            if c < 9 and not (mask & bit_r):
                nm = mask | bit_r; nc = cost + hc[r][c]
                if nc + lb[pos+1].get((nm, vc), INF) <= MIN_COST:
                    chosen.append((r, c, False, hc[r][c], h_idx[r][c], serials[r][c], serials[r][c+1], h_val[r][c]))
                    if dfs_all(pos+1, nm, vc, nc): return True
                    chosen.pop()
            if r < 9 and vc < 24:
                nm = mask | bit; nc = cost + dc[r][c]
                if nc + lb[pos+1].get((nm, vc+1), INF) <= MIN_COST:
                    chosen.append((r, c, True, dc[r][c], v_idx[r][c], serials[r][c], serials[r+1][c], v_val[r][c]))
                    if dfs_all(pos+1, nm, vc+1, nc): return True
                    chosen.pop()
        return False
    dfs_all(0, 0, 0, 0)
