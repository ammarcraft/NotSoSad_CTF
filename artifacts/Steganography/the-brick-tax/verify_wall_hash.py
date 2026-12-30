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

sol = None
for ti, top in enumerate(sw.top_s):
    for bi, bot in enumerate(sw.bot_s):
        for li, left in enumerate(sw.left_s):
            for ri, right in enumerate(sw.right_s):
                s, n = sw.solve_fast(top, bot, left, right, max_nodes=10000)
                if s is not None:
                    sol = s
                    break
            if sol: break
        if sol: break
    if sol: break

sol[2][8], sol[6][1] = sol[6][1], sol[2][8]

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

PERM = (0, 3, 2, 1)

# Decode 64 bytes of a stone using the EXACT rule we just discovered!
# Wait: earlier we decoded:
#   for c in range(14):
#       for br, n in ((0,14),(4,14),(8,13),(12,13)):
#           if c < n:
#               q = [PERM[core[br+dr][c]] for dr in (3,2,1,0)]
#               out.append(...)
#   out.reverse()
# THAT IS IDENTICAL TO:
#   for c in range(15, -1, -1):
#       for br in (12, 8, 4, 0):
#           q = [PERM[core[br+dr][c]] for dr in (3,2,1,0)]
#           out.append(...)
# So the FULL 64 bytes of a stone are simply:
def full64(core):
    out = bytearray()
    for c in range(15, -1, -1):
        for br in (12, 8, 4, 0):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out)

TARGET = "840feb2a6af94f47c2e1bcda6377076ee481ea5faf593ebea76935498427f587"

print("=== First 12 bytes of stone 51, 36, 99 under full64() ===")
for sid in [51, 36, 99]:
    b = full64(cores[sid])
    print(f"  sid={sid:2d}: hdr10={b[:10].hex()}  u16be={[int.from_bytes(b[i:i+2],'big') for i in range(0,10,2)]}")

# Verify wall_sha256 for serial = u16be(b[0:2]) in BOTH row-major and col-major wall order!
for name, sids in [
    ("row-major (0..9, 0..9)", [sol[r][c] for r in range(10) for c in range(10)]),
    ("col-major (0..9, 0..9)", [sol[r][c] for c in range(10) for r in range(10)]),
    ("rev row-major", [sol[r][c] for r in range(9,-1,-1) for c in range(9,-1,-1)]),
    ("rev col-major", [sol[r][c] for c in range(9,-1,-1) for r in range(9,-1,-1)]),
]:
    serials = [int.from_bytes(full64(cores[s])[0:2], "big") for s in sids]
    h = hashlib.sha256(json.dumps(serials, separators=(",", ":")).encode()).hexdigest()
    print(f"  {name}: match={h == TARGET}  hash={h[:16]}...  first5={serials[:5]}")

# Also check if byte order of b[0:2] is LE or if serial is at b[8:10]
for name, sids in [("row-major", [sol[r][c] for r in range(10) for c in range(10)])]:
    for endian in ("big", "little"):
        for off in range(0, 9):
            serials = [int.from_bytes(full64(cores[s])[off:off+2], endian) for s in sids]
            h = hashlib.sha256(json.dumps(serials, separators=(",", ":")).encode()).hexdigest()
            if h == TARGET:
                print(f"  MATCH!! {name} endian={endian} off={off}")
