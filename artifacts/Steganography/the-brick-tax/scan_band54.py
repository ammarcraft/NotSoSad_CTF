import itertools, zlib, sys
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

# Load solved wall quietly
sys.path.insert(0, r"d:\CTF\BypassCTF\brick_tax")
import io, contextlib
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

# Extract 54 vertical band bytes (14, 14, 13, 13) for a given perm, row_order, lsb_quads
def get_rec(wall_sids, perm, row_rev=False, col_rev=False, lsb_quads=False):
    out = bytearray()
    for sid in wall_sids:
        core = cores[sid]
        for br, n in ((0, 14), (4, 14), (8, 13), (12, 13)):
            cols = range(n - 1, -1, -1) if col_rev else range(n)
            for c in cols:
                q = [perm[core[br + dr][c]] for dr in ((3,2,1,0) if row_rev else (0,1,2,3))]
                if lsb_quads:
                    out.append(q[0] | (q[1]<<2) | (q[2]<<4) | (q[3]<<6))
                else:
                    out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out)

rm_sids = [sol[r][c] for r in range(10) for c in range(10)]
cm_sids = [sol[r][c] for c in range(10) for r in range(10)]

# Check all 24 permutations + row_rev + lsb_quads + XOR 0..255 on the first 200 bytes for BYPASS / CTF{
# AND check ASCII printable ratio on the 63 striped stones' 54 bytes!
striped_sids = [sol[r][c] for r in range(10) for c in range(4, 10)]
print("Testing 24 perms x row_rev x lsb_quads on striped 60 stones (54B) for printable ASCII:")
best_ascii = []
for perm in itertools.permutations(range(4)):
    for rr in (False, True):
        for lsb in (False, True):
            buf = get_rec(striped_sids[:5], perm, row_rev=rr, lsb_quads=lsb)
            for k in (0x00, 0x04, 0x55, 0xaa, 0xff):
                x = bytes(b ^ k for b in buf)
                pr = sum(1 for b in x if 32 <= b < 127)
                if pr >= len(x) * 0.7:
                    best_ascii.append((pr, len(x), perm, rr, lsb, k, x[:40]))
best_ascii.sort(reverse=True)
print(f"High-ASCII hits (>=70%): {len(best_ascii)}")
for row in best_ascii[:10]:
    print(" ", row)

# Also scan ALL 24 perms for b"BYPASS" / b"CTF{" in rm_sids and cm_sids (first 2000 bytes)
print("\nScanning rm_sids and cm_sids (first 2000B) for BYPASS / CTF{ under any perm + row_rev + lsb_quads + single-byte XOR:")
hits = 0
for wname, sids in [("rm", rm_sids[:40]), ("cm", cm_sids[:40])]:
    for perm in itertools.permutations(range(4)):
        for rr in (False, True):
            for lsb in (False, True):
                buf = get_rec(sids, perm, row_rev=rr, lsb_quads=lsb)
                for pat in (b"BYPASS", b"CTF{"):
                    # test all 256 xor keys fast on first 200 bytes
                    for k in range(256):
                        kp = bytes(b ^ k for b in pat)
                        idx = buf.find(kp)
                        if idx != -1:
                            print(f"  HIT {wname} perm={perm} rr={rr} lsb={lsb} xor=0x{k:02x} pat={pat} at {idx}: {bytes(b^k for b in buf[max(0,idx-4):idx+40])!r}")
                            hits += 1
print(f"Total hits: {hits}")

# Also test zlib on raw & inverted rm/cm
print("\nTesting zlib on rm/cm band-54B (first 2000B):")
for wname, sids in [("rm", rm_sids), ("cm", cm_sids)]:
    buf = get_rec(sids, (0,1,2,3))
    for k in (0x00, 0x04, 0x55, 0xaa, 0xff):
        x = bytes(b ^ k for b in buf)
        for off in range(0, 6):
            for wb in (15, -15, 31):
                try:
                    d = zlib.decompress(x[off:], wb)
                    if len(d) > 8:
                        print(f"  ZLIB {wname} xor=0x{k:02x} off={off} wb={wb}: {d[:80]!r}")
                except Exception:
                    pass
print("Done.")
