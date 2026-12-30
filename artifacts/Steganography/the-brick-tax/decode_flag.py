import sys, io, contextlib, zlib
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

# Exact discovered transform!
PERM = (0, 3, 2, 1)  # swap 1 and 3! (Wait: also test p_inv[u] directly with 0->0, 1->3, 2->2, 3->1!)
def decode_core_bytes(core):
    # First map each pixel with PERM, then pack 4-row col-major bottom-up (row_rev=True)
    # Wait: check BOTH row_rev=True and lsb_quads=True (they produce identical bytes!)
    rec = bytearray()
    for br, n in ((0, 14), (4, 14), (8, 13), (12, 13)):
        for c in range(n):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            rec.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    # Also extract the 10 header bytes (2+2+3+3)
    hdr = bytearray()
    for br, start in ((0, 14), (4, 14), (8, 13), (12, 13)):
        for c in range(start, 16):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            hdr.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(hdr), bytes(rec)

# Print stone 51 (TL) and stone 36 (0,4) and stone 53 (TR)
print("=== Sample decoded stones ===")
for wr, wc in [(0, 0), (0, 1), (0, 4), (0, 9), (9, 0), (9, 9)]:
    sid = sol[wr][wc]
    hdr, rec = decode_core_bytes(cores[sid])
    print(f"({wr},{wc}) sid={sid:2d}: hdr={hdr.hex()}  rec={rec!r}")

# Concatenate ALL 100 stones' 54B receipt in row-major and col-major wall order!
print("\n=== Row-major wall order ===")
rm_rec = b"".join(decode_core_bytes(cores[sol[r][c]])[1] for r in range(10) for c in range(10))
print("  len:", len(rm_rec), "first U16 BE:", int.from_bytes(rm_rec[:2], "big"))
print("  rm_rec[:200]:", rm_rec[:200])

print("\n=== Col-major wall order ===")
cm_rec = b"".join(decode_core_bytes(cores[sol[r][c]])[1] for c in range(10) for r in range(10))
print("  len:", len(cm_rec), "first U16 BE:", int.from_bytes(cm_rec[:2], "big"))
print("  cm_rec[:200]:", cm_rec[:200])

# Also check `rm_rec` of the 36 noisy stones (maybe the noisy stones are compressed/encrypted or raw?!)
# WAIT: check the first 100 bytes of stone 51 as a FULL 64 bytes (no split) in perm=(0,3,2,1), row_rev=True!
print("\n=== Stone 51 (0,0) FULL 64 bytes (col-major, 4-row bands) ===")
def full_64_col_band(core):
    out = bytearray()
    for br in (0, 4, 8, 12):
        for c in range(16):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out)

for wr, wc in [(0,0), (0,4), (0,9)]:
    sid = sol[wr][wc]
    b = full_64_col_band(cores[sid])
    print(f"({wr},{wc}) sid={sid:2d}:")
    print(f"  hex: {b.hex()}")
    print(f"  asc: {b!r}")

# OH!! Check row-major with PERM=(0,3,2,1) and row_rev/lsb_quads!
print("\n=== Check ALL 100 stones' FULL 64 bytes using PERM=(0,3,2,1) and lsb_quads=True, ROW-MAJOR ===")
def full_64_row_lsb(core):
    flat = [PERM[core[r][c]] for r in range(16) for c in range(16)]
    return bytes(flat[i] | (flat[i+1]<<2) | (flat[i+2]<<4) | (flat[i+3]<<6) for i in range(0, 256, 4))

for wr, wc in [(0,0), (0,4), (0,9)]:
    sid = sol[wr][wc]
    b = full_64_row_lsb(cores[sid])
    print(f"({wr},{wc}) sid={sid:2d}: {b.hex()}")
    print(f"       asc: {b!r}")
