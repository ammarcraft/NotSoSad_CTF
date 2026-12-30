import zlib
import solve_wall_fast as sw

sol = next(
    s
    for t in sw.top_s
    for b in sw.bot_s
    for l in sw.left_s
    for ri in sw.right_s
    for s, n in [sw.solve_fast(t, b, l, ri, max_nodes=10000)]
    if s
)

# Check if sw.stones[sid] has the raw 16x16 core array; if not, reconstruct quads from bs
def bs_to_grid(bs):
    q = [(b >> s) & 3 for b in bs for s in (6, 4, 2, 0)]
    return [q[r * 16 : (r + 1) * 16] for r in range(16)]

def grid_to_bs(g, inv=False):
    q = [g[r][c] for r in range(16) for c in range(16)]
    if inv:
        q = [3 - x for x in q]
    out = bytearray()
    for i in range(0, 256, 4):
        out.append((q[i] << 6) | (q[i + 1] << 4) | (q[i + 2] << 2) | q[i + 3])
    return bytes(out)

def d4(g, k):
    # 0..3 rotations, 4..7 flipped + rotations
    res = [row[:] for row in g]
    if k >= 4:
        res = [row[::-1] for row in res]
    for _ in range(k % 4):
        res = [list(row) for row in zip(*res[::-1])]
    return res

for k in range(8):
    for inv in (False, True):
        rec = bytearray()
        for r in range(10):
            for c in range(10):
                g = bs_to_grid(sw.stones[sol[r][c]]["bs"])
                b = grid_to_bs(d4(g, k), inv=inv)
                rec.extend(b[10:64])
        n = int.from_bytes(rec[:2], "big")
        pay = bytes(rec[2:2 + min(n, 5000)])
        hit = (b"BYPASS" in pay or b"CTF{" in pay)
        z = None
        for w in (15, -15, 31):
            try:
                z = zlib.decompress(pay, w)
                break
            except Exception:
                pass
        if hit or z or (50 <= n <= 1500):
            print(f"k={k} inv={inv} len={n:4d} hit={hit} z={bool(z)} hdr={pay[:12].hex()}")
            if hit:
                print("  PLAIN:", pay[:200])
            if z:
                print("  ZLIB :", z[:200])
