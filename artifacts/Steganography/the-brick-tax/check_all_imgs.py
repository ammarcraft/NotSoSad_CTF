import zlib
from PIL import Image
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

imgs = [
    "SOLVED_xor.png", "SOLVED_xor_inv.png",
    "SOLVED_add.png", "SOLVED_add_inv.png",
    "SOLVED_sub.png", "SOLVED_sub_inv.png",
    "SOLVED_xor_b0.png", "SOLVED_xor_b1.png",
]

for fn in imgs:
    px = Image.open(fn).load()
    grid = [[px[56 + c, 72 + r] // 85 for c in range(240)] for r in range(240)]
    rec_r = bytearray()
    for sr in range(10):
        for sc in range(10):
            sid = sol[sr][sc]
            osr, osc = divmod(sid, 10)
            t = [grid[osr*24 + r][osc*24:(osc+1)*24] for r in range(24)]
            bg = t[2][2]
            ep = ([t[0][c] for c in range(4,20)] + [t[r][0] for r in range(4,20)] +
                  [t[23][c] for c in range(4,20)] + [t[r][23] for r in range(4,20)])
            ei = ([x for x in ep if x != bg] or [bg])[0]
            for f, k in sw.D4:
                u = sw.apply_d4(t, f, k)
                if u[22][1] == bg and u[1][1] == ei:
                    p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
                    if len(p_inv) < 4:
                        continue
                    canon = [[p_inv.get(x, 0) for x in row] for row in u]
                    flat = [canon[r][c] for r in range(4, 20) for c in range(4, 20)]
                    bs = bytes((flat[i]<<6)|(flat[i+1]<<4)|(flat[i+2]<<2)|flat[i+3] for i in range(0,256,4))
                    rec_r.extend(bs[10:64])
                    break
    if len(rec_r) < 5400:
        print(f"{fn:20s} skipped (got {len(rec_r)} bytes)")
        continue
    rec_i = bytes(b ^ 0xFF for b in rec_r)
    for lbl, rc in [("raw", bytes(rec_r)), ("inv", rec_i)]:
        n = int.from_bytes(rc[:2], "big")
        pay = rc[2:2+min(n, 5398)]
        hit = (b"BYPASS" in pay or b"CTF{" in pay)
        print(f"{fn:20s} {lbl} len={n:5d} hit={hit} hdr={pay[:8].hex()}")
        if hit:
            print("  PLAIN:", pay[:200])
        for w in (15, 31):
            try:
                print(f"  ZLIB w={w}:", zlib.decompress(pay, w)[:200])
            except Exception:
                pass
