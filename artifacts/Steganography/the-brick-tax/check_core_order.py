import zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

# 1. Per-stone 8-byte cost XOR on the 54 receipt bytes (row-major)
rec_cost = bytearray()
for r in range(10):
    for c in range(10):
        ibs = bytes(b ^ 0xFF for b in sw.stones[sol[r][c]]["bs"])
        cost_b = ibs[2:10]
        for i in range(54):
            rec_cost.append(ibs[10 + i] ^ cost_b[i % 8])
pay_cost = bytes(rec_cost[2:562])

# 2. Check if cost-XOR gives readable text or zlib
print("cost_xor hdr:", pay_cost[:16].hex())
if b"BYPASS" in pay_cost or b"CTF{" in pay_cost:
    print("*** COST XOR HIT:", pay_cost[:160])
for w in (15, 31):
    try:
        print(f"*** COST XOR ZLIB w={w}:", zlib.decompress(pay_cost, w)[:200])
    except Exception:
        pass

# 3. Check column-major 16x16 core read & LSB-first quad packing
px = sw.img.load()
g = [[px[56+c, 72+r]//85 for c in range(240)] for r in range(240)]

def extract_stone(sr, sc, col_major=False, lsb_quads=False):
    t = [g[sr*24+r][sc*24:(sc+1)*24] for r in range(24)]
    bg = t[2][2]
    ep = [t[0][c] for c in range(4,20)] + [t[r][0] for r in range(4,20)] + [t[23][c] for c in range(4,20)] + [t[r][23] for r in range(4,20)]
    ei = [x for x in ep if x != bg][0]
    for f, k in sw.D4:
        u = sw.apply_d4(t, f, k)
        if u[22][1] == bg and u[1][1] == ei:
            p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
            qs = []
            if col_major:
                for c in range(4, 20):
                    for r in range(4, 20):
                        qs.append(3 - p_inv[u[r][c]])
            else:
                for r in range(4, 20):
                    for c in range(4, 20):
                        qs.append(3 - p_inv[u[r][c]])
            out = bytearray()
            for i in range(0, len(qs), 4):
                a, b, c, d = qs[i:i+4]
                if lsb_quads:
                    out.append(a | (b << 2) | (c << 4) | (d << 6))
                else:
                    out.append((a << 6) | (b << 4) | (c << 2) | d)
            return bytes(out)

for nm, cm, lq in [("col_msb", True, False), ("row_lsb", False, True), ("col_lsb", True, True)]:
    rec = b"".join(extract_stone(r, c, cm, lq)[10:64] for r in range(10) for c in range(10))
    n = int.from_bytes(rec[:2], "big")
    hit = b"BYPASS" in rec or b"CTF{" in rec
    print(f"{nm:8s}: len={n:5d} hdr={rec[2:10].hex()} hit={hit}")
    if hit:
        print("  PLAIN:", rec[:160])
print("done")
