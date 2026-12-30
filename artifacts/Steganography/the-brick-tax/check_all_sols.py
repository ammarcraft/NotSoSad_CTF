import zlib
import solve_wall_fast as sw

hits = 0
for ti, top in enumerate(sw.top_s):
    for bi, bot in enumerate(sw.bot_s):
        for li, left in enumerate(sw.left_s):
            for ri, right in enumerate(sw.right_s):
                sol, nodes = sw.solve_fast(top, bot, left, right, max_nodes=10000)
                if sol is not None:
                    hits += 1
                    rec_r = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
                    rec_i = bytes(b ^ 0xFF for b in rec_r)
                    nr = int.from_bytes(rec_r[:2], "big")
                    ni = int.from_bytes(rec_i[:2], "big")
                    print(f"SOL #{hits}: T={ti} B={bi} L={li} R={ri} nodes={nodes} | raw_len={nr} inv_len={ni}")
                    for lbl, rc, n in [("raw", rec_r, nr), ("inv", rec_i, ni)]:
                        if 20 <= n <= 5398:
                            pay = rc[2:2+n]
                            if b"BYPASS" in pay or b"CTF{" in pay:
                                print(f"  PLAIN HIT ({lbl}):", pay[:200])
                            for w in (15, -15, 31):
                                try:
                                    print(f"  ZLIB HIT ({lbl}, w={w}):", zlib.decompress(pay, w)[:200])
                                except Exception:
                                    pass
print("Total solutions:", hits)
