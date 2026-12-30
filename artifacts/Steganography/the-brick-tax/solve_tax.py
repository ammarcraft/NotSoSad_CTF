import heapq, hashlib, zlib
import solve_wall_fast as sw

# Get both solutions (R=2 and R=3)
sols = []
for ri in (2, 3):
    s, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[ri], max_nodes=10000)
    if s:
        sols.append((ri, s))

def dijkstra(costs_grid):
    # Start (0,0) -> End (9,9) using (N, W, S, E) costs
    pq = [(0, 0, 0, [(0, 0)])]
    dist = {(0, 0): 0}
    dirs = [(-1, 0, 0), (0, -1, 1), (1, 0, 2), (0, 1, 3)]  # dr, dc, cost_idx
    while pq:
        d, r, c, path = heapq.heappop(pq)
        if (r, c) == (9, 9):
            return d, path
        if d > dist.get((r, c), float("inf")):
            continue
        for dr, dc, idx in dirs:
            nr, nc = r + dr, c + dc
            if 0 <= nr < 10 and 0 <= nc < 10:
                nd = d + costs_grid[r][c][idx]
                if nd < dist.get((nr, nc), float("inf")):
                    dist[(nr, nc)] = nd
                    heapq.heappush(pq, (nd, nr, nc, path + [(nr, nc)]))
    return None, None

for ri, sol in sols:
    raw_rec = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
    inv_rec = bytes(b ^ 0xFF for b in raw_rec)
    pay = inv_rec[2:562]
    print(f"\n=== SOL R={ri} | inv_len={int.from_bytes(inv_rec[:2], 'big')} ===")

    # Build cost grids for both raw and inv
    for mode in ("inv", "raw"):
        cg = []
        for r in range(10):
            row = []
            for c in range(10):
                bs = sw.stones[sol[r][c]]["bs"]
                if mode == "inv":
                    bs = bytes(b ^ 0xFF for b in bs)
                row.append([int.from_bytes(bs[2+2*j:4+2*j], "big") for j in range(4)])
            cg.append(row)

        cost, path = dijkstra(cg)
        print(f"  [{mode}] min_cost={cost} path_len={len(path)}")

        # Derive common CTF keys from min_cost
        keys = [
            ("cost_str_sha256", hashlib.sha256(str(cost).encode()).digest()),
            ("cost_be4_sha256", hashlib.sha256(cost.to_bytes(4, "big")).digest()),
            ("cost_le4_sha256", hashlib.sha256(cost.to_bytes(4, "little")).digest()),
            ("cost_be8_sha256", hashlib.sha256(cost.to_bytes(8, "big")).digest()),
            ("cost_mod256", bytes([cost & 0xFF])),
            ("cost_be2", cost.to_bytes(4, "big")),
            ("cost_le2", cost.to_bytes(4, "little")),
        ]
        for kn, k in keys:
            dec = bytes(pay[i] ^ k[i % len(k)] for i in range(len(pay)))
            if b"BYPASS" in dec or b"CTF{" in dec:
                print(f"  *** PLAIN HIT [{mode}] {kn}: {dec[:120]}")
            for w in (15, -15, 31):
                try:
                    z = zlib.decompress(dec, w)
                    print(f"  *** ZLIB HIT [{mode}] {kn} w={w}: {z[:200]}")
                except Exception:
                    pass
