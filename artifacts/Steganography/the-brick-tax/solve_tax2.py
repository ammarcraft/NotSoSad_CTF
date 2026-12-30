import hashlib, heapq, zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

def dijkstra(cg, start=(0, 0), end=(9, 9), order=(0, 1, 2, 3)):
    # order maps (N, W, S, E) to indices in the 4-cost tuple
    pq = [(0, start[0], start[1], [start])]
    dist = {start: 0}
    dirs = [(-1, 0, order[0]), (0, -1, order[1]), (1, 0, order[2]), (0, 1, order[3])]
    while pq:
        d, r, c, path = heapq.heappop(pq)
        if (r, c) == end:
            return d, path
        if d > dist.get((r, c), float("inf")):
            continue
        for dr, dc, idx in dirs:
            nr, nc = r + dr, c + dc
            if 0 <= nr < 10 and 0 <= nc < 10:
                nd = d + cg[r][c][idx]
                if nd < dist.get((nr, nc), float("inf")):
                    dist[(nr, nc)] = nd
                    heapq.heappush(pq, (nd, nr, nc, path + [(nr, nc)]))
    return None, None

def sha256_ctr(seed: bytes, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out.extend(hashlib.sha256(seed + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    return bytes(out[:n])

def try_key(label, pay, key):
    dec = bytes(pay[i] ^ key[i % len(key)] for i in range(len(pay)))
    if b"BYPASS" in dec or b"CTF{" in dec:
        print(f"*** PLAIN HIT [{label}]: {dec[:160]}")
        return True
    for w in (15, -15, 31):
        try:
            z = zlib.decompress(dec, w)
            print(f"*** ZLIB HIT [{label}] w={w}: {z[:200]}")
            return True
        except Exception:
            pass
    return False

raw_rec = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
inv_rec = bytes(b ^ 0xFF for b in raw_rec)
pay = inv_rec[2:562]

for mode in ("inv", "raw"):
    cg, sg = [], []
    for r in range(10):
        cr, sr = [], []
        for c in range(10):
            bs = sw.stones[sol[r][c]]["bs"]
            if mode == "inv":
                bs = bytes(b ^ 0xFF for b in bs)
            sr.append(int.from_bytes(bs[0:2], "big"))
            cr.append([int.from_bytes(bs[2+2*j:4+2*j], "big") for j in range(4)])
        cg.append(cr)
        sg.append(sr)

    cost, path = dijkstra(cg)
    p_sers = [sg[r][c] for r, c in path]
    p_bytes = b"".join(x.to_bytes(2, "big") for x in p_sers)
    print(f"[{mode}] cost={cost} path_sers={p_sers[:6]}... (len={len(p_sers)})")

    seeds = [
        ("cost_str", str(cost).encode()),
        ("cost_be4", cost.to_bytes(4, "big")),
        ("cost_le4", cost.to_bytes(4, "little")),
        ("p_sers_be", p_bytes),
        ("p_sers_csv", ",".join(map(str, p_sers)).encode()),
        ("p_sers_sum", str(sum(p_sers)).encode()),
    ]
    for nm, sd in seeds:
        try_key(f"{mode}_{nm}_sha", pay, hashlib.sha256(sd).digest())
        try_key(f"{mode}_{nm}_ctr", pay, sha256_ctr(sd, len(pay)))
    # Simple single-byte / 2-byte XOR from path serials
    xor_ser = 0
    for x in p_sers:
        xor_ser ^= x
    try_key(f"{mode}_xor_ser_be2", pay, xor_ser.to_bytes(2, "big"))
    try_key(f"{mode}_xor_ser_b1", pay, bytes([xor_ser & 0xFF]))

print("done")
