import hashlib, heapq, itertools, zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)
inv_bs = [[bytes(b ^ 0xFF for b in sw.stones[sol[r][c]]["bs"]) for c in range(10)] for r in range(10)]
pay = b"".join(inv_bs[r][c][10:64] for r in range(10) for c in range(10))[2:562]
sg = [[int.from_bytes(inv_bs[r][c][0:2], "big") for c in range(10)] for r in range(10)]
costs = [[[int.from_bytes(inv_bs[r][c][2+2*j:4+2*j], "big") for j in range(4)] for c in range(10)] for r in range(10)]

def ctr_xor(seed, data):
    h = hashlib.sha256(seed).digest()
    out = bytearray()
    blk = 0
    while len(out) < len(data):
        ks = hashlib.sha256(h + blk.to_bytes(4, "big")).digest()
        out.extend(ks)
        blk += 1
    return bytes(data[i] ^ out[i] for i in range(len(data)))

def check(tag, dec):
    if b"BYPASS" in dec or b"CTF{" in dec:
        print(f"*** HIT [{tag}]:", dec[:180])
        return True
    for w in (15, 31, -15):
        try:
            z = zlib.decompress(dec, w)
            if b"BYPASS" in z or b"CTF{" in z or len(z) > 10:
                print(f"*** ZLIB HIT [{tag}] w={w}:", z[:180])
                return True
        except Exception:
            pass
    return False

dirs_base = [(-1, 0), (0, 1), (1, 0), (0, -1)] # N, E, S, W
seen = set()
for p in itertools.permutations(range(4)):
    dirs = [(dirs_base[i][0], dirs_base[i][1], p[i]) for i in range(4)]
    pq = [(0, 0, 0, [(0, 0)])]
    dist = {(0, 0): 0}
    while pq:
        d, r, c, path = heapq.heappop(pq)
        if (r, c) == (9, 9):
            break
        if d > dist.get((r, c), 10**18):
            continue
        for dr, dc, idx in dirs:
            nr, nc = r + dr, c + dc
            if 0 <= nr < 10 and 0 <= nc < 10:
                nd = d + costs[r][c][idx]
                if nd < dist.get((nr, nc), 10**18):
                    dist[(nr, nc)] = nd
                    heapq.heappush(pq, (nd, nr, nc, path + [(nr, nc)]))
    if d in seen:
        continue
    seen.add(d)
    p_sers = b"".join(sg[r][c].to_bytes(2, "big") for r, c in path)
    for kn, k in [
        ("d_str", str(d).encode()),
        ("d_be4", d.to_bytes(4, "big")),
        ("sers", p_sers),
        ("sers_d", p_sers + d.to_bytes(4, "big")),
    ]:
        h = hashlib.sha256(k).digest()
        check(f"{p}_{kn}_rep", bytes(pay[i] ^ h[i % 32] for i in range(len(pay))))
        check(f"{p}_{kn}_ctr", ctr_xor(k, pay))
print("done, unique dists:", len(seen))
