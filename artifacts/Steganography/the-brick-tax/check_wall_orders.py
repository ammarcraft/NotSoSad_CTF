import hashlib, heapq, zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

orders = {
    "row": [(r, c) for r in range(10) for c in range(10)],
    "col": [(r, c) for c in range(10) for r in range(10)],
    "snake_row": [(r, c if r % 2 == 0 else 9 - c) for r in range(10) for c in range(10)],
    "snake_col": [(r if c % 2 == 0 else 9 - r, c) for c in range(10) for r in range(10)],
    "row_rev": [(r, c) for r in range(9, -1, -1) for c in range(9, -1, -1)],
    "col_rev": [(r, c) for c in range(9, -1, -1) for r in range(9, -1, -1)],
}

print("=== Wall Orders (inv) ===")
for nm, coords in orders.items():
    rec = b"".join(bytes(b ^ 0xFF for b in sw.stones[sol[r][c]]["bs"][10:64]) for r, c in coords)
    n = int.from_bytes(rec[:2], "big")
    pay = rec[2:2+min(n, 5398)]
    hit = b"BYPASS" in pay or b"CTF{" in pay
    print(f"  {nm:10s}: len={n:5d} hit={hit} hdr={pay[:8].hex()}")
    if hit:
        print("    PLAIN:", pay[:200])
    for w in (15, 31):
        try:
            print(f"    ZLIB w={w}:", zlib.decompress(pay, w)[:200])
        except Exception:
            pass

def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 255])
    return bytes(out)

pay = open("receipt_row.bin", "rb").read()
cg = [[ [int.from_bytes(bytes(b ^ 0xFF for b in sw.stones[sol[r][c]]["bs"])[2+2*j:4+2*j], "big") for j in range(4)] for c in range(10)] for r in range(10)]
sg = [[int.from_bytes(bytes(b ^ 0xFF for b in sw.stones[sol[r][c]]["bs"])[0:2], "big") for c in range(10)] for r in range(10)]

# Dijkstra (0,0)->(9,9)
pq = [(0, 0, 0, [(0, 0)])]
dist = {(0, 0): 0}
dirs = [(-1, 0, 0), (0, -1, 1), (1, 0, 2), (0, 1, 3)]
while pq:
    d, r, c, path = heapq.heappop(pq)
    if (r, c) == (9, 9):
        break
    if d > dist.get((r, c), 10**18):
        continue
    for dr, dc, idx in dirs:
        nr, nc = r + dr, c + dc
        if 0 <= nr < 10 and 0 <= nc < 10 and d + cg[r][c][idx] < dist.get((nr, nc), 10**18):
            dist[(nr, nc)] = d + cg[r][c][idx]
            heapq.heappush(pq, (d + cg[r][c][idx], nr, nc, path + [(nr, nc)]))

p_sers = [sg[r][c] for r, c in path]
keys = [
    ("cost_str", str(d).encode()),
    ("cost_be4", d.to_bytes(4, "big")),
    ("cost_sha", hashlib.sha256(str(d).encode()).digest()),
    ("p_sers_be", b"".join(x.to_bytes(2, "big") for x in p_sers)),
    ("p_sers_sha", hashlib.sha256(b"".join(x.to_bytes(2, "big") for x in p_sers)).digest()),
]
print("\n=== RC4 on receipt_row.bin ===")
for kn, k in keys:
    dec = rc4(k, pay)
    if b"BYPASS" in dec or b"CTF{" in dec:
        print(f"  *** RC4 PLAIN HIT [{kn}]:", dec[:160])
    for w in (15, 31):
        try:
            print(f"  *** RC4 ZLIB HIT [{kn}] w={w}:", zlib.decompress(dec, w)[:200])
        except Exception:
            pass
print("done")
