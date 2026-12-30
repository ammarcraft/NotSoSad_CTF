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

raw = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
pay = bytes(b ^ 0xFF for b in raw[2:562])

for klen in (9, 18, 27):
    key = []
    for i in range(klen):
        col = pay[i::klen]
        best_k = max(range(256), key=lambda k: sum(32 <= (b ^ k) < 127 or (b ^ k) in (10, 13) for b in col))
        key.append(best_k)
    dec = bytes(pay[i] ^ key[i % klen] for i in range(len(pay)))
    pr = sum(32 <= b < 127 for b in dec)
    print(f"k={klen:2d} print={pr:3d}/560 key={bytes(key).hex()}")
    print("  head:", dec[:100])
