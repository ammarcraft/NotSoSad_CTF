import collections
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
inv = bytes(b ^ 0xFF for b in raw)
pay = inv[2:562]

def ioc(data):
    n = len(data)
    if n < 2:
        return 0.0
    c = collections.Counter(data)
    return sum(v * (v - 1) for v in c.values()) / (n * (n - 1))

print("=== IoC on inv[2:562] (random ~0.0039, English ~0.065) ===")
best = []
for k in range(1, 33):
    avg = sum(ioc(pay[i::k]) for i in range(k)) / k
    best.append((avg, k))
for avg, k in sorted(best, reverse=True)[:10]:
    print(f"  k={k:2d}: IoC={avg:.5f}")

print("\n=== IoC on full inv[2:] (5398 bytes) ===")
best2 = []
for k in range(1, 33):
    avg = sum(ioc(inv[2:][i::k]) for i in range(k)) / k
    best2.append((avg, k))
for avg, k in sorted(best2, reverse=True)[:10]:
    print(f"  k={k:2d}: IoC={avg:.5f}")
