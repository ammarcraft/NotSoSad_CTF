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

# 1. Check wall orders: row-major, col-major, snake-row, snake-col
orders = {
    "row": [sol[r][c] for r in range(10) for c in range(10)],
    "col": [sol[r][c] for c in range(10) for r in range(10)],
    "snake_r": [
        sol[r][c if r % 2 == 0 else 9 - c] for r in range(10) for c in range(10)
    ],
    "snake_c": [
        sol[r if c % 2 == 0 else 9 - r][c] for c in range(10) for r in range(10)
    ],
}

for nm, o in orders.items():
  inv = bytes(b ^ 0xFF for s in o for b in sw.stones[s]["bs"][10:64])
  rlen = int.from_bytes(inv[:2], "big")
  print(f"{nm:8s} len={rlen} hdr={inv[2:18].hex()}")

# 2. Check if inv[2:562] has a simple repeating 4-byte XOR with common strings / nulls
inv = bytes(b ^ 0xFF for s in orders["row"] for b in sw.stones[s]["bs"][10:64])
pay = inv[2:562]
print("\ninv[2:66] hex:")
for i in range(0, 64, 16):
  print(f"  {i:02x}: {pay[i:i+16].hex()}")

# 3. Check all 24 permutations of quad values (0,1,2,3) on stone 51's first 2 receipt bytes (fdcf)
import itertools

bs51 = sw.stones[51]["bs"][10:12]
quads = [(b >> s) & 3 for b in bs51 for s in (6, 4, 2, 0)]
print("\nQuads of raw rec[:2] (fdcf):", quads)
for p in itertools.permutations(range(4)):
  mapped = [p[q] for q in quads]
  val = 0
  for m in mapped:
    val = (val << 2) | m
  if 100 <= val <= 5400:
    print(f"  perm {p} -> len={val} (0x{val:04x})")
