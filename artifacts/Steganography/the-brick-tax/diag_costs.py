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

print("=== TOP 10 STONES (row-major) ===")
for i in range(10):
  r, c = divmod(i, 10)
  sid = sol[r][c]
  bs = sw.stones[sid]["bs"]
  inv = bytes(b ^ 0xFF for b in bs)
  ser_r = int.from_bytes(bs[0:2], "big")
  ser_i = int.from_bytes(inv[0:2], "big")
  costs_r = [int.from_bytes(bs[2 + 2 * j : 4 + 2 * j], "big") for j in range(4)]
  costs_i = [
      int.from_bytes(inv[2 + 2 * j : 4 + 2 * j], "big") for j in range(4)
  ]
  print(f"({r},{c}) sid={sid:2d} | raw ser={ser_r:5d} costs={costs_r}")
  print(f"              | inv ser={ser_i:5d} costs={costs_i}")

print("\n=== CHECK IF ANY STONE HAS SERIAL 0..99 (raw or inv) ===")
for label, fn in [("raw", lambda x: x), ("inv", lambda x: x ^ 0xFFFF)]:
  sers = [
      fn(int.from_bytes(sw.stones[s]["bs"][0:2], "big")) for s in range(100)
  ]
  in_range = sum(1 for x in sers if 0 <= x < 200)
  print(f"{label}: {in_range}/100 in [0..199], min={min(sers)}, max={max(sers)}")
