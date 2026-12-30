import zlib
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

raw = b"".join(
    sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10)
)
inv = bytes(b ^ 0xFF for b in raw)

# 1. Check bit-reversed bytes of raw & inv
rev = lambda x: int(f"{x:08b}"[::-1], 2)
for nm, data in [("raw", raw), ("inv", inv)]:
  rd = bytes(rev(b) for b in data[2:562])
  for w in (15, -15, 31):
    try:
      print("BITREV ZLIB HIT", nm, w, zlib.decompress(rd, w)[:120])
    except Exception:
      pass
  for k in range(256):
    x = bytes(b ^ k for b in rd)
    if b"BYPASS" in x or b"CTF{" in x:
      print("BITREV XOR HIT", nm, hex(k), x[:120])

# 2. Check ADD/SUB key on inv[2:562]
for k in range(256):
  d = bytes((b + k) & 0xFF for b in inv[2:562])
  if b"BYPASS" in d or b"CTF{" in d:
    print("ADD HIT", hex(k), d[:120])
  for w in (15, -15, 31):
    try:
      print("ADD ZLIB HIT", hex(k), w, zlib.decompress(d, w)[:120])
    except Exception:
      pass

# 3. Check if each stone's 54B receipt is XORed with its own serial (2B) or costs (8B)
for mode in ("raw", "inv"):
  out = bytearray()
  for r in range(10):
    for c in range(10):
      bs = sw.stones[sol[r][c]]["bs"]
      if mode == "inv":
        bs = bytes(b ^ 0xFF for b in bs)
      key = bs[0:2]
      rec = bs[10:64]
      out.extend(rec[i] ^ key[i % 2] for i in range(54))
  if b"BYPASS" in out or b"CTF{" in out:
    print("SER2 HIT", mode, out[:120])
  for w in (15, -15, 31):
    try:
      print("SER2 ZLIB HIT", mode, w, zlib.decompress(bytes(out[2:562]), w)[:120])
    except Exception:
      pass

# 4. Check per-stone XOR with cost[0..7]
for mode in ("raw", "inv"):
  out = bytearray()
  for r in range(10):
    for c in range(10):
      bs = sw.stones[sol[r][c]]["bs"]
      if mode == "inv":
        bs = bytes(b ^ 0xFF for b in bs)
      key = bs[2:10]
      rec = bs[10:64]
      out.extend(rec[i] ^ key[i % 8] for i in range(54))
  if b"BYPASS" in out or b"CTF{" in out:
    print("COST8 HIT", mode, out[:120])

print("done")
