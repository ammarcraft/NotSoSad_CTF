import bz2
import lzma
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

orders = {
    "row": [sol[r][c] for r in range(10) for c in range(10)],
    "col": [sol[r][c] for c in range(10) for r in range(10)],
}

decs = [
    ("z15", lambda z: zlib.decompress(z, 15)),
    ("z-15", lambda z: zlib.decompress(z, -15)),
    ("gz", lambda z: zlib.decompress(z, 31)),
    ("bz2", bz2.decompress),
    ("lzma", lzma.decompress),
]

for nm, o in orders.items():
  raw = b"".join(sw.stones[s]["bs"][10:64] for s in o)
  for k in range(256):
    d = bytes(b ^ k for b in raw[2:562])
    if b"BYPASS" in d or b"CTF{" in d or b"FLAG" in d:
      print("XOR HIT", nm, hex(k), d[:120])
  for x in (0, 0xFF, 0x55, 0xAA):
    d = bytes(b ^ x for b in raw[2:562])
    for fn, f in decs:
      try:
        out = f(d)
        print("DEC HIT", nm, hex(x), fn, out[:200])
      except Exception:
        pass

print("done")
