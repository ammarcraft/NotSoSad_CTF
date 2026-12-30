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

def swap_nib(b):
    return ((b & 0x0F) << 4) | ((b >> 4) & 0x0F)

def swap_pairs(b):
    # swap 2-bit quads inside byte: q3 q2 q1 q0 -> q0 q1 q2 q3
    return ((b & 0x03) << 6) | ((b & 0x0C) << 2) | ((b & 0x30) >> 2) | ((b & 0xC0) >> 6)

def swap_adj_bits(b):
    return ((b & 0x55) << 1) | ((b & 0xAA) >> 1)

transforms = [
    ("raw", lambda b: b),
    ("inv", lambda b: b ^ 0xFF),
    ("raw_nib", swap_nib),
    ("inv_nib", lambda b: swap_nib(b ^ 0xFF)),
    ("raw_qrev", swap_pairs),
    ("inv_qrev", lambda b: swap_pairs(b ^ 0xFF)),
    ("raw_adj", swap_adj_bits),
    ("inv_adj", lambda b: swap_adj_bits(b ^ 0xFF)),
]

for name, fn in transforms:
    d = bytes(fn(b) for b in raw[:562])
    rlen = int.from_bytes(d[:2], "big")
    pay = d[2:562]
    if b"BYPASS" in pay or b"CTF{" in pay or b"FLAG" in pay:
        print("PLAIN HIT:", name, rlen, pay[:120])
    pr = sum(1 for x in pay[:200] if 32 <= x < 127)
    print(f"{name:10s} len={rlen:5d} (0x{rlen:04x}) print={pr:3d}/200 hdr={pay[:8].hex()}")
    for w in (15, -15, 31):
        try:
            out = zlib.decompress(pay, w)
            print("  ZLIB HIT:", name, w, out[:200])
        except Exception:
            pass
