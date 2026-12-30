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

raw = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
inv = bytes(b ^ 0xFF for b in raw)
pay = inv[2:562]

# 1. Check if pay is zlib/deflate starting at ANY offset 0..32
for off in range(32):
    for w in (15, -15, 31):
        try:
            out = zlib.decompress(pay[off:], w)
            print(f"ZLIB HIT off={off} w={w}: {out[:200]}")
        except Exception:
            pass

# 2. Check repeating XOR key (lengths 3, 4, 8) assuming start is common headers
cribs = [b"BYPASS_CTF{", b"BYPASS", b"TAX ", b"RECEIPT", b"{\" ", b"{\""]
for crib in cribs:
    key = bytes(pay[i] ^ crib[i] for i in range(len(crib)))
    print(f"crib={crib!r:14s} -> key={key.hex()}")

# 3. Check XOR with stone 51's serial+costs (first 10 bytes, raw and inv)
bs51_r = sw.stones[51]["bs"][:10]
bs51_i = bytes(b ^ 0xFF for b in bs51_r)
for nm, k in [("s51_raw10", bs51_r), ("s51_inv10", bs51_i), ("s51_raw8", bs51_r[2:]), ("s51_inv8", bs51_i[2:])]:
    out = bytes(pay[i] ^ k[i % len(k)] for i in range(len(pay)))
    pr = sum(1 for x in out if 32 <= x < 127)
    print(f"{nm:10s} print={pr:3d}/560 head={out[:24]!r}")

# 4. Print raw bytes[0:64] of stone 51 inverted
print("\nstone 51 inv[0:64]:", bs51_i.hex() + inv[:54].hex())
