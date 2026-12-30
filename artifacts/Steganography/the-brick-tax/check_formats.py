import hashlib, zlib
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

pay = open("receipt_row.bin", "rb").read()

# 1. Check SHA-256 / MD5 stream XOR seeded by wall serials or costs (both raw and inv)
for mode in ("raw", "inv"):
    sers = []
    costs = []
    for r in range(10):
        for c in range(10):
            bs = sw.stones[sol[r][c]]["bs"]
            if mode == "inv":
                bs = bytes(b ^ 0xFF for b in bs)
            sers.append(int.from_bytes(bs[0:2], "big"))
            costs.append([int.from_bytes(bs[2+2*j:4+2*j], "big") for j in range(4)])

    seeds = [
        ("ser0", str(sers[0]).encode()),
        ("sum_ser", str(sum(sers)).encode()),
        ("all_ser", b"".join(x.to_bytes(2, "big") for x in sers)),
        ("sum_costs", str(sum(sum(c) for c in costs)).encode()),
    ]
    for nm, sd in seeds:
        h = hashlib.sha256(sd).digest()
        out = bytes(pay[i] ^ h[i % 32] for i in range(len(pay)))
        if b"BYPASS" in out or b"CTF{" in out:
            print(f"HASH HIT {mode} {nm}:", out[:120])

# 2. Check optional compression libs if installed (zstd / lz4 / brotli)
for mod, fn in [
    ("zstandard", lambda d: __import__("zstandard").ZstdDecompressor().decompress(d)),
    ("lz4.frame", lambda d: __import__("lz4.frame").frame.decompress(d)),
    ("brotli", lambda d: __import__("brotli").decompress(d)),
]:
    try:
        out = fn(pay)
        print(f"LIB HIT {mod}:", out[:200])
    except Exception:
        pass

# 3. Check zlib with ZLIB dictionary / raw inflate at offset 1..4
for off in range(5):
    for w in (-15, 15, 47):
        try:
            print(f"ZLIB HIT off={off} w={w}:", zlib.decompress(pay[off:], w)[:200])
        except Exception:
            pass

print("done")
