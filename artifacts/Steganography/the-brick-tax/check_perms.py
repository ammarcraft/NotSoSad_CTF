import itertools, zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

# Extract canonical quads (0..3) for all 100 stones in row-major order
quads = []
for r in range(10):
    for c in range(10):
        bs = sw.stones[sol[r][c]]["bs"]
        for b in bs[10:64]:
            quads.extend([(b >> 6) & 3, (b >> 4) & 3, (b >> 2) & 3, b & 3])

for p in itertools.permutations(range(4)):
    mapped = [p[q] for q in quads]
    rec = bytes(
        (mapped[i] << 6) | (mapped[i+1] << 4) | (mapped[i+2] << 2) | mapped[i+3]
        for i in range(0, len(mapped), 4)
    )
    n = int.from_bytes(rec[:2], "big")
    if 16 <= n <= 5398:
        pay = rec[2:2+n]
        hit = (
            b"BYPASS" in pay
            or b"CTF{" in pay
            or pay.startswith((b"\x89PNG", b"PK\x03\x04", b"\x1f\x8b", b"\x78\x9c", b"\x78\xda", b"\x78\x01"))
        )
        print(f"perm={p} len={n:4d} hdr={pay[:8].hex()} hit={hit}")
        if hit:
            print("  MATCH:", pay[:120])
        for w in (15, 31):
            try:
                print(f"  ZLIB w={w}:", zlib.decompress(pay, w)[:160])
            except Exception:
                pass
print("done")
