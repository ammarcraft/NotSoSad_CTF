import sys, zlib, bz2, lzma
sys.path.insert(0, r"d:\CTF\BypassCTF\brick_tax")
import solve_wall_fast as sw

sol = None
for ti, top in enumerate(sw.top_s):
    for bi, bot in enumerate(sw.bot_s):
        for li, left in enumerate(sw.left_s):
            for ri, right in enumerate(sw.right_s):
                s, n = sw.solve_fast(top, bot, left, right, max_nodes=10000)
                if s is not None:
                    sol = s
                    break
            if sol: break
        if sol: break
    if sol: break

rec_rm = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
rec_cm = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for c in range(10) for r in range(10))

for name, buf in [("rm", rec_rm), ("cm", rec_cm), ("~rm", bytes(b^0xff for b in rec_rm)), ("~cm", bytes(b^0xff for b in rec_cm))]:
    for off in range(16):
        sub = buf[off:]
        for wbits in (15, -15, 31):
            try:
                d = zlib.decompress(sub, wbits)
                if len(d) > 10:
                    print(f"ZLIB HIT {name} off={off} wbits={wbits}: len={len(d)} head={d[:60]!r}")
            except Exception:
                pass
    for magic in [b"PK", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"BYPASS", b"CTF{"]:
        idx = buf.find(magic)
        if idx != -1 and idx < 2000:
            print(f"MAGIC {magic} in {name} at {idx}")

for name, buf in [("rm", rec_rm), ("cm", rec_cm)]:
    for k in range(256):
        if bytes(b^k for b in b"BYPASS") in buf:
            print(f"XOR HIT {name} key=0x{k:02x}")
print("Done scanning.")
