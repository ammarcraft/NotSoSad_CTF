import bz2, lzma, zlib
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
    "snake_r": [sol[r][c if r % 2 == 0 else 9 - c] for r in range(10) for c in range(10)],
    "snake_c": [sol[r if c % 2 == 0 else 9 - r][c] for c in range(10) for r in range(10)],
}

for nm, o in orders.items():
    inv = bytes(b ^ 0xFF for s in o for b in sw.stones[s]["bs"][10:64])
    pay = inv[2:562]
    if nm == "row":
        open("receipt_row.bin", "wb").write(pay)
    for rev_nm, d in [(nm, pay), (nm + "_rev", pay[::-1])]:
        for fn, f in [
            ("z15", lambda x: zlib.decompress(x, 15)),
            ("z-15", lambda x: zlib.decompress(x, -15)),
            ("gz", lambda x: zlib.decompress(x, 31)),
            ("bz2", bz2.decompress),
            ("lzma", lzma.decompress),
        ]:
            try:
                out = f(d)
                print(f"HIT {rev_nm} {fn}:", out[:200])
            except Exception:
                pass
        if b"BYPASS" in d or b"CTF{" in d or b"PNG" in d or b"PK" in d[:4]:
            print(f"SIG HIT {rev_nm}:", d[:64])

# Quick byte stats on receipt_row.bin
pay = open("receipt_row.bin", "rb").read()
print("Saved receipt_row.bin:", len(pay), "bytes")
print("First 32 hex:", pay[:32].hex())
print("Last 32 hex :", pay[-32:].hex())
