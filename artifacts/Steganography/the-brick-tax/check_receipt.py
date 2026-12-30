import sys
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

for order_name, sids in [
    ("col-major", [sol[r][c] for c in range(10) for r in range(10)]),
    ("row-major", [sol[r][c] for r in range(10) for c in range(10)]),
]:
    rec = b"".join(sw.stones[sid]["bs"][10:64] for sid in sids)
    inv = bytes(b ^ 0xFF for b in rec)
    rlen = int.from_bytes(inv[:2], "big")
    print(f"{order_name} ~rec: len={rlen} (0x{rlen:04x}) data[:40]={inv[2:42]!r}")
    for k in range(256):
        x = bytes(b ^ k for b in rec[:200])
        if b"BYPASS" in x or b"CTF" in x:
            print(f"  HIT {order_name} xor 0x{k:02x}: {x}")
    pr = sum(1 for b in inv[2:200] if 32 <= b < 127)
    print(f"  {order_name} ~rec printable in [2:200]: {pr}/198")

print("\nCheck raw rec of stone 51:")
bs51 = sw.stones[51]["bs"]
for label, k in [("raw", 0x00), ("0x55", 0x55), ("0xaa", 0xaa), ("0xff", 0xff)]:
    x = bytes(b ^ k for b in bs51[10:30])
    print(f"  xor {label:4s}: {x.hex()}  {x!r}")

print("\nLEFT COL (col 0) stones:")
for r in range(10):
    sid = sol[r][0]
    bs = sw.stones[sid]["bs"]
    print(f"  ({r},0) sid={sid:2d}: ser={bs[0:2].hex()}  costs={bs[2:10].hex()}  rec[:8]={bs[10:18].hex()}")

print("\nRIGHT 60 stones: check `bs[0:10]` (serial+costs) XOR 0x55 / 0x00? No, check `bs[12:15]` bits as 3-byte int:")
for r in range(3):
    sid = sol[r][4]
    bs = sw.stones[sid]["bs"]
    print(f"  ({r},4) sid={sid:2d}: {bs.hex()}")
