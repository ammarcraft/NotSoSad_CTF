import sys
from collections import Counter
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

right_sids = [sol[r][c] for c in range(4, 10) for r in range(10)]
S03 = {0x00,0x03,0x0c,0x0f,0x30,0x33,0x3c,0x3f,0xc0,0xc3,0xcc,0xcf,0xf0,0xf3,0xfc,0xff}
S12 = {x ^ 0x55 for x in S03}
print("Offset 0..63 byte counts across 60 stones in cols 4..9 (S03={0,3}, S12={1,2}):")
for off in range(0, 64, 4):
    line = []
    for k in range(4):
        o = off + k
        c03 = sum(1 for sid in right_sids if sw.stones[sid]["bs"][o] in S03)
        c12 = sum(1 for sid in right_sids if sw.stones[sid]["bs"][o] in S12)
        line.append(f"{o:2d}:(03={c03:2d},12={c12:2d})")
    print("  " + "  ".join(line))

print("\nNow check LEFT 30 stones (cols 0..2):")
left_sids = [sol[r][c] for c in range(3) for r in range(10)]
for off in range(0, 64, 4):
    line = []
    for k in range(4):
        o = off + k
        c03 = sum(1 for sid in left_sids if sw.stones[sid]["bs"][o] in S03)
        c12 = sum(1 for sid in left_sids if sw.stones[sid]["bs"][o] in S12)
        line.append(f"{o:2d}:(03={c03:2d},12={c12:2d})")
    print("  " + "  ".join(line))

print("\nWAIT! Check stone 51..53 (Row 0) bytes[0:2] and bytes[2:10] and bytes[10:64]:")
# Check ALL 100 stones' bytes[0:64] for a DIFFERENT repeating pattern
# Wait: what is the byte value in S03 vs S12 when you XOR with 0x55?
# Notice bytes 10, 11, 12, 13, 14, 15...
# ALSO check if a stone in cols 4..9 has bytes[i] ^ bytes[i+4] == 0x55!
print("\nFor each offset i in 0..59, count how many of the 60 right stones have (bs[i]^bs[i+4]) == 0x55:")
for off in range(0, 60, 4):
    line = []
    for k in range(4):
        o = off + k
        cnt = sum(1 for sid in right_sids if (sw.stones[sid]["bs"][o] ^ sw.stones[sid]["bs"][o+4]) == 0x55)
        line.append(f"{o:2d}:{cnt:2d}")
    print("  " + "  ".join(line))
