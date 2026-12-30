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

for off in [15, 31, 47, 63]:
    print(f"10x10 solved wall bytes[{off}] hex:")
    for r in range(10):
        print(" ", " ".join(f"{sw.stones[sol[r][c]]['bs'][off]:02x}" for c in range(10)))
    print()

print("WAIT! Check (r, 0) bytes[63]: 01, 00, ... Check (0, 0..9) bytes[0:2]:")
for off in [0, 1, 2, 3]:
    print(f"10x10 solved wall bytes[{off}] hex:")
    for r in range(10):
        print(" ", " ".join(f"{sw.stones[sol[r][c]]['bs'][off]:02x}" for c in range(10)))
    print()
