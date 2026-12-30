import numpy as np
from PIL import Image

arr = np.array(Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")) // 85
grid = arr[72:312, 56:296]

# Check border ring purity & non-bg ink in edges
non_bg_multi = 0
for sr in range(10):
    for sc in range(10):
        t = grid[sr*24:(sr+1)*24, sc*24:(sc+1)*24]
        bg = int(t[2, 2])
        # Check corners
        c = [int(t[1,1]), int(t[1,22]), int(t[22,22]), int(t[22,1])]
        if set(c) != {0,1,2,3}:
            print(f"BAD CORNERS ({sr},{sc}): {c}")
        edges = {
            "N": t[0, 4:20],
            "W": t[4:20, 0],
            "S": t[23, 4:20],
            "E": t[4:20, 23],
        }
        non_bg_inks = set()
        for k, v in edges.items():
            nb = set(int(x) for x in v if x != bg)
            if len(nb) > 1:
                non_bg_multi += 1
                print(f"MULTI INK ({sr},{sc}) {k}: {nb} bg={bg}")
            non_bg_inks |= nb
        if sr < 2 and sc < 3:
            print(f"({sr},{sc}) bg={bg} corners={c} edge_inks={non_bg_inks}")
            for k, v in edges.items():
                b = "".join("1" if x != bg else "0" for x in v)
                print(f"  {k}: {b} (wt={b.count('1')})")

print("non_bg_multi:", non_bg_multi)
print()
# Check if edge ink is always canonical 3 (or 1, 2)
ink_counts = {}
for sr in range(10):
    for sc in range(10):
        t = grid[sr*24:(sr+1)*24, sc*24:(sc+1)*24]
        bg = int(t[2, 2])
        c = [int(t[1,1]), int(t[1,22]), int(t[22,22]), int(t[22,1])]
        # Find where bg is among c
        pos0 = c.index(bg)
        # Check edge ink values
        for v in [t[0, 4:20], t[4:20, 0], t[23, 4:20], t[4:20, 23]]:
            for x in v:
                if x != bg:
                    idx = c.index(int(x))
                    rel = (idx - pos0) % 4
                    ink_counts[rel] = ink_counts.get(rel, 0) + 1
print("Edge dot ink relative to bg corner (CW steps):", ink_counts)

# Check border row 1 / col 1 / row 22 / col 22 besides corners
other_border = 0
for sr in range(10):
    for sc in range(10):
        t = grid[sr*24:(sr+1)*24, sc*24:(sc+1)*24]
        bg = int(t[2, 2])
        for r, c in [(0,0),(0,1),(0,2),(0,3),(0,20),(0,21),(0,22),(0,23),
                     (23,0),(23,1),(23,2),(23,3),(23,20),(23,21),(23,22),(23,23)]:
            if t[r,c] != bg:
                other_border += 1
        for k in range(2, 22):
            if t[1,k] != bg or t[22,k] != bg or t[k,1] != bg or t[k,22] != bg:
                other_border += 1
print("other_border non-bg:", other_border)
