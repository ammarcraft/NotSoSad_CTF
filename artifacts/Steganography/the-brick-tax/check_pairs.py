from PIL import Image
img = Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")
px = img.load()
grid = [[px[56 + c, 72 + r] // 85 for c in range(240)] for r in range(240)]
def fliplr(a): return [row[::-1] for row in a]
def rot90(a, k):
    for _ in range(k % 4):
        n = len(a)
        a = [[a[c][n - 1 - r] for c in range(n)] for r in range(n)]
    return a
def apply_d4(a, flip, k): return rot90(fliplr(a) if flip else a, k)
D4 = [(f, k) for f in (False, True) for k in range(4)]

cores = []
for sid in range(100):
    sr, sc = divmod(sid, 10)
    t = [grid[sr*24 + r][sc*24:(sc + 1)*24] for r in range(24)]
    bg = t[2][2]
    ep = ([t[0][c] for c in range(4, 20)] + [t[r][0] for r in range(4, 20)] +
          [t[23][c] for c in range(4, 20)] + [t[r][23] for r in range(4, 20)])
    ei = [x for x in ep if x != bg][0]
    for f, k in D4:
        u = apply_d4(t, f, k)
        if u[22][1] == bg and u[1][1] == ei:
            p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
            cores.append([[p_inv[x] for x in row[4:20]] for row in u[4:20]])
            break

for br in (0, 4, 8, 12):
    print(f"=== band {br//4} (r={br}..{br+3}) ===")
    for c in range(16):
        u01 = len({(core[br][c], core[br+1][c]) for core in cores})
        u12 = len({(core[br+1][c], core[br+2][c]) for core in cores})
        u23 = len({(core[br+2][c], core[br+3][c]) for core in cores})
        u03 = len({(core[br][c], core[br+3][c]) for core in cores})
        if min(u01, u12, u23, u03) < 16:
            print(f"  c={c:2d}: u01={u01:2d} u12={u12:2d} u23={u23:2d} u03={u03:2d}")
