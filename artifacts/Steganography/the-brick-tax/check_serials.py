import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

sers_r, sers_i = [], []
for r in range(10):
    for c in range(10):
        bs = sw.stones[sol[r][c]]["bs"]
        ibs = bytes(b ^ 0xFF for b in bs)
        sers_r.append(int.from_bytes(bs[:2], "big"))
        sers_i.append(int.from_bytes(ibs[:2], "big"))

print("Unique raw serials:", len(set(sers_r)), "min/max:", min(sers_r), max(sers_r))
print("Unique inv serials:", len(set(sers_i)), "min/max:", min(sers_i), max(sers_i))
print("First 10 raw serials:", sers_r[:10])
print("First 10 inv serials:", sers_i[:10])

# Also check if all 4 corners are actually distinct and match 3,2,1,0 in SOLVED_xor.png
px = sw.img.load()
g = [[px[56+c, 72+r]//85 for c in range(240)] for r in range(240)]
bad = 0
for sr in range(10):
    for sc in range(10):
        t = [g[sr*24+r][sc*24:(sc+1)*24] for r in range(24)]
        bg = t[2][2]
        ep = [t[0][c] for c in range(4,20)] + [t[r][0] for r in range(4,20)] + [t[23][c] for c in range(4,20)] + [t[r][23] for r in range(4,20)]
        ei = [x for x in ep if x != bg][0]
        hits = []
        for f, k in sw.D4:
            u = sw.apply_d4(t, f, k)
            if u[22][1] == bg and u[1][1] == ei:
                corners = (u[1][1], u[1][22], u[22][22], u[22][1])
                hits.append((f, k, corners, len(set(corners))))
        if len(hits) != 1 or hits[0][3] != 4:
            bad += 1
            print(f"Stone ({sr},{sc}) id={sr*10+sc}: hits={hits}")
print("Ambiguous/bad-corner stones:", bad)
