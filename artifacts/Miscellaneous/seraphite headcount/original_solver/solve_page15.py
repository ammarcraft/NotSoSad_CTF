import json
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_15.txt").read_text())
sg = data["evidence"][0]["json"]
edges = sg["edges"]
costs = sg["costs"]
N = len(costs)
K = 4

adj = [0] * N
for u, v in edges:
    adj[u] |= (1 << v)
    adj[v] |= (1 << u)

best_cost = 10**18
best_vecs = []

color = [-1] * N
# avail[v] = bitmask of allowed colors 0..3
avail = [15] * N

def bt(cur_cost, assigned_cnt):
    global best_cost, best_vecs
    if assigned_cnt == N:
        if cur_cost < best_cost:
            best_cost = cur_cost
            best_vecs = [tuple(color)]
        elif cur_cost == best_cost:
            best_vecs.append(tuple(color))
        return

    # Lower bound + MRV/DSATUR
    lb = cur_cost
    best_v = -1
    best_opts = 5
    best_deg = -1
    for v in range(N):
        if color[v] != -1:
            continue
        m = avail[v]
        if m == 0:
            return
        cnt = m.bit_count()
        mc = min(costs[v][c] for c in range(K) if (m >> c) & 1)
        lb += mc
        if lb > best_cost:
            return
        if cnt < best_opts or (cnt == best_opts and adj[v].bit_count() > best_deg):
            best_opts = cnt
            best_deg = adj[v].bit_count()
            best_v = v

    v = best_v
    m = avail[v]
    # Try cheapest color first
    c_order = sorted((c for c in range(K) if (m >> c) & 1), key=lambda c: (costs[v][c], c))
    for c in c_order:
        if cur_cost + costs[v][c] > best_cost:
            continue
        color[v] = c
        changed = []
        ok = True
        nb = adj[v]
        while nb:
            low = nb & -nb
            u = low.bit_length() - 1
            nb ^= low
            if color[u] == -1 and (avail[u] & (1 << c)):
                changed.append(u)
                avail[u] &= ~(1 << c)
                if avail[u] == 0:
                    ok = False
                    break
        if ok:
            bt(cur_cost + costs[v][c], assigned_cnt + 1)
        for u in changed:
            avail[u] |= (1 << c)
        color[v] = -1

bt(0, 0)
best_vecs.sort()
print(f"Best cost: {best_cost}, optimal colorings found: {len(best_vecs)}")
sol = best_vecs[0]
# Verify
assert sum(costs[v][sol[v]] for v in range(N)) == best_cost
for u, v in edges:
    assert sol[u] != sol[v]
print("ALL COLORING CONSTRAINTS & OPTIMALITY VERIFIED!")

ans = f"{best_cost}|{''.join(str(x) for x in sol)}"
print("ANSWER:", ans)
text, sha = decrypt_and_save(16, ans)
print(f"\nPAGE 16 DECRYPT OK! sha={sha}")
print(text)
