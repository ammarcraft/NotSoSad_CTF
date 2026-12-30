import json
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_11.txt").read_text())
p = data["evidence"][0]["json"]
N = p["vertices"]
L = p["left_size"]
edges = p["edges"]
quotas = p["quotas"]

adj = [[] for _ in range(N)]
for u, v, w in edges:
    adj[u].append((v, w))
    adj[v].append((u, w))

# Track quota constraints as bitmasks
q_masks = []
q_targets = []
for q in quotas:
    m = 0
    for v in q["vertices"]:
        m |= (1 << v)
    q_masks.append(m)
    q_targets.append(q["left_count"])

# Check feasibility with vertex 0 on left
init_mask = 1  # vertex 0 is left
# Enumerate valid masks with branch-and-bound on cut cost!
# First find feasible partitions quickly (exact count)
best_cost = 10**18
best_masks = []
# Precompute remaining vertex mask from i..N-1
rem_masks = [0] * (N + 1)
for i in range(N - 1, -1, -1):
    rem_masks[i] = rem_masks[i + 1] | (1 << i)

# Also track adj[u] strictly to smaller vertices < u for incremental cut cost!
prev_adj = [[] for _ in range(N)]
for u, v, w in edges:
    hi, lo = (u, v) if u > v else (v, u)
    prev_adj[hi].append((lo, w))

checked = 0

def bt(v, left_mask, left_cnt, cut_cost):
    global best_cost, best_masks, checked
    if cut_cost > best_cost:
        return
    if v == N:
        if left_cnt != L:
            return
        for qm, qt in zip(q_masks, q_targets):
            if (left_mask & qm).bit_count() != qt:
                return
        checked += 1
        if cut_cost < best_cost:
            best_cost = cut_cost
            best_masks = [left_mask]
        elif cut_cost == best_cost:
            best_masks.append(left_mask)
        return

    rem_cnt = N - v
    if left_cnt > L or left_cnt + rem_cnt < L:
        return
    rm = rem_masks[v]
    for qm, qt in zip(q_masks, q_targets):
        cur = (left_mask & qm).bit_count()
        if cur > qt or cur + (rm & qm).bit_count() < qt:
            return

    # Cut cost if v is LEFT (1): edges to previous RIGHT vertices
    add_l = 0
    for u, w in prev_adj[v]:
        if not ((left_mask >> u) & 1):
            add_l += w
    # Cut cost if v is RIGHT (0): edges to previous LEFT vertices
    add_r = 0
    for u, w in prev_adj[v]:
        if (left_mask >> u) & 1:
            add_r += w

    # Try smaller increment first to tighten bound fast
    if add_l <= add_r:
        bt(v + 1, left_mask | (1 << v), left_cnt + 1, cut_cost + add_l)
        bt(v + 1, left_mask, left_cnt, cut_cost + add_r)
    else:
        bt(v + 1, left_mask, left_cnt, cut_cost + add_r)
        bt(v + 1, left_mask | (1 << v), left_cnt + 1, cut_cost + add_l)

bt(1, 1, 1, 0)
print(f"Checked improving/valid leaves: {checked}, best_cost={best_cost}, ties={len(best_masks)}")
vecs = [sorted(v for v in range(N) if (m >> v) & 1) for m in best_masks]
vecs.sort()
best_vec = vecs[0]

# Double-check cut cost from scratch
left_set = set(best_vec)
assert 0 in left_set and len(left_set) == L
for q in quotas:
    assert sum(1 for v in q["vertices"] if v in left_set) == q["left_count"]
cut = sum(w for u, v, w in edges if (u in left_set) != (v in left_set))
assert cut == best_cost
print("ALL CONSTRAINTS VERIFIED!")
answer = f"{best_cost}|{','.join(str(v) for v in best_vec)}"
print("ANSWER:", answer)
text, sha = decrypt_and_save(12, answer)
print(f"\nPAGE 12 DECRYPT OK! sha={sha}")
print(text)
