import sys, hashlib
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 8, state["prev"]["8"])

# --- Item 0: Exponent Ledger ---
o0 = items[0]["observations"][0]["json"]
p = o0["p"]
cal = o0["calibration"]
# Build dlog table for base 3 mod 65537
exps = []
for base, val in cal:
    cur = 1
    found = None
    for e in range(p - 1):
        if cur == val:
            found = e
            break
        cur = (cur * base) % p
    assert found is not None and found % 2 == 1
    exps.append(found)
inv_exps = [pow(e, -1, p - 1) for e in exps]
chars = []
for j, y in enumerate(o0["target"]):
    m = pow(y, inv_exps[j % 8], p)
    chars.append(chr(m))
ans0 = "".join(chars)
sha = hashlib.sha256(ans0.encode()).hexdigest()
print("Item 0:", ans0, "sha_match=", sha == o0["answer_sha256"])
assert sha == o0["answer_sha256"]

# --- Item 1: Interference Spectrum ---
g = items[1]["observations"][0]["json"]
costs = g["costs"]
n = len(costs)
adj = [0] * n
for u, v in g["edges"]:
    adj[u] |= 1 << v
    adj[v] |= 1 << u

# Branch and bound
best_cost = [10**9]
best_vec = [None]
assign = [-1] * n
# Precompute forbidden color mask for each vertex
forb = [0] * n

def bt(assigned_cnt, cur_cost):
    if assigned_cnt == n:
        vec = tuple(assign)
        if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
            best_cost[0] = cur_cost
            best_vec[0] = vec
        return
    # Compute lower bound using each unassigned vertex's min available cost, pick MRV vertex
    lb = cur_cost
    best_v = -1
    best_opts = None
    best_deg = -1
    for v in range(n):
        if assign[v] != -1:
            continue
        f = forb[v]
        opts = [c for c in range(4) if not (f & (1 << c))]
        if not opts:
            return
        lb += min(costs[v][c] for c in opts)
        # MRV, tie-break by max cost regret, then degree
        deg = (adj[v]).bit_count()
        key = (len(opts), -deg)
        if best_opts is None or key < (len(best_opts), -best_deg):
            best_opts = opts
            best_v = v
            best_deg = deg
    if lb > best_cost[0]:
        return
    # Try colors in ascending cost order
    v = best_v
    opts = sorted(best_opts, key=lambda c: (costs[v][c], c))
    m = adj[v]
    changed = []
    # Collect neighbors to update forb
    nbrs = [u for u in range(n) if (m & (1 << u)) and assign[u] == -1]
    for c in opts:
        assign[v] = c
        bit = 1 << c
        added = []
        for u in nbrs:
            if not (forb[u] & bit):
                forb[u] |= bit
                added.append(u)
        bt(assigned_cnt + 1, cur_cost + costs[v][c])
        for u in added:
            forb[u] ^= bit
    assign[v] = -1

bt(0, 0)
ans1 = f"{best_cost[0]}|" + "".join(str(x) for x in best_vec[0])
print("Item 1:", ans1)

nxt = arc.record_answer(recs, 8, [ans0, ans1])
print("SUCCESS! Record 9 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
