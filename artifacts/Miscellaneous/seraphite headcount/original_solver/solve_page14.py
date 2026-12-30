import json
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_14.txt").read_text())
it = data["evidence"][0]["json"]
C = it["costs"]
N = len(C)
prec = it["precedence"]

# req[b] = bitmask of nodes that must be visited before b
req = [0] * N
for a, b in prec:
    req[b] |= (1 << a)

FULL = (1 << N) - 1
INF = 10**18

# DP over (mask, last), storing (best_cost, best_path_tuple)
# Start at (mask=1, last=0)
dp = {(1, 0): (0, (0,))}

for step in range(1, N - 1):  # add N-2 interior nodes (1..13)
    ndp = {}
    for (mask, last), (cost, path) in dp.items():
        row = C[last]
        for nxt in range(1, N - 1):
            bit = 1 << nxt
            if mask & bit:
                continue
            w = row[nxt]
            if w is None:
                continue
            if (mask & req[nxt]) != req[nxt]:
                continue
            nmask = mask | bit
            ncost = cost + w
            nkey = (nmask, nxt)
            prev = ndp.get(nkey)
            if prev is None or ncost < prev[0] or (ncost == prev[0] and path + (nxt,) < prev[1]):
                ndp[nkey] = (ncost, path + (nxt,))
    dp = ndp
    print(f"Step {step}: {len(dp)} states")

# Transition to end node N-1 (14)
best = None
end_node = N - 1
for (mask, last), (cost, path) in dp.items():
    if mask != FULL ^ (1 << end_node):
        continue
    if (mask & req[end_node]) != req[end_node]:
        continue
    w = C[last][end_node]
    if w is None:
        continue
    cand = (cost + w, path + (end_node,))
    if best is None or cand < best:
        best = cand

assert best is not None
best_cost, best_path = best

# Verify
assert best_path[0] == 0 and best_path[-1] == N - 1
assert sorted(best_path) == list(range(N))
pos = {v: i for i, v in enumerate(best_path)}
for a, b in prec:
    assert pos[a] < pos[b]
total = sum(C[a][b] for a, b in zip(best_path, best_path[1:]))
assert total == best_cost
print("ALL SOP CONSTRAINTS VERIFIED!")

ans = f"{best_cost}|{','.join(str(x) for x in best_path)}"
print("ANSWER:", ans)
text, sha = decrypt_and_save(15, ans)
print(f"\nPAGE 15 DECRYPT OK! sha={sha}")
print(text)
