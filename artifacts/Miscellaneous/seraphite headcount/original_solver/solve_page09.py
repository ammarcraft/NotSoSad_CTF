import json
from collections import Counter
import numpy as np
from scipy.optimize import linprog
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_09.txt").read_text())
net = data["evidence"][0]["json"]
nodes = net["nodes"]
N = len(nodes)
cal = net["label_calibration"]
tests = net["probe_tests"]
max_corrupt = net["max_corrupt_per_channel"]

print(f"N={N}, calibrations={len(cal)}, probe_tests={len(tests)}, max_corrupt={max_corrupt}")

# 1. Recover permutation: exported[slot] == canonical[perm[slot]]
perms = []
for inp, out in cal:
    p = []
    ok = True
    for val in out:
        idxs = [i for i, x in enumerate(inp) if x == val]
        if len(idxs) != 1:
            ok = False
            break
        p.append(idxs[0])
    if ok:
        perms.append(tuple(p))

pc = Counter(perms)
print("Calibration permutations:", [(cnt, p[:5]) for p, cnt in pc.most_common(5)])
perm, pcnt = pc.most_common(1)[0]
assert pcnt >= len(cal) - 2 and len(set(perm)) == N
print(f"Recovered perm (count={pcnt}/{len(cal)}): {list(perm)}")

# Check inverse permutation: canonical vertex v is at exported slot inv_perm[v]
inv_perm = [0] * N
for slot, v in enumerate(perm):
    inv_perm[v] = slot

# 2. Build probe matrix X (M x N) and unpermuted measurement matrix Y (M x N)
M = len(tests)
X = np.array([t["probe"] for t in tests], dtype=np.float64)
Y_raw = np.array([t["measured"] for t in tests], dtype=np.float64)
# Unpermute: Y[:, v] = Y_raw[:, inv_perm[v]]  (i.e. slot -> canonical v)
Y = Y_raw[:, inv_perm]

# Solve exact L1 regression per vertex v:
# min sum t_k  s.t.  X w - t <= y,  -X w - t <= -y,  0 <= w <= 1,  t >= 0
def recover_adj(Y_mat, label):
    A = np.zeros((N, N), dtype=int)
    max_bad = 0
    for v in range(N):
        y = Y_mat[:, v]
        # variables: [w_0..w_{N-1}, t_0..t_{M-1}]
        c = np.concatenate([np.zeros(N), np.ones(M)])
        # A_ub: [X, -I; -X, -I]
        I_M = np.eye(M)
        A_ub = np.vstack([
            np.hstack([X, -I_M]),
            np.hstack([-X, -I_M]),
        ])
        b_ub = np.concatenate([y, -y])
        bounds = [(0, 1)] * N + [(0, None)] * M
        res = linprog(c, A_ub=A_ub, b_ub=b_ub, bounds=bounds, method="highs")
        assert res.success, f"LP failed for v={v}"
        w = np.rint(res.x[:N]).astype(int)
        # Check residual
        bad = int(np.sum(X @ w != y))
        max_bad = max(max_bad, bad)
        A[v] = w
    sym = bool(np.array_equal(A, A.T))
    diag0 = bool(np.all(np.diag(A) == 0))
    print(f"[{label}] sym={sym}, diag0={diag0}, max_bad={max_bad}/{max_corrupt}")
    return A, sym, diag0, max_bad

A, sym, diag0, max_bad = recover_adj(Y, "inv_perm")
if not (sym and diag0 and max_bad <= max_corrupt):
    print("Trying Y_raw[:, perm] instead...")
    A2, sym2, diag02, max_bad2 = recover_adj(Y_raw[:, list(perm)], "perm")
    if sym2 and diag02 and max_bad2 <= max_corrupt:
        A, sym, diag0, max_bad = A2, sym2, diag02, max_bad2

assert sym and diag0 and max_bad <= max_corrupt, "Failed to recover symmetric loopless adjacency!"

# Double-check corrupted counts per channel
bad_counts = [int(np.sum(X @ A[v] != Y[:, v])) for v in range(N)]
print("Corruptions per channel:", bad_counts)

edges = []
for i in range(N):
    for j in range(i + 1, N):
        if A[i, j] == 1:
            edges.append(f"{nodes[i]}>{nodes[j]}")
edges.sort()
print(f"Total edges: {len(edges)}")

# Format: edges|perm (canonical zero-based indices in exported slot order)
ans = ",".join(edges) + "|" + ",".join(str(x) for x in perm)
print("ANSWER:", ans)
text, sha = decrypt_and_save(10, ans)
print(f"\nPAGE 10 DECRYPT OK! sha={sha}")
print(text)
