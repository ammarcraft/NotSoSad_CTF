import json
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_13.txt").read_text())
pr = data["evidence"][0]["json"]
LP = pr["left_preferences"]
RP = pr["right_preferences"]
C = pr["costs"]
N = len(LP)

rank_L = [[0] * N for _ in range(N)]
rank_R = [[0] * N for _ in range(N)]
for l in range(N):
    for pos, r in enumerate(LP[l]):
        rank_L[l][r] = pos
for r in range(N):
    for pos, l in enumerate(RP[r]):
        rank_R[r][l] = pos

match = [-1] * N
used_r = [False] * N
stable = []

def bt(l, cost):
    if l == N:
        stable.append((cost, tuple(match)))
        return
    for r in range(N):
        if used_r[r]:
            continue
        # Check blocking pair with all already assigned l2 < l (partner r2 = match[l2])
        ok = True
        for l2 in range(l):
            r2 = match[l2]
            # Does (l, r2) block?
            if rank_L[l][r2] < rank_L[l][r] and rank_R[r2][l] < rank_R[r2][l2]:
                ok = False
                break
            # Does (l2, r) block?
            if rank_L[l2][r] < rank_L[l2][r2] and rank_R[r][l2] < rank_R[r][l]:
                ok = False
                break
        if not ok:
            continue
        match[l] = r
        used_r[r] = True
        bt(l + 1, cost + C[l][r])
        used_r[r] = False
        match[l] = -1

bt(0, 0)
stable.sort()
print(f"Total stable matchings: {len(stable)}")
for s in stable[:10]:
    print(" ", s)

best_cost, best_m = stable[0]
# Full independent verification
inv = [0] * N
for l, r in enumerate(best_m):
    inv[r] = l
assert sorted(best_m) == list(range(N))
assert sum(C[l][best_m[l]] for l in range(N)) == best_cost
for l in range(N):
    for r in range(N):
        if best_m[l] != r:
            assert not (rank_L[l][r] < rank_L[l][best_m[l]] and rank_R[r][l] < rank_R[r][inv[r]])
print("STABILITY & OPTIMALITY VERIFIED!")

ans = f"{best_cost}|{','.join(str(x) for x in best_m)}"
print("ANSWER:", ans)
text, sha = decrypt_and_save(14, ans)
print(f"\nPAGE 14 DECRYPT OK! sha={sha}")
print(text)
