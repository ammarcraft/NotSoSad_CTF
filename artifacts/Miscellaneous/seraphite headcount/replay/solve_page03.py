import json
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_03.txt").read_text())
spec = data["evidence"][0]["json"]
N = spec["size"]
cages = spec["cages"]
givens = spec["givens"]

cell_cage = {}
for ci, cage in enumerate(cages):
    for cell in cage["cells"]:
        cell_cage[cell] = ci

# Domain bitmasks: bit d (1..N)
FULL = sum(1 << d for d in range(1, N + 1))
dom = [FULL] * (N * N)

# Apply givens and singleton cages
for cell, val in givens:
    dom[cell] = 1 << val
for cage in cages:
    if len(cage["cells"]) == 1:
        c = cage["cells"][0]
        v = cage["sum"]
        dom[c] &= (1 << v)

def propagate(dom):
    dom = dom[:]
    while True:
        changed = False
        # Naked singles -> row/col elimination
        for idx in range(N * N):
            m = dom[idx]
            if m == 0:
                return None
            if m & (m - 1) == 0:
                r, c = divmod(idx, N)
                for k in range(N):
                    if k != c:
                        j = r * N + k
                        if dom[j] & m:
                            dom[j] &= ~m
                            if dom[j] == 0: return None
                            changed = True
                    if k != r:
                        j = k * N + c
                        if dom[j] & m:
                            dom[j] &= ~m
                            if dom[j] == 0: return None
                            changed = True
        # Hidden singles in rows and cols
        for r in range(N):
            for d in range(1, N + 1):
                bit = 1 << d
                where = [r * N + c for c in range(N) if dom[r * N + c] & bit]
                if not where: return None
                if len(where) == 1 and dom[where[0]] != bit:
                    dom[where[0]] = bit
                    changed = True
        for c in range(N):
            for d in range(1, N + 1):
                bit = 1 << d
                where = [r * N + c for r in range(N) if dom[r * N + c] & bit]
                if not where: return None
                if len(where) == 1 and dom[where[0]] != bit:
                    dom[where[0]] = bit
                    changed = True
        # Cage filtering (small cages <= 4 cells!)
        for cage in cages:
            cells = cage["cells"]
            target = cage["sum"]
            if len(cells) == 1:
                continue
            k = len(cells)
            # enumerate valid tuples respecting row/col distinctness inside cage
            allowed = [0] * k
            opts = [[d for d in range(1, N + 1) if dom[cells[i]] & (1 << d)] for i in range(k)]
            # precompute min/max suffix sums
            min_s = [0] * (k + 1)
            max_s = [0] * (k + 1)
            for i in range(k - 1, -1, -1):
                if not opts[i]: return None
                min_s[i] = min_s[i + 1] + opts[i][0]
                max_s[i] = max_s[i + 1] + opts[i][-1]
            rc = [divmod(cell, N) for cell in cells]
            chosen = [0] * k
            def rec(i, s):
                if s + min_s[i] > target or s + max_s[i] < target:
                    return
                if i == k:
                    if s == target:
                        for j in range(k):
                            allowed[j] |= (1 << chosen[j])
                    return
                ri, ci = rc[i]
                for d in opts[i]:
                    ok = True
                    for j in range(i):
                        if chosen[j] == d and (rc[j][0] == ri or rc[j][1] == ci):
                            ok = False
                            break
                    if ok:
                        chosen[i] = d
                        rec(i + 1, s + d)
            rec(0, 0)
            for j in range(k):
                if allowed[j] == 0:
                    return None
                if dom[cells[j]] != allowed[j]:
                    dom[cells[j]] &= allowed[j]
                    if dom[cells[j]] == 0: return None
                    changed = True
        if not changed:
            return dom

solutions = []
def bt(dom):
    dom = propagate(dom)
    if dom is None:
        return
    # pick MRV
    best = -1
    best_cnt = N + 1
    for i in range(N * N):
        cnt = dom[i].bit_count()
        if 1 < cnt < best_cnt:
            best_cnt = cnt
            best = i
    if best == -1:
        sol = [dom[i].bit_length() - 1 for i in range(N * N)]
        solutions.append(sol)
        return
    for d in range(1, N + 1):
        if dom[best] & (1 << d):
            d2 = dom[:]
            d2[best] = 1 << d
            bt(d2)
            if len(solutions) >= 2:
                return

bt(dom)
print(f"Solutions found: {len(solutions)}")
sol = solutions[0]
# Verify
for r in range(N):
    assert sorted(sol[r*N:(r+1)*N]) == list(range(1, N+1))
for c in range(N):
    assert sorted(sol[r*N+c] for r in range(N)) == list(range(1, N+1))
for cage in cages:
    assert sum(sol[i] for i in cage["cells"]) == cage["sum"]
for cell, val in givens:
    assert sol[cell] == val
print("ALL CONSTRAINTS VERIFIED!")
answer = "".join(str(x) for x in sol)
print("ANSWER:", answer)
text, sha = decrypt_and_save(4, answer)
print(f"\nPAGE 4 DECRYPT OK! sha={sha}")
print(text)
