import itertools
import json
from collections import defaultdict
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_06.txt").read_text())
inv = data["evidence"][0]["json"]
items = inv["items"]
TM = inv["total_mass"]
TF = inv["total_flux"]
cc = inv["class_counts"]

by_cls = defaultdict(list)
for it in items:
    by_cls[it["class"]].append(it)

for c in range(5):
    from math import comb
    print(f"Class {c}: {len(by_cls[c])} items, pick {cc[c]} -> {comb(len(by_cls[c]), cc[c])} combos")

# Split classes into two groups to balance product of combinations
# Print counts and build meet-in-the-middle automatically
def gen_group(cls_list):
    res = {}
    pools = [list(itertools.combinations(by_cls[c], cc[c])) for c in cls_list]
    for prod in itertools.product(*pools):
        m = 0
        f = 0
        ids = []
        for grp in prod:
            for it in grp:
                m += it["mass"]
                f += it["flux"]
                ids.append(it["id"])
        key = (m, f)
        res.setdefault(key, []).append(ids)
    return res

# Pick split minimizing max(prodA, prodB)
from math import comb
best_split = None
best_cost = 10**18
for mask in range(1, 31):
    gA = [c for c in range(5) if (mask >> c) & 1]
    gB = [c for c in range(5) if not ((mask >> c) & 1)]
    cA = 1
    cB = 1
    for c in gA: cA *= comb(len(by_cls[c]), cc[c])
    for c in gB: cB *= comb(len(by_cls[c]), cc[c])
    cost = cA + cB
    if cost < best_cost:
        best_cost = cost
        best_split = (gA, gB, cA, cB)

gA, gB, cA, cB = best_split
print(f"Best split: A={gA} ({cA}), B={gB} ({cB}), total={cA+cB}")

# Put smaller side in dict
if cA > cB:
    gA, gB, cA, cB = gB, gA, cB, cA

dictA = gen_group(gA)
solutions = []
poolsB = [list(itertools.combinations(by_cls[c], cc[c])) for c in gB]
for prod in itertools.product(*poolsB):
    m = 0
    f = 0
    for grp in prod:
        for it in grp:
            m += it["mass"]
            f += it["flux"]
    need = (TM - m, TF - f)
    if need in dictA:
        idsB = [it["id"] for grp in prod for it in grp]
        for idsA in dictA[need]:
            solutions.append(sorted(idsA + idsB))

print(f"Solutions found: {len(solutions)}")
sol = solutions[0]
# Verify
id_map = {it["id"]: it for it in items}
assert sum(id_map[i]["mass"] for i in sol) == TM
assert sum(id_map[i]["flux"] for i in sol) == TF
got_cc = [sum(1 for i in sol if id_map[i]["class"] == c) for c in range(5)]
assert got_cc == cc
print("ALL CONSTRAINTS VERIFIED!")
answer = ",".join(sol)
print("ANSWER:", answer)
text, sha = decrypt_and_save(7, answer)
print(f"\nPAGE 7 DECRYPT OK! sha={sha}")
print(text)
