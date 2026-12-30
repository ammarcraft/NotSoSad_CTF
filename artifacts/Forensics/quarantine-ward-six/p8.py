import json
from collections import defaultdict
from lib import decrypt_page, preview

p8 = json.load(open("page8.json"))
d = p8["evidence"][0]["json"]
names = d["names"]
N = len(names)
constraints = d["constraints"]

adj = defaultdict(list)
for c in constraints:
    a, b, kind, val = c["a"], c["b"], c["kind"], c.get("value")
    assert kind in ("distance", "before", "parity", "gap"), f"Unknown kind: {kind}"
    adj[a].append((b, kind, val, True))
    adj[b].append((a, kind, val, False))

# Order variables by highest constraint degree first
order = sorted(names, key=lambda x: -len(adj[x]))
pos = {}
solutions = []

def check(u, p):
    for v, kind, val, is_ab in adj[u]:
        if v not in pos:
            continue
        pv = pos[v]
        if kind == "distance" and abs(p - pv) != val:
            return False
        elif kind == "before":
            if is_ab and not (p < pv):
                return False
            if not is_ab and not (pv < p):
                return False
        elif kind == "parity" and (abs(p - pv) % 2) != val:
            return False
        elif kind == "gap" and abs(p - pv) < val:
            return False
    return True

def bt(idx, used):
    if idx == N:
        arr = [None] * N
        for name, p in pos.items():
            arr[p] = name
        solutions.append(",".join(arr))
        return
    u = order[idx]
    for p in range(N):
        if used & (1 << p):
            continue
        if check(u, p):
            pos[u] = p
            bt(idx + 1, used | (1 << p))
            del pos[u]

bt(0, 0)
assert len(solutions) == 1, f"Expected 1 solution, found {len(solutions)}: {solutions}"
ans8 = solutions[0]
print("ANS8:", ans8)

# Unlock Page 9
txt = decrypt_page(9, ans8)
open("page9.json", "w").write(txt)
print("\n===== PAGE 9 =====")
d9 = json.loads(txt)
print("DESC:", d9.get("description"))
ev9 = d9.get("evidence", [])
print(f"Evidence count: {len(ev9)}")
for e in ev9[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev9) > 6:
    print(f"... and {len(ev9)-6} more")
