import json, zlib
from collections import defaultdict
from lib import decrypt_page, preview

p5 = json.load(open("page5.json"))
d = p5["evidence"][0]["json"]

events = d["events"]
N = len(events)
prec = d["precedence"]
groups = d["groups"]
target_crc = d["order_crc32"]

# 1. Transitive closure of precedence for tight initial [lo, hi] bounds
adj = defaultdict(set)
rev = defaultdict(set)
for a, b in prec:
    adj[a].add(b)
    rev[b].add(a)

def reach(start, g):
    vis, st = set(), list(g[start])
    while st:
        x = st.pop()
        if x not in vis:
            vis.add(x)
            st.extend(g[x])
    return vis

lo = {e: len(reach(e, rev)) for e in events}
hi = {e: N - 1 - len(reach(e, adj)) for e in events}

# 2. Enumerate valid 4-tuples per group using exact linear system
# p0 + p1 + p2 + p3 = S  and  1*p0 + 2*p1 + 3*p2 + 4*p3 = W
group_members = []
group_cands = []
ev_to_grp = {}

for gi, g in enumerate(groups):
    ms = sorted(g["members"])
    group_members.append(ms)
    for m in ms:
        ev_to_grp[m] = gi
    S, W = g["slot_sum"], g["weighted"]
    intra = [(i, j) for i in range(4) for j in range(4) if ms[j] in adj[ms[i]]]
    cands = []
    for p0 in range(lo[ms[0]], hi[ms[0]] + 1):
        for p1 in range(lo[ms[1]], hi[ms[1]] + 1):
            if p1 == p0: continue
            A = S - p0 - p1
            B = W - p0 - 2 * p1
            p3 = B - 3 * A
            p2 = A - p3
            if not (lo[ms[2]] <= p2 <= hi[ms[2]] and lo[ms[3]] <= p3 <= hi[ms[3]]):
                continue
            if len({p0, p1, p2, p3}) != 4:
                continue
            ps = (p0, p1, p2, p3)
            if all(ps[i] < ps[j] for i, j in intra):
                mask = (1 << p0) | (1 << p1) | (1 << p2) | (1 << p3)
                cands.append((ps, mask))
    group_cands.append(cands)

# 3. Domain pruning via precedence
changed = True
while changed:
    changed = False
    cur_lo = {}
    cur_hi = {}
    for gi, ms in enumerate(group_members):
        for idx, m in enumerate(ms):
            vals = [ps[idx] for ps, _ in group_cands[gi]]
            cur_lo[m], cur_hi[m] = min(vals), max(vals)
    for a, b in prec:
        ga, gb = ev_to_grp[a], ev_to_grp[b]
        ia, ib = group_members[ga].index(a), group_members[gb].index(b)
        na = [c for c in group_cands[ga] if c[0][ia] < cur_hi[b]]
        if len(na) < len(group_cands[ga]):
            group_cands[ga] = na; changed = True
        nb = [c for c in group_cands[gb] if c[0][ib] > cur_lo[a]]
        if len(nb) < len(group_cands[gb]):
            group_cands[gb] = nb; changed = True

print("Candidate counts per group:", [len(c) for c in group_cands])

# 4. Backtracking search with MRV
order_g = sorted(range(len(groups)), key=lambda i: len(group_cands[i]))
pos = {}
solution = None

def bt(step, used_mask):
    global solution
    if solution is not None:
        return
    if step == len(order_g):
        arr = [None] * N
        for e, p in pos.items():
            arr[p] = e
        ans = ",".join(arr)
        if (zlib.crc32(ans.encode("utf-8")) & 0xFFFFFFFF) == target_crc:
            solution = ans
        return
    gi = order_g[step]
    ms = group_members[gi]
    for ps, mask in group_cands[gi]:
        if used_mask & mask:
            continue
        ok = True
        for m, p in zip(ms, ps):
            for nxt in adj[m]:
                if nxt in pos and not (p < pos[nxt]):
                    ok = False; break
            if not ok: break
            for prv in rev[m]:
                if prv in pos and not (pos[prv] < p):
                    ok = False; break
            if not ok: break
        if not ok:
            continue
        for m, p in zip(ms, ps):
            pos[m] = p
        bt(step + 1, used_mask | mask)
        for m in ms:
            del pos[m]

bt(0, 0)
assert solution is not None, "Chronology solve failed!"
print("ANS5:", solution)

# 5. Unlock Page 6
txt = decrypt_page(6, solution)
open("page6.json", "w").write(txt)
print("\n===== PAGE 6 =====")
d6 = json.loads(txt)
print("DESC:", d6.get("description"))
ev6 = d6.get("evidence", [])
print(f"Evidence count: {len(ev6)}")
for e in ev6[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev6) > 6:
    print(f"... and {len(ev6)-6} more")
