import json, heapq
from lib import decrypt_page, preview

p7 = json.load(open("page7.json"))
d = p7["evidence"][0]["json"]
M = d["machines"]
jobs = d["jobs"]
J = len(jobs)
lens = [len(j) for j in jobs]
goal_done = tuple(lens)

# Precompute suffix sums per job: rem_after[j][k] = total duration of ops k..len-1
rem_after = []
for j in range(J):
    suf = [0] * (lens[j] + 1)
    for k in range(lens[j] - 1, -1, -1):
        suf[k] = suf[k + 1] + jobs[j][k][1]
    rem_after.append(suf)

def lower_bound(done, jr, mr):
    lb = 0
    for j in range(J):
        v = jr[j] + rem_after[j][done[j]]
        if v > lb:
            lb = v
    # 1-machine release + duration + tail lower bound
    for m in range(M):
        tot = 0
        min_r = 10**9
        min_t = 10**9
        for j in range(J):
            pre = 0
            for k in range(done[j], lens[j]):
                mm, dur = jobs[j][k]
                if mm == m:
                    tot += dur
                    r = jr[j] + pre
                    if r < min_r: min_r = r
                    t = rem_after[j][k + 1]
                    if t < min_t: min_t = t
                pre += dur
        if tot > 0:
            start_m = mr[m] if mr[m] > min_r else min_r
            v = start_m + tot + min_t
            if v > lb:
                lb = v
    return lb

# 1. A* to find exact minimum makespan OPT
start_state = ((0,) * J, (0,) * J, (0,) * M)
pq = [(lower_bound(*start_state), 0, start_state)]
seen = {start_state}
OPT = None

while pq:
    lb, neg_steps, state = heapq.heappop(pq)
    done, jr, mr = state
    if done == goal_done:
        OPT = max(max(jr), max(mr))
        break
    for j in range(J):
        k = done[j]
        if k == lens[j]:
            continue
        m, dur = jobs[j][k]
        end = (jr[j] if jr[j] > mr[m] else mr[m]) + dur
        nd = done[:j] + (k + 1,) + done[j+1:]
        njr = jr[:j] + (end,) + jr[j+1:]
        nmr = mr[:m] + (end,) + mr[m+1:]
        nstate = (nd, njr, nmr)
        if nstate not in seen:
            seen.add(nstate)
            heapq.heappush(pq, (lower_bound(nd, njr, nmr), neg_steps - 1, nstate))

assert OPT is not None
print(f"Exact OPT makespan: {OPT} (A* states: {len(seen)})")

# 2. Lexicographically smallest sequence achieving OPT
dead = set()
seq = []

def dfs(done, jr, mr):
    if done == goal_done:
        return max(max(jr), max(mr)) == OPT
    state = (done, jr, mr)
    if state in dead:
        return False
    for j in range(J):
        k = done[j]
        if k == lens[j]:
            continue
        m, dur = jobs[j][k]
        end = (jr[j] if jr[j] > mr[m] else mr[m]) + dur
        if end > OPT:
            continue
        nd = done[:j] + (k + 1,) + done[j+1:]
        njr = jr[:j] + (end,) + jr[j+1:]
        nmr = mr[:m] + (end,) + mr[m+1:]
        if lower_bound(nd, njr, nmr) <= OPT:
            seq.append(j)
            if dfs(nd, njr, nmr):
                return True
            seq.pop()
    dead.add(state)
    return False

assert dfs(*start_state), "Lex-smallest DFS failed!"

# Verify by fresh simulation
sim_j, sim_m, sim_k = [0]*J, [0]*M, [0]*J
for j in seq:
    m, dur = jobs[j][sim_k[j]]
    end = max(sim_j[j], sim_m[m]) + dur
    sim_j[j] = sim_m[m] = end
    sim_k[j] += 1
assert sim_k == lens and max(sim_j) == OPT

ans7 = f"{OPT}|{','.join(map(str, seq))}"
print("ANS7:", ans7)

# 3. Unlock Page 8
txt = decrypt_page(8, ans7)
open("page8.json", "w").write(txt)
print("\n===== PAGE 8 =====")
d8 = json.loads(txt)
print("DESC:", d8.get("description"))
ev8 = d8.get("evidence", [])
print(f"Evidence count: {len(ev8)}")
for e in ev8[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev8) > 6:
    print(f"... and {len(ev8)-6} more")
