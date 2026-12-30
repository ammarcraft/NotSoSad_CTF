import heapq
import json
from collections import defaultdict
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_07.txt").read_text())
ge = data["evidence"][0]["json"]
net = data["evidence"][1]["json"]

# 1. Infer gate schedules
p_lo, p_hi = ge["period_range"]
schedules = {}
for g in ge["gates"]:
    tag = g["gate"]
    obs = g["observations"]
    faults = g["faults"]
    matches = []
    for p in range(p_lo, p_hi + 1):
        for a in range(p):
            for s in range(1, p):
                mism = 0
                for t, val in obs:
                    pred = 1 if ((t - a) % p < s) else 0
                    if pred != val:
                        mism += 1
                        if mism > faults:
                            break
                if mism == faults:
                    matches.append((p, a, s, mism))
    # Also check if any has fewer faults
    min_m = min(
        sum(1 for t, val in obs if (1 if ((t - a) % p < s) else 0) != val)
        for p in range(p_lo, p_hi + 1) for a in range(p) for s in range(1, p)
    )
    print(f"Gate {tag}: min_mism={min_m}, exact({faults}) matches={matches}")
    assert len(matches) == 1, f"Non-unique schedule for {tag}: {matches}"
    p, a, s, _ = matches[0]
    schedules[tag] = (p, a, s)

def next_legal(gate_tag, t):
    p, a, s = schedules[gate_tag]
    rem = (t - a) % p
    if rem < s:
        return t
    return t + (p - rem)

# 2. Inspect graph
nodes = net["nodes"] if "nodes" in net else sorted({e[1] for e in net["edges"]} | {e[2] for e in net["edges"]})
start, end = nodes[0], nodes[-1]
cp0, cp1 = net["checkpoints"]
max_e = net["energy"]
max_r = net["risk"]
deadline = net["deadline"]
permit_color = net["permit_color"]
permit_discount = net["permit_discount"]
change_fee = net["change_fee"]

print(f"\nStart={start}, End={end}, Checkpoints={[cp0, cp1]}, E<={max_e}, R<={max_r}, T<={deadline}")
print(f"Permit color={permit_color}, discount={permit_discount}, change_fee={change_fee}")
print(f"Total edges={len(net['edges'])}")

adj = defaultdict(list)
is_dag = True
for e in net["edges"]:
    eid, u, v, toll, dur, eng, risk, col, gate = e
    if u >= v:
        is_dag = False
    adj[u].append((eid, v, toll, dur, eng, risk, col, gate))
print(f"Is strictly increasing DAG: {is_dag}")

# Compute minimum remaining energy, risk, duration to end for pruning!
def min_rem(weight_idx):
    # reverse graph
    radj = defaultdict(list)
    for u, elist in adj.items():
        for e in elist:
            radj[e[1]].append((u, e[weight_idx]))
    dist = {end: 0}
    pq = [(0, end)]
    while pq:
        d, u = heapq.heappop(pq)
        if d > dist[u]: continue
        for p, w in radj[u]:
            nd = d + w
            if nd < dist.get(p, 10**9):
                dist[p] = nd
                heapq.heappush(pq, (nd, p))
    return dist

# Wait: e tuple is (eid, v, toll, dur, eng, risk, col, gate)
rem_dur = min_rem(3)
rem_eng = min_rem(4)
rem_risk = min_rem(5)

# Also compute min remaining toll to end (optimistic, ignoring voucher)
rem_toll_raw = min_rem(2)

# Dijkstra ordered by (cost, time, path, vedge)
# State key for exact Pareto pruning: (node, cp_mask, col_mask, last_col, vstate) -> list of non-dominated (time, eng, risk)
# Since we pop in strictly non-decreasing (cost, time), a previously popped state with <= eng and <= risk and <= time dominates!
# Wait: for tie-breaking on (path, vedge) at EQUAL (cost, time), we should only prune STRICTLY dominated OR equal (time, eng, risk) with worse (path, vedge)!
# To be 100% exact, if we pop in order (cost, time, path, vedge), any later pop of the same state key has >= (cost, time, path, vedge),
# so if an earlier pop had time0 <= time, eng0 <= eng, risk0 <= risk:
#   - if cost0 < cost: wait, could higher time0 hurt later due to gate waiting or deadline?
#   - Because time0 <= time doesn't guarantee later arrival is earlier ONLY if gates differ — WAIT!
#   - Gates ARE periodic! Arriving earlier NEVER increases next_legal(gate, t)!! Because next_legal(t) is monotonically non-decreasing in t!
#   - YES! next_legal(t) is monotonic: t0 <= t1 => next_legal(g, t0) <= next_legal(g, t1)!
#   - So (cost0 <= cost, time0 <= time, eng0 <= eng, risk0 <= risk) STRICTLY dominates (unless equal cost AND equal time AND equal eng AND equal risk, where earlier popped has better path, vedge)!

seen_pareto = defaultdict(list)  # key -> list of (time, eng, risk) (only store strictly non-dominated on (time, eng, risk))

def is_dominated(key, t, e, r):
    for t0, e0, r0 in seen_pareto[key]:
        if t0 <= t and e0 <= e and r0 <= r:
            return True
    return False

def add_pareto(key, t, e, r):
    lst = seen_pareto[key]
    # Remove entries dominated by (t, e, r)
    new_lst = [(t0, e0, r0) for (t0, e0, r0) in lst if not (t <= t0 and e <= e0 and r <= r0)]
    new_lst.append((t, e, r))
    seen_pareto[key] = new_lst

# Initial state: cost=0, time=0, path=(start,), vedge="", eng=0, risk=0, cp_mask=0, col_mask=0, last_col=-1, vstate=0
init_cp = 0
if start == cp0: init_cp |= 1
if start == cp1: init_cp |= 2
init_vs = 1 if (init_cp & 1) else 0

# (cost, time, path, vedge, eng, risk, u, cp_mask, col_mask, last_col, vstate)
pq = [(0, 0, (start,), "", 0, 0, start, init_cp, 0, -1, init_vs)]
best_ans = None
pops = 0

while pq:
    cost, t, path, vedge, eng, risk, u, cp_mask, col_mask, last_col, vstate = heapq.heappop(pq)
    pops += 1
    if u == end:
        if cp_mask == 3 and col_mask == 15 and vstate == 2:
            best_ans = (cost, t, path, vedge, eng, risk)
            break
        continue

    key = (u, cp_mask, col_mask, last_col, vstate)
    if is_dominated(key, t, eng, risk):
        continue
    add_pareto(key, t, eng, risk)

    for eid, v, toll, dur, e_w, r_w, col, gate in adj[u]:
        ne = eng + e_w
        nr = risk + r_w
        if ne + rem_eng.get(v, 10**9) > max_e:
            continue
        if nr + rem_risk.get(v, 10**9) > max_r:
            continue
        dep = next_legal(gate, t)
        nt = dep + dur
        if nt + rem_dur.get(v, 10**9) > deadline:
            continue
        fee = 0 if (last_col == -1 or last_col == col) else change_fee
        ncp = cp_mask
        if v == cp0: ncp |= 1
        if v == cp1: ncp |= 2
        ncol = col_mask | (1 << col)

        # Option 1: don't use voucher on this edge
        nvstate = 1 if (vstate == 0 and (ncp & 1)) else vstate
        ncost = cost + toll + fee
        nkey = (v, ncp, ncol, col, nvstate)
        if not is_dominated(nkey, nt, ne, nr):
            heapq.heappush(pq, (ncost, nt, path + (v,), vedge, ne, nr, v, ncp, ncol, col, nvstate))

        # Option 2: use voucher on this edge (only if vstate == 1 and col == permit_color)
        if vstate == 1 and col == permit_color:
            disc_toll = max(0, toll - permit_discount)
            ncost2 = cost + disc_toll + fee
            # Note: voucher used -> vstate becomes 2 (even if v is cp0, it was already visited)
            nkey2 = (v, ncp, ncol, col, 2)
            if not is_dominated(nkey2, nt, ne, nr):
                heapq.heappush(pq, (ncost2, nt, path + (v,), eid, ne, nr, v, ncp, ncol, col, 2))

print(f"\nPops: {pops}")
assert best_ans is not None, "No route found!"
cost, arr, path, vedge, eng, risk = best_ans
print(f"Best route: cost={cost}, arrival={arr}, energy={eng}/{max_e}, risk={risk}/{max_r}")
print(f"Path: {'>'.join(path)}")
print(f"Voucher edge: {vedge}")

# Verify route from scratch!
cur_t = 0
cur_c = 0
last_col = -1
cols = set()
got_voucher = False
used_voucher = False
edge_map = {(e[1], e[2], e[0]): e for e in net["edges"]}
edge_by_id = {e[0]: e for e in net["edges"]}
for u, v in zip(path, path[1:]):
    # find edge (check uniqueness between u,v)
    cands = [e for e in adj[u] if e[1] == v]
    assert len(cands) == 1, f"Multiple edges {u}->{v}: {cands}"
    eid, _, toll, dur, ew, rw, col, gate = cands[0]
    dep = next_legal(gate, cur_t)
    cur_t = dep + dur
    fee = 0 if (last_col == -1 or last_col == col) else change_fee
    last_col = col
    cols.add(col)
    if eid == vedge:
        assert got_voucher and not used_voucher and col == permit_color
        toll = max(0, toll - permit_discount)
        used_voucher = True
    cur_c += toll + fee
    if v == cp0:
        got_voucher = True
assert cur_t == arr and cur_c == cost and cols == {0,1,2,3} and used_voucher and cp0 in path and cp1 in path
print("ROUTE VERIFIED!")

sched_str = ";".join(f"{tag}:{p},{a},{s}" for tag, (p, a, s) in sorted(schedules.items()))
answer = f"{sched_str}|{'>'.join(path)}|{vedge}|{cost}|{arr}"
print("\nANSWER:", answer)
text, sha = decrypt_and_save(8, answer)
print(f"\nPAGE 8 DECRYPT OK! sha={sha}")
print(text)
