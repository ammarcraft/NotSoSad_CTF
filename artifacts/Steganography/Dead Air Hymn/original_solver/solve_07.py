import sys, hashlib, zlib
from collections import Counter, defaultdict
import numpy as np
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 7, state["prev"]["7"])

# --- Item 0: Coupled Placement (11x11 QAP) ---
p0 = items[0]["observations"][0]["json"]
n = len(p0["sites"])
dist = p0["distance"]
place = p0["placement"]
inter = p0["interaction"]

# Precompute min placement cost per instrument and min interaction lower bound
allowed = [[s for s in range(n) if place[i][s] is not None] for i in range(n)]
min_place = [min(place[i][s] for s in allowed[i]) for i in range(n)]

# Order instruments by fewest allowed sites, then highest interaction degree
order = sorted(range(n), key=lambda i: (len(allowed[i]), -sum(inter[i])))
# Remap matrices to order
r_allowed = []
r_place = [[None] * n for _ in range(n)]
r_inter = [[0] * n for _ in range(n)]
for ii, oi in enumerate(order):
    r_allowed.append(sorted(allowed[oi], key=lambda s: place[oi][s]))
    for s in allowed[oi]:
        r_place[ii][s] = place[oi][s]
    for jj, oj in enumerate(order):
        r_inter[ii][jj] = inter[oi][oj]

# Compute exact pair interaction lower bound for remaining unassigned pairs
# For each pair (ii, jj) with ii < jj, min possible dist between any two distinct sites (if inter > 0)
min_d_global = min(dist[a][b] for a in range(n) for b in range(n) if a != b)
suf_place = [0] * (n + 1)
for ii in range(n - 1, -1, -1):
    suf_place[ii] = suf_place[ii + 1] + min(r_place[ii][s] for s in r_allowed[ii])

# Precompute min dist from site s to any other site
min_d_from = [min(dist[s][t] for t in range(n) if t != s) for s in range(n)]
# For each ii, sum of inter[ii][jj] for jj > ii
suf_inter_sum = [sum(r_inter[ii][jj] for jj in range(ii + 1, n)) for ii in range(n)]
suf_pair_lb = [0] * (n + 1)
for ii in range(n - 1, -1, -1):
    suf_pair_lb[ii] = suf_pair_lb[ii + 1] + suf_inter_sum[ii] * min_d_global

best_cost = [10**9]
best_assign = [None]
assign = [-1] * n
used = [False] * n

def qap_bt(idx, cur_cost):
    if idx == n:
        if cur_cost < best_cost[0]:
            best_cost[0] = cur_cost
            best_assign[0] = list(assign)
        return
    # Simple admissible lower bound: cur_cost + suf_place[idx] + suf_pair_lb[idx]
    # Tighter: for each unassigned k >= idx, add min(place[k][s] + sum_{j<idx} inter[k][j]*dist[s][assign[j]]) over unused s
    lb = cur_cost
    for k in range(idx, n):
        best_k = 10**9
        rk = r_place[k]
        ik = r_inter[k]
        for s in r_allowed[k]:
            if used[s]:
                continue
            c = rk[s]
            for j in range(idx):
                c += ik[j] * dist[s][assign[j]]
            if c < best_k:
                best_k = c
        if best_k >= 10**9:
            return
        lb += best_k
    if lb + suf_pair_lb[idx] >= best_cost[0]:
        return
    # Branch on idx
    rk = r_place[idx]
    ik = r_inter[idx]
    cands = []
    for s in r_allowed[idx]:
        if used[s]:
            continue
        inc = rk[s]
        for j in range(idx):
            inc += ik[j] * dist[s][assign[j]]
        cands.append((inc, s))
    cands.sort()
    for inc, s in cands:
        if cur_cost + inc + suf_place[idx + 1] + suf_pair_lb[idx + 1] >= best_cost[0]:
            continue
        assign[idx] = s
        used[s] = True
        qap_bt(idx + 1, cur_cost + inc)
        used[s] = False

qap_bt(0, 0)
# Map back to original instrument order
orig_assign = [-1] * n
for ii, oi in enumerate(order):
    orig_assign[oi] = best_assign[0][ii]
ans0 = ",".join(str(x) for x in orig_assign) + f"|{best_cost[0]}"
print("Item 0:", ans0)

# --- Item 1: State Echo ---
tr_data = items[1]["observations"][0]["json"]
rec_data = items[1]["observations"][1]["json"]
states = sorted(tr_data["states"])
inp_syms = tr_data["input_symbols"]
traces = tr_data["traces"]

# Step 1: trusted first emissions give output[(s, a)]
out_map = {}
for t in traces:
    s0 = t["start"]
    a0 = t["inputs"][0]
    y0 = t["outputs"][0]
    if (s0, a0) in out_map:
        assert out_map[(s0, a0)] == y0
    else:
        out_map[(s0, a0)] = y0
assert len(out_map) == len(states) * len(inp_syms)

# Build reverse lookup: (state, output) -> input symbol
state_out_to_inp = {}
for (s, a), y in out_map.items():
    state_out_to_inp[(s, y)] = a

# Check output signatures per state
sig_to_states = defaultdict(list)
for s in states:
    sig = frozenset(out_map[(s, a)] for a in inp_syms)
    sig_to_states[sig].append(s)

# Infer next_state[(s, a)] by majority vote on second emission across all traces len >= 2
next_votes = defaultdict(Counter)
for t in traces:
    if len(t["inputs"]) < 2:
        continue
    s0 = t["start"]
    a0, a1 = t["inputs"][0], t["inputs"][1]
    y1 = t["outputs"][1]
    cands = [s1 for s1 in states if out_map[(s1, a1)] == y1]
    for s1 in cands:
        next_votes[(s0, a0)][s1] += 1

delta = {}
for s in states:
    for a in inp_syms:
        delta[(s, a)] = next_votes[(s, a)].most_common(1)[0][0]

# Double check & refine using full trace consistency
for _ in range(10):
    changed = 0
    score = defaultdict(Counter)
    for t in traces:
        if len(t["inputs"]) < 2:
            continue
        s0 = t["start"]
        inps = t["inputs"]
        outs = t["outputs"]
        end = t["end"]
        a0 = inps[0]
        for s1 in states:
            cur = s1
            pts = 0
            for k in range(1, len(inps)):
                if out_map[(cur, inps[k])] == outs[k]:
                    pts += 1
                cur = delta[(cur, inps[k])]
            if cur == end:
                pts += 2
            score[(s0, a0)][s1] += pts
    for s in states:
        for a in inp_syms:
            best_s1 = score[(s, a)].most_common(1)[0][0]
            if best_s1 != delta[(s, a)]:
                delta[(s, a)] = best_s1
                changed += 1
    if not changed:
        break

# Verify exact match on traces: every trace should have y0, y2+, end matching (only y1 can be wrong)
bad_y0 = bad_y1 = bad_other = bad_end = 0
for t in traces:
    cur = t["start"]
    for k, (a, y) in enumerate(zip(t["inputs"], t["outputs"])):
        if out_map[(cur, a)] != y:
            if k == 0:
                bad_y0 += 1
            elif k == 1:
                bad_y1 += 1
            else:
                bad_other += 1
        cur = delta[(cur, a)]
    if cur != t["end"]:
        bad_end += 1
print(f"Trace errors: y0={bad_y0} y1={bad_y1} other={bad_other} end={bad_end}")
assert bad_y0 == 0 and bad_other == 0 and bad_end == 0

# Decode recording
cur = rec_data["initial"]
dec = []
for y in rec_data["encoded"]:
    a = state_out_to_inp[(cur, y)]
    dec.append(a)
    cur = delta[(cur, a)]
assert cur == rec_data["terminal"]
stream = "".join(dec)
crc = zlib.crc32(stream.encode("utf-8")) & 0xFFFFFFFF
assert crc == rec_data["crc32"], f"crc {crc} != {rec_data['crc32']}"

# Serialize transition table
lines = []
for s in states:
    for a in inp_syms:
        lines.append(f"{s},{a},{out_map[(s, a)]},{delta[(s, a)]}")
tbl_sha = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
ans1 = f"{stream}|{tbl_sha}"
print("Item 1 ok, stream len=", len(stream), "sha=", tbl_sha)

nxt = arc.record_answer(recs, 7, [ans0, ans1])
print("SUCCESS! Record 8 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
