import sys, json, zlib, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_causal_order(j):
    print("  causal keys:", list(j.keys()))
    events = j["events"]
    n = len(events)
    idx_of = {e: i for i, e in enumerate(events)}
    prec = [(idx_of[u], idx_of[v]) for u, v in j["precedence"]]
    succ = [set() for _ in range(n)]
    pred = [set() for _ in range(n)]
    for u, v in prec:
        succ[u].add(v)
        pred[v].add(u)
    # Transitive closure
    for k in range(n):
        for i in range(n):
            if k in succ[i]:
                succ[i] |= succ[k]
    for i in range(n):
        for v in succ[i]:
            pred[v].add(i)

    groups_raw = j.get("groups") or j.get("moments")
    # Build group info: list of (members_sorted, weights, slot_sum, weighted)
    groups = []
    ev_to_grp = {}
    for gi, g in enumerate(groups_raw):
        mems = g.get("members") or g.get("events")
        ss = g.get("slot_sum")
        wt = g.get("weighted")
        # 1-based alphabetic member rank
        sorted_m = sorted(mems)
        m_ids = [idx_of[m] for m in sorted_m]
        for mid in m_ids:
            ev_to_grp[mid] = gi
        groups.append((m_ids, ss, wt))

    crc_target = j.get("order_crc32") or j.get("crc32") or j.get("answer_crc32")
    print(f"  n={n}, groups={len(groups)}, crc_target={crc_target}")

    # Backtracking placing events into slots 0..n-1 in order
    order = [-1] * n
    used = [False] * n
    grp_cnt = [0] * len(groups)
    grp_sum = [0] * len(groups)
    grp_wt = [0] * len(groups)
    grp_rem_wts = [[k + 1 for k in range(len(g[0]))] for g in groups]
    ev_wt = {}
    for gi, (m_ids, ss, wt) in enumerate(groups):
        for k, mid in enumerate(m_ids):
            ev_wt[mid] = k + 1

    # Check if group remaining sums/weights are feasible given remaining slots [slot+1..n-1]
    def grp_feasible(gi, next_slot):
        m_ids, ss, wt = groups[gi]
        rem_m = [mid for mid in m_ids if not used[mid]]
        k = len(rem_m)
        if k == 0:
            return grp_sum[gi] == ss and grp_wt[gi] == wt
        # Available slots are in [next_slot, n-1]
        # Minimum sum of k slots >= sum(next_slot .. next_slot+k-1)
        min_s = k * next_slot + k * (k - 1) // 2
        max_s = k * (n - 1) - k * (k - 1) // 2
        rem_s = ss - grp_sum[gi]
        if not (min_s <= rem_s <= max_s):
            return False
        # Weighted bounds using rearrangement inequality
        ws = sorted(ev_wt[mid] for mid in rem_m)
        lo_slots = [next_slot + i for i in range(k)]
        hi_slots = [n - k + i for i in range(k)]
        # min weighted: largest weight * smallest slot
        min_w = sum(ws[k - 1 - i] * lo_slots[i] for i in range(k))
        # max weighted: largest weight * largest slot
        max_w = sum(ws[i] * hi_slots[i] for i in range(k))
        rem_w = wt - grp_wt[gi]
        if not (min_w <= rem_w <= max_w):
            return False
        return True

    # Remaining preds count
    rem_pred = [len(pred[i]) for i in range(n)]
    # Also compute upper bound on how many items remain
    # Direct preds for DAG topological order
    direct_succ = [set() for _ in range(n)]
    direct_pred = [set() for _ in range(n)]
    for u, v in prec:
        direct_succ[u].add(v)
        direct_pred[v].add(u)

    found = []
    nodes = [0]
    def dfs(slot):
        nodes[0] += 1
        if slot == n:
            ans = ",".join(events[i] for i in order)
            if crc_target is None or (zlib.crc32(ans.encode("ascii")) & 0xffffffff) == crc_target:
                found.append(ans)
                return True
            return False
        # Check remaining group feasibility and latest-possible slot bounds
        for gi in range(len(groups)):
            if not grp_feasible(gi, slot):
                return False
        # For each unused event, check if it MUST be placed before or at some slot
        cands = []
        for e in range(n):
            if used[e]:
                continue
            rem_after = sum(1 for v in succ[e] if not used[v])
            latest = n - 1 - rem_after
            if latest < slot:
                return False
            if rem_pred[e] == 0:
                cands.append((latest, e))
        # If any unused event has latest == slot, it must go here!
        forced = [e for l, e in cands if l == slot]
        if len(forced) > 1:
            return False
        if forced:
            cands = [(slot, forced[0])]
        else:
            cands.sort()
        for _, e in cands:
            used[e] = True
            order[slot] = e
            gi = ev_to_grp[e]
            grp_cnt[gi] += 1
            grp_sum[gi] += slot
            grp_wt[gi] += ev_wt[e] * slot
            for v in succ[e]:
                rem_pred[v] -= 1
            if dfs(slot + 1):
                return True
            for v in succ[e]:
                rem_pred[v] += 1
            grp_wt[gi] -= ev_wt[e] * slot
            grp_sum[gi] -= slot
            grp_cnt[gi] -= 1
            used[e] = False
        return False

    ok = dfs(0)
    print(f"  causal DFS nodes={nodes[0]}, ok={ok}")
    assert ok and found
    return found[0]

def solve_feedback(j):
    print("  fb keys:", list(j.keys()))
    p = 251
    probes = j["probes"]
    for per in range(5, 11):
        # Collect pairs (prev_c, diff) per residue class r = i % per for i >= 1
        by_r = collections.defaultdict(list)
        for m, c in probes:
            for i in range(1, len(m)):
                by_r[i % per].append((c[i - 1], (c[i] - m[i]) % p))
        a_cnt = collections.Counter()
        for r, pts in by_r.items():
            for i in range(min(20, len(pts))):
                c1, d1 = pts[i]
                for k in range(i + 1, min(20, len(pts))):
                    c2, d2 = pts[k]
                    dc = (c1 - c2) % p
                    if dc != 0:
                        a = ((d1 - d2) * pow(dc, p - 2, p)) % p
                        a_cnt[a] += 1
        if not a_cnt:
            continue
        a, _ = a_cnt.most_common(1)[0]
        kvec = []
        for r in range(per):
            kc = collections.Counter((d - a * pc) % p for pc, d in by_r[r])
            kvec.append(kc.most_common(1)[0][0])
        # Find IV from i=0
        iv_cnt = collections.Counter(((c[0] - m[0] - kvec[0]) * pow(a, p - 2, p)) % p for m, c in probes)
        iv = iv_cnt.most_common(1)[0][0]
        # Count errors
        errs = 0
        for m, c in probes:
            prev = iv
            for i in range(len(m)):
                if (m[i] + kvec[i % per] + a * prev) % p != c[i]:
                    errs += 1
                prev = c[i]
        print(f"  per={per}: a={a}, iv={iv}, errs={errs}")
        if errs <= 2:
            target = j.get("target") or j.get("ciphertext") or j.get("capture")
            out = bytearray()
            prev = iv
            for i, cv in enumerate(target):
                mv = (cv - kvec[i % per] - a * prev) % p
                out.append(mv)
                prev = cv
            return out.decode("ascii")
    raise RuntimeError("Failed Feedback Alphabet")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw17 = lib.decode_layer_raw(ctrl, archives, 17, state["16"])
recs17 = lib.parse_lnp3(raw17)

a0 = solve_causal_order(recs17[0]["observations"][0]["json"])
print("L17 a0:", a0)
a1 = solve_feedback(recs17[1]["observations"][0]["json"])
print("L17 a1:", a1)

ans17 = a0 + "\n" + a1
raw18 = lib.decode_layer_raw(ctrl, archives, 18, ans17)
state["17"] = ans17
lib.save_state(state)
print("\n==========================================")
print("LAYER 18 (TERMINAL):")
print(raw18.decode("utf-8"))
print("==========================================")
