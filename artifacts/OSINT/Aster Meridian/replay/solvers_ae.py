from collections import Counter, defaultdict

def solve_hidden_dendrite(j):
    leaves = sorted(j["leaves"])
    votes = defaultdict(Counter)
    for a, b, d in j["replicates"]:
        if a > b:
            a, b = b, a
        votes[(a, b)][d] += 1
    
    dist = {}
    for (a, b), cnt in votes.items():
        d, freq = cnt.most_common(1)[0]
        dist[(a, b)] = d
    
    # Active clusters: list of sorted tuples of leaf IDs
    clusters = [(l,) for l in leaves]
    merges = []
    while len(clusters) > 1:
        best = None
        for i in range(len(clusters)):
            ci = clusters[i]
            for k in range(i + 1, len(clusters)):
                ck = clusters[k]
                a, b = ci[0], ck[0]
                if a > b:
                    a, b = b, a
                h = dist[(a, b)]
                if best is None or h < best[0]:
                    best = (h, i, k)
        h, i, k = best
        merged = tuple(sorted(clusters[i] + clusters[k]))
        merges.append((h, merged))
        clusters.pop(k)
        clusters.pop(i)
        clusters.append(merged)
    
    merges.sort(key=lambda x: x[0])
    return ";".join(f"{h}:" + ",".join(c) for h, c in merges)

def solve_balanced_severance(j):
    n = j["vertices"]
    left_size = j["left_size"]
    edges = j["edges"]
    quotas = j["quotas"]
    
    # Adjacency list with weights
    adj = [[] for _ in range(n)]
    for u, v, w in edges:
        adj[u].append((v, w))
        adj[v].append((u, w))
    
    # Quota tracking
    nq = len(quotas)
    v_quotas = [[] for _ in range(n)]
    q_req = []
    q_rem = []
    for qi, q in enumerate(quotas):
        q_req.append(q["left_count"])
        q_rem.append(len(q["vertices"]))
        for v in q["vertices"]:
            v_quotas[v].append(qi)
    
    # Place vertex 0 on left (side[0] = 1)
    side = [-1] * n
    side[0] = 1
    for qi in v_quotas[0]:
        q_req[qi] -= 1
        q_rem[qi] -= 1
    
    best = [10**18, None]
    
    def bt(v, left_cnt, cut_cost):
        if cut_cost > best[0]:
            return
        if v == n:
            if left_cnt == left_size:
                vec = tuple(i for i in range(n) if side[i] == 1)
                if cut_cost < best[0] or (cut_cost == best[0] and (best[1] is None or vec < best[1])):
                    best[0] = cut_cost
                    best[1] = vec
            return
        rem_v = n - v
        # Check feasibility of choosing side[v] = 1 (left) first for lex order, then 0 (right)
        for s in (1, 0):
            nl = left_cnt + s
            if nl > left_size or nl + rem_v - 1 < left_size:
                continue
            ok = True
            for qi in v_quotas[v]:
                nr = q_req[qi] - s
                nrem = q_rem[qi] - 1
                if nr < 0 or nr > nrem:
                    ok = False
                    break
            if not ok:
                continue
            # Incremental cut cost with already-assigned neighbors u < v
            add = 0
            for u, w in adj[v]:
                if u < v and side[u] != s:
                    add += w
            if cut_cost + add > best[0]:
                continue
            side[v] = s
            for qi in v_quotas[v]:
                q_req[qi] -= s
                q_rem[qi] -= 1
            bt(v + 1, nl, cut_cost + add)
            for qi in v_quotas[v]:
                q_req[qi] += s
                q_rem[qi] += 1
            side[v] = -1
    
    bt(1, 1, 0)
    assert best[1] is not None, "Balanced Severance not solved"
    return f"{best[0]}|" + ",".join(map(str, best[1]))
