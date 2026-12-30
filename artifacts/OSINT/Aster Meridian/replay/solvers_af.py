import heapq
from collections import defaultdict

def solve_transit_core(nodes, edges_full, cp0, cp1, max_e, max_r, deadline, p_color, p_disc, change_fee):
    # edges_full: list of (eid, u, v, toll, dur, energy, risk, color, period, phase, span)
    adj = defaultdict(list)
    for eid, u, v, toll, dur, en, rk, col, per, ph, sp in edges_full:
        adj[u].append((eid, v, toll, dur, en, rk, col, per, ph, sp))
    
    start = nodes[0]
    end = nodes[-1]
    full_colors = (1 << 4) - 1
    
    # Dijkstra state: (cost, time, path_tuple, vid, node, last_col, col_mask, stage, v_used, energy, risk)
    init_stage = 1 if start == cp0 else 0
    pq = [(0, 0, (start,), "", start, -1, 0, init_stage, 0, 0, 0)]
    # Pareto frontier of (energy, risk, time) per discrete state (node, last_col, col_mask, stage, v_used)
    seen = defaultdict(list)
    
    while pq:
        cost, t, path, vid, u, lcol, cmask, stage, vused, en, rk = heapq.heappop(pq)
        if u == end and stage == 2 and cmask == full_colors and vused == 1:
            return f"{'>'.join(path)}|{vid}|{cost}|{t}"
        key = (u, lcol, cmask, stage, vused)
        # Check dominance (only prune strictly dominated labels; allow equal cost/time/e/r tie-break handled by pq order)
        skip = False
        for pe, pr, pt in seen[key]:
            if pe <= en and pr <= rk and pt <= t:
                skip = True
                break
        if skip:
            continue
        seen[key].append((en, rk, t))
        
        for eid, v, toll, dur, de, dr, col, per, ph, sp in adj.get(u, ()):
            ne = en + de
            nr = rk + dr
            if ne > max_e or nr > max_r:
                continue
            rem = (t - ph) % per
            dep = t if rem < sp else t + (per - rem)
            nt = dep + dur
            if nt > deadline:
                continue
            ncmask = cmask | (1 << col)
            fee = 0 if (lcol == -1 or lcol == col) else change_fee
            nstage = stage
            if stage == 0 and v == cp0:
                nstage = 1
            elif stage == 1 and v == cp1:
                nstage = 2
            # Option 1: don't use voucher on this edge
            heapq.heappush(pq, (cost + toll + fee, nt, path + (v,), vid, v, col, ncmask, nstage, vused, ne, nr))
            # Option 2: use voucher if already visited cp0 (stage >= 1), not used yet, and col == p_color
            if stage >= 1 and vused == 0 and col == p_color:
                vtoll = max(0, toll - p_disc)
                heapq.heappush(pq, (cost + vtoll + fee, nt, path + (v,), eid, v, col, ncmask, nstage, 1, ne, nr))
    
    raise ValueError("No valid transit route found")

def solve_violet_transit(j):
    return solve_transit_core(
        j["nodes"], j["edges"],
        j["checkpoints"][0], j["checkpoints"][1],
        j["energy"], j["risk"], j["deadline"],
        j["permit_color"], j["permit_discount"], j["change_fee"]
    )

def solve_blackout_timetable(js):
    by_name = {x["name"]: x["json"] for x in js}
    ge = by_name["gate-experiments.json"]
    net = by_name["network.json"]
    p_lo, p_hi = ge["period_range"]
    
    gates = {}
    for g in ge["gates"]:
        obs = g["observations"]
        req = len(obs) - g["faults"]
        found = None
        for p in range(p_lo, p_hi + 1):
            for a in range(p):
                for s in range(1, p):
                    ok = sum(1 for t, v in obs if (1 if ((t - a) % p) < s else 0) == v)
                    if ok == req:
                        found = (p, a, s)
                        break
                if found is not None:
                    break
            if found is not None:
                break
        assert found is not None, f"gate {g['gate']} not solved"
        gates[g["gate"]] = found
    
    edges_full = []
    for eid, u, v, toll, dur, en, rk, col, gtag in net["edges"]:
        per, ph, sp = gates[gtag]
        edges_full.append((eid, u, v, toll, dur, en, rk, col, per, ph, sp))
    
    route_str = solve_transit_core(
        net["nodes"], edges_full,
        net["checkpoints"][0], net["checkpoints"][1],
        net["energy"], net["risk"], net["deadline"],
        net["permit_color"], net["permit_discount"], net["change_fee"]
    )
    gate_str = ";".join(f"{tag}:{gates[tag][0]},{gates[tag][1]},{gates[tag][2]}" for tag in sorted(gates.keys()))
    return gate_str + "|" + route_str
