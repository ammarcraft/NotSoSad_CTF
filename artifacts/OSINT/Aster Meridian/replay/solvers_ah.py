import zlib
from itertools import permutations

# ---------- Ivory Mosaic: Missing Runs ----------
def line_propagate_runs(runs, line_known_1, line_known_0, N):
    # Returns (can_1_mask, can_0_mask) or None if infeasible
    k = len(runs)
    # Suffix minimum length needed for runs[r:]
    suf_min = [0] * (k + 1)
    for r in range(k - 1, -1, -1):
        suf_min[r] = runs[r] + (1 + suf_min[r + 1] if r + 1 < k else 0)
    # DP: can_reach[r][pos] = bool (can place runs[0..r-1] ending before pos, next run starts >= pos)
    # Also track prefix/suffix zeros compatibility
    # Better: memoized/table DP forward (r, pos) -> bool, backward (r, pos) -> bool
    # Transition from (r, pos):
    #   1. place 0 at pos (if not known_1): go to (r, pos+1)
    #   2. place run r at [pos, pos+L) (if no known_0 inside and pos+L not known_1): go to (r+1, pos+L+1) (or (k, N) if r==k-1 and trailing zeros ok)
    fwd = [[False] * (N + 2) for _ in range(k + 1)]
    fwd[0][0] = True
    for r in range(k + 1):
        fr = fwd[r]
        for pos in range(N + 1):
            if not fr[pos]:
                continue
            if r < k:
                L = runs[r]
                if pos + suf_min[r] <= N:
                    # Option 1: skip pos (must not be known_1)
                    if pos < N and not ((line_known_1 >> pos) & 1):
                        fr[pos + 1] = True
                    # Option 2: place run r at [pos, pos+L)
                    run_mask = ((1 << L) - 1) << pos
                    if (run_mask & line_known_0) == 0:
                        if r == k - 1:
                            # Trailing [pos+L, N) must have no known_1
                            end_pos = pos + L
                            trail_mask = ((1 << (N - end_pos)) - 1) << end_pos
                            if (trail_mask & line_known_1) == 0:
                                fwd[k][N] = True
                        else:
                            sep = pos + L
                            if sep < N and not ((line_known_1 >> sep) & 1):
                                fwd[r + 1][sep + 1] = True
            else:
                if pos < N and not ((line_known_1 >> pos) & 1):
                    fr[pos + 1] = True
    if not fwd[k][N]:
        return None
    
    # Backward DP: bwd[r][pos] = can complete runs[r:] starting >= pos
    bwd = [[False] * (N + 2) for _ in range(k + 1)]
    bwd[k][N] = True
    for r in range(k, -1, -1):
        br = bwd[r]
        for pos in range(N, -1, -1):
            if r == k:
                if pos < N and not ((line_known_1 >> pos) & 1) and br[pos + 1]:
                    br[pos] = True
            else:
                # Option 1: skip pos
                if pos < N and not ((line_known_1 >> pos) & 1) and br[pos + 1]:
                    br[pos] = True
                # Option 2: place run r at [pos, pos+L)
                L = runs[r]
                if pos + suf_min[r] <= N:
                    run_mask = ((1 << L) - 1) << pos
                    if (run_mask & line_known_0) == 0:
                        if r == k - 1:
                            end_pos = pos + L
                            trail_mask = ((1 << (N - end_pos)) - 1) << end_pos
                            if (trail_mask & line_known_1) == 0:
                                br[pos] = True
                        else:
                            sep = pos + L
                            if sep < N and not ((line_known_1 >> sep) & 1) and bwd[r + 1][sep + 1]:
                                br[pos] = True
    
    can_1 = 0
    can_0 = 0
    for r in range(k + 1):
        fr = fwd[r]
        br = bwd[r]
        for pos in range(N):
            if not fr[pos]:
                continue
            # skip pos -> 0
            if not ((line_known_1 >> pos) & 1) and br[pos + 1]:
                can_0 |= (1 << pos)
            if r < k:
                L = runs[r]
                if pos + suf_min[r] <= N:
                    run_mask = ((1 << L) - 1) << pos
                    if (run_mask & line_known_0) == 0:
                        if r == k - 1:
                            end_pos = pos + L
                            trail_mask = ((1 << (N - end_pos)) - 1) << end_pos
                            if (trail_mask & line_known_1) == 0:
                                can_1 |= run_mask
                                can_0 |= trail_mask
                        else:
                            sep = pos + L
                            if sep < N and not ((line_known_1 >> sep) & 1) and bwd[r + 1][sep + 1]:
                                can_1 |= run_mask
                                can_0 |= (1 << sep)
    return can_1, can_0

def line_options(clue):
    runs = clue["runs"]
    total = clue["total"]
    n_idx = [i for i, x in enumerate(runs) if x is None]
    if not n_idx:
        return [tuple(runs)]
    rem = total - sum(x for x in runs if x is not None)
    if len(n_idx) == 1:
        r = list(runs); r[n_idx[0]] = rem
        return [tuple(r)]
    if len(n_idx) == 2:
        out = []
        for a in range(1, rem):
            b = rem - a
            r = list(runs)
            r[n_idx[0]] = a
            r[n_idx[1]] = b
            out.append(tuple(r))
        return out
    raise ValueError(f"unsupported missing run count: {len(n_idx)}")

def solve_ivory_mosaic(j):
    N = j["size"]
    full = (1 << N) - 1
    row_opts = [line_options(c) for c in j["rows"]]
    col_opts = [line_options(c) for c in j["columns"]]
    quads = j["quadrants"] # TL, TR, BL, BR
    diag_main, diag_anti = j["diagonals"]
    H = N // 2
    
    # Board represented as row_1[r], row_0[r] (bitmasks of length N)
    # and mirrored col_1[c], col_0[c]
    def check_global_counts(r1, r0):
        # Quick bound check on quadrants & diagonals
        q_min = [0, 0, 0, 0]
        q_max = [0, 0, 0, 0]
        lo_m = ((1 << H) - 1)
        hi_m = lo_m << H
        for r in range(N):
            qi = 0 if r < H else 2
            c1 = r1[r]
            c0 = r0[r]
            q_min[qi] += (c1 & lo_m).bit_count()
            q_max[qi] += H - (c0 & lo_m).bit_count()
            q_min[qi + 1] += (c1 & hi_m).bit_count()
            q_max[qi + 1] += H - (c0 & hi_m).bit_count()
        for q in range(4):
            if not (q_min[q] <= quads[q] <= q_max[q]):
                return False
            # If exact match on min or max, we could even force cells!
        dm_min = sum((r1[i] >> i) & 1 for i in range(N))
        dm_max = N - sum((r0[i] >> i) & 1 for i in range(N))
        if not (dm_min <= diag_main <= dm_max):
            return False
        da_min = sum((r1[i] >> (N - 1 - i)) & 1 for i in range(N))
        da_max = N - sum((r0[i] >> (N - 1 - i)) & 1 for i in range(N))
        if not (da_min <= diag_anti <= da_max):
            return False
        return True
    
    def propagate(r1, r0, ropts, copts):
        r1 = r1[:]; r0 = r0[:]
        c1 = [0] * N; c0 = [0] * N
        for r in range(N):
            m1, m0 = r1[r], r0[r]
            for c in range(N):
                if (m1 >> c) & 1: c1[c] |= (1 << r)
                if (m0 >> c) & 1: c0[c] |= (1 << r)
        ropts = [o[:] for o in ropts]
        copts = [o[:] for o in copts]
        dirty_r = set(range(N))
        dirty_c = set(range(N))
        while dirty_r or dirty_c:
            if dirty_r:
                r = dirty_r.pop()
                new_opts = []
                can1 = 0; can0 = 0
                for runs in ropts[r]:
                    res = line_propagate_runs(runs, r1[r], r0[r], N)
                    if res is not None:
                        new_opts.append(runs)
                        can1 |= res[0]
                        can0 |= res[1]
                if not new_opts:
                    return None
                ropts[r] = new_opts
                force1 = full & ~can0
                force0 = full & ~can1
                if force1 & force0:
                    return None
                add1 = force1 & ~r1[r]
                add0 = force0 & ~r0[r]
                if add1 or add0:
                    r1[r] |= add1; r0[r] |= add0
                    m = add1 | add0
                    while m:
                        lsb = m & -m
                        c = lsb.bit_length() - 1
                        if (add1 >> c) & 1: c1[c] |= (1 << r)
                        if (add0 >> c) & 1: c0[c] |= (1 << r)
                        dirty_c.add(c)
                        m ^= lsb
            elif dirty_c:
                c = dirty_c.pop()
                new_opts = []
                can1 = 0; can0 = 0
                for runs in copts[c]:
                    res = line_propagate_runs(runs, c1[c], c0[c], N)
                    if res is not None:
                        new_opts.append(runs)
                        can1 |= res[0]
                        can0 |= res[1]
                if not new_opts:
                    return None
                copts[c] = new_opts
                force1 = full & ~can0
                force0 = full & ~can1
                if force1 & force0:
                    return None
                add1 = force1 & ~c1[c]
                add0 = force0 & ~c0[c]
                if add1 or add0:
                    c1[c] |= add1; c0[c] |= add0
                    m = add1 | add0
                    while m:
                        lsb = m & -m
                        r = lsb.bit_length() - 1
                        if (add1 >> r) & 1: r1[r] |= (1 << c)
                        if (add0 >> r) & 1: r0[r] |= (1 << c)
                        dirty_r.add(r)
                        m ^= lsb
            # Check quadrant / diagonal forcing when dirty queues empty
            if not dirty_r and not dirty_c:
                if not check_global_counts(r1, r0):
                    return None
                lo_m = (1 << H) - 1
                hi_m = lo_m << H
                # Force quadrants if min == target or max == target
                for q in range(4):
                    rs = range(0, H) if q < 2 else range(H, N)
                    cm = lo_m if (q % 2 == 0) else hi_m
                    qmin = sum((r1[r] & cm).bit_count() for r in rs)
                    qmax = H * H - sum((r0[r] & cm).bit_count() for r in rs)
                    if qmin == quads[q]:
                        for r in rs:
                            unk = cm & ~(r1[r] | r0[r])
                            if unk:
                                r0[r] |= unk; dirty_r.add(r)
                                mm = unk
                                while mm:
                                    lsb = mm & -mm; c = lsb.bit_length() - 1
                                    c0[c] |= (1 << r); dirty_c.add(c); mm ^= lsb
                    elif qmax == quads[q]:
                        for r in rs:
                            unk = cm & ~(r1[r] | r0[r])
                            if unk:
                                r1[r] |= unk; dirty_r.add(r)
                                mm = unk
                                while mm:
                                    lsb = mm & -mm; c = lsb.bit_length() - 1
                                    c1[c] |= (1 << r); dirty_c.add(c); mm ^= lsb
                # Force diagonals
                dm_min = sum((r1[i] >> i) & 1 for i in range(N))
                dm_max = N - sum((r0[i] >> i) & 1 for i in range(N))
                if dm_min == diag_main:
                    for i in range(N):
                        if not ((r1[i] | r0[i]) & (1 << i)):
                            r0[i] |= (1 << i); c0[i] |= (1 << i); dirty_r.add(i); dirty_c.add(i)
                elif dm_max == diag_main:
                    for i in range(N):
                        if not ((r1[i] | r0[i]) & (1 << i)):
                            r1[i] |= (1 << i); c1[i] |= (1 << i); dirty_r.add(i); dirty_c.add(i)
                da_min = sum((r1[i] >> (N - 1 - i)) & 1 for i in range(N))
                da_max = N - sum((r0[i] >> (N - 1 - i)) & 1 for i in range(N))
                if da_min == diag_anti:
                    for i in range(N):
                        cc = N - 1 - i
                        if not ((r1[i] | r0[i]) & (1 << cc)):
                            r0[i] |= (1 << cc); c0[cc] |= (1 << i); dirty_r.add(i); dirty_c.add(cc)
                elif da_max == diag_anti:
                    for i in range(N):
                        cc = N - 1 - i
                        if not ((r1[i] | r0[i]) & (1 << cc)):
                            r1[i] |= (1 << cc); c1[cc] |= (1 << i); dirty_r.add(i); dirty_c.add(cc)
        return r1, r0, ropts, copts
    
    sol = [None]
    def bt(r1, r0, ropts, copts):
        if sol[0] is not None:
            return
        res = propagate(r1, r0, ropts, copts)
        if res is None:
            return
        r1, r0, ropts, copts = res
        # Check if solved
        unk = None
        for r in range(N):
            m = full & ~(r1[r] | r0[r])
            if m:
                c = (m & -m).bit_length() - 1
                unk = (r, c)
                break
        if unk is None:
            sol[0] = r1
            return
        r, c = unk
        # Branch on (r, c) = 1 then 0
        nr1 = r1[:]; nr1[r] |= (1 << c)
        bt(nr1, r0, ropts, copts)
        if sol[0] is not None:
            return
        nr0 = r0[:]; nr0[r] |= (1 << c)
        bt(r1, nr0, ropts, copts)
    
    bt([0] * N, [0] * N, row_opts, col_opts)
    assert sol[0] is not None, "Ivory Mosaic not solved"
    r1 = sol[0]
    return "".join("1" if (r1[r] >> c) & 1 else "0" for r in range(N) for c in range(N))

# ---------- Causal Order ----------
def solve_causal_order(j):
    events = sorted(j["events"])
    N = len(events)
    idx = {e: i for i, e in enumerate(events)}
    
    # Transitive closure of precedence
    before = [0] * N # before[v] = bitmask of nodes that must come BEFORE v
    after = [0] * N  # after[u] = bitmask of nodes that must come AFTER u
    for a, b in j["precedence"]:
        ia, ib = idx[a], idx[b]
        before[ib] |= (1 << ia)
        after[ia] |= (1 << ib)
    # Floyd-Warshall via bitmasks
    for k in range(N):
        bk = before[k]
        ak = after[k]
        for i in range(N):
            if (after[i] >> k) & 1:
                after[i] |= ak
            if (before[i] >> k) & 1:
                before[i] |= bk
    
    # Disjoint groups of 4
    groups = j["groups"]
    g_of = [-1] * N
    g_rank = [0] * N # 1..4 alphabetic rank within group
    g_sum_rem = []
    g_wt_rem = []
    g_cnt_rem = []
    for gi, g in enumerate(groups):
        mems = sorted(g["members"])
        g_sum_rem.append(g["slot_sum"])
        g_wt_rem.append(g["weighted"])
        g_cnt_rem.append(len(mems))
        for rk, ev in enumerate(mems, 1):
            ei = idx[ev]
            g_of[ei] = gi
            g_rank[ei] = rk
    
    # Assign events to positions 0..N-1 in chronological order
    order = [-1] * N
    placed_mask = 0
    g_ranks_left = [[1, 2, 3, 4] for _ in groups]
    crc_exp = j.get("order_crc32")
    sol = [None]
    
    def feasible_group(gi, next_pos):
        cnt = g_cnt_rem[gi]
        if cnt == 0:
            return g_sum_rem[gi] == 0 and g_wt_rem[gi] == 0
        rem_s = g_sum_rem[gi]
        min_s = cnt * next_pos + (cnt * (cnt - 1)) // 2
        max_s = cnt * (N - 1) - (cnt * (cnt - 1)) // 2
        if not (min_s <= rem_s <= max_s):
            return False
        # Weighted bounds using rearrangement inequality
        rks = g_ranks_left[gi] # sorted ascending
        lo_slots = list(range(next_pos, next_pos + cnt))
        hi_slots = list(range(N - cnt, N))
        # min weighted: largest rank * smallest slot
        min_w = sum(r * s for r, s in zip(reversed(rks), lo_slots))
        max_w = sum(r * s for r, s in zip(rks, hi_slots))
        if not (min_w <= g_wt_rem[gi] <= max_w):
            return False
        return True
    
    def bt(pos):
        if sol[0] is not None:
            return
        if pos == N:
            s = ",".join(events[i] for i in order)
            if crc_exp is None or (zlib.crc32(s.encode("ascii")) & 0xFFFFFFFF) == crc_exp:
                sol[0] = s
            return
        nonlocal placed_mask
        # Candidates: unplaced events with all predecessors already placed
        # and at least (after_cnt) slots remaining after pos
        rem_after = N - 1 - pos
        cands = []
        for ei in range(N):
            if (placed_mask >> ei) & 1:
                continue
            if (before[ei] & placed_mask) != before[ei]:
                continue
            if after[ei].bit_count() > rem_after:
                continue
            gi = g_of[ei]
            rk = g_rank[ei]
            if g_sum_rem[gi] < pos or g_wt_rem[gi] < rk * pos:
                continue
            cands.append(ei)
        for ei in cands:
            gi = g_of[ei]
            rk = g_rank[ei]
            order[pos] = ei
            placed_mask |= (1 << ei)
            g_sum_rem[gi] -= pos
            g_wt_rem[gi] -= rk * pos
            g_cnt_rem[gi] -= 1
            g_ranks_left[gi].remove(rk)
            ok = all(feasible_group(g_i, pos + 1) for g_i in range(len(groups)))
            if ok:
                bt(pos + 1)
                if sol[0] is not None:
                    return
            g_ranks_left[gi].append(rk)
            g_ranks_left[gi].sort()
            g_cnt_rem[gi] += 1
            g_wt_rem[gi] += rk * pos
            g_sum_rem[gi] += pos
            placed_mask ^= (1 << ei)
            order[pos] = -1
    
    bt(0)
    assert sol[0] is not None, "Causal Order not solved"
    return sol[0]
