import hashlib
import random
from collections import defaultdict, deque
from itertools import combinations

def _d4_transforms(cells):
    seen = set()
    for rot in range(4):
        for flip in (False, True):
            pts = []
            for x, y in cells:
                if flip:
                    x = -x
                for _ in range(rot):
                    x, y = -y, x
                pts.append((x, y))
            mx = min(p[0] for p in pts)
            my = min(p[1] for p in pts)
            norm = tuple(sorted((x - mx, y - my) for x, y in pts))
            if norm not in seen:
                seen.add(norm)
                yield norm

def solve_polyform_foundry(j):
    w, h = j["width"], j["height"]
    holes = {tuple(p) for p in j["holes"]}
    pieces = j["pieces"]
    anchors = {k: tuple(v) for k, v in j["anchors"].items()} if "anchors" in j else {}

    def idx(x, y):
        return y * w + x

    hole_mask = 0
    for x, y in holes:
        hole_mask |= 1 << idx(x, y)

    full_mask = 0
    for y in range(h):
        for x in range(w):
            if (x, y) not in holes:
                full_mask |= 1 << idx(x, y)

    anchor_by_pos = {pos: pid for pid, pos in anchors.items()}

    # Build placements for each piece
    pids = sorted(pieces.keys())
    cands = {}
    for pid in pids:
        cells = [tuple(c) for c in pieces[pid]]
        p_cands = []
        seen_masks = set()
        for orient in _d4_transforms(cells):
            if pid in anchors:
                ax, ay = anchors[pid]
                for cx, cy in orient:
                    dx, dy = ax - cx, ay - cy
                    mask = 0
                    ok = True
                    pts = []
                    for px, py in orient:
                        gx, gy = px + dx, py + dy
                        if not (0 <= gx < w and 0 <= gy < h):
                            ok = False
                            break
                        if (gx, gy) in holes:
                            ok = False
                            break
                        if (gx, gy) in anchor_by_pos and anchor_by_pos[(gx, gy)] != pid:
                            ok = False
                            break
                        mask |= 1 << idx(gx, gy)
                        pts.append((gx, gy))
                    if ok and mask not in seen_masks:
                        seen_masks.add(mask)
                        pts_sorted = tuple(sorted(pts, key=lambda p: (p[1], p[0])))
                        p_cands.append((mask, pts_sorted))
            else:
                maxx = max(p[0] for p in orient)
                maxy = max(p[1] for p in orient)
                for dy in range(h - maxy):
                    for dx in range(w - maxx):
                        mask = 0
                        ok = True
                        pts = []
                        for px, py in orient:
                            gx, gy = px + dx, py + dy
                            if (gx, gy) in holes:
                                ok = False
                                break
                            if (gx, gy) in anchor_by_pos:
                                ok = False
                                break
                            mask |= 1 << idx(gx, gy)
                            pts.append((gx, gy))
                        if ok and mask not in seen_masks:
                            seen_masks.add(mask)
                            pts_sorted = tuple(sorted(pts, key=lambda p: (p[1], p[0])))
                            p_cands.append((mask, pts_sorted))
        cands[pid] = p_cands

    # MRV backtracking over remaining pieces
    sol = {}
    used_mask = 0

    def bt(rem_pids, covered):
        if not rem_pids:
            return covered == full_mask
        # Pick piece with fewest valid placements
        best_pid = None
        best_opts = None
        for pid in rem_pids:
            opts = [o for o in cands[pid] if (o[0] & covered) == 0]
            if not opts:
                return False
            if best_opts is None or len(opts) < len(best_opts):
                best_pid = pid
                best_opts = opts
                if len(opts) == 1:
                    break
        next_rem = [p for p in rem_pids if p != best_pid]
        for mask, pts in best_opts:
            sol[best_pid] = pts
            if bt(next_rem, covered | mask):
                return True
            del sol[best_pid]
        return False

    if not bt(pids, 0):
        raise RuntimeError("No polyform solution found!")

    parts = []
    for pid in pids:
        pts_str = ",".join(f"{x}.{y}" for x, y in sol[pid])
        parts.append(f"{pid}:{pts_str}")
    return "|".join(parts)

def solve_signed_road_register(j):
    constraints = j["constraints"]
    target_sha = j.get("answer_sha256")
    nodes = set()
    adj = defaultdict(list)
    for i, (a, b, d) in enumerate(constraints):
        nodes.add(a)
        nodes.add(b)
        adj[a].append((b, d, i))
        adj[b].append((a, -d, i))
    nodes = sorted(nodes)

    # First check frequency of exact edges or try BFS from random spanning trees
    def try_tree_from(root, rng):
        pos = {root: 0}
        q = deque([root])
        while q:
            u = q.popleft()
            nbrs = adj[u][:]
            rng.shuffle(nbrs)
            for v, d, _ in nbrs:
                if v not in pos:
                    pos[v] = pos[u] + d
                    q.append(v)
        # Check how many constraints satisfied
        sat = sum(1 for a, b, d in constraints if pos[b] - pos[a] == d)
        return sat, pos

    # Iterative RANSAC / consensus refinement
    rng = random.Random(42)
    best_sat = -1
    best_pos = None

    for attempt in range(500):
        root = nodes[attempt % len(nodes)]
        sat, pos = try_tree_from(root, rng)
        if sat > best_sat:
            best_sat = sat
            best_pos = pos
            if sat >= len(constraints) - 6:
                break

    # Refine by voting: for each node, pick offset that satisfies the most neighbors
    pos = dict(best_pos)
    for _ in range(20):
        changed = False
        for u in nodes:
            votes = defaultdict(int)
            for v, d, _ in adj[u]:
                votes[pos[v] - d] += 1
            best_val = max(votes.items(), key=lambda x: x[1])[0]
            if best_val != pos[u]:
                pos[u] = best_val
                changed = True
        if not changed:
            break

    sat = sum(1 for a, b, d in constraints if pos[b] - pos[a] == d)
    bad = [(i, c) for i, c in enumerate(constraints) if pos[c[1]] - pos[c[0]] != c[2]]
    print(f"  Signed Road Register: satisfied {sat}/{len(constraints)} (bad={len(bad)})")

    # Verify unique positions
    vals = sorted((pos[u], u) for u in nodes)
    order_asc = ",".join(u for _, u in vals)
    order_desc = ",".join(u for _, u in reversed(vals))

    if target_sha:
        for cand in (order_asc, order_desc):
            if hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha:
                print(f"  SHA256 MATCHED! ({target_sha[:16]}...)")
                return cand
        raise RuntimeError(f"SHA256 mismatch! sat={sat}/{len(constraints)}")
    return order_asc

def solve_threefold_budget(j):
    items = j["items"]
    b0, b1, b2 = j["budgets"]
    n = len(items)
    # Sort by ID for lexicographic tie-breaking
    items_sorted = sorted(items, key=lambda x: x["id"])
    ids = [it["id"] for it in items_sorted]
    c0 = [it["costs"][0] for it in items_sorted]
    c1 = [it["costs"][1] for it in items_sorted]
    c2 = [it["costs"][2] for it in items_sorted]
    vals = [it["value"] for it in items_sorted]

    # Branch-and-bound with remaining sum upper bound (fast in Python for n=24)
    # First reorder by value / cost sum descending for pruning, track original index
    order = sorted(range(n), key=lambda i: vals[i] / (1 + c0[i] + c1[i] + c2[i]), reverse=True)
    oc0 = [c0[i] for i in order]
    oc1 = [c1[i] for i in order]
    oc2 = [c2[i] for i in order]
    ov = [vals[i] for i in order]

    # Suffix sums of value
    suf_v = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_v[i] = suf_v[i + 1] + ov[i]

    # Fractional knapsack UB on a single combined constraint: c0/b0 + c1/b1 + c2/b2 <= 3?
    # Better: min of 3 single-dimension fractional knapsack UBs, or just tightest suffix sum first.
    # For n=24, let's compute min over 3 dims using greedy ratios? Actually 2^24 with pruning is tiny if UB is tight!
    best_val = -1
    best_ids = None
    cur_mask = 0

    def ub_dim(idx, r0, r1, r2):
        # Quick min of 3 greedy fractional bounds (precomputed orders would be faster, let's just do simple)
        return suf_v[idx]

    # Precompute item indices sorted by v/c_d for each dimension
    dim_orders = []
    for d, (cs, bs) in enumerate([(oc0, b0), (oc1, b1), (oc2, b2)]):
        ord_d = sorted(range(n), key=lambda i: ov[i] / cs[i] if cs[i] > 0 else 1e9, reverse=True)
        dim_orders.append(ord_d)

    def calc_ub(idx, r0, r1, r2):
        rem_caps = (r0, r1, r2)
        all_cs = (oc0, oc1, oc2)
        best_b = suf_v[idx]
        for d in range(3):
            cap = rem_caps[d]
            cs = all_cs[d]
            tot = 0.0
            for i in dim_orders[d]:
                if i < idx:
                    continue
                c = cs[i]
                if c <= cap:
                    cap -= c
                    tot += ov[i]
                else:
                    tot += ov[i] * (cap / c)
                    break
            if int(tot + 1e-9) < best_b:
                best_b = int(tot + 1e-9)
        return best_b

    chosen = []
    def dfs(idx, r0, r1, r2, val):
        nonlocal best_val, best_ids
        if idx == n:
            if val > best_val:
                best_val = val
                best_ids = sorted(ids[order[i]] for i in chosen)
            elif val == best_val:
                cand = sorted(ids[order[i]] for i in chosen)
                if cand < best_ids:
                    best_ids = cand
            return
        if val + suf_v[idx] < best_val:
            return
        if val + calc_ub(idx, r0, r1, r2) < best_val:
            return
        # Take
        nc0 = r0 - oc0[idx]
        nc1 = r1 - oc1[idx]
        nc2 = r2 - oc2[idx]
        if nc0 >= 0 and nc1 >= 0 and nc2 >= 0:
            chosen.append(idx)
            dfs(idx + 1, nc0, nc1, nc2, val + ov[idx])
            chosen.pop()
        # Skip
        dfs(idx + 1, r0, r1, r2, val)

    dfs(0, b0, b1, b2, 0)
    return f"{best_val}|{','.join(best_ids)}"

def _expand_runs_candidates(runs, total, size):
    null_idxs = [i for i, r in enumerate(runs) if r is None]
    known_sum = sum(r for r in runs if r is not None)
    missing_sum = total - known_sum
    if not null_idxs:
        min_len = total + len(runs) - 1 if runs else 0
        return [tuple(runs)] if min_len <= size else []
    k = len(null_idxs)
    out = []
    min_gaps = len(runs) - 1
    if total + min_gaps > size:
        return []
    def gen(idx, rem, cur):
        if idx == k - 1:
            if rem >= 1:
                arr = list(runs)
                for j, v in zip(null_idxs, cur + [rem]):
                    arr[j] = v
                out.append(tuple(arr))
            return
        max_v = rem - (k - 1 - idx)
        for v in range(1, max_v + 1):
            gen(idx + 1, rem - v, cur + [v])
    gen(0, missing_sum, [])
    return out

def _line_masks_for_runs(runs, size, must1, must0):
    """Compute union of possible 1-bits and union of possible 0-bits for a single runs tuple."""
    k = len(runs)
    # Suffix minimum length needed for runs[r:]
    suf = [0] * (k + 1)
    for r in range(k - 1, -1, -1):
        suf[r] = runs[r] + (1 + suf[r + 1] if r < k - 1 else 0)

    # DP reachability from (pos, r)
    # dp[pos][r] = True if runs[r:] can be validly placed in [pos, size)
    dp = [[False] * (k + 1) for _ in range(size + 2)]
    dp[size][k] = True
    dp[size + 1][k] = True
    # Also from pos < size with r == k: valid iff no remaining cell is must1
    for pos in range(size - 1, -1, -1):
        if (must1 >> pos) & 1:
            dp[pos][k] = False
        else:
            dp[pos][k] = dp[pos + 1][k]

    for pos in range(size - 1, -1, -1):
        for r in range(k - 1, -1, -1):
            if pos + suf[r] > size:
                continue
            ok = False
            # Option 1: place empty at pos
            if not ((must1 >> pos) & 1) and dp[pos + 1][r]:
                ok = True
            else:
                # Option 2: place run r starting at pos
                ln = runs[r]
                end = pos + ln
                if end <= size:
                    run_mask = ((1 << ln) - 1) << pos
                    if (run_mask & must0) == 0:
                        if r == k - 1:
                            if dp[end][k]:
                                ok = True
                        else:
                            if end < size and not ((must1 >> end) & 1) and dp[end + 1][r + 1]:
                                ok = True
            dp[pos][r] = ok

    if not dp[0][0]:
        return None  # infeasible

    # Forward reachability to compute exact possible 1s and 0s
    # fwd[pos][r] = True if runs[:r] can be validly placed in [0, pos)
    fwd = [[False] * (k + 1) for _ in range(size + 2)]
    fwd[0][0] = True
    can1 = 0
    can0 = 0
    for pos in range(size):
        for r in range(k + 1):
            if not fwd[pos][r]:
                continue
            # Option 1: place empty at pos
            if not ((must1 >> pos) & 1) and dp[pos + 1][r]:
                fwd[pos + 1][r] = True
                can0 |= (1 << pos)
            # Option 2: place run r starting at pos
            if r < k:
                ln = runs[r]
                end = pos + ln
                if end <= size:
                    run_mask = ((1 << ln) - 1) << pos
                    if (run_mask & must0) == 0:
                        if r == k - 1:
                            if dp[end][k]:
                                fwd[end][k] = True
                                can1 |= run_mask
                        else:
                            if end < size and not ((must1 >> end) & 1) and dp[end + 1][r + 1]:
                                fwd[end + 1][r + 1] = True
                                can1 |= run_mask
                                can0 |= (1 << end)
    # Also for r==k, empties already handled in Option 1
    return (can1, can0)

def solve_nonogram_missing_runs(j):
    n = j["size"]
    row_cands = [_expand_runs_candidates(r["runs"], r["total"], n) for r in j["rows"]]
    col_cands = [_expand_runs_candidates(c["runs"], c["total"], n) for c in j["columns"]]
    quad_targets = j["quadrants"]  # TL, TR, BL, BR
    diag_targets = j["diagonals"]  # main, anti
    half = n // 2
    row_totals = [r["total"] for r in j["rows"]]
    col_totals = [c["total"] for c in j["columns"]]

    def check_global_counts(row1, row0):
        # Quadrants: TL, TR, BL, BR
        left_mask = (1 << half) - 1
        right_mask = ((1 << half) - 1) << half
        for q_idx, (r_rng, c_mask, target) in enumerate([
            (range(0, half), left_mask, quad_targets[0]),
            (range(0, half), right_mask, quad_targets[1]),
            (range(half, n), left_mask, quad_targets[2]),
            (range(half, n), right_mask, quad_targets[3]),
        ]):
            min_q = 0
            max_q = 0
            for r in r_rng:
                min_q += (row1[r] & c_mask).bit_count()
                max_q += half - (row0[r] & c_mask).bit_count()
            if not (min_q <= target <= max_q):
                return False, None
        # Diagonals
        min_d0 = max_d0 = min_d1 = max_d1 = 0
        for r in range(n):
            if (row1[r] >> r) & 1:
                min_d0 += 1
            if not ((row0[r] >> r) & 1):
                max_d0 += 1
            ac = n - 1 - r
            if (row1[r] >> ac) & 1:
                min_d1 += 1
            if not ((row0[r] >> ac) & 1):
                max_d1 += 1
        if not (min_d0 <= diag_targets[0] <= max_d0):
            return False, None
        if not (min_d1 <= diag_targets[1] <= max_d1):
            return False, None
        return True, (min_d0, max_d0, min_d1, max_d1)

    def propagate(row1, row0, rcands, ccands):
        row1 = list(row1)
        row0 = list(row0)
        rcands = [list(x) for x in rcands]
        ccands = [list(x) for x in ccands]
        changed = True
        while changed:
            changed = False
            # Rows
            for r in range(n):
                u1 = 0
                u0 = 0
                new_c = []
                for runs in rcands[r]:
                    res = _line_masks_for_runs(runs, n, row1[r], row0[r])
                    if res is not None:
                        u1 |= res[0]
                        u0 |= res[1]
                        new_c.append(runs)
                if not new_c:
                    return None
                rcands[r] = new_c
                # Any bit that cannot be 0 must be 1; cannot be 1 must be 0
                full = (1 << n) - 1
                new_r1 = row1[r] | (full ^ u0)
                new_r0 = row0[r] | (full ^ u1)
                if new_r1 & new_r0:
                    return None
                if new_r1 != row1[r] or new_r0 != row0[r]:
                    row1[r] = new_r1
                    row0[r] = new_r0
                    changed = True

            # Cols
            for c in range(n):
                col1 = 0
                col0 = 0
                for r in range(n):
                    if (row1[r] >> c) & 1:
                        col1 |= (1 << r)
                    if (row0[r] >> c) & 1:
                        col0 |= (1 << r)
                u1 = 0
                u0 = 0
                new_c = []
                for runs in ccands[c]:
                    res = _line_masks_for_runs(runs, n, col1, col0)
                    if res is not None:
                        u1 |= res[0]
                        u0 |= res[1]
                        new_c.append(runs)
                if not new_c:
                    return None
                ccands[c] = new_c
                full = (1 << n) - 1
                new_c1 = col1 | (full ^ u0)
                new_c0 = col0 | (full ^ u1)
                if new_c1 & new_c0:
                    return None
                if new_c1 != col1 or new_c0 != col0:
                    diff1 = new_c1 ^ col1
                    diff0 = new_c0 ^ col0
                    for r in range(n):
                        if (diff1 >> r) & 1:
                            row1[r] |= (1 << c)
                        if (diff0 >> r) & 1:
                            row0[r] |= (1 << c)
                    changed = True

            # Quadrant and diagonal forced moves
            ok, _ = check_global_counts(row1, row0)
            if not ok:
                return None

            left_mask = (1 << half) - 1
            right_mask = ((1 << half) - 1) << half
            for r_rng, c_mask, target in [
                (range(0, half), left_mask, quad_targets[0]),
                (range(0, half), right_mask, quad_targets[1]),
                (range(half, n), left_mask, quad_targets[2]),
                (range(half, n), right_mask, quad_targets[3]),
            ]:
                min_q = sum((row1[r] & c_mask).bit_count() for r in r_rng)
                max_q = sum(half - (row0[r] & c_mask).bit_count() for r in r_rng)
                if min_q == target and max_q > target:
                    for r in r_rng:
                        unk = c_mask & ~(row1[r] | row0[r])
                        if unk:
                            row0[r] |= unk
                            changed = True
                elif max_q == target and min_q < target:
                    for r in r_rng:
                        unk = c_mask & ~(row1[r] | row0[r])
                        if unk:
                            row1[r] |= unk
                            changed = True

            # Diagonals
            for anti in (False, True):
                t = diag_targets[1 if anti else 0]
                min_d = max_d = 0
                unk_cells = []
                for r in range(n):
                    c = (n - 1 - r) if anti else r
                    if (row1[r] >> c) & 1:
                        min_d += 1
                        max_d += 1
                    elif not ((row0[r] >> c) & 1):
                        max_d += 1
                        unk_cells.append((r, c))
                if unk_cells:
                    if min_d == t:
                        for r, c in unk_cells:
                            row0[r] |= (1 << c)
                        changed = True
                    elif max_d == t:
                        for r, c in unk_cells:
                            row1[r] |= (1 << c)
                        changed = True

        return row1, row0, rcands, ccands

    def solve(row1, row0, rcands, ccands):
        res = propagate(row1, row0, rcands, ccands)
        if res is None:
            return None
        row1, row0, rcands, ccands = res
        full = (1 << n) - 1
        # Check if solved
        unsolved = [(r, c) for r in range(n) for c in range(n) if not (((row1[r] | row0[r]) >> c) & 1)]
        if not unsolved:
            ok, _ = check_global_counts(row1, row0)
            return row1 if ok else None

        # Branch on a cell in a line with fewest ambiguous candidates or fewest unknowns
        # Prefer lines with >1 runs candidate or an unknown cell
        best_r, best_c = unsolved[0]
        best_score = 10**9
        for r, c in unsolved:
            ru = n - (row1[r] | row0[r]).bit_count()
            cu = n - sum(1 for rr in range(n) if ((row1[rr] | row0[rr]) >> c) & 1)
            sc = min(ru, cu) * 10 + max(len(rcands[r]), len(ccands[c]))
            if sc < best_score:
                best_score = sc
                best_r, best_c = r, c

        for val in (1, 0):
            nr1 = list(row1)
            nr0 = list(row0)
            if val == 1:
                nr1[best_r] |= (1 << best_c)
            else:
                nr0[best_r] |= (1 << best_c)
            ans = solve(nr1, nr0, rcands, ccands)
            if ans is not None:
                return ans
        return None

    ans = solve([0] * n, [0] * n, row_cands, col_cands)
    if ans is None:
        raise RuntimeError("No nonogram solution found!")
    bits = []
    for r in range(n):
        for c in range(n):
            bits.append("1" if (ans[r] >> c) & 1 else "0")
    return "".join(bits)

def solve_mutual_preference(j):
    lprefs = j["left_preferences"]
    rprefs = j["right_preferences"]
    costs = j["costs"]
    n = len(lprefs)
    lrank = [[0] * n for _ in range(n)]
    rrank = [[0] * n for _ in range(n)]
    for i in range(n):
        for r, p in enumerate(lprefs[i]):
            lrank[i][p] = r
        for r, p in enumerate(rprefs[i]):
            rrank[i][p] = r

    # Find all stable matchings via backtracking with pruning
    best_cost = None
    best_vec = None
    match_r = [-1] * n  # left -> right
    match_l = [-1] * n  # right -> left
    used_r = 0

    def bt(i, cur_cost):
        nonlocal best_cost, best_vec
        if i == n:
            # Verify stability
            for a in range(n):
                ra = match_r[a]
                for b in range(n):
                    if b == ra:
                        continue
                    if lrank[a][b] < lrank[a][ra] and rrank[b][a] < rrank[b][match_l[b]]:
                        return
            vec = tuple(match_r)
            if best_cost is None or cur_cost < best_cost or (cur_cost == best_cost and vec < best_vec):
                best_cost = cur_cost
                best_vec = vec
            return
        # Order rights by cost ascending
        for r in range(n):
            if (used_r >> r) & 1:
                continue
            # Check partial stability with already-matched lefts a < i
            ok = True
            for a in range(i):
                ra = match_r[a]
                # Does (a, r) block?
                if lrank[a][r] < lrank[a][ra] and rrank[r][a] < rrank[r][i]:
                    ok = False
                    break
                # Does (i, ra) block?
                if lrank[i][ra] < lrank[i][r] and rrank[ra][i] < rrank[ra][a]:
                    ok = False
                    break
            if not ok:
                continue
            match_r[i] = r
            match_l[r] = i
            # toggle bit
            bt_next(i + 1, cur_cost + costs[i][r], r)
            match_r[i] = -1
            match_l[r] = -1

    def bt_next(ni, ncost, r):
        nonlocal used_r
        used_r |= (1 << r)
        bt(ni, ncost)
        used_r ^= (1 << r)

    # Even cleaner: use Gale-Shapley rotation or just enumerate all stable matchings?
    # Let's check speed by passing used_r explicitly (actually above mutates used_r cleanly)
    bt(0, 0)
    if best_cost is None:
        raise RuntimeError("No stable matching found!")
    return f"{best_cost}|{','.join(str(x) for x in best_vec)}"

def solve_hidden_dendrite(j):
    from collections import Counter
    leaves = sorted(j["leaves"])
    replicates = j["replicates"]
    # Group measurements by unordered pair
    pair_vals = defaultdict(list)
    for rec in replicates:
        if isinstance(rec, dict):
            a = rec.get("a") or rec.get("u") or rec.get("left") or rec.get("pair", [None, None])[0]
            b = rec.get("b") or rec.get("v") or rec.get("right") or rec.get("pair", [None, None])[1]
            v = rec.get("distance") if "distance" in rec else rec.get("value") if "value" in rec else rec.get("d")
        else:
            a, b, v = rec
        if a > b:
            a, b = b, a
        pair_vals[(a, b)].append(v)

    dist = {}
    for (a, b), vs in pair_vals.items():
        cnt = Counter(vs)
        top_val, top_cnt = cnt.most_common(1)[0]
        if top_cnt >= 3:
            val = top_val
        else:
            vs_s = sorted(vs)
            val = vs_s[len(vs_s) // 2]
        dist[(a, b)] = val
        dist[(b, a)] = val

    # Hierarchical clustering (merge pair with minimum distance)
    clusters = {lf: [lf] for lf in leaves}
    merges = []
    while len(clusters) > 1:
        keys = sorted(clusters.keys())
        best_d = None
        best_pair = None
        for i in range(len(keys)):
            c1 = keys[i]
            for k in range(i + 1, len(keys)):
                c2 = keys[k]
                # Use median/mode distance across cross pairs for robustness
                cross = [dist[(x, y)] for x in clusters[c1] for y in clusters[c2]]
                d = Counter(cross).most_common(1)[0][0]
                if best_d is None or d < best_d:
                    best_d = d
                    best_pair = (c1, c2)
        c1, c2 = best_pair
        merged = sorted(clusters[c1] + clusters[c2])
        # Verify ultrametric consistency on merged cross pairs
        cross = [dist[(x, y)] for x in clusters[c1] for y in clusters[c2]]
        if any(x != best_d for x in cross):
            print(f"  WARN: merge at {best_d} had non-uniform cross dists: {Counter(cross)}")
        merges.append((best_d, merged))
        new_key = merged[0]
        del clusters[c1]
        del clusters[c2]
        clusters[new_key] = merged

    merges.sort(key=lambda x: x[0])
    return ";".join(f"{h}:{','.join(m)}" for h, m in merges)

def solve_causal_order(j):
    import zlib
    from itertools import permutations
    events = j["events"]
    prec = j["precedence"]
    groups = j["groups"]
    target_crc = j["order_crc32"]

    # Check if groups are contiguous blocks of 4
    group_opts = []
    for gi, g in enumerate(groups):
        members = sorted(g["members"])
        ranks = {m: i + 1 for i, m in enumerate(members)}
        base_slot = gi * 4
        expected_sum = sum(range(base_slot, base_slot + 4))
        if g["slot_sum"] != expected_sum:
            raise RuntimeError(f"Group {gi} is not contiguous block {base_slot}..{base_slot+3}")
        opts = []
        for p in permutations(members):
            w = sum(ranks[m] * (base_slot + i) for i, m in enumerate(p))
            if w != g["weighted"]:
                continue
            pos_local = {m: base_slot + i for i, m in enumerate(p)}
            ok = True
            for a, b in prec:
                if a in pos_local and b in pos_local and pos_local[a] > pos_local[b]:
                    ok = False
                    break
            if ok:
                opts.append(p)
        group_opts.append(opts)

    # Backtrack across groups (already ordered by block)
    chosen = []
    pos_map = {}
    def bt(gi):
        if gi == len(groups):
            order = []
            for p in chosen:
                order.extend(p)
            # Check all precedence
            idx = {e: i for i, e in enumerate(order)}
            for a, b in prec:
                if idx[a] >= idx[b]:
                    return None
            s = ",".join(order)
            if (zlib.crc32(s.encode("utf-8")) & 0xFFFFFFFF) == target_crc:
                return s
            return None
        for p in group_opts[gi]:
            chosen.append(p)
            res = bt(gi + 1)
            if res is not None:
                return res
            chosen.pop()
        return None

    ans = bt(0)
    if ans is None:
        raise RuntimeError("No causal order solution found!")
    print(f"  Causal Order CRC32 MATCHED! ({target_crc})")
    return ans

def solve_anonymous_landmarks(j):
    base = j["base"]  # [label, x, y]
    plate = [tuple(p) for p in j["plate"]]
    plate_set = set(plate)
    target_sha = j.get("answer_sha256")

    def apply_d4(x, y, rot, flip):
        if flip:
            x = -x
        for _ in range(rot):
            x, y = -y, x
        return x, y

    for rot in range(4):
        for flip in (False, True):
            for s in range(2, 6):
                counts = defaultdict(list)
                for lbl, bx, by in base:
                    tx0, ty0 = apply_d4(bx, by, rot, flip)
                    sx, sy = tx0 * s, ty0 * s
                    for px, py in plate:
                        counts[(px - sx, py - sy)].append(lbl)
                for trans, lbls in counts.items():
                    if len(lbls) >= 20:
                        cand = ",".join(sorted(lbls))
                        if not target_sha or hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha:
                            print(f"  Anonymous Landmarks matched! rot={rot} flip={flip} s={s} trans={trans} n={len(lbls)}")
                            return cand
    raise RuntimeError("No anonymous landmarks match found!")

def solve_fracture_plane(j):
    n = j["vertices"]
    dc = j["diagonal_cost"]

    def w(a, b):
        if a > b:
            a, b = b, a
        if b == a + 1 or (a == 0 and b == n - 1):
            return 0
        return dc[a][b]

    dp = [[0] * n for _ in range(n)]
    choice = [[-1] * n for _ in range(n)]
    # Store sorted tuple of internal diagonals only if we need tie-breaking
    for length in range(2, n):
        for i in range(n - length):
            j_idx = i + length
            best_c = None
            best_k = -1
            for k in range(i + 1, j_idx):
                c = dp[i][k] + dp[k][j_idx] + w(i, k) + w(k, j_idx)
                if best_c is None or c < best_c:
                    best_c = c
                    best_k = k
            dp[i][j_idx] = best_c
            choice[i][j_idx] = best_k

    # Reconstruct; check if any ties exist
    def get_diags(i, j_idx):
        if j_idx - i < 2:
            return []
        k = choice[i][j_idx]
        res = []
        if k - i >= 2:
            res.append((i, k))
            res.extend(get_diags(i, k))
        if j_idx - k >= 2:
            res.append((k, j_idx))
            res.extend(get_diags(k, j_idx))
        return res

    # Re-do with exact tie-breaking if needed
    ties = 0
    for length in range(2, n):
        for i in range(n - length):
            j_idx = i + length
            bc = dp[i][j_idx]
            ks = [k for k in range(i + 1, j_idx) if dp[i][k] + dp[k][j_idx] + w(i, k) + w(k, j_idx) == bc]
            if len(ks) > 1:
                ties += 1
    if ties > 0:
        print(f"  Fracture Plane: {ties} ties detected, running exact lex tie-break")
        diags_dp = [[() for _ in range(n)] for _ in range(n)]
        for length in range(2, n):
            for i in range(n - length):
                j_idx = i + length
                best_c = None
                best_d = None
                for k in range(i + 1, j_idx):
                    c = dp[i][k] + dp[k][j_idx] + w(i, k) + w(k, j_idx)
                    if best_c is None or c <= best_c:
                        cur = list(diags_dp[i][k]) + list(diags_dp[k][j_idx])
                        if k - i >= 2:
                            cur.append((i, k))
                        if j_idx - k >= 2:
                            cur.append((k, j_idx))
                        cur_t = tuple(sorted(cur))
                        if best_c is None or c < best_c or cur_t < best_d:
                            best_c = c
                            best_d = cur_t
                dp[i][j_idx] = best_c
                diags_dp[i][j_idx] = best_d
        diags = list(diags_dp[0][n - 1])
    else:
        diags = sorted(get_diags(0, n - 1))

    cost = dp[0][n - 1]
    assert len(diags) == n - 3
    return f"{cost}|{','.join(f'{a}-{b}' for a, b in diags)}"

def solve_sable_grammar(j):
    from collections import Counter
    examples = j["examples"]
    queries = j["queries"]

    # First detect common prefixes/suffixes for S, O, V, tense, number by inspecting examples
    # Find longest common prefix/suffix of words in each gloss role across tenses
    # Actually let's check verb tense suffixes and noun role prefixes directly from data:
    def lcp(strs):
        if not strs:
            return ""
        s = min(strs, key=len)
        for i in range(len(s)):
            if any(x[i] != s[i] for x in strs):
                return s[:i]
        return s

    def lcs(strs):
        return lcp([x[::-1] for x in strs])[::-1]

    # Collect words by gloss values to identify noun/verb tokens
    # Step 1: discover which token index is V, S, O for each tense
    # We know verbs share tense suffixes; nouns share case prefixes!
    by_tense = defaultdict(list)
    for ex in examples:
        toks = ex["utterance"].split()
        g = ex["gloss"]
        by_tense[g[5]].append((toks, g))

    # For each tense, find which position has highest average pairwise LCS (verb) and LCP (S/O)
    tense_order = {}
    tense_vsuf = {}
    s_prefs = []
    o_prefs = []
    for tense, items in by_tense.items():
        # Count distinct strings or find common prefix/suffix per position
        pos_lcp = [lcp([t[i] for t, _ in items]) for i in range(3)]
        pos_lcs = [lcs([t[i] for t, _ in items]) for i in range(3)]
        # Verb has non-empty LCS (tense suffix) and usually empty LCP
        # Wait: nouns have number suffixes ('il', 'or'/'vor') so their full-pos LCS is ''!
        v_pos = max(range(3), key=lambda i: (len(pos_lcs[i]), -len(pos_lcp[i])))
        # Between remaining two, find which is S and which is O by checking if LCP matches across tenses
        rem = [i for i in range(3) if i != v_pos]
        tense_vsuf[tense] = pos_lcs[v_pos]
        tense_order[tense] = (v_pos, rem[0], rem[1], pos_lcp[rem[0]], pos_lcp[rem[1]])

    # Match prefixes across tenses to identify S vs O using shared noun glosses
    # Collect prefix->gloss counts for non-verb positions
    noun_prefs = set()
    for tense, (vp, r0, r1, p0, p1) in tense_order.items():
        noun_prefs.add(p0)
        noun_prefs.add(p1)
    assert len(noun_prefs) == 2, f"Expected 2 noun prefixes, got {noun_prefs}"

    # Determine which of the two noun prefixes is S vs O using correlation with g[0] (subj) vs g[3] (obj)
    p_list = sorted(noun_prefs)
    score_p0_is_s = 0
    for tense, items in by_tense.items():
        vp, r0, r1, p0, p1 = tense_order[tense]
        idx_p0 = r0 if p0 == p_list[0] else r1
        # Map (word stripped of prefix) -> subj gloss vs obj gloss
        w_to_s = defaultdict(Counter)
        w_to_o = defaultdict(Counter)
        for toks, g in items:
            stem = toks[idx_p0][len(p_list[0]):]
            if g[0] != "?":
                w_to_s[stem][g[0]] += 1
            if g[3] != "?":
                w_to_o[stem][g[3]] += 1
        # Lower entropy / higher purity means true role!
        pur_s = sum(c.most_common(1)[0][1] for c in w_to_s.values())
        pur_o = sum(c.most_common(1)[0][1] for c in w_to_o.values())
        if pur_s > pur_o:
            score_p0_is_s += 1
        elif pur_o > pur_s:
            score_p0_is_s -= 1

    if score_p0_is_s > 0:
        subj_pref, obj_pref = p_list[0], p_list[1]
    else:
        subj_pref, obj_pref = p_list[1], p_list[0]

    # Build final role map per tense: (s_pos, v_pos, o_pos)
    tense_roles = {}
    for tense, (vp, r0, r1, p0, p1) in tense_order.items():
        if p0 == subj_pref:
            tense_roles[tense] = (r0, vp, r1)
        else:
            tense_roles[tense] = (r1, vp, r0)

    # Learn verb stem -> verb gloss, and noun (number, stem) -> noun gloss, and number suffixes
    verb_map = {}
    noun_map = {}  # (num, stem) -> gloss
    stem_map = defaultdict(Counter)  # raw_stem_no_num_suf -> gloss
    num_sufs = {"one": Counter(), "many": Counter()}

    # Collect (word_no_pref, num, gloss)
    noun_obs = []
    for ex in examples:
        toks = ex["utterance"].split()
        g = ex["gloss"]
        tense = g[5]
        sp, vp, op = tense_roles[tense]
        vsuf = tense_vsuf[tense]
        vstem = toks[vp][:-len(vsuf)] if vsuf else toks[vp]
        if g[2] != "?":
            verb_map[vstem] = g[2]
        sw = toks[sp][len(subj_pref):]
        ow = toks[op][len(obj_pref):]
        noun_obs.append((sw, g[1], g[0]))
        noun_obs.append((ow, g[4], g[3]))

    # Discover exact number suffixes (most common suffix of length 1..4 per number)
    suf_one = lcs([w for w, num, gl in noun_obs if num == "one"])
    # For 'many', some plurals might be irregular stems with different suffix! Collect top suffixes
    one_words = [w for w, num, gl in noun_obs if num == "one"]
    many_words = [w for w, num, gl in noun_obs if num == "many"]

    # Map one-stem -> gloss
    for w, num, gl in noun_obs:
        if num == "one" and gl != "?":
            stem = w[:-len(suf_one)] if suf_one and w.endswith(suf_one) else w
            stem_map[stem][gl] += 1
            noun_map[("one", w)] = gl
        elif num == "many" and gl != "?":
            noun_map[("many", w)] = gl

    # Learn many-suffixes
    many_sufs = Counter()
    for w, num, gl in noun_obs:
        if num == "many":
            # Check suffix after stripping known stem or just last 2-3 chars
            for k in (4, 3, 2, 1):
                if len(w) > k:
                    many_sufs[w[-k:]] += 1
    # Find the minimal suffix set covering all 'many' words that match a 'one' stem
    one_stems = set(stem_map.keys())
    found_many_sufs = Counter()
    for w, num, gl in noun_obs:
        if num == "many":
            for st in one_stems:
                if w.startswith(st) and len(w) > len(st):
                    found_many_sufs[w[len(st):]] += 1
                    break
    # Keep suffixes that appear frequently
    many_suf_list = sorted([s for s, c in found_many_sufs.items() if c >= 5], key=len, reverse=True)
    # Also include suf_one's fallback for safety
    print(f"  Sable Grammar: subj={subj_pref!r} obj={obj_pref!r} vsufs={tense_vsuf} suf_one={suf_one!r} many_sufs={many_suf_list}")

    # Build full stem -> gloss map from both one and many (handling irregular plurals via noun_map!)
    def parse_noun(w):
        # Returns (gloss, num)
        # First check exact word in noun_map (covers irregular plurals too!)
        if ("one", w) in noun_map:
            return noun_map[("one", w)], "one"
        if ("many", w) in noun_map:
            return noun_map[("many", w)], "many"
        # Otherwise strip suffix
        if suf_one and w.endswith(suf_one):
            st = w[:-len(suf_one)]
            if st in stem_map:
                return stem_map[st].most_common(1)[0][0], "one"
        for ms in many_suf_list:
            if w.endswith(ms):
                st = w[:-len(ms)]
                if st in stem_map:
                    return stem_map[st].most_common(1)[0][0], "many"
        # Fallback: try stripping many_suf then match any word in noun_map[("many", ...)]
        raise RuntimeError(f"Could not parse noun {w!r}")

    # Also learn from examples where gloss has '?'? No, check queries first!
    # Also map known verb words in case tense suffix differs
    # Build direct word->(gloss, tense) check
    def parse_verb(w):
        for tense, vsuf in tense_vsuf.items():
            if w.endswith(vsuf):
                vstem = w[:-len(vsuf)] if vsuf else w
                if vstem in verb_map:
                    return verb_map[vstem], tense
        raise RuntimeError(f"Could not parse verb {w!r}")

    # Verify on all training examples without '?'
    ok_cnt = 0
    tot_cnt = 0
    for ex in examples:
        g = ex["gloss"]
        if "?" in g:
            continue
        tot_cnt += 1
        toks = ex["utterance"].split()
        # Identify verb token
        tense = None
        for i, t in enumerate(toks):
            for tn, vs in tense_vsuf.items():
                if t.endswith(vs) and t[:-len(vs)] in verb_map:
                    tense = tn
                    break
            if tense:
                break
        if tense == g[5]:
            sp, vp, op = tense_roles[tense]
            sg, sn = parse_noun(toks[sp][len(subj_pref):])
            vg, vt = parse_verb(toks[vp])
            og, on = parse_noun(toks[op][len(obj_pref):])
            if [sg, sn, vg, og, on, vt] == g:
                ok_cnt += 1
    print(f"  Sable Grammar train check: {ok_cnt}/{tot_cnt}")

    # Decode queries
    out = []
    for q in queries:
        toks = q.split()
        # Determine tense from verb token
        found = None
        for i, t in enumerate(toks):
            for tn, vs in tense_vsuf.items():
                if t.endswith(vs) and t[:-len(vs)] in verb_map:
                    sp, vp, op = tense_roles[tn]
                    if vp == i:
                        found = tn
                        break
            if found:
                break
        if not found:
            raise RuntimeError(f"Could not determine tense for query: {q}")
        sp, vp, op = tense_roles[found]
        assert toks[sp].startswith(subj_pref) and toks[op].startswith(obj_pref), f"Prefix mismatch in {q}"
        sg, sn = parse_noun(toks[sp][len(subj_pref):])
        vg, vt = parse_verb(toks[vp])
        og, on = parse_noun(toks[op][len(obj_pref):])
        out.append("-".join([sg, sn, vg, og, on, vt]).lower())
    return "|".join(out)

def solve_twofold_inventory(j):
    items = j["items"]
    tm = j["total_mass"]
    tf = j["total_flux"]
    cc = tuple(j["class_counts"])
    n = len(items)
    nc = len(cc)

    # Split items into two balanced halves
    mid = n // 2
    left = items[:mid]
    right = items[mid:]

    # Enumerate left half respecting class_counts upper bounds
    left_map = {}  # (mass, flux, c0..ck) -> list of ids
    def gen_left(idx, m, f, counts, chosen):
        if idx == len(left):
            key = (m, f, tuple(counts))
            left_map[key] = list(chosen)
            return
        gen_left(idx + 1, m, f, counts, chosen)
        it = left[idx]
        c = it["class"]
        if counts[c] < cc[c] and m + it["mass"] <= tm and f + it["flux"] <= tf:
            counts[c] += 1
            chosen.append(it["id"])
            gen_left(idx + 1, m + it["mass"], f + it["flux"], counts, chosen)
            chosen.pop()
            counts[c] -= 1

    gen_left(0, 0, 0, [0] * nc, [])

    ans = None
    def gen_right(idx, m, f, counts, chosen):
        nonlocal ans
        if ans is not None:
            return
        if idx == len(right):
            need_c = tuple(cc[i] - counts[i] for i in range(nc))
            key = (tm - m, tf - f, need_c)
            if key in left_map:
                ans = sorted(left_map[key] + chosen)
            return
        gen_right(idx + 1, m, f, counts, chosen)
        if ans is not None:
            return
        it = right[idx]
        c = it["class"]
        if counts[c] < cc[c] and m + it["mass"] <= tm and f + it["flux"] <= tf:
            counts[c] += 1
            chosen.append(it["id"])
            gen_right(idx + 1, m + it["mass"], f + it["flux"], counts, chosen)
            chosen.pop()
            counts[c] -= 1

    gen_right(0, 0, 0, [0] * nc, [])
    if ans is None:
        raise RuntimeError("No twofold inventory solution found!")
    return ",".join(ans)

def solve_balanced_severance(j):
    n = j["vertices"]
    left_size = j["left_size"]
    edges = j["edges"]
    quotas = j["quotas"]

    # Adjacency matrix / lists
    adj = [[] for _ in range(n)]
    for u, v, w in edges:
        adj[u].append((v, w))
        adj[v].append((u, w))

    # Precompute quota masks & targets
    q_masks = []
    q_targets = []
    for q in quotas:
        m = 0
        for v in q["vertices"]:
            m |= (1 << v)
        q_masks.append(m)
        q_targets.append(q["left_count"])
    nq = len(quotas)

    # Order vertices so quota-constrained vertices come first (keeps 0 fixed on left)
    # Track remaining vertices suffix mask for quota pruning
    v_order = list(range(1, n))
    # Sort by number of quotas containing vertex descending, then weighted degree descending
    v_order.sort(key=lambda v: (
        sum((q_masks[qi] >> v) & 1 for qi in range(nq)),
        sum(w for _, w in adj[v])
    ), reverse=True)

    rem_masks = [0] * (len(v_order) + 1)
    for i in range(len(v_order) - 1, -1, -1):
        rem_masks[i] = rem_masks[i + 1] | (1 << v_order[i])

    # State: v=0 is already on left (side[0]=1)
    side = [-1] * n
    side[0] = 1
    left_mask = 1
    best_cost = None
    best_vec = None

    # Precompute quota membership per ordered vertex
    v_qs = [[qi for qi in range(nq) if (q_masks[qi] >> v) & 1] for v in v_order]
    q_cur = [((q_masks[qi] >> 0) & 1) for qi in range(nq)]

    def bt(idx, lcnt, cut_cost):
        nonlocal best_cost, best_vec, left_mask
        if best_cost is not None and cut_cost > best_cost:
            return
        if idx == len(v_order):
            if lcnt != left_size:
                return
            for qi in range(nq):
                if q_cur[qi] != q_targets[qi]:
                    return
            vec = tuple(v for v in range(n) if side[v] == 1)
            if best_cost is None or cut_cost < best_cost or (cut_cost == best_cost and vec < best_vec):
                best_cost = cut_cost
                best_vec = vec
            return

        rem = len(v_order) - idx
        if lcnt > left_size or lcnt + rem < left_size:
            return
        rm = rem_masks[idx]
        for qi in range(nq):
            need = q_targets[qi] - q_cur[qi]
            if need < 0:
                return
            avail = (q_masks[qi] & rm).bit_count()
            if need > avail:
                return

        v = v_order[idx]
        # Delta cut cost if placed on left (1) vs right (0)
        d_left = 0
        d_right = 0
        for nb, w in adj[v]:
            s = side[nb]
            if s == 0:
                d_left += w
            elif s == 1:
                d_right += w

        # Try side with smaller incremental cost first
        order_sides = (1, 0) if d_left <= d_right else (0, 1)
        for s in order_sides:
            side[v] = s
            if s == 1:
                for qi in v_qs[idx]:
                    q_cur[qi] += 1
                bt(idx + 1, lcnt + 1, cut_cost + d_left)
                for qi in v_qs[idx]:
                    q_cur[qi] -= 1
            else:
                bt(idx + 1, lcnt, cut_cost + d_right)
            side[v] = -1

    bt(0, 1, 0)
    if best_cost is None:
        raise RuntimeError("No balanced severance solution found!")
    return f"{best_cost}|{','.join(str(x) for x in best_vec)}"

def solve_walking_survey(j):
    base = j["base"]
    moves = j["moves"]
    obs = j["observations"]
    target_sha = j.get("answer_sha256")
    h = len(base)
    w = len(base[0])

    # 8 D4 mappings of move symbols 0,1,2,3 -> (dx, dy)
    dirs = [(1, 0), (0, 1), (-1, 0), (0, -1)]
    d4_maps = []
    for rot in range(4):
        for flip in (False, True):
            m = []
            for d in range(4):
                idx = ((4 - d) if flip else d) % 4
                idx = (idx + rot) % 4
                m.append(dirs[idx])
            d4_maps.append(m)

    for mi, dmap in enumerate(d4_maps):
        # Compute relative path
        dx_list = [0]
        dy_list = [0]
        cx = cy = 0
        for mv in moves:
            ddx, ddy = dmap[mv]
            cx += ddx
            cy += ddy
            dx_list.append(cx)
            dy_list.append(cy)
        minx, maxx = min(dx_list), max(dx_list)
        miny, maxy = min(dy_list), max(dy_list)
        for sy in range(-miny, h - maxy):
            for sx in range(-minx, w - maxx):
                bad = 0
                for k in range(len(obs)):
                    if base[sy + dy_list[k]][sx + dx_list[k]] != obs[k]:
                        bad += 1
                        if bad > 7:
                            break
                if bad == 7:
                    ex, ey = sx + cx, sy + cy
                    cand = f"{sx},{sy}|{ex},{ey}"
                    if not target_sha or hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha:
                        print(f"  Walking Survey matched! d4={mi} start=({sx},{sy}) end=({ex},{ey}) bad={bad}")
                        return cand
    raise RuntimeError("No walking survey solution found!")

def solve_curfew_network(j):
    import heapq
    nodes = j["nodes"]
    start = nodes[0]
    goal = nodes[-1]
    cp0, cp1 = j["checkpoints"]
    max_e = j["energy"]
    max_r = j["risk"]
    deadline = j["deadline"]
    pcolor = j["permit_color"]
    pdisc = j["permit_discount"]
    change_fee = j["change_fee"]

    all_colors_mask = 0
    adj = defaultdict(list)
    for eid, u, v, toll, dur, eng, risk, col, period, phase, ospan in j["edges"]:
        all_colors_mask |= (1 << col)
        adj[u].append((eid, v, toll, dur, eng, risk, col, period, phase, ospan))

    def earliest_dep(t, period, phase, ospan):
        if period <= 0 or ospan >= period:
            return t
        rem = (t - phase) % period
        if rem < ospan:
            return t
        return t + (period - rem)

    # State key for Pareto frontier: (node, cp_stage, last_color, color_mask, used_voucher)
    # Pareto items are tuples (time, energy, risk) - strictly dominated if another entry at SAME or LOWER cost has t<=, e<=, r<=
    # Actually since Dijkstra pops in ascending (cost, time, path, voucher_id) order:
    # Any previously popped state with same key has cost_old <= cost_new.
    # If it also has t_old <= t_new, e_old <= e_new, r_old <= r_new, the new state is dominated!
    # Wait: tie-break on (cost, time, tuple(path), voucher_id). If cost_old == cost_new and t_old == t_new,
    # we still keep strictly better (smaller) path/voucher or just allow equality when e_old == e_new and r_old == r_new?
    # Better: dominate iff (t_old, e_old, r_old) componentwise <= (t_new, e_new, r_new) AND (cost_old < cost_new OR t_old < t_new OR (e_old < e_new or r_old < r_new))
    # Even simpler: because heap pops in exact (cost, time, path, voucher_id) order, the FIRST time we see (t_old <= t_new, e_old <= e_new, r_old <= r_new) it is guaranteed to have better or equal (cost, time, path, voucher_id)!
    # So we CAN strictly prune whenever exists (t_old, e_old, r_old) with t_old <= t_new and e_old <= e_new and r_old <= r_new!
    seen = defaultdict(list)

    init_cp = 0
    if start == cp0:
        init_cp = 1

    # Heap item: (cost, time, path_tuple, voucher_id, node, cp_stage, last_color, color_mask, energy, risk)
    pq = [(0, 0, (start,), "", start, init_cp, -1, 0, 0, 0)]
    while pq:
        cost, t, path, vid, u, cp, lcol, cmask, eng, risk = heapq.heappop(pq)
        if u == goal and cp == 2 and cmask == all_colors_mask and vid != "":
            print(f"  Curfew Network solved! cost={cost} time={t} vid={vid} path_len={len(path)}")
            return f"{'>'.join(path)}|{vid}|{cost}|{t}"

        uv = 1 if vid != "" else 0
        key = (u, cp, lcol, cmask, uv)
        dominated = False
        for ot, oe, or_ in seen[key]:
            if ot <= t and oe <= eng and or_ <= risk:
                dominated = True
                break
        if dominated:
            continue
        # Remove entries dominated by (t, eng, risk)
        new_list = [x for x in seen[key] if not (t <= x[0] and eng <= x[1] and risk <= x[2])]
        new_list.append((t, eng, risk))
        seen[key] = new_list

        for eid, v, toll, dur, e_d, r_d, col, period, phase, ospan in adj[u]:
            ne = eng + e_d
            if ne > max_e:
                continue
            nr = risk + r_d
            if nr > max_r:
                continue
            dep = earliest_dep(t, period, phase, ospan)
            arr = dep + dur
            if arr > deadline:
                continue
            fee = change_fee if (lcol != -1 and lcol != col) else 0
            ncp = cp
            if cp == 0 and v == cp0:
                ncp = 1
            elif cp == 1 and v == cp1:
                ncp = 2
            ncmask = cmask | (1 << col)
            npath = path + (v,)

            # Option 1: don't use voucher
            heapq.heappush(pq, (cost + toll + fee, arr, npath, vid, v, ncp, col, ncmask, ne, nr))
            # Option 2: use voucher (only if already visited cp0 before taking this edge!)
            if cp >= 1 and vid == "" and col == pcolor:
                disc_toll = max(0, toll - pdisc)
                heapq.heappush(pq, (cost + disc_toll + fee, arr, npath, eid, v, ncp, col, ncmask, ne, nr))

    raise RuntimeError("No curfew network solution found!")

def solve_single_pass_itinerary(j):
    costs = j["costs"]
    prec = j["precedence"]
    n = len(costs)
    # prereq[b] = bitmask of nodes that must be visited before b
    prereq = [0] * n
    for a, b in prec:
        prereq[b] |= (1 << a)

    # DP over (mask, last) -> best_cost, and track predecessor for lex tie-break
    # Actually to get lex-smallest node sequence easily, do forward DP storing (cost, path_tuple)!
    # With n=15 and precedence, number of reachable states is tiny.
    full = (1 << n) - 1
    dp = [{} for _ in range(1 << n)]
    # Start at node 0 (only if prereq[0] == 0)
    if prereq[0] != 0:
        raise RuntimeError("Node 0 has prerequisites!")
    dp[1][0] = (0, (0,))

    for mask in range(1, full):
        cur = dp[mask]
        if not cur:
            continue
        for u, (c, path) in cur.items():
            for v in range(n):
                if (mask >> v) & 1:
                    continue
                if v == n - 1 and (mask | (1 << v)) != full:
                    continue
                if (mask & prereq[v]) != prereq[v]:
                    continue
                w = costs[u][v]
                if w is None:
                    continue
                nmask = mask | (1 << v)
                nc = c + w
                npath = path + (v,)
                prev = dp[nmask].get(v)
                if prev is None or nc < prev[0] or (nc == prev[0] and npath < prev[1]):
                    dp[nmask][v] = (nc, npath)

    best = dp[full].get(n - 1)
    if best is None:
        raise RuntimeError("No itinerary solution found!")
    cost, path = best
    return f"{cost}|{','.join(str(x) for x in path)}"

def solve_cold_constellation(cat_j, plt_j):
    import math
    stars = {sid: (x, y) for sid, x, y in cat_j["stars"]}
    star_list = [(sid, x, y) for sid, x, y in cat_j["stars"]]
    det = [tuple(p) for p in plt_j["detected_stars"]]
    fid = [tuple(p) for p in plt_j["fiducials"]]
    pf_ids = plt_j["possible_fiducial_ids"]
    n_genuine = plt_j["genuine_stars"]
    smin, smax = plt_j["scale_bounds"]
    tol = plt_j["matching_tolerance"]
    tol2 = tol * tol

    # Pick the two most-separated fiducials
    best_pair = None
    best_d2 = -1
    for i in range(len(fid)):
        for k in range(i + 1, len(fid)):
            dx = fid[k][0] - fid[i][0]
            dy = fid[k][1] - fid[i][1]
            d2 = dx * dx + dy * dy
            if d2 > best_d2:
                best_d2 = d2
                best_pair = (i, k)
    fi, fk = best_pair
    fd = math.sqrt(best_d2)
    f0x, f0y = fid[fi]
    f1x, f1y = fid[fk]
    dfx, dfy = f1x - f0x, f1y - f0y

    def fit_similarity(src_pts, dst_pts):
        # Fit dst = [[a, -b], [b, a]] * src + [tx, ty] in least squares
        n = len(src_pts)
        mx = sum(p[0] for p in src_pts) / n
        my = sum(p[1] for p in src_pts) / n
        ux = sum(p[0] for p in dst_pts) / n
        uy = sum(p[1] for p in dst_pts) / n
        num_a = 0.0
        num_b = 0.0
        den = 0.0
        for (sx, sy), (dx, dy) in zip(src_pts, dst_pts):
            xs, ys = sx - mx, sy - my
            xd, yd = dx - ux, dy - uy
            num_a += xs * xd + ys * yd
            num_b += xs * yd - ys * xd
            den += xs * xs + ys * ys
        if den == 0:
            return None
        a = num_a / den
        b = num_b / den
        tx = ux - (a * mx - b * my)
        ty = uy - (b * mx + a * my)
        return a, b, tx, ty

    pf_pts = [(sid, stars[sid][0], stars[sid][1]) for sid in pf_ids]

    def apply_t(x, y, flip, a, b, tx, ty):
        if flip:
            y = -y
        return a * x - b * y + tx, b * x + a * y + ty

    for flip in (False, True):
        # Prepare flipped possible fiducial coords
        pf_flip = [(sid, x, -y if flip else y) for sid, x, y in pf_pts]
        for i in range(len(pf_flip)):
            s0id, s0x, s0y = pf_flip[i]
            for k in range(len(pf_flip)):
                if i == k:
                    continue
                s1id, s1x, s1y = pf_flip[k]
                dsx, dsy = s1x - s0x, s1y - s0y
                ds2 = dsx * dsx + dsy * dsy
                if ds2 == 0:
                    continue
                ds = math.sqrt(ds2)
                sc = fd / ds
                if not (smin - 0.02 <= sc <= smax + 0.02):
                    continue
                # Exact 2-point similarity
                a = (dsx * dfx + dsy * dfy) / ds2
                b = (dsx * dfy - dsy * dfx) / ds2
                tx = f0x - (a * s0x - b * s0y)
                ty = f0y - (b * s0x + a * s0y)

                # Check all 5 fiducials against pf_flip
                matched_fid = {}
                ok = True
                for f_idx, (fx, fy) in enumerate(fid):
                    best_s = None
                    best_sd2 = (tol + 3.0) ** 2
                    for sid, sx, sy in pf_flip:
                        px = a * sx - b * sy + tx
                        py = b * sx + a * sy + ty
                        d2 = (px - fx) ** 2 + (py - fy) ** 2
                        if d2 <= best_sd2:
                            best_sd2 = d2
                            best_s = sid
                    if best_s is None or best_s in matched_fid.values():
                        ok = False
                        break
                    matched_fid[f_idx] = best_s
                if not ok:
                    continue

                # Refine with least squares on the 5 fiducials
                src_5 = [(stars[matched_fid[fi_]][0], -stars[matched_fid[fi_]][1] if flip else stars[matched_fid[fi_]][1]) for fi_ in range(len(fid))]
                fit = fit_similarity(src_5, fid)
                if fit is None:
                    continue
                a, b, tx, ty = fit
                scale = math.hypot(a, b)
                if not (smin <= scale <= smax):
                    continue

                # Verify all 5 fiducials within tol
                fid_ok = True
                for f_idx, (fx, fy) in enumerate(fid):
                    sx, sy = src_5[f_idx]
                    px = a * sx - b * sy + tx
                    py = b * sx + a * sy + ty
                    if (px - fx) ** 2 + (py - fy) ** 2 > tol2:
                        fid_ok = False
                        break
                if not fid_ok:
                    continue

                # Match all 1100 catalog stars against 98 detected stars using spatial hash
                cell = max(tol * 2.0, 8.0)
                grid = defaultdict(list)
                for di, (dx, dy) in enumerate(det):
                    grid[(int(math.floor(dx / cell)), int(math.floor(dy / cell)))].append((di, dx, dy))

                matched_stars = []
                used_det = set()
                for sid, sx, sy in star_list:
                    if flip:
                        sy = -sy
                    px = a * sx - b * sy + tx
                    py = b * sx + a * sy + ty
                    gx, gy = int(math.floor(px / cell)), int(math.floor(py / cell))
                    best_di = None
                    best_d2 = tol2
                    for ox in (-1, 0, 1):
                        for oy in (-1, 0, 1):
                            for di, dx, dy in grid.get((gx + ox, gy + oy), ()):
                                d2 = (px - dx) ** 2 + (py - dy) ** 2
                                if d2 <= best_d2:
                                    best_d2 = d2
                                    best_di = di
                    if best_di is not None:
                        matched_stars.append((sid, best_di, best_d2))
                        used_det.add(best_di)

                print(f"  Candidate! flip={flip} scale={scale:.6f} fid={sorted(matched_fid.values())} matched={len(matched_stars)} unique_det={len(used_det)}")
                if len(matched_stars) == n_genuine and len(used_det) == n_genuine:
                    fid_ids = sorted(matched_fid.values())
                    gen_ids = sorted(x[0] for x in matched_stars)
                    # Sanity check: refine on all 42+5 points
                    return f"{','.join(gen_ids)}|{','.join(fid_ids)}"

    raise RuntimeError("No cold constellation solution found!")

def solve_drifted_clocks(j):
    from fractions import Fraction
    import math
    by_ch = defaultdict(list)
    for ch, t, y in j["tie_points"]:
        by_ch[ch].append((t, y))
    target_sha = j.get("answer_sha256")

    def fit_quad(pts):
        (x0, y0), (x1, y1), (x2, y2) = pts
        # Lagrange interpolation exact
        if x0 == x1 or x0 == x2 or x1 == x2:
            return None
        f0 = Fraction(y0, (x0 - x1) * (x0 - x2))
        f1 = Fraction(y1, (x1 - x0) * (x1 - x2))
        f2 = Fraction(y2, (x2 - x0) * (x2 - x1))
        a = f0 + f1 + f2
        b = -(f0 * (x1 + x2) + f1 * (x0 + x2) + f2 * (x0 + x1))
        c = f0 * x1 * x2 + f1 * x0 * x2 + f2 * x0 * x1
        if a.denominator == 1 and b.denominator == 1 and c.denominator == 1 and a.numerator > 0:
            return (a.numerator, b.numerator, c.numerator)
        return None

    models = {}
    for ch, pts in by_ch.items():
        best_m = None
        best_in = -1
        m = len(pts)
        for i in range(m):
            for k in range(i + 1, m):
                for l in range(k + 1, m):
                    quad = fit_quad((pts[i], pts[k], pts[l]))
                    if quad is None:
                        continue
                    a, b, c = quad
                    inl = sum(1 for t, y in pts if a * t * t + b * t + c == y)
                    if inl > best_in:
                        best_in = inl
                        best_m = quad
                        if inl == m:
                            break
                if best_in == m:
                    break
            if best_in == m:
                break
        if best_m is None:
            raise RuntimeError(f"Could not fit quadratic for channel {ch}")
        models[ch] = best_m

    out = []
    for ch, ty in j["targets"]:
        a, b, c = models[ch]
        # Solve a*t^2 + b*t + (c - ty) = 0
        disc = b * b - 4 * a * (c - ty)
        if disc < 0:
            raise RuntimeError(f"Negative disc for ch {ch}")
        sd = math.isqrt(disc)
        if sd * sd != disc:
            raise RuntimeError(f"Non-square disc for ch {ch}")
        roots = []
        for s in (sd, -sd):
            num = -b + s
            if num % (2 * a) == 0:
                r = num // (2 * a)
                if 0 <= r < 100000:
                    roots.append(r)
        assert len(set(roots)) == 1, f"Ambiguous roots {roots} for ch {ch}"
        out.append(str(roots[0]))

    cand = ",".join(out)
    if target_sha:
        assert hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha, "SHA256 mismatch for clocks!"
        print(f"  Drifted Clocks SHA256 MATCHED! ({target_sha[:16]}...)")
    return cand

def solve_reservoir_relay(j):
    n = j["nodes"]
    demand = j["demand"]
    edges = j["edges"]
    src = 0
    sink = n - 1

    # Min-cost max-flow graph: list of [to, cap, cost, rev_idx, edge_id_or_None]
    g = [[] for _ in range(n)]
    orig = []  # (u, idx, eid, orig_cap)
    for eid, u, v, cap, cost in edges:
        idx_u = len(g[u])
        idx_v = len(g[v])
        g[u].append([v, cap, cost, idx_v, eid])
        g[v].append([u, 0, -cost, idx_u, None])
        orig.append((u, idx_u, eid, cap))

    total_flow = 0
    total_cost = 0
    INF = 10**30

    while total_flow < demand:
        dist = [INF] * n
        in_q = [False] * n
        prev_n = [-1] * n
        prev_e = [-1] * n
        dist[src] = 0
        q = deque([src])
        in_q[src] = True
        while q:
            u = q.popleft()
            in_q[u] = False
            for ei, (v, cap, cost, rev, _) in enumerate(g[u]):
                if cap > 0 and dist[u] + cost < dist[v]:
                    dist[v] = dist[u] + cost
                    prev_n[v] = u
                    prev_e[v] = ei
                    if not in_q[v]:
                        q.append(v)
                        in_q[v] = True
        if dist[sink] == INF:
            raise RuntimeError("Cannot reach demand in reservoir relay!")
        push = demand - total_flow
        v = sink
        while v != src:
            u = prev_n[v]
            ei = prev_e[v]
            push = min(push, g[u][ei][1])
            v = u
        v = sink
        while v != src:
            u = prev_n[v]
            ei = prev_e[v]
            rev = g[u][ei][3]
            g[u][ei][1] -= push
            g[v][rev][1] += push
            v = u
        total_flow += push
        total_cost += push * dist[sink]

    used = []
    for u, idx_u, eid, orig_cap in orig:
        rem = g[u][idx_u][1]
        flow = orig_cap - rem
        if flow > 0:
            used.append((eid, flow))
    used.sort(key=lambda x: x[0])
    return f"{total_cost}|{','.join(f'{eid}:{fl}' for eid, fl in used)}"

def solve_perspective_survey(j):
    from fractions import Fraction
    control = j["control"]
    px, py = Fraction(j["photograph"][0]), Fraction(j["photograph"][1])
    target_sha = j.get("answer_sha256")

    def solve_lin(A, b):
        # Exact Gaussian elimination over Fraction
        n = len(b)
        M = [list(A[i]) + [b[i]] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if M[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            pv = M[col][col]
            for c in range(col, n + 1):
                M[col][c] /= pv
            for r in range(n):
                if r != col and M[r][col] != 0:
                    f = M[r][col]
                    for c in range(col, n + 1):
                        M[r][c] -= f * M[col][c]
        return [M[i][n] for i in range(n)]

    pts = [(Fraction(x), Fraction(y), Fraction(u), Fraction(v)) for x, y, u, v in control]
    # RANSAC with 4 points
    rng = random.Random(123)
    best_h = None
    best_inl = -1
    for _ in range(300):
        sample = rng.sample(pts, 4)
        # u*(g*x + h*y + 101) = a*x + b*y + c
        # v*(g*x + h*y + 101) = d*x + e*y + f
        A = []
        rhs = []
        for x, y, u, v in sample:
            A.append([x, y, Fraction(1), Fraction(0), Fraction(0), Fraction(0), -u * x, -u * y])
            rhs.append(u * 101)
            A.append([Fraction(0), Fraction(0), Fraction(0), x, y, Fraction(1), -v * x, -v * y])
            rhs.append(v * 101)
        sol = solve_lin(A, rhs)
        if sol is None:
            continue
        a, b, c, d, e, f, g, h_ = sol
        inl = 0
        for x, y, u, v in pts:
            den = g * x + h_ * y + 101
            if den != 0 and (a * x + b * y + c) / den == u and (d * x + e * y + f) / den == v:
                inl += 1
        if inl > best_inl:
            best_inl = inl
            best_h = sol
            if inl >= len(pts) - 5:
                break

    a, b, c, d, e, f, g, h_ = best_h
    print(f"  Perspective Survey: inliers={best_inl}/{len(pts)}")
    for x in range(1, 12):
        for y in range(1, 12):
            den = g * x + h_ * y + 101
            if den != 0 and (a * x + b * y + c) / den == px and (d * x + e * y + f) / den == py:
                cand = f"{x},{y}"
                if not target_sha or hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha:
                    print(f"  Perspective Survey SHA256 MATCHED! ({cand})")
                    return cand
    raise RuntimeError("No perspective survey solution found!")

def solve_fragmented_seating(j):
    names = j["names"]
    n = len(names)
    idx_of = {nm: i for i, nm in enumerate(names)}
    adj = [[] for _ in range(n)]
    for c in j["constraints"]:
        a = idx_of[c["a"]]
        b = idx_of[c["b"]]
        k = c["kind"]
        v = c["value"]
        adj[a].append((b, k, v, True))
        adj[b].append((a, k, v, False))

    pos = [-1] * n
    used = 0

    def ok_pair(pa, pb, k, v, forward):
        if k == "distance":
            return abs(pa - pb) == v
        elif k == "gap":
            return abs(pa - pb) >= v
        elif k == "parity":
            return abs(pa - pb) % 2 == v
        elif k == "before":
            return (pa < pb) if forward else (pb < pa)
        raise RuntimeError(f"Unknown constraint kind {k}")

    # MRV backtracking
    def bt(placed):
        if placed == n:
            return True
        best_u = -1
        best_dom = None
        for u in range(n):
            if pos[u] != -1:
                continue
            dom = []
            for p in range(n):
                if (used >> p) & 1:
                    continue
                ok = True
                for b, k, v, fwd in adj[u]:
                    if pos[b] != -1 and not ok_pair(p, pos[b], k, v, fwd):
                        ok = False
                        break
                if ok:
                    dom.append(p)
            if not dom:
                return False
            if best_dom is None or len(dom) < len(best_dom):
                best_dom = dom
                best_u = u
                if len(dom) == 1:
                    break
        for p in best_dom:
            pos[best_u] = p
            if bt_set(placed + 1, p):
                return True
            pos[best_u] = -1
        return False

    def bt_set(placed, p):
        nonlocal used
        used |= (1 << p)
        res = bt(placed)
        used ^= (1 << p)
        return res

    if not bt(0):
        raise RuntimeError("No seating solution found!")
    order = [None] * n
    for i, nm in enumerate(names):
        order[pos[i]] = nm
    return ",".join(order)

def _signed_perms_3d():
    from itertools import permutations, product
    for perm in permutations((0, 1, 2)):
        for signs in product((1, -1), repeat=3):
            yield perm, signs

def _apply_3d(pt, perm, signs, scale=1, trans=(0, 0, 0)):
    return (
        signs[0] * scale * pt[perm[0]] + trans[0],
        signs[1] * scale * pt[perm[1]] + trans[1],
        signs[2] * scale * pt[perm[2]] + trans[2],
    )

def solve_anonymous_scans(j):
    glob = [tuple(p) for p in j["global"]]
    mp = j["matching_points"]
    scans = sorted(j["scans"], key=lambda s: s["id"])
    perms = list(_signed_perms_3d())
    out = []
    for s in scans:
        sid = s["id"]
        pts = [tuple(p) for p in s["points"]]
        found = []
        for perm, signs in perms:
            counts = defaultdict(int)
            for lp in pts:
                tx0 = signs[0] * lp[perm[0]]
                tx1 = signs[1] * lp[perm[1]]
                tx2 = signs[2] * lp[perm[2]]
                for gp in glob:
                    counts[(gp[0] - tx0, gp[1] - tx1, gp[2] - tx2)] += 1
            for trans, c in counts.items():
                if c >= mp:
                    found.append((c, perm, signs, trans))
        assert len(found) == 1 and found[0][0] == mp, f"Scan {sid} matches: {found}"
        _, perm, signs, trans = found[0]
        nums = list(perm) + list(signs) + list(trans)
        out.append(f"{sid}:{','.join(str(x) for x in nums)}")
    return ";".join(out)

def solve_relative_datum(br_j, rc_j):
    from fractions import Fraction
    frames = rc_j["frames"]
    scales = rc_j["scales"]
    gframe = rc_j["global_frame"]
    gen_pair = rc_j["genuine_per_pair"]
    ties = rc_j["ties"]
    perms = list(_signed_perms_3d())

    # Group ties by unordered frame pair
    by_pair = defaultdict(list)
    for t in ties:
        a, b = t["a"], t["b"]
        by_pair[(a, b)].append((tuple(t["a_local"]), tuple(t["b_local"]), t["id"]))
        by_pair[(b, a)].append((tuple(t["b_local"]), tuple(t["a_local"]), t["id"]))

    # Frame transforms: local -> global
    xforms = {gframe: ((0, 1, 2), (1, 1, 1), 1, (0, 0, 0))}
    q = deque([gframe])
    while q:
        fa = q.popleft()
        pa, sa, sca, ta = xforms[fa]
        for fb in frames:
            if fb in xforms:
                continue
            obs = by_pair.get((fa, fb), [])
            if len(obs) < gen_pair:
                continue
            # Transform a_local to global
            ga_pts = [_apply_3d(al, pa, sa, sca, ta) for al, bl, _ in obs]
            best = None
            for perm, signs in perms:
                for scb in scales:
                    counts = defaultdict(int)
                    for gp, (al, bl, _) in zip(ga_pts, obs):
                        rx0 = signs[0] * scb * bl[perm[0]]
                        rx1 = signs[1] * scb * bl[perm[1]]
                        rx2 = signs[2] * scb * bl[perm[2]]
                        counts[(gp[0] - rx0, gp[1] - rx1, gp[2] - rx2)] += 1
                    for trans, c in counts.items():
                        if best is None or c > best[0]:
                            best = (c, perm, signs, scb, trans)
            if best and best[0] >= gen_pair:
                c, perm, signs, scb, trans = best
                xforms[fb] = (perm, signs, scb, trans)
                q.append(fb)
                print(f"  Frame {fb} from {fa}: {c}/{len(obs)} ties, scale={scb}, trans={trans}")

    assert len(xforms) == len(frames), f"Only solved {len(xforms)}/{len(frames)} frames"

    # Identify corrupted tie IDs
    bad_ties = []
    for t in ties:
        pa, sa, sca, ta = xforms[t["a"]]
        pb, sb, scb, tb = xforms[t["b"]]
        ga = _apply_3d(t["a_local"], pa, sa, sca, ta)
        gb = _apply_3d(t["b_local"], pb, sb, scb, tb)
        if ga != gb:
            bad_ties.append(t["id"])
    bad_ties.sort()

    # Transform stations to global coords
    stations = []
    for st in br_j["stations"]:
        pf, sf, scf, tf = xforms[st["frame"]]
        gp = _apply_3d(st["local"], pf, sf, scf, tf)
        stations.append((st["id"], gp[0], gp[1], gp[2], st["squared_range"]))

    bmin, bmax = br_j["bounds"]
    gen_r = br_j["genuine_ranges"]

    def solve_3x3(A, rhs):
        M = [list(A[i]) + [rhs[i]] for i in range(3)]
        for col in range(3):
            piv = None
            for r in range(col, 3):
                if M[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            pv = M[col][col]
            for c in range(col, 4):
                M[col][c] /= pv
            for r in range(3):
                if r != col and M[r][col] != 0:
                    f = M[r][col]
                    for c in range(col, 4):
                        M[r][c] -= f * M[col][c]
        return [M[i][3] for i in range(3)]

    rng = random.Random(7)
    found_beacons = {}
    for _ in range(5000):
        samp = rng.sample(stations, 4)
        _, x0, y0, z0, r0 = samp[0]
        A = []
        rhs = []
        n0 = x0 * x0 + y0 * y0 + z0 * z0
        for _, xi, yi, zi, ri in samp[1:]:
            A.append([Fraction(2 * (xi - x0)), Fraction(2 * (yi - y0)), Fraction(2 * (zi - z0))])
            rhs.append(Fraction(r0 - ri - n0 + xi * xi + yi * yi + zi * zi))
        sol = solve_3x3(A, rhs)
        if sol is None:
            continue
        if all(v.denominator == 1 for v in sol):
            bx, by, bz = sol[0].numerator, sol[1].numerator, sol[2].numerator
            if not (bmin <= bx <= bmax and bmin <= by <= bmax and bmin <= bz <= bmax):
                continue
            if (bx, by, bz) in found_beacons:
                continue
            inl = sum(1 for _, xi, yi, zi, ri in stations if (bx - xi) ** 2 + (by - yi) ** 2 + (bz - zi) ** 2 == ri)
            if inl >= 10:
                found_beacons[(bx, by, bz)] = inl
                print(f"  Beacon candidate {(bx, by, bz)} inliers={inl}")
                if inl == gen_r:
                    break

    true_beacons = [b for b, c in found_beacons.items() if c == gen_r]
    assert len(true_beacons) == 1, f"True beacons: {true_beacons}"
    bx, by, bz = true_beacons[0]
    bad_ranges = sorted(sid for sid, xi, yi, zi, ri in stations if (bx - xi) ** 2 + (by - yi) ** 2 + (bz - zi) ** 2 != ri)
    print(f"  Relative Datum: beacon=({bx},{by},{bz}) bad_ties={len(bad_ties)} bad_ranges={len(bad_ranges)}")
    return f"{bx},{by},{bz}|{','.join(bad_ties)}|{','.join(bad_ranges)}"

def solve_copper_ledger(bal_j, clr_j, mer_j):
    from collections import Counter
    rates = clr_j["rates"]

    def convert(amt, rid):
        n, d = rates[rid]
        return (2 * n * amt + d) // (2 * d)

    # Terminal clock offsets (raw - trusted)
    cal_by_t = defaultdict(list)
    for rec in clr_j["clock_calibration"]:
        cal_by_t[rec["terminal"]].append(rec["raw"] - rec["trusted"])
    offsets = {}
    for term, vals in cal_by_t.items():
        off, cnt = Counter(vals).most_common(1)[0]
        assert cnt == 5, f"Unexpected calibration count for {term}: {Counter(vals)}"
        offsets[term] = off

    # Deduplicate by id
    events = {}
    for e in mer_j["events"]:
        if e["id"] in events:
            assert events[e["id"]] == e
        events[e["id"]] = e

    credits = {}
    for c in clr_j["credits"]:
        if c["id"] in credits:
            assert credits[c["id"]] == c
        credits[c["id"]] = c

    refunds = {}
    for r in mer_j["refunds"]:
        if r["id"] in refunds:
            assert refunds[r["id"]] == r
        refunds[r["id"]] = r

    print(f"  Copper Ledger dedup: events={len(events)} credits={len(credits)} refunds={len(refunds)}")

    # Group payments and credits by (terminal, auth, rate, settled_minor)
    pay_grp = defaultdict(list)
    for e in events.values():
        sm = convert(e["minor"], e["rate"])
        pay_grp[(e["terminal"], e["auth"], e["rate"], sm)].append(e)

    crd_grp = defaultdict(list)
    for c in credits.values():
        ct = c["raw_time"] - offsets[c["terminal"]]
        crd_grp[(c["terminal"], c["auth"], c["rate"], c["settled_minor"])].append((ct, c))

    assert set(pay_grp.keys()) == set(crd_grp.keys()), "Group keys mismatch!"

    bal = dict(bal_j["opening"])
    pay_dest = {}
    pay_info = {}
    for key in pay_grp:
        ps = sorted(pay_grp[key], key=lambda e: (e["time"], e["id"]))
        cs = sorted(crd_grp[key], key=lambda x: (x[0], x[1]["id"]))
        assert len(ps) == len(cs), f"Length mismatch for {key}"
        for e, (ct, c) in zip(ps, cs):
            dt = ct - e["time"]
            assert dt in (0, 1), f"Time diff {dt} for {e['id']} -> {c['id']}"
            src = e["source"]
            dst = c["destination"]
            bal[src] -= e["minor"]
            bal[dst] += c["settled_minor"]
            pay_dest[e["id"]] = dst
            pay_info[e["id"]] = e

    for r in refunds.values():
        pid = r["payment"]
        e = pay_info[pid]
        dst = pay_dest[pid]
        src = e["source"]
        bal[src] += r["minor"]
        bal[dst] -= convert(r["minor"], e["rate"])

    diffs = []
    for acc in sorted(bal.keys()):
        rep = bal_j["reported_close"][acc]
        d = rep - bal[acc]
        if d != 0:
            diffs.append(f"{acc}:{d}")
    print(f"  Copper Ledger diffs: {len(diffs)}")
    assert len(diffs) == 11, f"Expected 11 diffs, got {len(diffs)}: {diffs}"
    return ",".join(diffs)

def solve_coupled_placement(j):
    sites = j["sites"]
    dist = j["distance"]
    plc = j["placement"]
    inter = j["interaction"]
    n = len(sites)

    # Allowed sites per instrument sorted by placement cost ascending
    allowed = []
    min_plc = []
    for i in range(n):
        opts = sorted([(plc[i][s], s) for s in range(n) if plc[i][s] is not None])
        allowed.append([s for _, s in opts])
        min_plc.append(opts[0][0])

    # Precompute min distance between any two distinct sites for quick LB
    min_d = min(dist[a][b] for a in range(n) for b in range(n) if a != b)
    # Precompute fixed lower bound for each remaining pair (i, k)
    suf_min_plc = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_min_plc[i] = suf_min_plc[i + 1] + min_plc[i]

    # Suffix sum of interaction coefficients * min_d for unplaced pairs (i >= idx, k > i)
    suf_pair_lb = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        add = sum(inter[i][k] * min_d for k in range(i + 1, n))
        suf_pair_lb[i] = suf_pair_lb[i + 1] + add

    # For each unplaced i, min distance from site s to any unused site (or just min_d)
    # Order instruments by fewest allowed sites, then highest total interaction
    inst_order = sorted(range(n), key=lambda i: (len(allowed[i]), -sum(inter[i])))
    inv_order = [0] * n
    for pos, i in enumerate(inst_order):
        inv_order[i] = pos

    # Re-index placement and interaction by inst_order
    aplc = [[plc[inst_order[i]][s] for s in range(n)] for i in range(n)]
    ainter = [[inter[inst_order[i]][inst_order[k]] for k in range(n)] for i in range(n)]
    aallowed = [allowed[inst_order[i]] for i in range(n)]
    asuf_plc = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        asuf_plc[i] = asuf_plc[i + 1] + min(aplc[i][s] for s in aallowed[i])
    asuf_pair = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        asuf_pair[i] = asuf_pair[i + 1] + sum(ainter[i][k] * min_d for k in range(i + 1, n))

    # Precompute for each pair (i, k) with i < k, inter[i][k]
    assign = [-1] * n
    used = 0
    best_cost = None
    best_vec = None

    def bt(idx, cur_cost):
        nonlocal best_cost, best_vec, used
        if idx == n:
            if best_cost is None or cur_cost < best_cost:
                best_cost = cur_cost
                # Convert back to original instrument order
                vec = [0] * n
                for p in range(n):
                    vec[inst_order[p]] = assign[p]
                best_vec = tuple(vec)
            return

        if best_cost is not None:
            lb = cur_cost + asuf_plc[idx] + asuf_pair[idx]
            if lb >= best_cost:
                return
            # Stronger LB: for each unplaced instrument k >= idx, add min(plc[k][s] + sum_{p<idx} inter[p][k]*dist[assign[p]][s]) over unused s
            extra_lb = 0
            for k in range(idx, n):
                mk = None
                ak_int = ainter[k]
                ak_plc = aplc[k]
                for s in aallowed[k]:
                    if (used >> s) & 1:
                        continue
                    c = ak_plc[s]
                    for p in range(idx):
                        c += ak_int[p] * dist[assign[p]][s]
                    if mk is None or c < mk:
                        mk = c
                if mk is None:
                    return
                extra_lb += mk
            if cur_cost + extra_lb + asuf_pair[idx] >= best_cost:
                return

        ak_int = ainter[idx]
        ak_plc = aplc[idx]
        # Order candidate sites by incremental cost
        opts = []
        for s in aallowed[idx]:
            if (used >> s) & 1:
                continue
            dc = ak_plc[s]
            for p in range(idx):
                dc += ak_int[p] * dist[assign[p]][s]
            opts.append((dc, s))
        opts.sort()
        for dc, s in opts:
            nc = cur_cost + dc
            if best_cost is not None and nc + asuf_plc[idx + 1] + asuf_pair[idx + 1] >= best_cost:
                continue
            assign[idx] = s
            used |= (1 << s)
            bt(idx + 1, nc)
            used ^= (1 << s)
            assign[idx] = -1

    bt(0, 0)
    if best_cost is None:
        raise RuntimeError("No coupled placement solution found!")
    print(f"  Coupled Placement solved! cost={best_cost} vec={best_vec}")
    return f"{','.join(str(x) for x in best_vec)}|{best_cost}"

def solve_sequence_alignment(j):
    a = j["first"]
    b = j["second"]
    sub = j["substitution"]
    dele = j["deletion"]
    ins = j["insertion"]
    n, m = len(a), len(b)
    # Backward DP so lex tie-breaking on the FIRST operation is exact and O(1)!
    INF = 10**30
    dp = [[INF] * (m + 1) for _ in range(n + 1)]
    op = [[""] * (m + 1) for _ in range(n + 1)]
    dp[n][m] = 0
    for i in range(n, -1, -1):
        for k in range(m, -1, -1):
            if i == n and k == m:
                continue
            best_c = INF
            best_o = ""
            # Order D < I < M so strict < picks lex-smallest first operation
            if i < n:
                c = dele[a[i]] + dp[i + 1][k]
                if c < best_c:
                    best_c = c
                    best_o = "D"
            if k < m:
                c = ins[b[k]] + dp[i][k + 1]
                if c < best_c:
                    best_c = c
                    best_o = "I"
            if i < n and k < m:
                c = sub[a[i]][b[k]] + dp[i + 1][k + 1]
                if c < best_c:
                    best_c = c
                    best_o = "M"
            dp[i][k] = best_c
            op[i][k] = best_o

    ops = []
    i = k = 0
    while i < n or k < m:
        o = op[i][k]
        ops.append(o)
        if o == "D":
            i += 1
        elif o == "I":
            k += 1
        else:
            i += 1
            k += 1
    return f"{dp[0][0]}|{''.join(ops)}"

def solve_sealed_cargo(j):
    weights = j["weights"]
    cap = j["capacity"]
    incomp = j["incompatibilities"]
    n = len(weights)
    bad = [0] * n
    for u, v in incomp:
        bad[u] |= (1 << v)
        bad[v] |= (1 << u)

    full = (1 << n) - 1
    valid = [False] * (1 << n)
    wsum = [0] * (1 << n)
    valid[0] = True
    for mask in range(1, 1 << n):
        lsb = mask & -mask
        i = lsb.bit_length() - 1
        pm = mask ^ lsb
        if valid[pm]:
            nw = wsum[pm] + weights[i]
            if nw <= cap and (bad[i] & pm) == 0:
                valid[mask] = True
                wsum[mask] = nw

    # Group valid masks by lowest set bit
    by_lsb = [[] for _ in range(n)]
    for mask in range(1, 1 << n):
        if valid[mask]:
            lsb = (mask & -mask).bit_length() - 1
            by_lsb[lsb].append(mask)

    # DP: min_bins[mask] = min containers to pack mask
    INF = n + 1
    dp = [INF] * (1 << n)
    dp[0] = 0
    for mask in range(1, 1 << n):
        if valid[mask]:
            dp[mask] = 1
            continue
        lsb = (mask & -mask).bit_length() - 1
        best = INF
        for sub in by_lsb[lsb]:
            if (sub & mask) == sub:
                val = 1 + dp[mask ^ sub]
                if val < best:
                    best = val
        dp[mask] = best

    def mask_to_tuple(m):
        return tuple(i for i in range(n) if (m >> i) & 1)

    # Reconstruct lex-smallest sorted vector of container tuples
    memo_bins = {}
    def get_best(mask):
        if mask == 0:
            return ()
        if mask in memo_bins:
            return memo_bins[mask]
        need = dp[mask]
        lsb = (mask & -mask).bit_length() - 1
        best_sol = None
        for sub in by_lsb[lsb]:
            if (sub & mask) == sub and 1 + dp[mask ^ sub] == need:
                t = mask_to_tuple(sub)
                if best_sol is None or t <= best_sol[0]:
                    cand = (t,) + get_best(mask ^ sub)
                    if best_sol is None or cand < best_sol:
                        best_sol = cand
        memo_bins[mask] = best_sol
        return best_sol

    sol = get_best(full)
    assert len(sol) == dp[full]
    parts = [",".join(str(x) for x in b) for b in sol]
    return f"{dp[full]}|{';'.join(parts)}"

def solve_twelve_notices(j):
    from collections import Counter
    M = 10007
    target_sha = j.get("answer_sha256")
    cal_by_c = defaultdict(list)
    for clk, g, loc in j["calibration"]:
        cal_by_c[clk].append((g, loc))

    models = {}
    for clk, pts in cal_by_c.items():
        best = None
        for a in range(2, 8):
            cnt = Counter((loc - a * g) % M for g, loc in pts)
            b, c = cnt.most_common(1)[0]
            if best is None or c > best[0]:
                best = (c, a, b)
        models[clk] = (best[1], best[2])
        print(f"  Clock {clk}: a={best[1]} b={best[2]} inliers={best[0]}/{len(pts)}")

    ev_ticks = defaultdict(list)
    for clk, eid, loc in j["logs"]:
        a, b = models[clk]
        t = ((loc - b) * pow(a, -1, M)) % M
        if 1000 <= t <= 4000:
            ev_ticks[eid].append(t)

    events = []
    for eid, ts in ev_ticks.items():
        t, c = Counter(ts).most_common(1)[0]
        events.append((t, eid, c))
    events.sort()
    cand = ",".join(eid for _, eid, _ in events)
    if target_sha:
        assert hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha, f"SHA mismatch! got {len(events)} events"
        print(f"  Twelve Notices SHA256 MATCHED! ({len(events)} events)")
    return cand

def solve_red_dispatch(j):
    jobs = j["jobs"]
    crews = j["crews"]
    fees = j["fees"]
    init_tr = j["initial_travel"]
    tr_time = j["transfer_time"]
    tr_fee = j["transfer_fee"]
    tr_chg = j["travel_charge"]
    nc = len(crews)
    nj = len(jobs)

    # Precompute valid ordered pairs (j1, j2) for each crew
    crew_opts = []
    for ci in range(nc):
        opts = []
        ready = crews[ci]["ready"]
        for j1 in range(nj):
            f1 = fees[ci][j1]
            if f1 is None:
                continue
            jb1 = jobs[j1]
            s1 = max(jb1["earliest"], ready + init_tr[ci][j1])
            e1 = s1 + jb1["duration"]
            if e1 > jb1["latest_finish"]:
                continue
            r1 = (((1 << e1) - 1) ^ ((1 << s1) - 1)) if jb1["equipment"] else 0
            for j2 in range(nj):
                if j1 == j2:
                    continue
                f2 = fees[ci][j2]
                if f2 is None:
                    continue
                jb2 = jobs[j2]
                s2 = max(jb2["earliest"], e1 + tr_time[j1][j2])
                e2 = s2 + jb2["duration"]
                if e2 > jb2["latest_finish"]:
                    continue
                r2 = (((1 << e2) - 1) ^ ((1 << s2) - 1)) if jb2["equipment"] else 0
                if r1 & r2:
                    continue
                cost = f1 + f2 + tr_fee[j1][j2] + init_tr[ci][j1] * tr_chg
                jmask = (1 << j1) | (1 << j2)
                rmask = r1 | r2
                opts.append((cost, j1, j2, jmask, rmask))
        opts.sort()
        crew_opts.append(opts)

    suf_min = [0] * (nc + 1)
    for ci in range(nc - 1, -1, -1):
        suf_min[ci] = suf_min[ci + 1] + crew_opts[ci][0][0]

    best_cost = None
    best_vec = None
    cur = [None] * nc

    def bt(ci, used_j, used_r, cost):
        nonlocal best_cost, best_vec
        if ci == nc:
            vec = tuple(cur)
            if best_cost is None or cost < best_cost or (cost == best_cost and vec < best_vec):
                best_cost = cost
                best_vec = vec
            return
        if best_cost is not None and cost + suf_min[ci] > best_cost:
            return
        for c, j1, j2, jm, rm in crew_opts[ci]:
            if best_cost is not None and cost + c + suf_min[ci + 1] > best_cost:
                break
            if (used_j & jm) or (used_r & rm):
                continue
            cur[ci] = (j1, j2)
            bt(ci + 1, used_j | jm, used_r | rm, cost + c)
            cur[ci] = None

    bt(0, 0, 0, 0)
    if best_cost is None:
        raise RuntimeError("No red dispatch solution found!")
    parts = [f"{crews[ci]['id']}:{jobs[best_vec[ci][0]]['id']}>{jobs[best_vec[ci][1]]['id']}" for ci in range(nc)]
    parts.append(str(best_cost))
    return "|".join(parts)

def solve_line_of_sight(j):
    from fractions import Fraction
    rays = j["rays"]  # [id, [ox, oy, oz], [dx, dy, dz]]
    target_sha = j.get("answer_sha256")

    def intersect_pair(r1, r2):
        # Solve p1 + t*d1 = p2 + u*d2 using any 2x2 independent coordinate pair
        p1, d1 = r1[1], r1[2]
        p2, d2 = r2[1], r2[2]
        for i, k in ((0, 1), (0, 2), (1, 2)):
            det = d1[i] * (-d2[k]) - (-d2[i]) * d1[k]
            if det != 0:
                rhs_i = p2[i] - p1[i]
                rhs_k = p2[k] - p1[k]
                t = Fraction(rhs_i * (-d2[k]) - (-d2[i]) * rhs_k, det)
                u = Fraction(d1[i] * rhs_k - rhs_i * d1[k], det)
                if t >= 0 and u >= 0:
                    # Check 3rd axis
                    m = 3 - i - k
                    if p1[m] + t * d1[m] == p2[m] + u * d2[m]:
                        pt = (p1[0] + t * d1[0], p1[1] + t * d1[1], p1[2] + t * d1[2])
                        if all(v.denominator == 1 for v in pt):
                            return (pt[0].numerator, pt[1].numerator, pt[2].numerator)
                return None
        return None

    def on_ray_forward(r, pt):
        p, d = r[1], r[2]
        t_val = None
        for i in range(3):
            diff = pt[i] - p[i]
            if d[i] == 0:
                if diff != 0:
                    return False
            else:
                if diff % d[i] != 0:
                    return False
                t = diff // d[i]
                if t < 0:
                    return False
                if t_val is None:
                    t_val = t
                elif t != t_val:
                    return False
        return True

    found = {}
    for i in range(len(rays)):
        for k in range(i + 1, len(rays)):
            pt = intersect_pair(rays[i], rays[k])
            if pt is None or pt in found:
                continue
            inl = [r[0] for r in rays if on_ray_forward(r, pt)]
            if len(inl) >= 10:
                found[pt] = inl
                print(f"  Ray intersection {pt}: {len(inl)} rays")

    for pt, inl in found.items():
        if len(inl) == 18:
            inl_set = set(inl)
            bad = sorted(r[0] for r in rays if r[0] not in inl_set)
            cand = f"{pt[0]},{pt[1]},{pt[2]}|{','.join(bad)}"
            if not target_sha or hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha:
                print(f"  Line of Sight SHA256 MATCHED! ({pt})")
                return cand
    raise RuntimeError("No line of sight solution found!")

def solve_blackout_timetable(ge_j, net_j):
    pmin, pmax = ge_j["period_range"]
    gates = {}
    for g in ge_j["gates"]:
        tag = g["gate"]
        obs = g["observations"]
        # Find (p, a, s) minimizing mismatches (expect exact unique minimum matching false count)
        best = []
        best_err = 10**9
        for p in range(pmin, pmax + 1):
            for a in range(p):
                for s in range(1, p):
                    err = 0
                    for t, v in obs:
                        pred = 1 if ((t - a) % p) < s else 0
                        if pred != v:
                            err += 1
                            if err > best_err:
                                break
                    if err < best_err:
                        best_err = err
                        best = [(p, a, s)]
                    elif err == best_err:
                        best.append((p, a, s))
        print(f"  Gate {tag}: best_err={best_err} matches={best}")
        assert len(best) == 1, f"Ambiguous gate {tag}: {best}"
        gates[tag] = best[0]

    # Build equivalent network dict for solve_curfew_network
    new_edges = []
    for eid, u, v, toll, dur, eng, risk, col, gtag in net_j["edges"]:
        p, a, s = gates[gtag]
        new_edges.append([eid, u, v, toll, dur, eng, risk, col, p, a, s])
    new_net = dict(net_j)
    new_net["edges"] = new_edges
    route_ans = solve_curfew_network(new_net)
    gate_str = ";".join(f"{tag}:{gates[tag][0]},{gates[tag][1]},{gates[tag][2]}" for tag in sorted(gates.keys()))
    return f"{gate_str}|{route_ans}"

def solve_alias_notebooks(j):
    locs = j["locations"]
    aliases = j["aliases"]
    target_sha = j.get("answer_sha256")
    n = len(locs)

    # Edge (a_idx, l_idx) iff exactly 19 matches (11 false)
    adj = []
    for aid, asig in aliases:
        opts = []
        for li, (lid, lsig) in enumerate(locs):
            m = sum(1 for x, y in zip(asig, lsig) if x == y)
            if m == 19:
                opts.append(li)
        adj.append(opts)

    match = [-1] * n
    used = 0
    order = sorted(range(n), key=lambda i: len(adj[i]))

    def bt(idx):
        nonlocal used
        if idx == n:
            return True
        ai = order[idx]
        for li in adj[ai]:
            if (used >> li) & 1:
                continue
            match[ai] = li
            used |= (1 << li)
            if bt(idx + 1):
                return True
            used ^= (1 << li)
            match[ai] = -1
        return False

    assert bt(0), "No alias notebook matching found!"
    cand = ",".join(locs[match[ai]][0] for ai in range(n))
    if target_sha:
        assert hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha, "SHA256 mismatch on alias notebooks!"
        print(f"  Alias Notebooks SHA256 MATCHED!")
    return cand

def solve_anisotropic_survey(j):
    base = j["base"]
    unlab = j["unlabelled"]
    target_sha = j.get("answer_sha256")
    for swap in (False, True):
        for sx in range(2, 7):
            for sy in range(2, 7):
                counts = defaultdict(list)
                for lbl, bx, by in base:
                    if swap:
                        tx, ty = by * sx, bx * sy
                    else:
                        tx, ty = bx * sx, by * sy
                    for ux, uy in unlab:
                        counts[(ux - tx, uy - ty)].append(lbl)
                for trans, lbls in counts.items():
                    if len(lbls) >= 23:
                        cand = ",".join(sorted(lbls))
                        if not target_sha or hashlib.sha256(cand.encode("utf-8")).hexdigest() == target_sha:
                            print(f"  Anisotropic Survey SHA256 MATCHED! swap={swap} sx={sx} sy={sy} trans={trans} n={len(lbls)}")
                            return cand
    raise RuntimeError("No anisotropic survey match found!")
