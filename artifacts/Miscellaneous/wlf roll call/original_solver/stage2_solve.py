import base64
import csv
import hashlib
import io
import json
import os
import struct
import zlib

csv.field_size_limit(10**7)

STAGE2_CSV = '/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/WLF Roll Call.csv'
CACHE_FILE = '/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/stage2_cache.json'
DISPATCH = 'DISPATCH-401A2A1E84018525306FDEF2CA79570BDF68DC09BB695500'

def load_archives():
    archives = {}
    with open(STAGE2_CSV, 'r', encoding='utf-8') as f:
        r = csv.reader(f)
        next(r)
        for row in r:
            t, idx, val = row
            if t == 'archive':
                seq, part, total = map(int, idx.split(':'))
                archives.setdefault(seq, {})[part] = val
    return {seq: ''.join(parts[p] for p in sorted(parts)) for seq, parts in archives.items()}

def decrypt_stage(domain, seq, prev_text, b64_data):
    ct = base64.b64decode(b64_data)
    inp = domain.encode('ascii') + struct.pack('>I', seq) + prev_text.encode('utf-8')
    stream = hashlib.shake_256(inp).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, stream))
    return zlib.decompress(comp).decode('utf-8')

def parse_records(csv_text):
    f = io.StringIO(csv_text)
    r = csv.reader(f)
    header = next(r)
    recs = []
    for row in r:
        recs.append({
            'record': int(row[0]),
            'name': row[1],
            'specification': row[2],
            'observations': json.loads(row[3]),
        })
    return recs

# --- SOLVERS ---

def solve_state_bus(obs_list):
    data = obs_list[0]['json']
    probes = data['probes']
    target = data['target']
    expected_sha = data.get('answer_sha256')
    trans = {}
    for st, inp, out, nxt in probes:
        trans[(st, out)] = (inp, nxt)
    st = 0
    inps = []
    for out in target:
        inp, nxt = trans[(st, out)]
        inps.append(str(inp))
        st = nxt
    ans = ''.join(inps)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "State Bus SHA mismatch!"
    return ans

def edit_dist_le2(a, b):
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return False
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        if min(curr) > 2:
            return False
        prev = curr
    return prev[lb] <= 2

def solve_scarred_inscription(obs_list):
    data = obs_list[0]['json']
    L = data['original_length']
    records = sorted(data['records'], key=lambda x: x['index'])
    results = []
    for rec in records:
        copies = rec['copies']
        crc = rec['crc32']
        # Align each copy to length L by removing/inserting 1 char, then take majority vote per position
        # Each copy underwent 1 sub + 1 ins OR 1 del.
        # Actually, for each copy of length L+1, we can align using LCS/DP against another copy, OR
        # build position-wise majority using a simple progressive consensus:
        # First try matching pairs via DP alignment
        def align_to_ref(ref, s):
            # Returns aligned string of length len(ref) using global alignment
            n, m = len(ref), len(s)
            dp = [[0] * (m + 1) for _ in range(n + 1)]
            for i in range(1, n + 1):
                dp[i][0] = i
            for j in range(1, m + 1):
                dp[0][j] = j
            for i in range(1, n + 1):
                for j in range(1, m + 1):
                    c = 0 if ref[i - 1] == s[j - 1] else 1
                    dp[i][j] = min(dp[i - 1][j - 1] + c, dp[i - 1][j] + 1, dp[i][j - 1] + 1)
            out = [''] * n
            i, j = n, m
            while i > 0 or j > 0:
                if i > 0 and j > 0 and dp[i][j] == dp[i - 1][j - 1] + (0 if ref[i - 1] == s[j - 1] else 1):
                    out[i - 1] = s[j - 1]
                    i -= 1
                    j -= 1
                elif i > 0 and dp[i][j] == dp[i - 1][j] + 1:
                    out[i - 1] = '?'
                    i -= 1
                else:
                    j -= 1
            return out

        from collections import Counter
        # Pick initial ref by trying copies of length L+1 with single char deleted, or just align against each copy
        found = None
        for ref_s in copies:
            if len(ref_s) == L:
                cand_ref = ref_s
                votes = [Counter() for _ in range(L)]
                for s in copies:
                    al = align_to_ref(cand_ref, s)
                    for i, ch in enumerate(al):
                        if ch != '?':
                            votes[i][ch] += 1
                cand = ''.join(v.most_common(1)[0][0] for v in votes)
                if (zlib.crc32(cand.encode()) & 0xFFFFFFFF) == crc:
                    found = cand
                    break
        if found is None:
            # Try deleting each single char from a copy of length L+1
            for s0 in copies:
                if len(s0) == L + 1:
                    for del_i in range(len(s0)):
                        cand_ref = s0[:del_i] + s0[del_i + 1:]
                        votes = [Counter() for _ in range(L)]
                        for s in copies:
                            al = align_to_ref(cand_ref, s)
                            for i, ch in enumerate(al):
                                if ch != '?':
                                    votes[i][ch] += 1
                        cand = ''.join(v.most_common(1)[0][0] for v in votes)
                        if (zlib.crc32(cand.encode()) & 0xFFFFFFFF) == crc:
                            found = cand
                            break
                    if found:
                        break
        assert found is not None, f"Could not recover inscription {rec['index']}"
        assert all(edit_dist_le2(found, s) for s in copies)
        results.append(found)
    return ''.join(results)

def solve_sealed_cargo(obs_list):
    data = obs_list[0]['json']
    weights = data['weights']
    cap = data['capacity']
    n = len(weights)
    bad = [0] * n
    for u, v in data['incompatibilities']:
        bad[u] |= (1 << v)
        bad[v] |= (1 << u)

    # Generate all valid non-empty subsets (as bitmasks)
    full = (1 << n) - 1
    valid_bins = []
    # Also map item -> valid bins containing item as lowest set bit
    by_min = [[] for _ in range(n)]
    for mask in range(1, 1 << n):
        w = 0
        ok = True
        m = mask
        while m:
            lsb = m & -m
            i = lsb.bit_length() - 1
            w += weights[i]
            if w > cap or (bad[i] & mask):
                ok = False
                break
            m ^= lsb
        if ok:
            min_i = (mask & -mask).bit_length() - 1
            by_min[min_i].append(mask)

    # Find minimum container count using iterative deepening on k
    # First get valid_bins for each min_i sorted by descending popcount
    for i in range(n):
        by_min[i].sort(key=lambda m: (-m.bit_count(), tuple(j for j in range(n) if (m >> j) & 1)))

    def find_any(rem, k):
        if rem == 0:
            return []
        if k == 0:
            return None
        # Lower bound by weight
        w_rem = 0
        m = rem
        while m:
            lsb = m & -m
            w_rem += weights[lsb.bit_length() - 1]
            m ^= lsb
        if w_rem > k * cap:
            return None
        first = (rem & -rem).bit_length() - 1
        for bm in by_min[first]:
            if (bm & rem) == bm:
                res = find_any(rem ^ bm, k - 1)
                if res is not None:
                    return [bm] + res
        return None

    min_k = 1
    lb = (sum(weights) + cap - 1) // cap
    min_k = lb
    while find_any(full, min_k) is None:
        min_k += 1

    # Now find lex-smallest complete vector for k = min_k
    # Sort bins by their tuple of indices (lexicographically)
    for i in range(n):
        by_min[i].sort(key=lambda m: tuple(j for j in range(n) if (m >> j) & 1))

    # Since each bin in the sorted list is uniquely ordered by its minimum element,
    # picking by_min[first] in lex order guarantees the FIRST solution found is lex-smallest!
    def find_lex(rem, k):
        if rem == 0:
            return []
        if k == 0:
            return None
        w_rem = 0
        m = rem
        while m:
            lsb = m & -m
            w_rem += weights[lsb.bit_length() - 1]
            m ^= lsb
        if w_rem > k * cap:
            return None
        first = (rem & -rem).bit_length() - 1
        for bm in by_min[first]:
            if (bm & rem) == bm:
                res = find_lex(rem ^ bm, k - 1)
                if res is not None:
                    return [bm] + res
        return None

    sol = find_lex(full, min_k)
    assert sol is not None
    containers = [','.join(str(j) for j in range(n) if (bm >> j) & 1) for bm in sol]
    return f"{min_k}|{';'.join(containers)}"

def solve_cipher_cages(obs_list):
    data = obs_list[0]['json']
    n = data['size']
    cages = data['cages']
    givens = data.get('givens', [])

    grid = [0] * (n * n)
    rm = [0] * n
    cm = [0] * n
    full = (1 << (n + 1)) - 2  # bits 1..n

    cell_cage = [-1] * (n * n)
    for ci, cg in enumerate(cages):
        for cell in cg['cells']:
            cell_cage[cell] = ci
        if len(cg['cells']) == 1:
            cell = cg['cells'][0]
            v = cg['sum']
            r, c = divmod(cell, n)
            grid[cell] = v
            rm[r] |= (1 << v)
            cm[c] |= (1 << v)

    for cell, v in givens:
        r, c = divmod(cell, n)
        grid[cell] = v
        rm[r] |= (1 << v)
        cm[c] |= (1 << v)

    def get_dom(cell):
        if grid[cell] != 0:
            return 1 << grid[cell]
        r, c = divmod(cell, n)
        dom = full & ~(rm[r] | cm[c])
        if dom == 0:
            return 0
        ci = cell_cage[cell]
        if ci != -1:
            cg = cages[ci]
            s = 0
            unk_cells = []
            for j in cg['cells']:
                if grid[j] != 0:
                    s += grid[j]
                elif j != cell:
                    unk_cells.append(j)
            rem = cg['sum'] - s
            if not unk_cells:
                if 1 <= rem <= n:
                    dom &= (1 << rem)
                else:
                    return 0
            else:
                lo_sum = 0
                hi_sum = 0
                for j in unk_cells:
                    rj, cj = divmod(j, n)
                    dj = full & ~(rm[rj] | cm[cj])
                    if dj == 0:
                        return 0
                    lo_sum += (dj & -dj).bit_length() - 1
                    hi_sum += dj.bit_length() - 1
                min_v = rem - hi_sum
                max_v = rem - lo_sum
                if min_v > n or max_v < 1:
                    return 0
                range_mask = 0
                for v in range(max(1, min_v), min(n, max_v) + 1):
                    range_mask |= (1 << v)
                dom &= range_mask
        return dom

    sols = []

    def bt():
        best_cell = None
        best_dom = 0
        best_cnt = n + 1
        # Quick propagate forced singles on a trail
        trail = []
        ok = True
        changed = True
        while changed and ok:
            changed = False
            for cell in range(n * n):
                if grid[cell] != 0:
                    continue
                d = get_dom(cell)
                if d == 0:
                    ok = False
                    break
                if (d & (d - 1)) == 0:
                    v = d.bit_length() - 1
                    r, c = divmod(cell, n)
                    grid[cell] = v
                    rm[r] |= d
                    cm[c] |= d
                    trail.append((cell, r, c, d))
                    changed = True
        if ok:
            # Verify all completed cages
            for cg in cages:
                if all(grid[j] != 0 for j in cg['cells']):
                    if sum(grid[j] for j in cg['cells']) != cg['sum']:
                        ok = False
                        break
        if ok:
            for cell in range(n * n):
                if grid[cell] == 0:
                    d = get_dom(cell)
                    if d == 0:
                        ok = False
                        break
                    cnt = d.bit_count()
                    if cnt < best_cnt:
                        best_cnt = cnt
                        best_cell = cell
                        best_dom = d
        if ok:
            if best_cell is None:
                sols.append(''.join(str(x) for x in grid))
            else:
                r, c = divmod(best_cell, n)
                for v in range(1, n + 1):
                    bit = 1 << v
                    if best_dom & bit:
                        grid[best_cell] = v
                        rm[r] |= bit
                        cm[c] |= bit
                        bt()
                        cm[c] ^= bit
                        rm[r] ^= bit
                        grid[best_cell] = 0
        for cell, r, c, bit in reversed(trail):
            cm[c] ^= bit
            rm[r] ^= bit
            grid[cell] = 0

    bt()
    assert len(sols) == 1, f"Cipher cages: {len(sols)} sols"
    return sols[0]

def solve_fragmented_seating(obs_list):
    data = obs_list[0]['json']
    names = data['names']
    n = len(names)
    idx = {name: i for i, name in enumerate(names)}
    adj = [[] for _ in range(n)]
    for cl in data['constraints']:
        a = idx[cl['a']]
        b = idx[cl['b']]
        k = cl['kind']
        v = cl['value']
        if k == 'distance':
            adj[a].append((b, 'distance', v))
            adj[b].append((a, 'distance', v))
        elif k == 'before':
            adj[a].append((b, 'before', v))
            adj[b].append((a, 'after', v))
        elif k == 'parity':
            adj[a].append((b, 'parity', v))
            adj[b].append((a, 'parity', v))
        elif k == 'gap':
            adj[a].append((b, 'gap', v))
            adj[b].append((a, 'gap', v))
        else:
            raise ValueError(f"Unknown seating kind {k}")

    def ok_pair(pa, pb, kind, v):
        if kind == 'distance':
            return abs(pa - pb) == v
        if kind == 'before':
            return pa < pb
        if kind == 'after':
            return pa > pb
        if kind == 'parity':
            return (abs(pa - pb) & 1) == v
        if kind == 'gap':
            return abs(pa - pb) >= v
        return False

    init_dom = [(1 << n) - 1] * n
    sols = []

    def bt(dom, used):
        # Propagate singletons + arc pruning
        d = dom[:]
        changed = True
        while changed:
            changed = False
            for i in range(n):
                if d[i] == 0:
                    return
                if (d[i] & (d[i] - 1)) == 0:
                    pi = d[i].bit_length() - 1
                    bit = d[i]
                    for j in range(n):
                        if j != i and (d[j] & bit):
                            d[j] ^= bit
                            changed = True
                    for j, kind, v in adj[i]:
                        mask = d[j]
                        new_m = 0
                        m = mask
                        while m:
                            lsb = m & -m
                            pj = lsb.bit_length() - 1
                            if ok_pair(pi, pj, kind, v):
                                new_m |= lsb
                            m ^= lsb
                        if new_m != mask:
                            d[j] = new_m
                            changed = True
        best_i = None
        best_c = n + 1
        for i in range(n):
            c = d[i].bit_count()
            if c == 0:
                return
            if 1 < c < best_c:
                best_c = c
                best_i = i
        if best_i is None:
            # Verify all assigned distinct
            pos = [d[i].bit_length() - 1 for i in range(n)]
            if len(set(pos)) != n:
                return
            for i in range(n):
                for j, kind, v in adj[i]:
                    if not ok_pair(pos[i], pos[j], kind, v):
                        return
            out = [''] * n
            for i, p in enumerate(pos):
                out[p] = names[i]
            sols.append(','.join(out))
            return
        m = d[best_i]
        while m:
            lsb = m & -m
            nd = d[:]
            nd[best_i] = lsb
            bt(nd, used | lsb)
            m ^= lsb

    bt(init_dom, 0)
    assert len(sols) == 1, f"Seating: {len(sols)} sols"
    return sols[0]

def solve_itinerary(obs_list):
    data = obs_list[0]['json']
    costs = data['costs']
    n = len(costs)
    prereq = [0] * n
    for a, b in data['precedence']:
        prereq[b] |= (1 << a)

    # Dijkstra / Held-Karp DP by popcount
    # Track best (cost, path_tuple) for (mask, u)
    INF = 10**18
    dp = {1: {0: (0, (0,))}}
    full = (1 << n) - 1
    target_node = n - 1

    for step in range(1, n):
        nxt_dp = {}
        for mask, nodes in dp.items():
            for u, (cur_c, cur_p) in nodes.items():
                row = costs[u]
                for v in range(n):
                    if (mask >> v) & 1:
                        continue
                    if v == target_node and step < n - 1:
                        continue
                    w = row[v]
                    if w is None:
                        continue
                    if (mask & prereq[v]) != prereq[v]:
                        continue
                    nm = mask | (1 << v)
                    nc = cur_c + w
                    np_ = cur_p + (v,)
                    d = nxt_dp.setdefault(nm, {})
                    prev = d.get(v)
                    if prev is None or nc < prev[0] or (nc == prev[0] and np_ < prev[1]):
                        d[v] = (nc, np_)
        dp = nxt_dp

    best_c, best_p = dp[full][target_node]
    return f"{best_c}|{','.join(str(x) for x in best_p)}"

def solve_walking_survey(obs_list):
    data = obs_list[0]['json']
    base = data['base']
    H = len(base)
    W = len(base[0])
    moves = data['moves']
    obs = data['observations']
    expected_sha = data.get('answer_sha256')
    # D4: 4 rotations x 2 reflections of direction mapping (dx, dy)
    dirs_base = [(1, 0), (0, 1), (-1, 0), (0, -1)]
    d4_maps = []
    for rot in range(4):
        for ref in (False, True):
            m = []
            for d in range(4):
                dd = (4 - d) % 4 if ref else d
                dd = (dd + rot) % 4
                m.append(dirs_base[dd])
            d4_maps.append(m)

    sols = set()
    for dmap in d4_maps:
        for sx in range(W):
            for sy in range(H):
                x, y = sx, sy
                mism = 0
                ok = True
                if base[y][x] != obs[0]:
                    mism += 1
                for i, mv in enumerate(moves):
                    dx, dy = dmap[mv]
                    x += dx
                    y += dy
                    if not (0 <= x < W and 0 <= y < H):
                        ok = False
                        break
                    if base[y][x] != obs[i + 1]:
                        mism += 1
                        if mism > 7:
                            ok = False
                            break
                if ok and mism == 7:
                    ans = f"{sx},{sy}|{x},{y}"
                    if expected_sha is None or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                        sols.add(ans)
    assert len(sols) == 1, f"Walking survey: {len(sols)} sols"
    return next(iter(sols))

def solve_blackout_timetable(obs_list):
    import heapq
    ge = obs_list[0]['json']
    net = obs_list[1]['json']
    p_lo, p_hi = ge['period_range']

    # 1. Infer each gate schedule (period, phase, span)
    gate_sched = {}
    for g in ge['gates']:
        tag = g['gate']
        obs = g['observations']
        faults = g['faults']
        found = []
        for p in range(p_lo, p_hi + 1):
            for a in range(p):
                for s in range(1, p):
                    mism = 0
                    for t, val in obs:
                        pred = 1 if ((t - a) % p) < s else 0
                        if pred != val:
                            mism += 1
                            if mism > faults:
                                break
                    if mism == faults:
                        found.append((p, a, s))
        assert len(found) == 1, f"Gate {tag} ambiguous: {found}"
        gate_sched[tag] = found[0]

    def next_legal(t, tag):
        p, a, s = gate_sched[tag]
        r = (t - a) % p
        if r < s:
            return t
        return t + (p - r)

    nodes = net['nodes']
    node_idx = {name: i for i, name in enumerate(nodes)}
    cp0, cp1 = node_idx[net['checkpoints'][0]], node_idx[net['checkpoints'][1]]
    max_e = net['energy']
    max_r = net['risk']
    deadline = net['deadline']
    permit_color = net['permit_color']
    permit_discount = net['permit_discount']
    change_fee = net['change_fee']
    start = 0
    goal = len(nodes) - 1

    adj = [[] for _ in range(len(nodes))]
    for eid, orig, dest, toll, dur, eng, rsk, col, gtag in net['edges']:
        u, v = node_idx[orig], node_idx[dest]
        adj[u].append((eid, v, toll, dur, eng, rsk, col, gtag))

    # Dijkstra with priority (cost, arr, path_tuple, v_eid)
    # State key for exact dominance: (u, cp_mask, col_mask, last_col, v_state)
    # Store list of non-dominated (cost, arr, eng, rsk) tuples? Since we pop in increasing (cost, arr) order,
    # a previously popped state with same key dominates any new state with (eng >= pe and rsk >= pr and arr >= pa).
    pq = [(0, 0, (start,), '', start, 0, 0, 0, -1, 0)]
    seen_best = {}  # key -> list of (arr, eng, rsk) already popped at <= cost

    best_ans = None
    while pq:
        cost, arr, path, v_eid, u, eng, rsk, cp_mask, last_col, v_state = heapq.heappop(pq)
        if best_ans is not None and (cost, arr, path, v_eid) > best_ans:
            break
        if u == goal:
            if cp_mask == 3 and col_mask == 15:
                pass
        key = (u, cp_mask, path and 0, last_col, v_state)
        # Reconstruct col_mask? Oops, need col_mask in heap tuple!
        break

    # Proper loop with col_mask included
    pq = [(0, 0, (start,), '', start, 0, 0, 0, 0, -1, 0)]
    seen_pareto = {}  # (u, cp_mask, col_mask, last_col, v_state) -> list of (arr, eng, rsk)

    while pq:
        cost, arr, path, v_eid, u, eng, rsk, cp_mask, col_mask, last_col, v_state = heapq.heappop(pq)
        if u == goal and cp_mask == 3 and col_mask == 15 and v_state == 2:
            # First complete valid goal popped from min-heap is optimal!
            sched_str = ';'.join(f"{tag}:{p},{a},{s}" for tag, (p, a, s) in sorted(gate_sched.items()))
            route_str = '>'.join(nodes[i] for i in path)
            return f"{sched_str}|{route_str}|{v_eid}|{cost}|{arr}"

        key = (u, cp_mask, col_mask, last_col, v_state)
        prevs = seen_pareto.get(key)
        dominated = False
        if prevs is not None:
            for pa, pe, pr in prevs:
                if pa <= arr and pe <= eng and pr <= rsk:
                    dominated = True
                    break
            if dominated:
                continue
            prevs.append((arr, eng, rsk))
        else:
            seen_pareto[key] = [(arr, eng, rsk)]

        for eid, v, toll, dur, e_c, r_c, col, gtag in adj[u]:
            ne = eng + e_c
            if ne > max_e:
                continue
            nr = rsk + r_c
            if nr > max_r:
                continue
            dep = next_legal(arr, gtag)
            narr = dep + dur
            if narr > deadline:
                continue
            fee = 0 if (last_col == -1 or last_col == col) else change_fee
            ncm = col_mask | (1 << col)
            ncp = cp_mask
            nv_state = v_state
            # Apply voucher BEFORE or AFTER reaching cp0?
            # Spec: "The first checkpoint grants a voucher used exactly once on a later edge of permit_color"
            if v == cp0:
                ncp |= 1
                if nv_state == 0:
                    nv_state = 1
            if v == cp1:
                ncp |= 2
            # Option 1: don't use voucher on this edge
            heapq.heappush(pq, (cost + toll + fee, narr, path + (v,), v_eid, v, ne, nr, ncp, ncm, col, nv_state))
            # Option 2: use voucher on this edge (if already held BEFORE departing u, and color matches)
            if v_state == 1 and col == permit_color:
                disc_toll = max(0, toll - permit_discount)
                heapq.heappush(pq, (cost + disc_toll + fee, narr, path + (v,), eid, v, ne, nr, ncp, ncm, col, 2))

    raise RuntimeError("No valid route found in Blackout Timetable!")

def solve_twofold_inventory(obs_list):
    from itertools import combinations
    data = obs_list[0]['json']
    items = data['items']
    tm = data['total_mass']
    tf = data['total_flux']
    counts = data['class_counts']

    by_cls = {}
    for x in items:
        by_cls.setdefault(x['class'], []).append(x)

    classes = sorted(by_cls.keys())
    cls_combs = [list(combinations(by_cls[c], counts[c])) for c in classes]

    # Split classes into two balanced halves by product size
    def prod_len(lst):
        p = 1
        for x in lst:
            p *= len(x)
        return p

    best_split = 1
    best_max = 10**30
    for s in range(1, len(classes)):
        m = max(prod_len(cls_combs[:s]), prod_len(cls_combs[s:]))
        if m < best_max:
            best_max = m
            best_split = s

    def enum_half(combs_list):
        cur = [(0, 0, ())]
        for cl in combs_list:
            nxt = []
            for m0, f0, ids0 in cur:
                for grp in cl:
                    dm = sum(x['mass'] for x in grp)
                    df = sum(x['flux'] for x in grp)
                    nxt.append((m0 + dm, f0 + df, ids0 + tuple(x['id'] for x in grp)))
            cur = nxt
        return cur

    left = enum_half(cls_combs[:best_split])
    right = enum_half(cls_combs[best_split:])
    right_map = {}
    for m, f, ids in right:
        right_map.setdefault((m, f), []).append(ids)

    sols = set()
    for m, f, ids in left:
        need = (tm - m, tf - f)
        if need in right_map:
            for rids in right_map[need]:
                sols.add(tuple(sorted(ids + rids)))

    assert len(sols) == 1, f"Twofold inventory: {len(sols)} sols"
    return ','.join(next(iter(sols)))

def solve_alias_notebooks(obs_list):
    data = obs_list[0]['json']
    locs = data['locations']
    aliases = data['aliases']
    expected_sha = data.get('answer_sha256')

    cands = []
    for a_name, a_vec in aliases:
        matches = []
        for l_name, l_vec in locs:
            if sum(x != y for x, y in zip(a_vec, l_vec)) == 11:
                matches.append(l_name)
        cands.append(matches)

    sols = []
    used = set()
    chosen = [None] * len(aliases)

    def bt(i):
        if i == len(aliases):
            ans = ','.join(chosen)
            if expected_sha is None or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                sols.append(ans)
            return
        for l_name in cands[i]:
            if l_name not in used:
                used.add(l_name)
                chosen[i] = l_name
                bt(i + 1)
                used.remove(l_name)

    bt(0)
    assert len(sols) == 1, f"Alias notebooks: {len(sols)} sols"
    return sols[0]

def solve_interference_spectrum(obs_list):
    data = obs_list[0]['json']
    costs = data['costs']
    n = len(costs)
    k = len(costs[0])
    adj = [0] * n
    for u, v in data['edges']:
        adj[u] |= (1 << v)
        adj[v] |= (1 << u)

    min_c = [min(row) for row in costs]
    full_c = (1 << k) - 1
    colors = [-1] * n
    dom = [full_c] * n

    best_cost = 10**18
    best_vec = None

    def bt(assigned, cur_cost):
        nonlocal best_cost, best_vec
        if assigned == n:
            vec = tuple(colors)
            if cur_cost < best_cost or (cur_cost == best_cost and vec < best_vec):
                best_cost = cur_cost
                best_vec = vec
            return
        # Lower bound: sum of minimum available cost for each unassigned vertex
        lb = cur_cost
        best_u = -1
        best_cnt = k + 1
        best_deg = -1
        for u in range(n):
            if colors[u] != -1:
                continue
            d = dom[u]
            if d == 0:
                return
            mc = 10**18
            m = d
            while m:
                lsb = m & -m
                c = lsb.bit_length() - 1
                if costs[u][c] < mc:
                    mc = costs[u][c]
                m ^= lsb
            lb += mc
            if lb > best_cost:
                return
            cnt = d.bit_count()
            deg = adj[u].bit_count()
            if cnt < best_cnt or (cnt == best_cnt and deg > best_deg):
                best_cnt = cnt
                best_deg = deg
                best_u = u

        u = best_u
        # Order colors by ascending cost
        c_list = [c for c in range(k) if (dom[u] >> c) & 1]
        c_list.sort(key=lambda c: (costs[u][c], c))
        for c in c_list:
            nc = cur_cost + costs[u][c]
            if nc > best_cost:
                continue
            colors[u] = c
            bit = 1 << c
            changed = []
            nb = adj[u]
            ok = True
            while nb:
                lsb = nb & -nb
                v = lsb.bit_length() - 1
                if colors[v] == -1 and (dom[v] & bit):
                    dom[v] ^= bit
                    changed.append(v)
                    if dom[v] == 0:
                        ok = False
                        break
                nb ^= lsb
            if ok:
                bt(assigned + 1, nc)
            for v in changed:
                dom[v] |= bit
            colors[u] = -1

    bt(0, 0)
    assert best_vec is not None
    return f"{best_cost}|{''.join(str(x) for x in best_vec)}"

def solve_balanced_severance(obs_list):
    import numpy as np
    from itertools import combinations
    data = obs_list[0]['json']
    n = data['vertices']
    lsz = data['left_size']
    edges = data['edges']
    quotas = data['quotas']

    # Build all C(n-1, lsz-1) masks with bit 0 set
    masks = np.array([1 | sum(1 << i for i in c) for c in combinations(range(1, n), lsz - 1)], dtype=np.uint32)
    # Filter by quotas first!
    for q in quotas:
        qm = sum(1 << v for v in q['vertices'])
        qc = q['left_count']
        # vectorized popcount via byte lookup
        x = masks & qm
        cnt = np.zeros(len(masks), dtype=np.uint8)
        for shift in (0, 8, 16, 24):
            b = (x >> shift) & 0xFF
            cnt += POPCOUNT_LUT[b]
        masks = masks[cnt == qc]

    # Compute cut weight for surviving masks
    cut = np.zeros(len(masks), dtype=np.int64)
    for u, v, w in edges:
        bu = (masks >> u) & 1
        bv = (masks >> v) & 1
        cut += (bu ^ bv).astype(np.int64) * w

    min_cut = int(cut.min())
    best_masks = masks[cut == min_cut]
    best_vec = min(tuple(i for i in range(n) if (int(m) >> i) & 1) for m in best_masks)
    return f"{min_cut}|{','.join(str(x) for x in best_vec)}"

import numpy as _np
POPCOUNT_LUT = _np.array([i.bit_count() for i in range(256)], dtype=_np.uint8)

def solve_factory_interlock(obs_list):
    data = obs_list[0]['json']
    n_m = data['machines']
    jobs = data['jobs']
    n_j = len(jobs)
    ops_per_job = [len(j) for j in jobs]
    total_ops = sum(ops_per_job)

    # Precompute remaining work per job and per machine
    job_rem = [[0] * (ops_per_job[j] + 1) for j in range(n_j)]
    for j in range(n_j):
        for k in range(ops_per_job[j] - 1, -1, -1):
            job_rem[j][k] = job_rem[j][k + 1] + jobs[j][k][1]

    # Step 1: DP/A* to find minimum makespan
    import heapq
    def lb(prog, jr, mr):
        m = 0
        rem_m = [0] * n_m
        for j in range(n_j):
            p = prog[j]
            if p < ops_per_job[j]:
                t = jr[j] + job_rem[j][p]
                if t > m:
                    m = t
                for k in range(p, ops_per_job[j]):
                    mc, d = jobs[j][k]
                    rem_m[mc] += d
        for mc in range(n_m):
            t = mr[mc] + rem_m[mc]
            if t > m:
                m = t
        return m

    init_prog = (0,) * n_j
    init_jr = (0,) * n_j
    init_mr = (0,) * n_m
    init_lb = lb(init_prog, init_jr, init_mr)
    pq = [(init_lb, 0, init_prog, init_jr, init_mr)]
    seen = set()
    min_ms = None
    while pq:
        f, step, prog, jr, mr = heapq.heappop(pq)
        if step == total_ops:
            min_ms = f
            break
        key = (prog, jr, mr)
        if key in seen:
            continue
        seen.add(key)
        for j in range(n_j):
            p = prog[j]
            if p < ops_per_job[j]:
                mc, d = jobs[j][p]
                end = max(jr[j], mr[mc]) + d
                nprog = prog[:j] + (p + 1,) + prog[j + 1:]
                njr = jr[:j] + (end,) + jr[j + 1:]
                nmr = mr[:mc] + (end,) + mr[mc + 1:]
                nkey = (nprog, njr, nmr)
                if nkey not in seen:
                    nf = lb(nprog, njr, nmr)
                    heapq.heappush(pq, (nf, step + 1, nprog, njr, nmr))

    assert min_ms is not None
    # Step 2: DFS in ascending job order (0..n_j-1) with lb <= min_ms to get lex-smallest dispatch sequence
    bad_states = set()
    def dfs(step, prog, jr, mr, seq):
        if step == total_ops:
            return seq
        key = (prog, jr, mr)
        if key in bad_states:
            return None
        for j in range(n_j):
            p = prog[j]
            if p < ops_per_job[j]:
                mc, d = jobs[j][p]
                end = max(jr[j], mr[mc]) + d
                if end > min_ms:
                    continue
                nprog = prog[:j] + (p + 1,) + prog[j + 1:]
                njr = jr[:j] + (end,) + jr[j + 1:]
                nmr = mr[:mc] + (end,) + mr[mc + 1:]
                if lb(nprog, njr, nmr) <= min_ms:
                    res = dfs(step + 1, nprog, njr, nmr, seq + (j,))
                    if res is not None:
                        return res
        bad_states.add(key)
        return None

    best_seq = dfs(0, init_prog, init_jr, init_mr, ())
    assert best_seq is not None
    return f"{min_ms}|{','.join(str(x) for x in best_seq)}"

def solve_matching_vault(obs_list):
    from collections import Counter
    left = obs_list[0]['json']['records']
    right = obs_list[1]['json']['records']
    n = len(left)
    d = len(left[0]['signature'])

    # For each right axis j, find (left_axis p, sign s, offset o) maximizing exact hits
    mapping = []
    for j in range(d):
        best = None
        for p in range(d):
            for s in (1, -1):
                cnt = Counter()
                for rr in right:
                    rv = rr['signature'][j]
                    for ll in left:
                        cnt[rv - s * ll['signature'][p]] += 1
                off, hits = cnt.most_common(1)[0]
                if best is None or hits > best[0]:
                    best = (hits, p, s, off)
        hits, p, s, off = best
        mapping.append((p, s, off))

    # Match each left record to unique right record agreeing on >= d-1 channels
    pairs = []
    used_r = set()
    for ll in sorted(left, key=lambda x: x['id']):
        ls = ll['signature']
        tx = [s * ls[p] + off for p, s, off in mapping]
        matches = []
        for rr in right:
            if rr['id'] in used_r:
                continue
            agree = sum(tx[j] == rr['signature'][j] for j in range(d))
            if agree >= d - 1:
                matches.append((agree, rr['id']))
        assert len(matches) == 1, f"Ambiguous match for {ll['id']}: {matches}"
        rid = matches[0][1]
        used_r.add(rid)
        pairs.append(f"{ll['id']}:{rid}")
    return ','.join(pairs)

def solve_ivory_mosaic(obs_list):
    from test_ivory import solve_ivory
    return solve_ivory(obs_list[0]['json'])

def solve_mosaic_of_salt(obs_list):
    from test_mosaic import solve_mosaic
    return solve_mosaic(obs_list)

def solve_copper_ledger(obs_list):
    from collections import Counter, defaultdict
    by_name = {o['name']: o['json'] for o in obs_list}
    balances = by_name['balances.json']
    clearing = by_name['clearing.json']
    merchant = by_name['merchant.json']

    # Deduplicate by id
    def dedup(lst):
        seen = {}
        for x in lst:
            if x['id'] in seen:
                assert seen[x['id']] == x, f"Conflicting dup {x['id']}"
            seen[x['id']] = x
        return list(seen.values())

    credits = dedup(clearing['credits'])
    payments = dedup(merchant['events'])
    refunds = dedup(merchant['refunds'])
    rates = clearing['rates']

    def conv(amount, rate_id):
        n, d = rates[rate_id]
        return (n * amount * 2 + d) // (2 * d)

    # Calibrate terminal clock offsets (raw - trusted)
    cal = defaultdict(Counter)
    for row in clearing['clock_calibration']:
        cal[row['terminal']][row['raw'] - row['trusted']] += 1
    offsets = {}
    for term, cnt in cal.items():
        off, c = cnt.most_common(1)[0]
        assert c == 5, f"Terminal {term} offset counts: {cnt}"
        offsets[term] = off

    # Group payments and credits by (terminal, auth, rate, converted_amount)
    p_groups = defaultdict(list)
    p_by_id = {}
    for p in payments:
        amt = conv(p['minor'], p['rate'])
        p_groups[(p['terminal'], p['auth'], p['rate'], amt)].append((p['time'], p['id'], p, amt))
        p_by_id[p['id']] = p

    c_groups = defaultdict(list)
    for cr in credits:
        ct = cr['raw_time'] - offsets[cr['terminal']]
        c_groups[(cr['terminal'], cr['auth'], cr['rate'], cr['settled_minor'])].append((ct, cr['id'], cr))

    assert set(p_groups.keys()) == set(c_groups.keys())
    bal = dict(balances['opening'])
    pay_dest = {}

    for key in p_groups:
        ps = sorted(p_groups[key], key=lambda x: (x[0], x[1]))
        cs = sorted(c_groups[key], key=lambda x: (x[0], x[1]))
        assert len(ps) == len(cs)
        for (pt, pid, p, amt), (ct, cid, cr) in zip(ps, cs):
            assert 0 <= ct - pt <= 1, f"Time diff {ct - pt} for {pid} <-> {cid}"
            bal[p['source']] -= p['minor']
            bal[cr['destination']] += amt
            pay_dest[pid] = cr['destination']

    for rf in refunds:
        p = p_by_id[rf['payment']]
        dest = pay_dest[p['id']]
        bal[p['source']] += rf['minor']
        bal[dest] -= conv(rf['minor'], p['rate'])

    diffs = []
    for acct in sorted(balances['reported_close'].keys()):
        diff = balances['reported_close'][acct] - bal[acct]
        if diff != 0:
            diffs.append(f"{acct}:{diff}")
    assert len(diffs) == 11, f"Expected 11 diffs, got {len(diffs)}: {diffs}"
    return ','.join(diffs)

def solve_threefold_budget(obs_list):
    data = obs_list[0]['json']
    budgets = data['budgets']
    b0, b1, b2 = budgets
    items = sorted(data['items'], key=lambda x: x['id'])
    n = len(items)
    # Branch and bound ordered by value/normalized-cost descending, tie-breaking by ID
    order = sorted(
        range(n),
        key=lambda i: -(items[i]['value'] / max(1e-9, sum(items[i]['costs'][d] / budgets[d] for d in range(3))))
    )
    o_c0 = [items[i]['costs'][0] for i in order]
    o_c1 = [items[i]['costs'][1] for i in order]
    o_c2 = [items[i]['costs'][2] for i in order]
    o_v = [items[i]['value'] for i in order]
    o_id = [items[i]['id'] for i in order]

    # Precompute 1D DP upper bounds for each dimension d from index i..n-1
    dps = []
    for d, cap, costs in ((0, b0, o_c0), (1, b1, o_c1), (2, b2, o_c2)):
        dp = [[0] * (cap + 1) for _ in range(n + 1)]
        for i in range(n - 1, -1, -1):
            c = costs[i]
            v = o_v[i]
            nxt = dp[i + 1]
            cur = dp[i]
            for w in range(cap + 1):
                best = nxt[w]
                if c <= w:
                    cand = nxt[w - c] + v
                    if cand > best:
                        best = cand
                cur[w] = best
        dps.append(dp)
    dp0, dp1, dp2 = dps

    best_val = -1
    best_ids = None

    def bt(i, r0, r1, r2, cur_v, mask):
        nonlocal best_val, best_ids
        if i == n:
            if cur_v > best_val:
                best_val = cur_v
                best_ids = tuple(sorted(o_id[k] for k in range(n) if (mask >> k) & 1))
            elif cur_v == best_val:
                cand_ids = tuple(sorted(o_id[k] for k in range(n) if (mask >> k) & 1))
                if cand_ids < best_ids:
                    best_ids = cand_ids
            return
        # Tight upper bound using min of three 1D DP bounds
        ub = dp0[i][r0]
        if dp1[i][r1] < ub:
            ub = dp1[i][r1]
        if dp2[i][r2] < ub:
            ub = dp2[i][r2]
        if cur_v + ub < best_val:
            return
        if o_c0[i] <= r0 and o_c1[i] <= r1 and o_c2[i] <= r2:
            bt(i + 1, r0 - o_c0[i], r1 - o_c1[i], r2 - o_c2[i], cur_v + o_v[i], mask | (1 << i))
        bt(i + 1, r0, r1, r2, cur_v, mask)

    bt(0, b0, b1, b2, 0, 0)
    assert best_ids is not None
    return f"{best_val}|{','.join(best_ids)}"

def solve_unglossed_register(obs_list):
    import zlib
    by_name = {o['name']: o['json'] for o in obs_list}
    lex = by_name['compound-lexicon.json']
    long_ins = by_name['long-inscription.json']
    syms = lex['symbols']
    min_l = lex['minimum_lexeme_length']
    max_l = lex['maximum_lexeme_length']
    examples = lex['examples']

    # Candidate sets per symbol from prefix/suffix intersections
    cands = {s: None for s in syms}
    for ex in examples:
        g, e = ex['gloss'], ex['encoded']
        p = {e[:L] for L in range(min_l, max_l + 1) if L <= len(e)}
        sf = {e[-L:] for L in range(min_l, max_l + 1) if L <= len(e)}
        cands[g[0]] = p if cands[g[0]] is None else (cands[g[0]] & p)
        cands[g[-1]] = sf if cands[g[-1]] is None else (cands[g[-1]] & sf)

    # Iteratively prune using all 3-symbol examples
    changed = True
    while changed:
        changed = False
        for ex in examples:
            a, b, c = ex['gloss']
            e = ex['encoded']
            na, nb, nc = set(), set(), set()
            ca = cands[a] if cands[a] is not None else {e[:L] for L in range(min_l, max_l + 1)}
            cc = cands[c] if cands[c] is not None else {e[-L:] for L in range(min_l, max_l + 1)}
            cb = cands[b]
            for wa in ca:
                if not e.startswith(wa):
                    continue
                for wc in cc:
                    if not e.endswith(wc):
                        continue
                    mid_l = len(e) - len(wa) - len(wc)
                    if min_l <= mid_l <= max_l:
                        wb = e[len(wa):len(e) - len(wc)]
                        if cb is None or wb in cb:
                            na.add(wa)
                            nb.add(wb)
                            nc.add(wc)
            for sym, ns in ((a, na), (b, nb), (c, nc)):
                if cands[sym] is None or len(ns) < len(cands[sym]):
                    cands[sym] = ns
                    changed = True
        # Prefix-free pruning: if a symbol is fixed to w, remove any other symbol's candidate
        # that is a prefix of w or has w as a prefix.
        fixed = {s: next(iter(v)) for s, v in cands.items() if v is not None and len(v) == 1}
        for s, w in fixed.items():
            for o in syms:
                if o == s or cands[o] is None:
                    continue
                filtered = {ow for ow in cands[o] if not (ow.startswith(w) or w.startswith(ow))}
                if len(filtered) < len(cands[o]):
                    cands[o] = filtered
                    changed = True

    assert all(cands[s] is not None and len(cands[s]) == 1 for s in syms), cands
    enc = {s: next(iter(cands[s])) for s in syms}
    rev = {v: k for k, v in enc.items()}

    # Decode long inscription
    s = long_ins['encoded']
    i = 0
    out = []
    while i < len(s):
        matched = False
        for L in range(min_l, max_l + 1):
            sub = s[i:i + L]
            if sub in rev:
                out.append(rev[sub])
                i += L
                matched = True
                break
        assert matched, f"Failed to decode at {i}: {s[i:i+10]}"
    msg = ''.join(out)
    assert len(msg) == long_ins['symbol_count'], f"len {len(msg)} != {long_ins['symbol_count']}"
    crc = zlib.crc32(msg.encode('ascii')) & 0xffffffff
    assert crc == long_ins['crc32'], f"crc {crc} != {long_ins['crc32']}"
    return f"{msg}|{','.join(enc[sym] for sym in syms)}"

def solve_drift_register(obs_list):
    from collections import Counter, defaultdict
    data = obs_list[0]['json']
    gains = data['gain_options']
    bmin, bmax = data['bias_bounds']
    pmin, pmax = data['step_period_bounds']
    bad_n = data['bad_per_device']

    by_d = defaultdict(list)
    for row in data['calibration']:
        by_d[row['device']].append((row['reference'], row['raw']))

    params = {}
    for d in sorted(by_d.keys()):
        pts = by_d[d]
        target_ok = len(pts) - bad_n
        found = []
        for g in gains:
            for p in range(pmin, pmax + 1):
                cnt = Counter(raw - (g * t + t // p) for t, raw in pts)
                bias, hits = cnt.most_common(1)[0]
                if hits == target_ok and bmin <= bias <= bmax:
                    found.append((g, bias, p))
        assert len(found) == 1, f"Device {d}: {found}"
        params[d] = found[0]

    def invert(raw, g, bias, p):
        lo, hi = 0, raw + abs(bias) + 10
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + bias + mid // p
            if val == raw:
                return mid
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise ValueError(f"Cannot invert {raw} with {(g, bias, p)}")

    evs = []
    for ev in data['events']:
        g, bias, p = params[ev['device']]
        t = invert(ev['raw'], g, bias, p)
        evs.append((t, ev['id']))
    evs.sort()
    assert len({t for t, _ in evs}) == len(evs)
    cal_str = ';'.join(f"{d}:{params[d][0]},{params[d][1]},{params[d][2]}" for d in sorted(params))
    return f"{','.join(eid for _, eid in evs)}|{cal_str}"

def solve_cold_constellation(obs_list):
    import numpy as np
    by_name = {o['name']: o['json'] for o in obs_list}
    cat = {sid: (x, y) for sid, x, y in by_name['catalog.json']['stars']}
    pl = by_name['plate.json']
    smin, smax = pl['scale_bounds']
    tol = pl['matching_tolerance']
    n_gen = pl['genuine_stars']
    fid = np.array(pl['fiducials'], dtype=np.float64)
    cand_ids = pl['possible_fiducial_ids']
    cand_xy = np.array([cat[i] for i in cand_ids], dtype=np.float64)
    all_ids = sorted(cat.keys())
    all_xy = np.array([cat[i] for i in all_ids], dtype=np.float64)

    df = fid[1] - fid[0]
    lf = np.hypot(df[0], df[1])
    dc = cand_xy[None, :, :] - cand_xy[:, None, :]
    lc = np.hypot(dc[:, :, 0], dc[:, :, 1])
    with np.errstate(divide='ignore', invalid='ignore'):
        scales = lf / lc
    ii, jj = np.where((scales >= smin - 0.02) & (scales <= smax + 0.02) & (lc > 0))

    hits = []
    for flip in (False, True):
        cy = -cand_xy[:, 1] if flip else cand_xy[:, 1]
        zc = cand_xy[:, 0] + 1j * cy
        zf = fid[:, 0] + 1j * fid[:, 1]
        a = (zf[1] - zf[0]) / (zc[jj] - zc[ii])
        b = zf[0] - a * zc[ii]
        ok_all = np.ones(len(ii), dtype=bool)
        for k in (2, 3, 4):
            target = (zf[k] - b) / a
            dmin = np.abs(target[:, None] - zc[None, :]).min(axis=1) * np.abs(a)
            ok_all &= (dmin <= tol + 2.0)
        for idx in np.flatnonzero(ok_all):
            hits.append((flip, a[idx], b[idx]))

    sols = set()
    det = np.array(pl['detected_stars'], dtype=np.float64)
    zdet = det[:, 0] + 1j * det[:, 1]
    for flip, a, b in hits:
        cy = -cand_xy[:, 1] if flip else cand_xy[:, 1]
        zc = cand_xy[:, 0] + 1j * cy
        zf = fid[:, 0] + 1j * fid[:, 1]
        matched = []
        for k in range(5):
            dists = np.abs(a * zc + b - zf[k])
            m = int(dists.argmin())
            matched.append((cand_ids[m], m))
        if len({m[1] for m in matched}) < 5:
            continue
        m_z = np.array([zc[m[1]] for m in matched])
        A = np.column_stack([m_z, np.ones(5)])
        sol, _, _, _ = np.linalg.lstsq(A, zf, rcond=None)
        ar_, br_ = sol
        if not (smin <= abs(ar_) <= smax):
            continue
        acy = -all_xy[:, 1] if flip else all_xy[:, 1]
        azc = all_xy[:, 0] + 1j * acy
        pred = ar_ * azc + br_
        dm = np.abs(zdet[:, None] - pred[None, :])
        min_d = dm.min(axis=1)
        min_i = dm.argmin(axis=1)
        gen_ids = sorted({all_ids[int(min_i[r])] for r in range(len(det)) if min_d[r] <= tol})
        fid_ids = sorted(m[0] for m in matched)
        if len(gen_ids) == n_gen and len(fid_ids) == 5:
            sols.add(f"{','.join(gen_ids)}|{','.join(fid_ids)}")
    assert len(sols) == 1, f"Cold constellation: {len(sols)} sols"
    return next(iter(sols))

def solve_sable_grammar(obs_list):
    from collections import Counter, defaultdict
    data = obs_list[0]['json']
    exs = data['examples']
    queries = data['queries']

    # Infer word-order (role prefixes & verb suffixes) per tense
    role_pref_cnt = {'subj': Counter(), 'obj': Counter()}
    num_suf_cnt = {'one': Counter(), 'many': Counter()}
    tense_suf_cnt = defaultdict(Counter)
    order_by_tense = {}
    tense_by_suf = {}

    for ex in exs:
        ws = ex['utterance'].split()
        s_w, s_n, v_w, o_w, o_n, tense = ex['gloss']
        if tense == '?':
            continue
        for w in ws:
            tense_suf_cnt[tense][w[-2:]] += 1

    # Verb tense suffixes are unique to a single tense (0 occurrences in other tenses)
    for tense, cnt in tense_suf_cnt.items():
        uniq = [suf for suf, c in cnt.items() if all(tense_suf_cnt[ot][suf] == 0 for ot in tense_suf_cnt if ot != tense)]
        suf = max(uniq, key=lambda x: cnt[x])
        tense_by_suf[suf] = tense

    # Learn subj/obj prefix from known tense examples
    pos_pref_cnt = defaultdict(lambda: [Counter(), Counter(), Counter()])
    for ex in exs:
        ws = ex['utterance'].split()
        s_w, s_n, v_w, o_w, o_n, tense = ex['gloss']
        if tense == '?':
            continue
        for i, w in enumerate(ws):
            pos_pref_cnt[tense][i][w[:2]] += 1

    # Detect the two dominant 2-char prefixes (subj vs obj) by checking consistency
    all_p = Counter()
    for t in pos_pref_cnt:
        for i in range(3):
            p, c = pos_pref_cnt[t][i].most_common(1)[0]
            if c > 100:
                all_p[p] += c
    p1, p2 = [x[0] for x in all_p.most_common(2)]

    # Determine which prefix is subj and which is obj using noun stems that appear in both roles
    p_map = {p1: {}, p2: {}}
    verb_map = {}
    for ex in exs:
        ws = ex['utterance'].split()
        s_w, s_n, v_w, o_w, o_n, tense = ex['gloss']
        for w in ws:
            if w[-2:] in tense_by_suf:
                if v_w != '?':
                    verb_map[w[:-2]] = v_w
            elif w[:2] in (p1, p2):
                pass
    # Map (p1, p2) -> (subj, obj) by voting with unambiguous (s_w != o_w, s_w != '?', o_w != '?')
    # Actually find noun stems per prefix directly
    pref_to_noun_votes = {p1: [Counter(), Counter()], p2: [Counter(), Counter()]}  # [as_subj, as_obj]
    for ex in exs:
        ws = ex['utterance'].split()
        s_w, s_n, v_w, o_w, o_n, tense = ex['gloss']
        if s_w == '?' or o_w == '?' or tense == '?':
            continue
        # For each tense, the two noun positions have dominant prefixes p1 and p2
        ns = [w for w in ws if w[-2:] not in tense_by_suf]
        if len(ns) != 2:
            continue
        # Track position -> prefix consistency
        for w in ns:
            if w[:2] == p1:
                pref_to_noun_votes[p1][0][s_w] += 1
                pref_to_noun_votes[p1][1][o_w] += 1
            elif w[:2] == p2:
                pref_to_noun_votes[p2][0][s_w] += 1
                pref_to_noun_votes[p2][1][o_w] += 1
    # Check purity: map each (p, stem) to s_w vs o_w
    as_subj_pairs = defaultdict(Counter)
    as_obj_pairs = defaultdict(Counter)
    for ex in exs:
        ws = ex['utterance'].split()
        s_w, s_n, v_w, o_w, o_n, tense = ex['gloss']
        if s_w == '?' or o_w == '?' or tense == '?':
            continue
        for w in ws:
            if w[-2:] not in tense_by_suf and w[:2] in (p1, p2):
                stem = w[2:-2]
                as_subj_pairs[(w[:2], stem)][s_w] += 1
                as_obj_pairs[(w[:2], stem)][o_w] += 1

    # Pure assignment has entropy 0 (every (p, stem) maps to exactly 1 gloss)
    def score_assign(subj_p, obj_p):
        bad = 0
        for (p, stem), c in as_subj_pairs.items():
            if p == subj_p and len(c) > 1:
                bad += len(c) - 1
        for (p, stem), c in as_obj_pairs.items():
            if p == obj_p and len(c) > 1:
                bad += len(c) - 1
        return bad

    if score_assign(p1, p2) < score_assign(p2, p1):
        subj_p, obj_p = p1, p2
    else:
        subj_p, obj_p = p2, p1

    # Learn number suffixes and noun stems
    noun_map = {}
    for ex in exs:
        ws = ex['utterance'].split()
        s_w, s_n, v_w, o_w, o_n, tense = ex['gloss']
        for w in ws:
            if w[-2:] in tense_by_suf:
                if v_w != '?':
                    verb_map[w[:-2]] = v_w
            elif w[:2] == subj_p:
                if s_n != '?':
                    num_suf_cnt[s_n][w[-2:]] += 1
                if s_w != '?':
                    key = w[2:-2]
                    if key in noun_map:
                        assert noun_map[key] == s_w, f"Conflict {key}: {noun_map[key]} vs {s_w}"
                    noun_map[key] = s_w
            elif w[:2] == obj_p:
                if o_n != '?':
                    num_suf_cnt[o_n][w[-2:]] += 1
                if o_w != '?':
                    key = w[2:-2]
                    if key in noun_map:
                        assert noun_map[key] == o_w, f"Conflict {key}: {noun_map[key]} vs {o_w}"
                    noun_map[key] = o_w

    num_by_suf = {cnt.most_common(1)[0][0]: num for num, cnt in num_suf_cnt.items()}

    out = []
    for q in queries:
        ws = q.split()
        subj = subj_n = verb = obj = obj_n = tense = None
        for w in ws:
            if w[-2:] in tense_by_suf:
                tense = tense_by_suf[w[-2:]]
                verb = verb_map[w[:-2]]
            elif w[:2] == subj_p:
                subj_n = num_by_suf[w[-2:]]
                subj = noun_map[w[2:-2]]
            elif w[:2] == obj_p:
                obj_n = num_by_suf[w[-2:]]
                obj = noun_map[w[2:-2]]
            else:
                raise ValueError(f"Unknown word {w} in {q}")
        assert all(x is not None for x in (subj, subj_n, verb, obj, obj_n, tense)), f"Incomplete parse for {q}"
        out.append('-'.join((subj, subj_n, verb, obj, obj_n, tense)).lower())
    return '|'.join(out)

def solve_mutual_preference(obs_list):
    data = obs_list[0]['json']
    lp = data['left_preferences']
    rp = data['right_preferences']
    costs = data['costs']
    n = len(lp)
    lr = [[0] * n for _ in range(n)]
    rr = [[0] * n for _ in range(n)]
    for i in range(n):
        for r, j in enumerate(lp[i]):
            lr[i][j] = r
    for j in range(n):
        for r, i in enumerate(rp[j]):
            rr[j][i] = r

    match = [-1] * n
    used = [False] * n
    best_cost = 10**18
    best_vec = None

    def bt(i, cur_cost):
        nonlocal best_cost, best_vec
        if i == n:
            vec = tuple(match)
            if cur_cost < best_cost or (cur_cost == best_cost and vec < best_vec):
                best_cost = cur_cost
                best_vec = vec
            return
        lri = lr[i]
        ci = costs[i]
        for j in range(n):
            if used[j]:
                continue
            ok = True
            rrj = rr[j]
            for k in range(i):
                pk = match[k]
                if lri[pk] < lri[j] and rr[pk][i] < rr[pk][k]:
                    ok = False
                    break
                if lr[k][j] < lr[k][pk] and rrj[k] < rrj[i]:
                    ok = False
                    break
            if not ok:
                continue
            used[j] = True
            match[i] = j
            bt(i + 1, cur_cost + ci[j])
            used[j] = False
            match[i] = -1

    bt(0, 0)
    assert best_vec is not None
    return f"{best_cost}|{','.join(str(x) for x in best_vec)}"

def solve_causal_order(obs_list):
    import zlib
    from itertools import permutations
    data = obs_list[0]['json']
    events = data['events']
    groups = data['groups']
    target_crc = data['order_crc32']
    n = len(events)
    idx_of = {e: i for i, e in enumerate(events)}
    edges = [(idx_of[u], idx_of[v]) for u, v in data['precedence']]

    # Check if groups partition consecutive blocks of 4 slots
    groups_sorted = sorted(groups, key=lambda g: g['slot_sum'])
    valid_group_perms = []
    block_ok = True
    for gi, g in enumerate(groups_sorted):
        base = gi * 4
        if g['slot_sum'] != sum(range(base, base + 4)):
            block_ok = False
            break
        mem_alpha = sorted(g['members'])
        ranks = {e: r + 1 for r, e in enumerate(mem_alpha)}
        m_idxs = [idx_of[e] for e in g['members']]
        g_set = set(m_idxs)
        internal_edges = [(u, v) for u, v in edges if u in g_set and v in g_set]
        opts = []
        for perm in permutations(m_idxs):
            pos = {e: base + k for k, e in enumerate(perm)}
            wsum = sum(ranks[events[e]] * pos[e] for e in perm)
            if wsum != g['weighted']:
                continue
            if all(pos[u] < pos[v] for u, v in internal_edges):
                opts.append(perm)
        valid_group_perms.append(opts)

    assert block_ok, "Non-contiguous group blocks not expected here"
    # Verify all cross-group edges already satisfied
    g_of = {}
    for gi, g in enumerate(groups_sorted):
        for e in g['members']:
            g_of[idx_of[e]] = gi
    assert all(g_of[u] <= g_of[v] for u, v in edges)

    # Combine across groups and verify CRC32
    sols = []
    def bt(gi, acc):
        if gi == len(valid_group_perms):
            s = ','.join(events[i] for i in acc)
            if (zlib.crc32(s.encode('ascii')) & 0xffffffff) == target_crc:
                sols.append(s)
            return
        for perm in valid_group_perms[gi]:
            bt(gi + 1, acc + perm)

    bt(0, ())
    assert len(sols) == 1, f"Causal order: {len(sols)} sols"
    return sols[0]

def solve_locked_circuit(obs_list):
    import heapq
    data = obs_list[0]['json']
    rows = data['rows']
    time_limit = data['time_limit']
    H, W = len(rows), len(rows[0])
    sr = sc = xr = xc = None
    for r in range(H):
        for c in range(W):
            if rows[r][c] == 'S':
                sr, sc = r, c
            elif rows[r][c] == 'X':
                xr, xc = r, c

    # State: (r, c, col_mask, op_mask, sw_mask, t_mod_5)
    # held_mask = col_mask & ~op_mask
    DIRS = [('D', 1, 0), ('L', 0, -1), ('R', 0, 1), ('U', -1, 0)]
    KEY_BIT = {'a': 1, 'b': 2, 'c': 4}
    DOOR_BIT = {'A': 1, 'B': 2, 'C': 4}
    SW_BIT = {'1': 1, '2': 2, '3': 4, '4': 8}

    init_state = (sr, sc, 0, 0, 0, 0)
    best = {init_state: (0, '')}
    pq = [(0, '', sr, sc, 0, 0, 0)]  # (t, path, r, c, col, op, sw)
    ans = None
    best_t = None

    while pq:
        t, path, r, c, col, op, sw = heapq.heappop(pq)
        if best_t is not None and t > best_t:
            break
        st = (r, c, col, op, sw, t % 5)
        if best.get(st, (10**9, '')) < (t, path):
            continue
        if (r, c) == (xr, xc) and col == 7 and op == 7 and sw == 15:
            ans = f"{t}|{path}"
            best_t = t
            break

        # Moves D, L, R, U
        for mv, dr, dc in DIRS:
            nr, nc = r + dr, c + dc
            if not (0 <= nr < H and 0 <= nc < W):
                continue
            ch = rows[nr][nc]
            if ch == '#':
                continue
            step = 3 if ch == '~' else 1
            nt = t + step
            if nt > time_limit:
                continue
            ncol, nop, nsw = col, op, sw
            if ch == '!' and sw != 15:
                continue
            if ch == '%' and (sw & 5) != 5:
                continue
            if ch == '?' and (nt % 5) not in (0, 1):
                continue
            if ch in KEY_BIT:
                ncol |= KEY_BIT[ch]
            elif ch in DOOR_BIT:
                bit = DOOR_BIT[ch]
                if not (nop & bit):
                    if not ((ncol & bit) and not (nop & bit)):
                        continue
                    nop |= bit
            elif ch in SW_BIT:
                nsw ^= SW_BIT[ch]
            elif ch == 'X':
                if not (ncol == 7 and nop == 7 and nsw == 15):
                    continue
            npath = path + mv
            nst = (nr, nc, ncol, nop, nsw, nt % 5)
            prev = best.get(nst)
            if prev is None or (nt, npath) < prev:
                best[nst] = (nt, npath)
                heapq.heappush(pq, (nt, npath, nr, nc, ncol, nop, nsw))

        # Wait W (costs 1, allowed even on a gate, does not toggle or collect)
        nt = t + 1
        if nt <= time_limit:
            npath = path + 'W'
            nst = (r, c, col, op, sw, nt % 5)
            prev = best.get(nst)
            if prev is None or (nt, npath) < prev:
                best[nst] = (nt, npath)
                heapq.heappush(pq, (nt, npath, r, c, col, op, sw))

    assert ans is not None, "No route found!"
    return ans

def solve_red_dispatch(obs_list):
    data = obs_list[0]['json']
    jobs = data['jobs']
    crews = data['crews']
    fees = data['fees']
    init_tr = data['initial_travel']
    tr_time = data['transfer_time']
    tr_fee = data['transfer_fee']
    tr_chg = data['travel_charge']
    n_c = len(crews)
    n_j = len(jobs)

    # Precompute valid ordered pairs (cost, j1, j2, rig_mask) for each crew
    opts = []
    min_pair = []
    for c in range(n_c):
        ready = crews[c]['ready']
        c_opts = []
        for j1 in range(n_j):
            f1 = fees[c][j1]
            if f1 is None:
                continue
            jb1 = jobs[j1]
            s1 = max(jb1['earliest'], ready + init_tr[c][j1])
            e1 = s1 + jb1['duration']
            if e1 > jb1['latest_finish']:
                continue
            rm1 = (((1 << jb1['duration']) - 1) << s1) if jb1['equipment'] else 0
            base_cost = f1 + init_tr[c][j1] * tr_chg
            for j2 in range(n_j):
                if j2 == j1:
                    continue
                f2 = fees[c][j2]
                if f2 is None:
                    continue
                jb2 = jobs[j2]
                s2 = max(jb2['earliest'], e1 + tr_time[j1][j2])
                e2 = s2 + jb2['duration']
                if e2 > jb2['latest_finish']:
                    continue
                rm2 = (((1 << jb2['duration']) - 1) << s2) if jb2['equipment'] else 0
                if rm1 & rm2:
                    continue
                cost = base_cost + f2 + tr_fee[j1][j2]
                c_opts.append((cost, j1, j2, rm1 | rm2))
        c_opts.sort()
        opts.append(c_opts)
        min_pair.append(c_opts[0][0])

    # Suffix min cost lower bound
    suf_lb = [0] * (n_c + 1)
    for c in range(n_c - 1, -1, -1):
        suf_lb[c] = suf_lb[c + 1] + min_pair[c]

    best_cost = 10**18
    best_assign = None
    chosen = [None] * n_c

    def bt(c, cur_cost, used_j, used_rig):
        nonlocal best_cost, best_assign
        if c == n_c:
            vec = tuple(chosen)
            if cur_cost < best_cost or (cur_cost == best_cost and vec < best_assign):
                best_cost = cur_cost
                best_assign = vec
            return
        if cur_cost + suf_lb[c] > best_cost:
            return
        for cost, j1, j2, rm in opts[c]:
            nc = cur_cost + cost
            if nc + suf_lb[c + 1] > best_cost:
                break
            jb = (1 << j1) | (1 << j2)
            if (used_j & jb) or (used_rig & rm):
                continue
            chosen[c] = (j1, j2)
            bt(c + 1, nc, used_j | jb, used_rig | rm)

    bt(0, 0, 0, 0)
    assert best_assign is not None
    parts = [f"{crews[c]['id']}:{jobs[j1]['id']}>{jobs[j2]['id']}" for c, (j1, j2) in enumerate(best_assign)]
    return f"{'|'.join(parts)}|{best_cost}"

def solve_hidden_dendrite(obs_list):
    from collections import Counter, defaultdict
    data = obs_list[0]['json']
    leaves = sorted(data['leaves'])
    reps = defaultdict(Counter)
    for a, b, val in data['replicates']:
        u, v = (a, b) if a < b else (b, a)
        reps[(u, v)][val] += 1

    dist = {}
    for (u, v), cnt in reps.items():
        val, hits = cnt.most_common(1)[0]
        assert hits >= 4, f"Ambiguous replicate for {(u, v)}: {cnt}"
        dist[(u, v)] = val

    def get_d(a, b):
        return dist[(a, b)] if a < b else dist[(b, a)]

    # Reconstruct binary ultrametric merges in increasing height order
    clusters = [[lf] for lf in leaves]
    merges = []
    # Map unique heights to verify strict binary merges
    heights_needed = sorted(set(dist.values()))
    for h in heights_needed:
        # Build graph of clusters connected by distance == h
        m = len(clusters)
        adj = defaultdict(set)
        for i in range(m):
            for j in range(i + 1, m):
                d = get_d(clusters[i][0], clusters[j][0])
                if d == h:
                    # Verify all cross-pairs equal h
                    assert all(get_d(a, b) == h for a in clusters[i] for b in clusters[j])
                    adj[i].add(j)
                    adj[j].add(i)
        assert len(adj) == 2, f"Height {h} is not a single binary merge: {adj}"
        i, j = sorted(adj.keys())
        merged = sorted(clusters[i] + clusters[j])
        merges.append((h, merged))
        clusters[i] = merged
        del clusters[j]

    assert len(clusters) == 1
    return ';'.join(f"{h}:{','.join(ms)}" for h, ms in merges)

def solve_meridian_ash(obs_list):
    import math
    from collections import Counter, defaultdict
    by_name = {o['name']: o['json'] for o in obs_list}
    cp = by_name['control-points.json']
    sv = by_name['surveys.json']
    scales = cp['scales']
    valid_n = cp['valid_per_frame']

    by_frame = defaultdict(list)
    for row in cp['ties']:
        by_frame[row['frame']].append(row)

    transforms = {}
    bad_cp = []
    for frame, rows in by_frame.items():
        found = []
        for sc in scales:
            for swap in (False, True):
                for sx in (1, -1):
                    for sy in (1, -1):
                        cnt = Counter()
                        for r in rows:
                            lx, ly = r['local']
                            if swap:
                                lx, ly = ly, lx
                            gx, gy = r['global']
                            cnt[(gx - sc * sx * lx, gy - sc * sy * ly)] += 1
                        (tx, ty), hits = cnt.most_common(1)[0]
                        if hits == valid_n:
                            found.append((sc, swap, sx, sy, tx, ty))
        assert len(found) == 1, f"Frame {frame}: {found}"
        transforms[frame] = found[0]
        sc, swap, sx, sy, tx, ty = found[0]
        for r in rows:
            lx, ly = r['local']
            if swap:
                lx, ly = ly, lx
            px = sc * sx * lx + tx
            py = sc * sy * ly + ty
            if [px, py] != r['global']:
                bad_cp.append(r['id'])

    # Transform all survey stations to global coords
    stations = []
    for st in sv['stations']:
        sc, swap, sx, sy, tx, ty = transforms[st['frame']]
        lx, ly = st['local']
        if swap:
            lx, ly = ly, lx
        px = sc * sx * lx + tx
        py = sc * sy * ly + ty
        stations.append((st['id'], px, py, st['square_range']))

    # Find exact integer beacon(s) in [-2048, 2048]^2 via circle-circle intersections
    hit_cache = {}
    def count_hits(bx, by):
        key = (bx, by)
        if key not in hit_cache:
            if not (-2048 <= bx <= 2048 and -2048 <= by <= 2048):
                hit_cache[key] = 0
            else:
                hit_cache[key] = sum(1 for _, px, py, r2 in stations if (bx - px) ** 2 + (by - py) ** 2 == r2)
        return hit_cache[key]

    n_st = len(stations)
    cands = set()
    for i in range(n_st):
        _, x0, y0, r0s = stations[i]
        r0 = math.sqrt(r0s)
        for j in range(i + 1, n_st):
            _, x1, y1, r1s = stations[j]
            dx = x1 - x0
            dy = y1 - y0
            d2 = dx * dx + dy * dy
            if d2 == 0:
                continue
            d = math.sqrt(d2)
            r1 = math.sqrt(r1s)
            if d > r0 + r1 + 1e-6 or d < abs(r0 - r1) - 1e-6:
                continue
            a = (r0s - r1s + d2) / (2.0 * d)
            h2 = r0s - a * a
            if h2 < -1e-3:
                continue
            h = math.sqrt(max(0.0, h2))
            xm = x0 + a * dx / d
            ym = y0 + a * dy / d
            rx = -dy * h / d
            ry = dx * h / d
            for cx, cy in ((xm + rx, ym + ry), (xm - rx, ym - ry)):
                bx, by = round(cx), round(cy)
                if abs(cx - bx) < 1e-3 and abs(cy - by) < 1e-3:
                    if count_hits(bx, by) == 19:
                        cands.add((bx, by))

    assert len(cands) == 1, f"Meridian ash beacons with 19 hits: {cands}"
    bx, by = next(iter(cands))
    bad_rg = sorted(sid for sid, px, py, r2 in stations if (bx - px) ** 2 + (by - py) ** 2 != r2)
    return f"{bx},{by}|{','.join(sorted(bad_cp))}|{','.join(bad_rg)}"

def solve_adjacent_powers(obs_list):
    data = obs_list[0]['json']
    inv = {c: b for _, b, c in data['probes']}
    ans = ','.join(str(inv[t]) for t in data['target'])
    if 'answer_sha256' in data:
        assert hashlib.sha256(ans.encode()).hexdigest() == data['answer_sha256']
    return ans

def solve_anisotropic_survey(obs_list):
    from collections import Counter
    data = obs_list[0]['json']
    base = data['base']
    unlab = data['unlabelled']
    sols = set()
    for swap in (False, True):
        for sx in range(2, 7):
            for sy in range(2, 7):
                cnt = Counter()
                for _, bx, by in base:
                    if swap:
                        bx, by = by, bx
                    sbx, sby = sx * bx, sy * by
                    for ux, uy in unlab:
                        cnt[(ux - sbx, uy - sby)] += 1
                (tx, ty), hits = cnt.most_common(1)[0]
                if hits == 23:
                    uset = {(ux, uy) for ux, uy in unlab}
                    matched = []
                    for label, bx, by in base:
                        if swap:
                            bx, by = by, bx
                        if (sx * bx + tx, sy * by + ty) in uset:
                            matched.append(label)
                    assert len(matched) == 23
                    sols.add(','.join(sorted(matched)))
    assert len(sols) == 1, f"Anisotropic survey: {len(sols)} sols"
    return next(iter(sols))

def solve_reservoir_relay(obs_list):
    from collections import deque
    data = obs_list[0]['json']
    n = data['nodes']
    demand = data['demand']
    raw_edges = data['edges']

    # Build residual graph: [to, cap, cost, rev_idx, pid]
    g = [[] for _ in range(n)]
    edge_refs = []
    for pid, u, v, cap, cost in raw_edges:
        fwd = [v, cap, cost, len(g[v]), pid]
        bwd = [u, 0, -cost, len(g[u]), None]
        g[u].append(fwd)
        g[v].append(bwd)
        edge_refs.append((pid, cap, fwd))

    src, snk = 0, n - 1
    rem = demand
    total_cost = 0
    INF = 10**30

    while rem > 0:
        dist = [INF] * n
        in_q = [False] * n
        prev_u = [-1] * n
        prev_e = [-1] * n
        dist[src] = 0
        q = deque([src])
        in_q[src] = True
        while q:
            u = q.popleft()
            in_q[u] = False
            du = dist[u]
            for ei, (v, cap, cost, rev, _) in enumerate(g[u]):
                if cap > 0 and du + cost < dist[v]:
                    dist[v] = du + cost
                    prev_u[v] = u
                    prev_e[v] = ei
                    if not in_q[v]:
                        q.append(v)
                        in_q[v] = True
        assert dist[snk] < INF, "Insufficient capacity!"
        push = rem
        v = snk
        while v != src:
            u = prev_u[v]
            ei = prev_e[v]
            if g[u][ei][1] < push:
                push = g[u][ei][1]
            v = u
        v = snk
        while v != src:
            u = prev_u[v]
            ei = prev_e[v]
            e = g[u][ei]
            e[1] -= push
            g[v][e[3]][1] += push
            v = u
        rem -= push
        total_cost += push * dist[snk]

    used = []
    for pid, orig_cap, fwd in sorted(edge_refs, key=lambda x: x[0]):
        flow = orig_cap - fwd[1]
        if flow > 0:
            used.append(f"{pid}:{flow}")
    return f"{total_cost}|{','.join(used)}"

def solve_coupled_placement(obs_list):
    data = obs_list[0]['json']
    dist = data['distance']
    place = data['placement']
    inter = data['interaction']
    n = len(place)

    # Order instruments by fewest valid sites (MRV)
    order = sorted(range(n), key=lambda i: (sum(x is not None for x in place[i]), -sum(inter[i])))
    valid_sites = [[s for s in range(n) if place[i][s] is not None] for i in range(n)]

    # Precompute sorted nonzero interactions for each instrument for quick lower bound
    # Actually simple exact sum of min_s (place[i][s] + sum_assigned inter[i][j]*dist[s][a_j])
    # plus for unassigned pairs (i, k), min feasible inter[i][k] * min_remaining_dist
    best_cost = 10**30
    best_assign = None
    assign = [-1] * n
    used_s = [False] * n
    used_mask = 0

    def bt(idx, cur_cost):
        nonlocal best_cost, best_assign, used_mask
        if idx == n:
            if cur_cost < best_cost:
                best_cost = cur_cost
                best_assign = tuple(assign)
            return
        # Lower bound: each unassigned instrument must pay its min (placement + interaction with assigned)
        lb = cur_cost
        # Also compute min interaction contribution from remaining pairs (using min dist among unused sites)
        rem_sites = [s for s in range(n) if not used_s[s]]
        for k in range(idx, n):
            ik = order[k]
            best_ic = 10**30
            pk = place[ik]
            for s in valid_sites[ik]:
                if used_s[s]:
                    continue
                c = pk[s]
                ds = dist[s]
                for p in range(idx):
                    ip = order[p]
                    iv = inter[ik][ip]
                    if iv:
                        c += iv * ds[assign[ip]]
                if c < best_ic:
                    best_ic = c
            if best_ic == 10**30:
                return
            lb += best_ic
            if lb >= best_cost:
                return
        # Add simple pairwise min-dist bound for unassigned pairs
        if len(rem_sites) >= 2:
            min_d = min(dist[a][b] for i, a in enumerate(rem_sites) for b in rem_sites[i + 1:])
            if min_d > 0:
                rem_pair_inter = 0
                for k1 in range(idx, n):
                    i1 = order[k1]
                    row1 = inter[i1]
                    for k2 in range(k1 + 1, n):
                        rem_pair_inter += row1[order[k2]]
                lb += rem_pair_inter * min_d
                if lb >= best_cost:
                    return

        i = order[idx]
        pi = place[i]
        # Sort candidate sites by immediate incremental cost
        cands = []
        for s in valid_sites[i]:
            if used_s[s]:
                continue
            dc = pi[s]
            ds = dist[s]
            for p in range(idx):
                ip = order[p]
                iv = inter[i][ip]
                if iv:
                    dc += iv * ds[assign[ip]]
            cands.append((dc, s))
        cands.sort()
        for dc, s in cands:
            if cur_cost + dc >= best_cost:
                break
            assign[i] = s
            used_s[s] = True
            bt(idx + 1, cur_cost + dc)
            used_s[s] = False
            assign[i] = -1

    bt(0, 0)
    assert best_assign is not None
    return f"{','.join(str(x) for x in best_assign)}|{best_cost}"

def solve_polyform_foundry(obs_list):
    data = obs_list[0]['json']
    W = data['width']
    H = data['height']
    holes = {tuple(h) for h in data['holes']}
    pieces = data['pieces']
    anchors = {k: tuple(v) for k, v in data['anchors'].items()}
    pids = sorted(pieces.keys())

    def orientations(cells):
        res = set()
        for flip in (1, -1):
            for rot in range(4):
                pts = []
                for x, y in cells:
                    x *= flip
                    if rot == 0:
                        nx, ny = x, y
                    elif rot == 1:
                        nx, ny = -y, x
                    elif rot == 2:
                        nx, ny = -x, -y
                    else:
                        nx, ny = y, -x
                    pts.append((nx, ny))
                mx = min(p[0] for p in pts)
                my = min(p[1] for p in pts)
                norm = tuple(sorted((x - mx, y - my) for x, y in pts))
                res.add(norm)
        return sorted(res)

    all_anchors = set(anchors.values())
    hole_mask = 0
    for x, y in holes:
        hole_mask |= (1 << (y * W + x))
    target_mask = ((1 << (W * H)) - 1) & ~hole_mask

    # Generate valid anchored placements per piece: (bitmask, sorted_cells)
    p_opts = {}
    for pid in pids:
        ax, ay = anchors[pid]
        other_anchors = all_anchors - {(ax, ay)}
        seen_m = set()
        opts = []
        for ori in orientations(pieces[pid]):
            for ox, oy in ori:
                dx, dy = ax - ox, ay - oy
                cells = []
                ok = True
                m = 0
                for cx, cy in ori:
                    gx, gy = cx + dx, cy + dy
                    if not (0 <= gx < W and 0 <= gy < H) or (gx, gy) in holes or (gx, gy) in other_anchors:
                        ok = False
                        break
                    cells.append((gx, gy))
                    m |= (1 << (gy * W + gx))
                if ok and m not in seen_m:
                    seen_m.add(m)
                    # Sorted by row (y) then column (x)
                    cells.sort(key=lambda pt: (pt[1], pt[0]))
                    opts.append((m, cells))
        p_opts[pid] = opts

    # Order pieces by fewest anchored placements first (MRV)
    order = sorted(pids, key=lambda p: len(p_opts[p]))
    sols = []
    chosen = {}

    def bt(idx, occ):
        if idx == len(order):
            if occ == target_mask:
                sols.append(dict(chosen))
            return
        pid = order[idx]
        for m, cells in p_opts[pid]:
            if occ & m:
                continue
            chosen[pid] = cells
            bt(idx + 1, occ | m)
            del chosen[pid]

    bt(0, 0)
    assert len(sols) == 1, f"Polyform foundry: {len(sols)} sols"
    sol = sols[0]
    parts = [f"{pid}:{','.join(f'{x}.{y}' for x, y in sol[pid])}" for pid in pids]
    return '|'.join(parts)

def solve_weighted_syntax(obs_list):
    data = obs_list[0]['json']
    syms = data['symbols']
    terms = data['terminals']
    leaf_costs = data['leaf_costs']
    rules = data['rules']
    root = data['root']
    n = len(terms)

    # dp[i][j][sym] = (cost, serialized_str) for span [i..j] inclusive
    dp = [[{} for _ in range(n)] for _ in range(n)]
    for i, t in enumerate(terms):
        for s in syms:
            dp[i][i][s] = (leaf_costs[s][t], f"{s}({t})")

    for length in range(2, n + 1):
        for i in range(n - length + 1):
            j = i + length - 1
            cell = dp[i][j]
            for k in range(i, j):
                left_c = dp[i][k]
                right_c = dp[k + 1][j]
                if not left_c or not right_c:
                    continue
                for par, ls, rs, rc in rules:
                    if ls in left_c and rs in right_c:
                        lc, lt = left_c[ls]
                        r_c, rt = right_c[rs]
                        nc = lc + r_c + rc
                        cur = cell.get(par)
                        if cur is None or nc < cur[0]:
                            cell[par] = (nc, f"{par}({lt},{rt})")
                        elif nc == cur[0]:
                            nt = f"{par}({lt},{rt})"
                            if nt < cur[1]:
                                cell[par] = (nc, nt)

    cost, tree = dp[0][n - 1][root]
    return f"{cost}|{tree}"

def solve_relative_datum(obs_list):
    import itertools
    import math
    import numpy as np
    from collections import Counter, defaultdict
    by_name = {o['name']: o['json'] for o in obs_list}
    br = by_name['beacon-ranges.json']
    rc = by_name['relative-control.json']
    global_f = rc['global_frame']
    scales = rc['scales']
    gen_pair = rc['genuine_per_pair']
    frames = rc['frames']

    # All 48 signed 3D axis permutations: (perm, signs)
    signed_perms = []
    for perm in itertools.permutations(range(3)):
        for signs in itertools.product((1, -1), repeat=3):
            signed_perms.append((perm, signs))

    def apply_sp(v, perm, signs, sc, t):
        return (
            sc * signs[0] * v[perm[0]] + t[0],
            sc * signs[1] * v[perm[1]] + t[1],
            sc * signs[2] * v[perm[2]] + t[2],
        )

    # First group ties by pair
    pair_ties = defaultdict(list)
    for tie in rc['ties']:
        pair_ties[(tie['a'], tie['b'])].append(tie)

    # Find transforms from every frame to global_f via BFS across pair ties
    transforms = {global_f: ((0, 1, 2), (1, 1, 1), 1, (0, 0, 0))}
    progress = True
    while progress and len(transforms) < len(frames):
        progress = False
        for (fa, fb), rows in pair_ties.items():
            if fa in transforms and fb not in transforms:
                found = []
                ta = transforms[fa]
                for sc in scales:
                    for perm, signs in signed_perms:
                        cnt = Counter()
                        for r in rows:
                            ga = apply_sp(r['a_local'], *ta)
                            vb = r['b_local']
                            t = (
                                ga[0] - sc * signs[0] * vb[perm[0]],
                                ga[1] - sc * signs[1] * vb[perm[1]],
                                ga[2] - sc * signs[2] * vb[perm[2]],
                            )
                            cnt[t] += 1
                        best_t, hits = cnt.most_common(1)[0]
                        if hits == gen_pair:
                            found.append((perm, signs, sc, best_t))
                if len(found) == 1:
                    transforms[fb] = found[0]
                    progress = True
            elif fb in transforms and fa not in transforms:
                found = []
                tb = transforms[fb]
                for sc in scales:
                    for perm, signs in signed_perms:
                        cnt = Counter()
                        for r in rows:
                            gb = apply_sp(r['b_local'], *tb)
                            va = r['a_local']
                            t = (
                                gb[0] - sc * signs[0] * va[perm[0]],
                                gb[1] - sc * signs[1] * va[perm[1]],
                                gb[2] - sc * signs[2] * va[perm[2]],
                            )
                            cnt[t] += 1
                        best_t, hits = cnt.most_common(1)[0]
                        if hits == gen_pair:
                            found.append((perm, signs, sc, best_t))
                if len(found) == 1:
                    transforms[fa] = found[0]
                    progress = True

    assert len(transforms) == len(frames), f"Missing frames: {set(frames) - set(transforms)}"

    # Check all ties to find corrupted control IDs
    bad_cp = []
    for tie in rc['ties']:
        ga = apply_sp(tie['a_local'], *transforms[tie['a']])
        gb = apply_sp(tie['b_local'], *transforms[tie['b']])
        if ga != gb:
            bad_cp.append(tie['id'])
    bad_cp.sort()

    # Transform all stations to global 3D coordinates
    stations = []
    for st in br['stations']:
        g = apply_sp(st['local'], *transforms[st['frame']])
        stations.append((st['id'], g[0], g[1], g[2], st['squared_range']))

    lo_b, hi_b = br['bounds']
    target_hits = br['genuine_ranges']
    hit_cache = {}
    def count_hits(bx, by, bz):
        k = (bx, by, bz)
        if k not in hit_cache:
            if not (lo_b <= bx <= hi_b and lo_b <= by <= hi_b and lo_b <= bz <= hi_b):
                hit_cache[k] = 0
            else:
                hit_cache[k] = sum(
                    1 for _, px, py, pz, r2 in stations
                    if (bx - px) ** 2 + (by - py) ** 2 + (bz - pz) ** 2 == r2
                )
        return hit_cache[k]

    # Intersect 3 spheres (or solve 3 linear radical equations from 4 stations! Super fast & exact!)
    # With 17/35 genuine stations, P(4 random genuine) ~ 5%, so checking ~400 random 4-tuples is guaranteed!
    # Even better: deterministic linear solve on (i, j, k) using numpy 3x3!
    import random
    rng = random.Random(42)
    n_st = len(stations)
    pts = np.array([[s[1], s[2], s[3]] for s in stations], dtype=np.float64)
    r2s = np.array([s[4] for s in stations], dtype=np.float64)
    norms = (pts * pts).sum(axis=1) - r2s

    cands = set()
    for _ in range(3000):
        idxs = rng.sample(range(n_st), 4)
        i0, i1, i2, i3 = idxs
        A = 2.0 * (pts[[i1, i2, i3]] - pts[i0])
        b = norms[[i1, i2, i3]] - norms[i0]
        if abs(np.linalg.det(A)) < 1e-3:
            continue
        sol = np.linalg.solve(A, b)
        bx, by, bz = int(round(sol[0])), int(round(sol[1])), int(round(sol[2]))
        if abs(sol[0] - bx) < 1e-2 and abs(sol[1] - by) < 1e-2 and abs(sol[2] - bz) < 1e-2:
            if count_hits(bx, by, bz) == target_hits:
                cands.add((bx, by, bz))
                break

    assert len(cands) == 1, f"Relative datum beacons: {cands}"
    bx, by, bz = next(iter(cands))
    bad_rg = sorted(
        sid for sid, px, py, pz, r2 in stations
        if (bx - px) ** 2 + (by - py) ** 2 + (bz - pz) ** 2 != r2
    )
    return f"{bx},{by},{bz}|{','.join(bad_cp)}|{','.join(bad_rg)}"

def solve_sequence_alignment(obs_list):
    data = obs_list[0]['json']
    a = data['first']
    b = data['second']
    sub = data['substitution']
    dele = data['deletion']
    ins = data['insertion']
    n, m = len(a), len(b)
    INF = 10**30

    # Backward DP: dp[i][j] = min cost to align a[i:] and b[j:]
    dp = [[INF] * (m + 1) for _ in range(n + 1)]
    dp[n][m] = 0
    for i in range(n - 1, -1, -1):
        dp[i][m] = dp[i + 1][m] + dele[a[i]]
    for j in range(m - 1, -1, -1):
        dp[n][j] = dp[n][j + 1] + ins[b[j]]
    for i in range(n - 1, -1, -1):
        ai = a[i]
        di = dele[ai]
        sub_row = sub[ai]
        dpi = dp[i]
        dpi1 = dp[i + 1]
        for j in range(m - 1, -1, -1):
            c_d = di + dpi1[j]
            c_i = ins[b[j]] + dpi[j + 1]
            c_m = sub_row[b[j]] + dpi1[j + 1]
            dpi[j] = min(c_d, c_i, c_m)

    # Greedy forward walk in lexicographic order D < I < M
    i = j = 0
    ops = []
    while i < n or j < m:
        cur = dp[i][j]
        if i < n and dele[a[i]] + dp[i + 1][j] == cur:
            ops.append('D')
            i += 1
        elif j < m and ins[b[j]] + dp[i][j + 1] == cur:
            ops.append('I')
            j += 1
        else:
            ops.append('M')
            i += 1
            j += 1

    return f"{dp[0][0]}|{''.join(ops)}"

SOLVERS = {
    'State Bus': solve_state_bus,
    'Scarred Inscription': solve_scarred_inscription,
    'Sealed Cargo': solve_sealed_cargo,
    'Cipher Cages': solve_cipher_cages,
    'Fragmented Seating': solve_fragmented_seating,
    'Single-Pass Itinerary': solve_itinerary,
    'Walking Survey': solve_walking_survey,
    'Blackout Timetable': solve_blackout_timetable,
    'Twofold Inventory': solve_twofold_inventory,
    'Alias Notebooks': solve_alias_notebooks,
    'Interference Spectrum': solve_interference_spectrum,
    'Balanced Severance': solve_balanced_severance,
    'Factory Interlock': solve_factory_interlock,
    'Matching Vault': solve_matching_vault,
    'Ivory Mosaic: Missing Runs': solve_ivory_mosaic,
    'Mosaic of Salt: Damaged Tesserae': solve_mosaic_of_salt,
    'Copper Ledger: Split Settlement': solve_copper_ledger,
    'Threefold Budget': solve_threefold_budget,
    'Unglossed Register': solve_unglossed_register,
    'Drift Register': solve_drift_register,
    'Cold Constellation: Twin Plates': solve_cold_constellation,
    'Sable Grammar: Fractured Dialects': solve_sable_grammar,
    'Mutual Preference': solve_mutual_preference,
    'Causal Order': solve_causal_order,
    'Locked Circuit: Clockwork Labyrinth': solve_locked_circuit,
    'Red Dispatch: Shared Rig': solve_red_dispatch,
    'Hidden Dendrite': solve_hidden_dendrite,
    'Meridian Ash: Broken Datum': solve_meridian_ash,
    'Adjacent Powers': solve_adjacent_powers,
    'Anisotropic Survey': solve_anisotropic_survey,
    'Reservoir Relay': solve_reservoir_relay,
    'Coupled Placement': solve_coupled_placement,
    'Polyform Foundry': solve_polyform_foundry,
    'Weighted Syntax': solve_weighted_syntax,
    'Relative Datum': solve_relative_datum,
    'Sequence Alignment': solve_sequence_alignment,
}

def main():
    archives = load_archives()
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE) as f:
            cache = json.load(f)
    else:
        cache = {}

    prev_text = DISPATCH
    for seq in range(1, 20):
        s_seq = str(seq)
        if s_seq in cache:
            prev_text = cache[s_seq]['joined']
            continue
        txt = decrypt_stage("WC", seq, prev_text, archives[seq])
        if seq == 19 or not txt.startswith('record,'):
            print(f"\n=== SEQUENCE {seq} (TERMINAL?) ===")
            print(txt)
            cache[s_seq] = {'raw': txt, 'joined': txt}
            with open(CACHE_FILE, 'w') as f:
                json.dump(cache, f, indent=2)
            break
        recs = parse_records(txt)
        answers = []
        for rec in recs:
            name = rec['name']
            if name in SOLVERS:
                ans = SOLVERS[name](rec['observations'])
                answers.append(ans)
                print(f"[Seq {seq} rec {rec['record']}] Solved {name}: {ans[:60]}{'...' if len(ans)>60 else ''}")
            else:
                print(f"\n=== NEED SOLVER FOR SEQ {seq} REC {rec['record']}: {name} ===")
                print("SPEC:", rec['specification'])
                for ob in rec['observations']:
                    if 'json' in ob:
                        s = json.dumps(ob['json'])
                        print(f"OBS {ob['name']}: {s[:1500]}{'...' if len(s)>1500 else ''}")
                    else:
                        print(f"OBS {ob['name']}: keys={list(ob.keys())}")
                return
        joined = '\n'.join(answers)
        cache[s_seq] = {'answers': answers, 'joined': joined}
        with open(CACHE_FILE, 'w') as f:
            json.dump(cache, f, indent=2)
        prev_text = joined

if __name__ == '__main__':
    main()
