import json, hashlib, math, re, struct, zlib
from collections import defaultdict, Counter

def solve_trajectory_forge(hdr, files):
    data = json.loads(files[0][1])
    x0, y0 = data['anchored_position']
    vlo, vhi = data['velocity_bounds']
    alo, ahi = data['acceleration_bounds']
    frames = data['frames']
    point_sets = [set(tuple(p) for p in f['points']) for f in frames]
    ticks = [f['tick'] for f in frames]
    x_sets = [set(p[0] for p in ps) for ps in point_sets]
    y_sets = [set(p[1] for p in ps) for ps in point_sets]

    def pos(p0, v, a, t):
        return p0 + v * t + a * t * (t - 1) // 2

    xs = [(v, a) for v in range(vlo, vhi + 1) for a in range(alo, ahi + 1)
          if all(pos(x0, v, a, t) in x_sets[i] for i, t in enumerate(ticks))]
    ys = [(v, a) for v in range(vlo, vhi + 1) for a in range(alo, ahi + 1)
          if all(pos(y0, v, a, t) in y_sets[i] for i, t in enumerate(ticks))]

    hits = []
    for vx, ax in xs:
        for vy, ay in ys:
            coords = [(pos(x0, vx, ax, t), pos(y0, vy, ay, t)) for t in ticks]
            if all(coords[i] in point_sets[i] for i in range(len(ticks))):
                hits.append((vx, vy, ax, ay, coords))
    assert len(hits) == 1, f'Expected 1 trajectory, got {len(hits)}'
    vx, vy, ax, ay, coords = hits[0]
    params = f'{x0},{y0},{vx},{vy},{ax},{ay}'
    pts = ';'.join(f'{x},{y}' for x, y in coords)
    return f'{params}|{pts}'


def solve_column_cipher(hdr, files):
    data = json.loads(files[0][1])
    alpha = data['alphabet']
    target = data['target']
    length = data['length']
    want_sha = data.get('answer_sha256')
    # Determine block size B from gcd of probe lengths and target length
    lens = [len(p[0]) for p in data['probes']] + [len(target)]
    B = math.gcd(*lens)
    if B == len(target):
        B = 7
    # Extract block pairs (p_blk, c_blk)
    pairs = []
    for p, c in data['probes']:
        for i in range(0, len(p), B):
            pairs.append((p[i:i+B], c[i:i+B]))

    # Step 1: recover substitution S using multiset constraints!
    # For each pair (p, c), sum(S[ch] for ch in p) is a multiset equal to c.
    # Iteratively intersect possible mappings using blocks that differ in few chars,
    # or just use standard constraint propagation:
    # For every char ch, S[ch] must appear in c whenever ch appears in p!
    cand = {ch: set(alpha) for ch in alpha}
    for p, c in pairs:
        sc = set(c)
        for ch in p:
            cand[ch] &= sc
    # Also inverse: for every char dh in c, S^-1[dh] must appear in p
    inv_cand = {dh: set(alpha) for dh in alpha}
    for p, c in pairs:
        sp = set(p)
        for dh in c:
            inv_cand[dh] &= sp
    for ch in alpha:
        cand[ch] = {dh for dh in cand[ch] if ch in inv_cand[dh]}

    # Propagate singletons
    changed = True
    while changed:
        changed = False
        fixed = {}
        for ch in alpha:
            if len(cand[ch]) == 1:
                dh = next(iter(cand[ch]))
                fixed[ch] = dh
        for ch, dh in fixed.items():
            for ch2 in alpha:
                if ch2 != ch and dh in cand[ch2]:
                    cand[ch2].discard(dh)
                    changed = True
        # Also remove fixed mappings from block multisets
        for p, c in pairs:
            pc = Counter(p)
            cc = Counter(c)
            for ch in list(pc.keys()):
                if ch in fixed:
                    dh = fixed[ch]
                    cc[dh] -= pc[ch]
                    if cc[dh] == 0: del cc[dh]
                    del pc[ch]
            if not pc: continue
            sc = set(cc.keys())
            for ch in pc:
                before = len(cand[ch])
                cand[ch] &= sc
                if len(cand[ch]) < before:
                    changed = True

    # Backtrack if any unresolved
    def bt_sub(cand_map):
        if all(len(v) == 1 for v in cand_map.values()):
            S = {k: next(iter(v)) for k, v in cand_map.items()}
            # Check all block multisets
            for p, c in pairs:
                if Counter(S[ch] for ch in p) != Counter(c):
                    return None
            return S
        # Pick smallest > 1
        ch = min((k for k, v in cand_map.items() if len(v) > 1), key=lambda k: len(cand_map[k]))
        for dh in sorted(cand_map[ch]):
            nc = {k: set(v) for k, v in cand_map.items()}
            nc[ch] = {dh}
            ok = True
            for k in nc:
                if k != ch:
                    nc[k].discard(dh)
                    if not nc[k]:
                        ok = False
                        break
            if not ok: continue
            res = bt_sub(nc)
            if res is not None:
                return res
        return None

    S = bt_sub(cand)
    assert S is not None, 'Failed to recover substitution S'
    invS = {v: k for k, v in S.items()}

    # Step 2: recover permutation perm where c[j] == S[p[perm[j]]]
    perm_cand = [set(range(B)) for _ in range(B)]
    for p, c in pairs:
        sp = [S[ch] for ch in p]
        for j in range(B):
            perm_cand[j] &= {k for k in range(B) if sp[k] == c[j]}
    assert all(len(s) == 1 for s in perm_cand), f'Ambiguous perm: {perm_cand}'
    perm = [next(iter(s)) for s in perm_cand]

    # Decrypt target
    out = []
    for i in range(0, len(target), B):
        blk = target[i:i+B]
        plain = [''] * B
        for j in range(B):
            plain[perm[j]] = invS[blk[j]]
        out.append(''.join(plain))
    ans = ''.join(out)[:length]
    if want_sha:
        got = hashlib.sha256(ans.encode('utf-8')).hexdigest()
        assert got == want_sha, f'SHA mismatch: {got} != {want_sha} (ans={ans})'
    return ans


def solve_state_bus(hdr, files):
    data = json.loads(files[0][1])
    table = {}
    for s, inp, out, ns in data['probes']:
        table[(s, out)] = (inp, ns)
    cur = 0
    res = []
    for o in data['target']:
        inp, ns = table[(cur, o)]
        res.append(str(inp))
        cur = ns
    ans = ''.join(res)
    want = data.get('answer_sha256')
    if want:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want, f'SHA mismatch: {ans}'
    return ans


def solve_serpentine_film(hdr, files):
    data = json.loads(files[0][1])
    alpha = data['alphabet']
    rows = sorted(data['rows'], key=lambda r: r[0])
    flat = []
    for y, pixels, mask_x in rows:
        mask = mask_x ^ 17
        dec = [p ^ mask for p in pixels]
        if y % 2 == 1:
            dec.reverse()
        flat.extend(dec)
    ans = ''.join(alpha[flat[i]] for i in data['indices'])
    want = data.get('answer_sha256')
    if want:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want, f'SHA mismatch: {ans}'
    return ans


def solve_balanced_severance(hdr, files):
    data = json.loads(files[0][1])
    n = data['vertices']
    left_size = data['left_size']
    edges = data['edges']
    quotas = data['quotas']

    # Build adjacency matrix of weights
    adj = [[] for _ in range(n)]
    for u, v, w in edges:
        if u > v:
            u, v = v, u
        adj[v].append((u, w))

    # Precompute quota membership
    q_cnt = len(quotas)
    q_req = [q['left_count'] for q in quotas]
    q_verts = [set(q['vertices']) for q in quotas]
    v_qs = [[qi for qi in range(q_cnt) if v in q_verts[qi]] for v in range(n)]

    # Remaining vertex counts for each quota from index idx..n-1
    q_rem = [[0] * q_cnt for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        row = q_rem[i + 1][:]
        for qi in v_qs[i]:
            row[qi] += 1
        q_rem[i] = row

    # Assign vertices in order 0..n-1 so first minimum tie is lex-smallest left vector
    side = [0] * n
    side[0] = 1  # vertex 0 is on the left
    q_need = q_req[:]
    for qi in v_qs[0]:
        q_need[qi] -= 1
    rem_left = left_size - 1

    best_cost = [float('inf')]
    best_left = [None]

    def dfs(v, cost, rem_l):
        if cost > best_cost[0]:
            return
        if v == n:
            if rem_l == 0 and all(x == 0 for x in q_need):
                lv = [i for i in range(n) if side[i] == 1]
                if cost < best_cost[0] or (cost == best_cost[0] and lv < best_left[0]):
                    best_cost[0] = cost
                    best_left[0] = lv
            return
        rem_v = n - v
        if rem_l < 0 or rem_l > rem_v:
            return
        # Check quotas feasibility
        for qi in range(q_cnt):
            if q_need[qi] < 0 or q_need[qi] > q_rem[v][qi]:
                return

        # Compute incremental cut cost for putting v on left (1) vs right (0)
        add_l = 0
        add_r = 0
        for u, w in adj[v]:
            if side[u] == 1:
                add_r += w
            else:
                add_l += w

        # Try LEFT first to find lex-smallest left vector naturally
        if rem_l > 0 and all(q_need[qi] > 0 for qi in v_qs[v]):
            side[v] = 1
            for qi in v_qs[v]:
                q_need[qi] -= 1
            dfs(v + 1, cost + add_l, rem_l - 1)
            for qi in v_qs[v]:
                q_need[qi] += 1

        # Try RIGHT
        side[v] = 0
        dfs(v + 1, cost + add_r, rem_l)

    dfs(1, 0, rem_left)
    assert best_left[0] is not None, 'No valid partition found'
    return f"{best_cost[0]}|{','.join(map(str, best_left[0]))}"


def solve_sealed_cargo(hdr, files):
    data = json.loads(files[0][1])
    weights = data['weights']
    cap = data['capacity']
    n = len(weights)
    incompat = [0] * n
    for u, v in data['incompatibilities']:
        incompat[u] |= (1 << v)
        incompat[v] |= (1 << u)

    suf_w = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_w[i] = suf_w[i + 1] + weights[i]

    lb = (sum(weights) + cap - 1) // cap

    for K in range(lb, n + 1):
        bins_load = [0] * K
        bins_mask = [0] * K
        bins_items = [[] for _ in range(K)]
        best = [None]

        def dfs(i, used):
            if i == n:
                cand = tuple(sorted(tuple(bins_items[b]) for b in range(used)))
                if best[0] is None or cand < best[0]:
                    best[0] = cand
                return
            rem_cap = sum(cap - bins_load[b] for b in range(used)) + (K - used) * cap
            if suf_w[i] > rem_cap:
                return
            if best[0] is not None:
                # Since items are inserted in ascending order, bins_items[0] is a prefix of final bin 0
                # If bins_items[0] is already > best[0][0], we can prune!
                if tuple(bins_items[0]) > best[0][0]:
                    return
                if tuple(bins_items[0]) == best[0][0]:
                    # Check subsequent completed/started bins
                    for b in range(1, used):
                        tb = tuple(bins_items[b])
                        if tb > best[0][b]:
                            return
                        if tb < best[0][b]:
                            break
            w = weights[i]
            inc = incompat[i]
            bit = 1 << i
            # Try opening a new bin first to hit shorter lex-smaller bins earlier
            if used < K:
                b = used
                bins_load[b] = w
                bins_mask[b] = bit
                bins_items[b].append(i)
                dfs(i + 1, used + 1)
                bins_items[b].pop()
                bins_mask[b] = 0
                bins_load[b] = 0
            # Try existing bins in reverse order (puts later items into later bins, keeping bin 0 shortest)
            for b in range(used - 1, -1, -1):
                if bins_load[b] + w <= cap and (bins_mask[b] & inc) == 0:
                    bins_load[b] += w
                    bins_mask[b] |= bit
                    bins_items[b].append(i)
                    dfs(i + 1, used)
                    bins_items[b].pop()
                    bins_mask[b] ^= bit
                    bins_load[b] -= w

        dfs(0, 0)
        if best[0] is not None:
            parts = ';'.join(','.join(map(str, b)) for b in best[0])
            return f'{K}|{parts}'
    raise RuntimeError('No packing found')


def _poly_interp_eval(xs, ys, p, x_eval):
    n = len(xs)
    res = 0
    for i in range(n):
        num = ys[i]
        den = 1
        xi = xs[i]
        for j in range(n):
            if i == j:
                continue
            xj = xs[j]
            num = (num * (x_eval - xj)) % p
            den = (den * (xi - xj)) % p
        res = (res + num * pow(den, -1, p)) % p
    return res


def _interp_coeffs(xs, ys, p):
    # Lagrange interpolation over GF(p), returns coefficients [c0, c1, ..., c_{k-1}]
    k = len(xs)
    coeffs = [0] * k
    for i in range(k):
        basis = [1]
        den = 1
        xi = xs[i]
        for j in range(k):
            if i == j:
                continue
            xj = xs[j]
            den = (den * (xi - xj)) % p
            nb = [0] * (len(basis) + 1)
            for idx, c in enumerate(basis):
                nb[idx + 1] = (nb[idx + 1] + c) % p
                nb[idx] = (nb[idx] - c * xj) % p
            basis = nb
        scale = (ys[i] * pow(den, -1, p)) % p
        for idx, c in enumerate(basis):
            coeffs[idx] = (coeffs[idx] + c * scale) % p
    return coeffs


def solve_stripe_morgue(hdr, files):
    import os
    from itertools import combinations
    card = None
    shards = []
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            sid = os.path.splitext(os.path.basename(name))[0]
            shards.append((sid, body))
    p = card['field']
    deg = card['degree']
    tag_len = card['classification_tag_bytes']
    ncols = card['value_columns']
    corrupt_n = card['corrupt_per_group']
    k = deg + 1

    groups = defaultdict(list)
    for sid, body in shards:
        tag = body[:tag_len]
        x = body[tag_len]
        vals = list(struct.unpack(f'>{ncols}H', body[tag_len + 1:tag_len + 1 + 2 * ncols]))
        groups[tag].append((sid, x, vals))

    chunks = {}
    bad_ids = []
    for tag, grp in groups.items():
        m = len(grp)
        good_count = m - corrupt_n
        found_good = None
        for comb in combinations(range(m), k):
            xs = [grp[i][1] for i in comb]
            ys = [grp[i][2][0] for i in comb]
            # Check how many shards match on column 0
            matches = [i for i in range(m) if _poly_interp_eval(xs, ys, p, grp[i][1]) == grp[i][2][0]]
            if len(matches) >= good_count:
                found_good = matches
                break
        assert found_good is not None, f'Could not recover group {tag!r}'
        good_set = set(found_good)
        for i in range(m):
            if i not in good_set:
                bad_ids.append(grp[i][0])
        xs = [grp[i][1] for i in found_good[:k]]
        # Recover all columns
        rows = [[] for _ in range(k)]
        for col in range(ncols):
            ys = [grp[i][2][col] for i in found_good[:k]]
            cs = _interp_coeffs(xs, ys, p)
            for r in range(k):
                rows[r].append(cs[r])
        buf = bytes(b for r in rows for b in r)
        cidx = buf[0]
        clen = buf[1]
        text_bytes = buf[2:2 + clen]
        crc_stored = struct.unpack('>I', buf[2 + clen:6 + clen])[0]
        crc_calc = zlib.crc32(buf[:2 + clen]) & 0xffffffff
        assert crc_calc == crc_stored, f'Chunk CRC mismatch for group {tag!r}'
        chunks[cidx] = text_bytes.decode('ascii')

    full_text = ''.join(chunks[i] for i in sorted(chunks))
    bad_ids.sort()
    return f"{full_text}|{','.join(bad_ids)}"


def _lcp(words):
    if not words:
        return ''
    pref = words[0]
    for w in words[1:]:
        while not w.startswith(pref):
            pref = pref[:-1]
            if not pref:
                return ''
    return pref


def _lcs(words):
    if not words:
        return ''
    suf = words[0]
    for w in words[1:]:
        while not w.endswith(suf):
            suf = suf[1:]
            if not suf:
                return ''
    return suf


def solve_sable_grammar(hdr, files):
    data = json.loads(files[0][1])
    examples = data['examples']
    queries = data['queries']

    # Group examples by tense and find which word position corresponds to subj, verb, obj
    # by checking common prefix/suffix entropy (affixes give huge LCP/LCS!).
    def affix_score(words):
        if not words:
            return 0
        # Use mode of prefix/suffix of len 1..4 to handle minor irregularity
        best_p = 0
        for L in (4, 3, 2, 1):
            c = Counter(w[:L] for w in words if len(w) > L)
            if c:
                top, cnt = c.most_common(1)[0]
                if cnt >= 0.9 * len(words):
                    best_p = L
                    break
        best_s = 0
        for L in (4, 3, 2, 1):
            c = Counter(w[-L:] for w in words if len(w) > L)
            if c:
                top, cnt = c.most_common(1)[0]
                if cnt >= 0.9 * len(words):
                    best_s = L
                    break
        return best_p + best_s

    # Simple affix learner per role (subj, obj, verb)
    # First discover the 3 word-position signatures (most common prefix+suffix of each word across all examples)
    # In fact, group by tense, and for each tense figure out which position is verb, subj, obj!
    by_tense = defaultdict(list)
    for ex in examples:
        t = ex['gloss'][5]
        by_tense[t].append((ex['utterance'].split(), ex['gloss']))

    # Across all examples, collect ALL words that appear with the same tense suffix/prefix
    # Wait: better to assign each position in each tense to one of {'S', 'V', 'O'} by checking
    # word-form overlap across tenses (same verb/noun shares stems across tenses!).
    # Better yet: within each tense, the 3 positions have very distinct (prefix, suffix) pairs!
    def pos_affix(words):
        best_p = ''
        for L in (4, 3, 2, 1):
            c = Counter(w[:L] for w in words if len(w) > L)
            if c and c.most_common(1)[0][1] >= 0.85 * len(words):
                best_p = c.most_common(1)[0][0]
                break
        best_s = ''
        for L in (4, 3, 2, 1):
            c = Counter(w[-L:] for w in words if len(w) > L)
            if c and c.most_common(1)[0][1] >= 0.85 * len(words):
                best_s = c.most_common(1)[0][0]
                break
        return best_p, best_s

    tenses = sorted(by_tense.keys())
    # Within each tense, compute unique-word-count and correlation with (subj, verb, obj)
    # Actually: mutual information / conditional purity!
    # For a position p in tense t, if p is the verb position, then (word) -> gloss[2] (verb) has ~100% purity!
    # If p is subj, (word) -> gloss[0] (subj) has ~100% purity!
    # If p is obj, (word) -> gloss[3] (obj) has ~100% purity!
    role_to_gidx = {'S': 0, 'V': 2, 'O': 3}
    tense_order = {}
    from itertools import permutations
    for t in tenses:
        exs = by_tense[t]
        best_perm = None
        best_score = -1
        for perm in permutations(['S', 'V', 'O']):
            score = 0
            for pos, role in enumerate(perm):
                gi = role_to_gidx[role]
                m = defaultdict(Counter)
                for ws, g in exs:
                    if g[gi] != '?':
                        m[ws[pos]][g[gi]] += 1
                # purity = sum of max counts
                score += sum(c.most_common(1)[0][1] for c in m.values())
            if score > best_score:
                best_score = score
                best_perm = perm
        tense_order[t] = best_perm

    # Gather labeled (word, label, extra) for S, O, V
    words_by_role = {'S': [], 'O': [], 'V': []}
    for t, exs in by_tense.items():
        perm = tense_order[t]
        for ws, g in exs:
            for pos, role in enumerate(perm):
                w = ws[pos]
                if role == 'S':
                    words_by_role['S'].append((w, g[0], g[1]))
                elif role == 'O':
                    words_by_role['O'].append((w, g[3], g[4]))
                else:
                    words_by_role['V'].append((w, g[2], g[5]))

    # Learn exact (prefix, suffix) for each (role, tag) where tag is 'one'/'many' or tense!
    def learn_affixes(entries):
        # entries: list of (word, lexeme, tag)
        # First find common prefix/suffix of the whole role
        by_tag = defaultdict(list)
        for w, lex, tag in entries:
            by_tag[tag].append(w)
        aff = {}
        for tag, ws in by_tag.items():
            # longest prefix present in >= 95% of words
            pref = ''
            for L in range(6, 0, -1):
                c = Counter(w[:L] for w in ws if len(w) > L)
                if c and c.most_common(1)[0][1] >= 0.95 * len(ws):
                    pref = c.most_common(1)[0][0]
                    break
            suf = ''
            for L in range(6, 0, -1):
                c = Counter(w[-L:] for w in ws if len(w) > L + len(pref))
                if c and c.most_common(1)[0][1] >= 0.95 * len(ws):
                    suf = c.most_common(1)[0][0]
                    break
            aff[tag] = (pref, suf)
        return aff

    role_aff = {r: learn_affixes(words_by_role[r]) for r in ('S', 'O', 'V')}

    # Build stem -> lexeme maps
    noun_stem = {}      # stem -> noun (from 'one' or regular 'many')
    noun_stem_num = {}  # (stem, num) -> noun
    verb_stem = {}      # stem -> verb

    def strip_aff(w, pref, suf):
        if pref and w.startswith(pref):
            w = w[len(pref):]
        if suf and w.endswith(suf):
            w = w[:-len(suf)]
        return w

    for r in ('S', 'O'):
        for w, lex, num in words_by_role[r]:
            if lex == '?':
                continue
            pref, suf = role_aff[r][num]
            st = strip_aff(w, pref, suf)
            noun_stem_num[(st, num)] = lex
            if num == 'one':
                noun_stem[st] = lex
            elif st not in noun_stem:
                noun_stem[st] = lex

    for w, lex, t in words_by_role['V']:
        if lex == '?':
            continue
        pref, suf = role_aff['V'][t]
        st = strip_aff(w, pref, suf)
        verb_stem[st] = lex

    # Decode helper: match word to best (role, tag, stem)
    # Precompute all (pref, suf) signatures for matching query words
    def match_role_tag(w):
        # Return list of (role, tag, stem, pref_len+suf_len) that match w
        hits = []
        for r in ('S', 'O', 'V'):
            for tag, (pref, suf) in role_aff[r].items():
                if (not pref or w.startswith(pref)) and (not suf or w.endswith(suf)):
                    st = strip_aff(w, pref, suf)
                    if not st:
                        continue
                    score = len(pref) + len(suf)
                    if r in ('S', 'O'):
                        if (st, tag) in noun_stem_num:
                            hits.append((r, tag, noun_stem_num[(st, tag)], score + 100))
                        elif st in noun_stem:
                            hits.append((r, tag, noun_stem[st], score + 50))
                    else:
                        if st in verb_stem:
                            hits.append((r, tag, verb_stem[st], score + 100))
        return hits

    out_glosses = []
    for q in queries:
        ws = q.split()
        cand_per_pos = [match_role_tag(w) for w in ws]
        # Pick best assignment of roles {'S','V','O'} across positions that matches tense_order[t]
        best = None
        best_sc = -1
        for perm in permutations([0, 1, 2]):
            si, vi, oi = perm
            for sr, stg, slex, ssc in cand_per_pos[si]:
                if sr != 'S': continue
                for vr, vtg, vlex, vsc in cand_per_pos[vi]:
                    if vr != 'V': continue
                    # Check word order matches tense
                    expected_perm = tense_order[vtg]
                    if expected_perm[si] != 'S' or expected_perm[vi] != 'V' or expected_perm[oi] != 'O':
                        continue
                    for or_, otg, olex, osc in cand_per_pos[oi]:
                        if or_ != 'O': continue
                        sc = ssc + vsc + osc
                        if sc > best_sc:
                            best_sc = sc
                            best = [slex, stg, vlex, olex, otg, vtg]
        assert best is not None, f'Failed to gloss query: {q!r} (cands={cand_per_pos})'
        out_glosses.append('-'.join(best).lower())
    return '|'.join(out_glosses)


def solve_latent_channel(hdr, files):
    data = json.loads(files[0][1])
    states = data['states']
    S = len(states)
    trans = data['transition_cost']
    emit = data['emission_cost']
    start = data['start']
    terminal = data['terminal']
    obs = data['observations']
    T = len(obs)

    # DP storing (min_cost, lex_smallest_path_tuple)
    # Using backward DP from terminal? No, forward DP works since lex comparison is on prefix!
    dp_cost = [trans[start][j] + emit[j][obs[0]] for j in range(S)]
    dp_path = [(j,) for j in range(S)]

    for t in range(1, T):
        o = obs[t]
        nc = [float('inf')] * S
        np = [None] * S
        for j in range(S):
            ej = emit[j][o]
            best_c = float('inf')
            best_p = None
            for i in range(S):
                c = dp_cost[i] + trans[i][j] + ej
                if c < best_c:
                    best_c = c
                    best_p = dp_path[i] + (j,)
                elif c == best_c:
                    cand = dp_path[i] + (j,)
                    if cand < best_p:
                        best_p = cand
            nc[j] = best_c
            np[j] = best_p
        dp_cost = nc
        dp_path = np

    opt_c = dp_cost[terminal]
    opt_p = ''.join(states[j] for j in dp_path[terminal])
    return f'{opt_c}|{opt_p}'


def solve_fractional_press(hdr, files):
    data = json.loads(files[0][1])
    alpha = data['alphabet']
    weights = data['weights']
    length = data['length']
    tag = int(data['tag_hex'], 16)
    dpow = data['denominator_power']
    want_crc = data['crc32']

    total = sum(weights)
    cum = [0]
    for w in weights:
        cum.append(cum[-1] + w)

    # Exact rational arithmetic coding:
    # At step k, interval is [low / (total^k), high / (total^k)), tag is tag / (2^dpow).
    # Keep scaled: tag * total^k vs [low * 2^dpow, high * 2^dpow)
    denom = 1 << dpow
    low = 0
    high = 1
    out = []
    cur_tag = tag
    for _ in range(length):
        cur_tag *= total
        rng = high - low
        low *= total
        high *= total
        # Find symbol s such that (low + rng * cum[s]) * denom <= cur_tag < (low + rng * cum[s+1]) * denom
        # Wait: low is already multiplied by total! Undo:
        base = low // total
        lo_s = 0
        hi_s = len(alpha) - 1
        found = -1
        while lo_s <= hi_s:
            mid = (lo_s + hi_s) // 2
            l_val = (low + rng * cum[mid]) * denom
            h_val = (low + rng * cum[mid + 1]) * denom
            if cur_tag < l_val:
                hi_s = mid - 1
            elif cur_tag >= h_val:
                lo_s = mid + 1
            else:
                found = mid
                break
        assert found != -1, 'Arithmetic decode failed'
        out.append(alpha[found])
        high = low + rng * cum[found + 1]
        low = low + rng * cum[found]

    ans = ''.join(out)
    got_crc = zlib.crc32(ans.encode('ascii')) & 0xffffffff
    assert got_crc == want_crc, f'CRC mismatch: {got_crc} != {want_crc} ({ans})'
    return ans


def _parse_bmp24(buf):
    off = struct.unpack('<I', buf[10:14])[0]
    w, h = struct.unpack('<ii', buf[18:26])
    top_down = h < 0
    h = abs(h)
    row_stride = (w * 3 + 3) & ~3
    # Return rows[y][x] = (B, G, R) with y=0 at top? Or bottom?
    # Note: axis-aligned grid with rotation/reflection handles either orientation!
    rows = []
    for y in range(h):
        sy = y if top_down else (h - 1 - y)
        base = off + sy * row_stride
        row = buf[base:base + w * 3]
        rows.append(row)
    return w, h, rows


def solve_glass_orchard(hdr, files):
    card = None
    plates = defaultdict(dict)
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            m = re.match(r'plate-(\d+)-(exposed|reference)\.bmp$', name)
            assert m, f'Unexpected file: {name}'
            plates[int(m.group(1))][m.group(2)] = body

    fids = [tuple(c) for c in card['fiducial_bgr']]
    want_crc = card['combined_crc32']
    frame_bytes = card['frame_bytes']

    parts = defaultdict(list)  # part_idx -> list of 20-byte ASCII strings
    for pidx in sorted(plates):
        w, h, ref = _parse_bmp24(plates[pidx]['reference'])
        w2, h2, exp = _parse_bmp24(plates[pidx]['exposed'])
        assert (w, h) == (w2, h2)

        # Find all pixels matching each fiducial color
        pos = [set(), set(), set()]
        c0, c1, c2 = bytes(fids[0]), bytes(fids[1]), bytes(fids[2])
        for y in range(h):
            row = ref[y]
            for x in range(w):
                px = row[3*x:3*x+3]
                if px == c0:
                    pos[0].add((x, y))
                elif px == c1:
                    pos[1].add((x, y))
                elif px == c2:
                    pos[2].add((x, y))

        # Find valid triads (p0, p1, p2) forming axis-aligned square grid
        found_plate = False
        for x0, y0 in pos[0]:
            for x1, y1 in pos[1]:
                vx, vy = x1 - x0, y1 - y0
                if not ((vx == 0) ^ (vy == 0)):
                    continue
                L = abs(vx) + abs(vy)
                if L == 0:
                    continue
                for sx, sy in ((-vy, vx), (vy, -vx)):
                    x2, y2 = x0 + sx, y0 + sy
                    if (x2, y2) not in pos[2]:
                        continue
                    # Check bounds for logical 0..15, 0..15
                    ok = True
                    for lx in (0, 15):
                        for ly in (0, 15):
                            px = x0 + lx * vx + ly * sx
                            py = y0 + ly * sy + lx * vy
                            if not (0 <= px < w and 0 <= py < h):
                                ok = False
                                break
                        if not ok:
                            break
                    if not ok:
                        continue
                    # Try c in (0, 1, 2)
                    for c in (0, 1, 2):
                        bits = []
                        for ly in range(1, 16):
                            for lx in range(1, 16):
                                px = x0 + lx * vx + ly * sx
                                py = y0 + lx * vy + ly * sy
                                ch = (lx + 2 * ly + c) % 3
                                b = (exp[py][3*px + ch] ^ ref[py][3*px + ch]) & 1
                                bits.append(b)
                        # Pack first frame_bytes MSB-first
                        fb = bytearray(frame_bytes)
                        for i in range(frame_bytes):
                            v = 0
                            for j in range(8):
                                v = (v << 1) | bits[i*8 + j]
                            fb[i] = v
                        part_i = fb[0]
                        plen = fb[1]
                        if part_i in (0, 1, 2) and plen == 20:
                            crc_calc = zlib.crc32(fb[:22]) & 0xffffffff
                            crc_stored = struct.unpack('>I', fb[22:26])[0]
                            if crc_calc == crc_stored:
                                msg = fb[2:22]
                                if all(32 <= b < 127 for b in msg):
                                    s = msg.decode('ascii')
                                    if s not in parts[part_i]:
                                        parts[part_i].append(s)
                                    found_plate = True

    # Find combination matching combined_crc32
    hits = []
    for p0 in parts[0]:
        for p1 in parts[1]:
            for p2 in parts[2]:
                cand = p0 + p1 + p2
                if (zlib.crc32(cand.encode('ascii')) & 0xffffffff) == want_crc:
                    hits.append(cand)
    assert len(hits) >= 1, f'No combined CRC match (parts={dict(parts)})'
    return hits[0]


def solve_broken_telegraph(hdr, files):
    from itertools import permutations
    data = json.loads(files[0][1])
    partial = data['partial_lengths']
    erased = data['erased_length_multiset']
    lanes = data['lanes']
    tx = [int(c) for c in data['transmitted_bits']]
    windows = data['burst_windows']
    blens = data['burst_lengths']
    plen = data['plaintext_length']
    want_crc = data['crc32']
    N = len(tx)

    # Compute tx_idx -> raw_idx mapping for deinterleaving
    # Raw bit r goes to lane r % lanes, offset r // lanes.
    # Lane lengths:
    lane_lens = [N // lanes + (1 if l < N % lanes else 0) for l in range(lanes)]
    lane_starts = [0]
    for ll in lane_lens[:-1]:
        lane_starts.append(lane_starts[-1] + ll)
    raw = [0] * N
    tx_to_raw = [0] * N
    for l in range(lanes):
        st = lane_starts[l]
        for j in range(lane_lens[l]):
            r = j * lanes + l
            raw[r] = tx[st + j]
            tx_to_raw[st + j] = r

    # Precompute all valid bursts per window as tuples of raw indices
    win_bursts = []
    for (ws, we) in windows:
        bs = []
        for bl in blens:
            for st in range(ws, we - bl + 1):
                bs.append((st, bl, tuple(tx_to_raw[st + k] for k in range(bl))))
        win_bursts.append(bs)

    missing_chars = sorted(ch for ch, lv in partial.items() if lv is None)
    uniq_perms = sorted(set(permutations(erased)))

    for perm in uniq_perms:
        lengths = dict(partial)
        for ch, lv in zip(missing_chars, perm):
            lengths[ch] = lv
        # Build canonical Huffman trie as nested [child0, child1] or char
        items = sorted(lengths.items(), key=lambda x: (x[1], ord(x[0])))
        code = 0
        prev_len = items[0][1]
        trie = [None, None]
        for ch, lv in items:
            if lv > prev_len:
                code <<= (lv - prev_len)
                prev_len = lv
            node = trie
            for bit_pos in range(lv - 1, -1, -1):
                b = (code >> bit_pos) & 1
                if bit_pos == 0:
                    node[b] = ch
                else:
                    if node[b] is None:
                        node[b] = [None, None]
                    elif isinstance(node[b], str):
                        # invalid prefix code
                        node = None
                        break
                    node = node[b]
            code += 1

        # Quick helper to decode raw array
        for s1, l1, ridxs1 in win_bursts[0]:
            for ri in ridxs1:
                raw[ri] ^= 1
            for s2, l2, ridxs2 in win_bursts[1]:
                for ri in ridxs2:
                    raw[ri] ^= 1
                # Decode plen symbols
                out = []
                node = trie
                ok = True
                for b in raw:
                    nxt = node[b]
                    if nxt is None:
                        ok = False
                        break
                    if type(nxt) is str:
                        out.append(nxt)
                        if len(out) == plen:
                            break
                        node = trie
                    else:
                        node = nxt
                if ok and len(out) == plen:
                    s = ''.join(out)
                    if (zlib.crc32(s.encode('ascii')) & 0xffffffff) == want_crc:
                        # restore raw not needed, we found it
                        mlist = ','.join(f'{ch}:{lengths[ch]}' for ch in missing_chars)
                        return f'{s}|{s1}:{l1},{s2}:{l2}|{mlist}'
                for ri in ridxs2:
                    raw[ri] ^= 1
            for ri in ridxs1:
                raw[ri] ^= 1
    raise RuntimeError('Broken Telegraph failed')


def solve_transposed_bitplanes(hdr, files):
    card = None
    planes_raw = {}
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            m = re.search(r'(\d+)\.rle$', name)
            if m:
                planes_raw[int(m.group(1))] = body

    samples = card['samples']
    size = card['size']
    want_sha = card['archive_sha256']

    # Decode each RLE plane
    planes = {}
    for j, raw in planes_raw.items():
        bits = []
        for off in range(0, len(raw), 5):
            bit = raw[off]
            cnt = struct.unpack('<I', raw[off + 1:off + 5])[0]
            bits.extend([bit] * cnt)
        planes[j] = bits[:size]

    # Recover permutation (out_bit j -> in_bit k) and polarity p for each output bit j
    # Exported: out_bit[j] = in_bit[perm[j]] ^ pol[j]
    # Maximize agreement across samples
    perm_pol = {}
    for j in range(8):
        best_score = -1
        best_kp = None
        for k in range(8):
            for p in (0, 1):
                sc = sum(1 for x, y in samples if ((y >> j) & 1) == (((x >> k) & 1) ^ p))
                if sc > best_score:
                    best_score = sc
                    best_kp = (k, p)
        perm_pol[j] = best_kp

    # Verify it's a bijection on 0..7
    assert len(set(k for k, _ in perm_pol.values())) == 8, f'Non-bijective bit perm: {perm_pol}'

    # Reconstruct original bytes
    out = bytearray(size)
    for i in range(size):
        val = 0
        for j in range(8):
            k, p = perm_pol[j]
            orig_bit = planes[j][i] ^ p
            val |= (orig_bit << k)
        out[i] = val

    got_sha = hashlib.sha256(out).hexdigest()
    assert got_sha == want_sha, f'SHA mismatch: {got_sha} != {want_sha}'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def solve_weighted_syntax(hdr, files):
    data = json.loads(files[0][1])
    syms = data['symbols']
    terms = data['terminals']
    leaf_costs = data['leaf_costs']
    rules = data['rules']
    root = data['root']
    n = len(terms)

    # rules_by_parent: list of (left, right, cost)
    rules_by_parent = defaultdict(list)
    for par, l, r, c in rules:
        rules_by_parent[par].append((l, r, c))

    # dp[i][j][s] = (cost, serialized_str) for span [i, j) (1-based length j-i >= 1)
    dp = [[{} for _ in range(n + 1)] for _ in range(n)]
    for i in range(n):
        t = terms[i]
        for s in syms:
            dp[i][i + 1][s] = (leaf_costs[s][t], f'{s}({t})')

    for length in range(2, n + 1):
        for i in range(n - length + 1):
            j = i + length
            cell = dp[i][j]
            for s in syms:
                best = None
                for l, r, rc in rules_by_parent[s]:
                    for mid in range(i + 1, j):
                        lv = dp[i][mid].get(l)
                        if lv is None:
                            continue
                        rv = dp[mid][j].get(r)
                        if rv is None:
                            continue
                        c = rc + lv[0] + rv[0]
                        if best is None or c < best[0]:
                            best = (c, f'{s}({lv[1]},{rv[1]})')
                        elif c == best[0]:
                            cand = f'{s}({lv[1]},{rv[1]})'
                            if cand < best[1]:
                                best = (c, cand)
                if best is not None:
                    cell[s] = best

    ans_c, ans_t = dp[0][n][root]
    return f'{ans_c}|{ans_t}'


def solve_affine_transport(hdr, files):
    card = None
    ct = None
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            ct = body
    cal = card['calibration']
    want_sha = card['archive_sha256']
    fb0 = card['initial_feedback']

    # Consensus (a, b) with odd a in 1..255
    best = (-1, 0, 0)
    for a in range(1, 256, 2):
        # Count biases b = (y - a*x) % 256
        bc = Counter((y - a * x) & 0xff for x, y in cal)
        b, cnt = bc.most_common(1)[0]
        if cnt > best[0]:
            best = (cnt, a, b)
    _, a, b = best
    a_inv = pow(a, -1, 256)

    out = bytearray(len(ct))
    prev = fb0
    for i, y in enumerate(ct):
        enc_in = (a_inv * (y - b)) & 0xff
        out[i] = enc_in ^ prev
        prev = y

    got_sha = hashlib.sha256(out).hexdigest()
    assert got_sha == want_sha, f'SHA mismatch: {got_sha} != {want_sha}'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def _parse_ppm(buf):
    # P6\nW H\n255\n<data>
    idx = 0
    tokens = []
    while len(tokens) < 4:
        while idx < len(buf) and buf[idx:idx+1] in (b' ', b'\t', b'\r', b'\n'):
            idx += 1
        if buf[idx:idx+1] == b'#':
            while idx < len(buf) and buf[idx:idx+1] != b'\n':
                idx += 1
            continue
        start = idx
        while idx < len(buf) and buf[idx:idx+1] not in (b' ', b'\t', b'\r', b'\n'):
            idx += 1
        tokens.append(buf[start:idx])
    idx += 1  # single whitespace after maxval
    w, h = int(tokens[1]), int(tokens[2])
    return w, h, buf[idx:]


def solve_mosaic_of_salt(hdr, files):
    import os
    card = None
    tiles_raw = {}
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            tid = os.path.splitext(os.path.basename(name))[0]
            tiles_raw[tid] = body

    N = card['size']
    anchor = card['anchor']
    thresh = card['threshold']
    tids = sorted(tiles_raw.keys())
    T = len(tids)
    tid_idx = {t: i for i, t in enumerate(tids)}

    # Extract 4 clockwise edges (top, right, bottom, left) of 22 non-corner pixels
    edges = []  # edges[ti][d] = list of 66 bytes (22 pixels * 3)
    is_dark = []  # is_dark[ti][d] = bool
    for tid in tids:
        w, h, px = _parse_ppm(tiles_raw[tid])
        def get(x, y):
            o = (y * w + x) * 3
            return (px[o], px[o+1], px[o+2])
        e_top = [v for x in range(1, w - 1) for v in get(x, 0)]
        e_right = [v for y in range(1, h - 1) for v in get(w - 1, y)]
        e_bot = [v for x in range(w - 2, 0, -1) for v in get(x, h - 1)]
        e_left = [v for y in range(h - 2, 0, -1) for v in get(0, y)]
        es = [e_top, e_right, e_bot, e_left]
        edges.append(es)
        is_dark.append([all(v <= 6 for v in e) for e in es])

    # Precompute reversed edges for fast matching
    # Each oriented tile state is (ti, k) -> edge d is edges[ti][(d - k) % 4]
    def edge_dist(e1, e2):
        # reverse e2 by pixel (22 pixels of 3 bytes)
        s = 0
        for p in range(22):
            q = 21 - p
            o1 = p * 3
            o2 = q * 3
            s += abs(e1[o1] - e2[o2]) + abs(e1[o1+1] - e2[o2+1]) + abs(e1[o1+2] - e2[o2+2])
            if s > thresh:
                return s
        return s

    # Precompute edge matching between any two raw (ti, d1) and (tj, d2) (non-dark)
    # Also compute border classification: for each (ti, k), store (top_dark, right_dark, bot_dark, left_dark)
    right_adj = defaultdict(list)  # (ti, d_right) -> list of (tj, d_left)
    bot_adj = defaultdict(list)    # same relation!
    compat = [[set() for _ in range(4)] for _ in range(T)]  # compat[ti][d1] = set of (tj, d2)
    for i in range(T):
        for d1 in range(4):
            if is_dark[i][d1]:
                continue
            e1 = edges[i][d1]
            for j in range(T):
                if i == j:
                    continue
                for d2 in range(4):
                    if is_dark[j][d2]:
                        continue
                    if edge_dist(e1, edges[j][d2]) <= thresh:
                        compat[i][d1].add((j, d2))

    # Group oriented tiles (ti, k) by (top_dark, right_dark, bot_dark, left_dark)
    by_shape = defaultdict(list)
    for i in range(T):
        for k in range(4):
            sh = tuple(is_dark[i][(d - k) % 4] for d in range(4))
            by_shape[sh].append((i, k))

    # Filter anchor orientations
    ai = tid_idx[anchor]
    anchor_ks = [k for k in range(4) if is_dark[ai][(0 - k) % 4] and is_dark[ai][(3 - k) % 4]
                 and not is_dark[ai][(1 - k) % 4] and not is_dark[ai][(2 - k) % 4]]
    assert len(anchor_ks) == 1, f'Anchor orientations: {anchor_ks}'

    # Build shape required for each grid cell (r, c)
    def cell_shape(r, c):
        return (r == 0, c == N - 1, r == N - 1, c == 0)

    # Precompute fast lookup for oriented compat: given (ti, k) at left, which (tj, kj) fit on right?
    right_ok = defaultdict(list)
    for i in range(T):
        for k in range(4):
            d_right = (1 - k) % 4
            if is_dark[i][d_right]:
                continue
            for j, d_left in compat[i][d_right]:
                kj = (3 - d_left) % 4
                right_ok[(i, k)].append((j, kj))

    # Same for bottom neighbor: given (ti, k) at top, which (tj, kj) fit below?
    down_ok = defaultdict(set)
    for i in range(T):
        for k in range(4):
            d_bot = (2 - k) % 4
            if is_dark[i][d_bot]:
                continue
            for j, d_top in compat[i][d_bot]:
                kj = (0 - d_top) % 4
                down_ok[(i, k)].add((j, kj))

    grid = [[None] * N for _ in range(N)]
    used = [False] * T
    grid[0][0] = (ai, anchor_ks[0])
    used[ai] = True

    def solve(pos):
        if pos == N * N:
            return True
        r, c = divmod(pos, N)
        sh = cell_shape(r, c)
        # Intersect candidates from left, top, and shape
        if c > 0 and r > 0:
            lstate = grid[r][c - 1]
            tstate = grid[r - 1][c]
            tok = down_ok[tstate]
            cands = [st for st in right_ok[lstate] if st in tok and not used[st[0]]
                     and tuple(is_dark[st[0]][(d - st[1]) % 4] for d in range(4)) == sh]
        elif c > 0:
            lstate = grid[r][c - 1]
            cands = [st for st in right_ok[lstate] if not used[st[0]]
                     and tuple(is_dark[st[0]][(d - st[1]) % 4] for d in range(4)) == sh]
        else:
            tstate = grid[r - 1][c]
            cands = [st for st in down_ok[tstate] if not used[st[0]]
                     and tuple(is_dark[st[0]][(d - st[1]) % 4] for d in range(4)) == sh]
        for ti, k in cands:
            grid[r][c] = (ti, k)
            used[ti] = True
            if solve(pos + 1):
                return True
            used[ti] = False
        return False

    assert solve(1), 'Mosaic solve failed'
    return ','.join(f'{tids[grid[r][c][0]]}:{grid[r][c][1]}' for r in range(N) for c in range(N))


def solve_violet_transit(hdr, files):
    import heapq
    data = json.loads(files[0][1])
    nodes = data['nodes']
    nidx = {u: i for i, u in enumerate(nodes)}
    start = 0
    goal = len(nodes) - 1
    cp0 = nidx[data['checkpoints'][0]]
    cp1 = nidx[data['checkpoints'][1]]
    max_e = data['energy']
    max_r = data['risk']
    deadline = data['deadline']
    permit_color = data['permit_color']
    permit_disc = data['permit_discount']
    change_fee = data['change_fee']

    colors = sorted(set(e[7] for e in data['edges']))
    cbit = {c: (1 << i) for i, c in enumerate(colors)}
    all_colors = (1 << len(colors)) - 1

    adj = [[] for _ in range(len(nodes))]
    for eid, u, v, toll, dur, eng, rsk, col, per, pha, osp in data['edges']:
        adj[nidx[u]].append((eid, nidx[v], toll, dur, eng, rsk, col, per, pha, osp))

    # Dijkstra with (cost, arr_time, path_tuple, v_edge, energy, risk, node, prev_col, cp_stage, v_used, col_mask)
    # Dominance: for key (node, prev_col, cp_stage, v_used, col_mask), keep Pareto front of (arr_time, energy, risk)
    # Wait: since we pop in ascending (cost, arr_time, path_tuple, v_edge), the FIRST time a state dominates
    # (same key, t' <= t, e' <= e, r' <= r), it has <= cost! So any later state with same key and
    # t >= t', e >= e', r >= r' is strictly worse (or equal with worse tie-break)!
    # Exception: for (cost, arr_time) ties, we want lex-smallest path_tuple then v_edge, which heapq handles!
    # So we only prune strictly dominated: (c' < c and t' <= t and e' <= e and r' <= r) OR
    # (c' == c and t' <= t and e' <= e and r' <= r and (t', e', r') != (t, e, r)).
    # To be 100% exact even on ties: prune if there exists seen (c', t', e', r') with
    # t' <= t and e' <= e and r' <= r and (c', t', e', r') != (c, t, e, r) — since heapq pops in
    # (c, t, path, v_edge) order, any previously popped state has (c', t') <= (c, t) and if equal,
    # strictly smaller (path, v_edge)!
    # So simply: prune if exists previously popped (t', e', r') with t' <= t and e' <= e and r' <= r!
    # WAIT: could a path with same (t, e, r) and larger path have a different voucher_edge? No, voucher_edge
    # is already popped in ascending order! Wait: what if `e' == e, r' == r, t' == t, c' == c`?
    # Then the earlier popped state has strictly smaller `(path, v_edge)`! So YES, pruning on
    # `t' <= t and e' <= e and r' <= r` is 100% EXACT for the first solution at goal!
    # (Just double check: for `path` comparison, comparing tuples of node names `('N00', ...)` matches
    # lexicographic node sequence. `v_edge` is a string.)
    seen = defaultdict(list)  # key -> list of (t, e, r)
    pq = [(0, 0, (nodes[start],), '', 0, 0, start, -1, 0, 0, 0)]

    while pq:
        cost, t, path, v_edge, e, r, u, pcol, cp, vused, cmask = heapq.heappop(pq)
        if u == goal and cp == 2 and vused == 1 and cmask == all_colors:
            return f"{'>'.join(path)}|{v_edge}|{cost}|{t}"
        key = (u, pcol, cp, vused, cmask)
        dom = False
        for st, se, sr in seen[key]:
            if st <= t and se <= e and sr <= r:
                dom = True
                break
        if dom:
            continue
        seen[key].append((t, e, r))

        for eid, v, toll, dur, eng, rsk, col, per, pha, osp in adj[u]:
            ne = e + eng
            if ne > max_e:
                continue
            nr = r + rsk
            if nr > max_r:
                continue
            rem = (t - pha) % per
            dep = t if rem < osp else t + (per - rem)
            nt = dep + dur
            if nt > deadline:
                continue
            fee = change_fee if (pcol != -1 and col != pcol) else 0
            ncp = cp
            if cp == 0 and v == cp0:
                ncp = 1
            elif cp == 1 and v == cp1:
                ncp = 2
            ncmask = cmask | cbit[col]
            npath = path + (nodes[v],)

            # Option 1: don't use voucher
            ncost = cost + fee + toll
            heapq.heappush(pq, (ncost, nt, npath, v_edge, ne, nr, v, col, ncp, vused, ncmask))

            # Option 2: use voucher (if acquired before this edge, not yet used, matching color)
            if vused == 0 and cp >= 1 and col == permit_color:
                vtoll = max(0, toll - permit_disc)
                nvcost = cost + fee + vtoll
                heapq.heappush(pq, (nvcost, nt, npath, eid, ne, nr, v, col, ncp, 1, ncmask))

    raise RuntimeError('Violet Transit: no route found')


def solve_matching_vault(hdr, files):
    from itertools import permutations
    left = right = None
    for name, body in files:
        o = json.loads(body)
        if 'calibration' in o:
            right = o
        else:
            left = o

    cal = right['calibration']
    Lrecs = left['records']
    Rrecs = right['records']
    dim = len(Lrecs[0]['signature'])

    # Recover (perm, signs, offsets) such that for right axis j:
    # r[j] = signs[j] * l[perm[j]] + offsets[j]
    best_hits = -1
    best_xform = None
    for perm in permutations(range(dim)):
        for s_mask in range(1 << dim):
            signs = [1 if ((s_mask >> j) & 1) else -1 for j in range(dim)]
            # Find consensus offset per axis independently
            offsets = []
            min_agree = len(cal)
            for j in range(dim):
                p = perm[j]
                s = signs[j]
                oc = Counter(rv[j] - s * lv[p] for lv, rv in cal)
                off, cnt = oc.most_common(1)[0]
                offsets.append(off)
                if cnt < min_agree:
                    min_agree = cnt
            if min_agree > best_hits:
                # Count how many full calibration pairs agree on all 5 axes
                full = sum(1 for lv, rv in cal if all(rv[j] == signs[j] * lv[perm[j]] + offsets[j] for j in range(dim)))
                if full >= len(cal) - right.get('calibration_faults', 2):
                    best_hits = min_agree
                    best_xform = (perm, signs, offsets)

    assert best_xform is not None, 'Failed to recover transform'
    perm, signs, offsets = best_xform

    # Match each left record to unique right record agreeing on >= dim - 1 channels
    pairs = []
    for lr in Lrecs:
        lv = lr['signature']
        exp = [signs[j] * lv[perm[j]] + offsets[j] for j in range(dim)]
        matches = []
        for rr in Rrecs:
            rv = rr['signature']
            agree = sum(1 for j in range(dim) if exp[j] == rv[j])
            if agree >= dim - 1:
                matches.append(rr['id'])
        assert len(matches) == 1, f'Record {lr["id"]} matched {matches}'
        pairs.append((lr['id'], matches[0]))

    pairs.sort(key=lambda x: x[0])
    return ','.join(f'{lid}:{rid}' for lid, rid in pairs)


def solve_mutual_preference(hdr, files):
    data = json.loads(files[0][1])
    lp = data['left_preferences']
    rp = data['right_preferences']
    costs = data['costs']
    n = len(lp)

    lrank = [[0] * n for _ in range(n)]
    rrank = [[0] * n for _ in range(n)]
    for i in range(n):
        for rk, j in enumerate(lp[i]):
            lrank[i][j] = rk
        for rk, j in enumerate(rp[i]):
            rrank[i][j] = rk

    # Backtrack assigning left i in 0..n-1 to right r
    match_l = [-1] * n
    match_r = [-1] * n
    best_cost = [float('inf')]
    best_match = [None]

    def dfs(i, cost):
        if cost > best_cost[0]:
            return
        if i == n:
            cand = tuple(match_l)
            if cost < best_cost[0] or (cost == best_cost[0] and cand < best_match[0]):
                best_cost[0] = cost
                best_match[0] = cand
            return
        for r in range(n):
            if match_r[r] != -1:
                continue
            # Check blocking pairs with all already-assigned left j < i
            bad = False
            lrank_i_r = lrank[i][r]
            rrank_r_i = rrank[r][i]
            for j in range(i):
                rj = match_l[j]
                # (i, rj): does i prefer rj over r AND rj prefer i over j?
                if lrank[i][rj] < lrank_i_r and rrank[rj][i] < rrank[rj][j]:
                    bad = True
                    break
                # (j, r): does j prefer r over rj AND r prefer j over i?
                if lrank[j][r] < lrank[j][rj] and rrank[r][j] < rrank_r_i:
                    bad = True
                    break
            if bad:
                continue
            match_l[i] = r
            match_r[r] = i
            dfs(i + 1, cost + costs[i][r])
            match_l[i] = -1
            match_r[r] = -1

    dfs(0, 0)
    assert best_match[0] is not None, 'No stable matching found'
    return f"{best_cost[0]}|{','.join(map(str, best_match[0]))}"


def solve_fragmented_seating(hdr, files):
    data = json.loads(files[0][1])
    names = data['names']
    n = len(names)
    idx = {nm: i for i, nm in enumerate(names)}
    cons = [[] for _ in range(n)]  # cons[a] = list of (b, kind, val, is_a_first)
    for c in data['constraints']:
        a = idx[c['a']]
        b = idx[c['b']]
        k = c['kind']
        v = c['value']
        cons[a].append((b, k, v, True))
        cons[b].append((a, k, v, False))

    pos = [-1] * n
    used = [False] * n
    hits = []

    # Place people in order of most constraints first? Simple slot-order or degree-order!
    order = sorted(range(n), key=lambda i: -len(cons[i]))

    def ok(a, pa):
        for b, k, v, is_first in cons[a]:
            pb = pos[b]
            if pb == -1:
                continue
            if k == 'distance':
                if abs(pa - pb) != v:
                    return False
            elif k == 'before':
                if is_first:
                    if not (pa < pb):
                        return False
                else:
                    if not (pb < pa):
                        return False
            elif k == 'parity':
                if abs(pa - pb) % 2 != v:
                    return False
            elif k == 'gap':
                if abs(pa - pb) < v:
                    return False
            else:
                raise ValueError(f'Unknown constraint kind: {k}')
        return True

    def dfs(step):
        if step == n:
            arr = [None] * n
            for i in range(n):
                arr[pos[i]] = names[i]
            hits.append(arr)
            return
        a = order[step]
        for p in range(n):
            if used[p]:
                continue
            if ok(a, p):
                pos[a] = p
                used[p] = True
                dfs(step + 1)
                used[p] = False
                pos[a] = -1

    dfs(0)
    assert len(hits) == 1, f'Expected unique seating, got {len(hits)}'
    return ','.join(hits[0])


def _gf2_solve(rows, W):
    # rows: list of augmented ints (bits 0..W-1 are coeffs, bit W is const=1 coeff, bit W+1 is rhs)
    # Solve W+1 unknowns (mask bits 0..W-1 and const bit W)
    m = W + 1
    pivots = {}
    for r in rows:
        x = r
        while x:
            low = x & ((1 << m) - 1)
            if low == 0:
                return None  # inconsistent
            pb = low.bit_length() - 1
            if pb in pivots:
                x ^= pivots[pb]
            else:
                pivots[pb] = x
                break
    if len(pivots) < m:
        return None
    # Back-substitute
    sol = 0
    for pb in sorted(pivots.keys()):
        row = pivots[pb]
        rhs = (row >> m) & 1
        # XOR with already-solved bits < pb
        val = rhs ^ ((row & sol).bit_count() & 1)
        if val:
            sol |= (1 << pb)
    return sol & ((1 << W) - 1), (sol >> W) & 1


def _gf2_invert(mat, W):
    # mat: list of W ints (row j has mask bits 0..W-1)
    aug = [(mat[j] | (1 << (W + j))) for j in range(W)]
    for col in range(W):
        piv = -1
        for r in range(col, W):
            if (aug[r] >> col) & 1:
                piv = r
                break
        assert piv != -1, 'Singular GF(2) matrix'
        aug[col], aug[piv] = aug[piv], aug[col]
        for r in range(W):
            if r != col and ((aug[r] >> col) & 1):
                aug[r] ^= aug[col]
    return [(aug[j] >> W) for j in range(W)]


def solve_binary_lattice(hdr, files):
    import random
    data = json.loads(files[0][1])
    W = data['width']
    traces = data['traces']
    capture = data['capture']
    max_f = data.get('max_faults_per_output_bit', len(traces) // 5)
    min_agree = len(traces) - max_f

    rng = random.Random(1337)
    const_bit = 1 << W
    rhs_bit = 1 << (W + 1)

    # Precompute input augmented vectors x | (1 << W)
    xs = [x for x, _ in traces]
    ys = [y for _, y in traces]
    augs = [x | const_bit for x in xs]
    idxs = list(range(len(traces)))

    A = []
    c = 0
    for j in range(W):
        yb = [(y >> j) & 1 for y in ys]
        found = None
        for _ in range(5000):
            sample = rng.sample(idxs, W + 1)
            rows = [augs[i] | (rhs_bit if yb[i] else 0) for i in sample]
            res = _gf2_solve(rows, W)
            if res is None:
                continue
            mask, cst = res
            agree = sum(1 for i in range(len(traces)) if (((xs[i] & mask).bit_count() ^ cst) & 1) == yb[i])
            if agree >= min_agree:
                found = (mask, cst)
                break
        assert found is not None, f'Failed to recover bit {j}'
        A.append(found[0])
        if found[1]:
            c |= (1 << j)

    Ainv = _gf2_invert(A, W)
    out = []
    for y in capture:
        yc = y ^ c
        x = 0
        for j in range(W):
            if (yc & Ainv[j]).bit_count() & 1:
                x |= (1 << j)
        out.append(f'{x:0{(W + 3) // 4}x}')
    return ','.join(out)


def solve_coupled_placement(hdr, files):
    data = json.loads(files[0][1])
    dist = data['distance']
    place = data['placement']
    inter = data['interaction']
    n = len(place)

    allowed = [[s for s in range(n) if place[i][s] is not None] for i in range(n)]
    # Lower bound on placement cost for each instrument
    min_pl = [min(place[i][s] for s in allowed[i]) for i in range(n)]
    # Process most constrained instruments first
    order = sorted(range(n), key=lambda i: (len(allowed[i]), -sum(inter[i])))
    suf_pl = [0] * (n + 1)
    for idx in range(n - 1, -1, -1):
        suf_pl[idx] = suf_pl[idx + 1] + min_pl[order[idx]]

    assign = [-1] * n
    used = [False] * n
    best_cost = [float('inf')]
    best_assign = [None]

    def dfs(step, cost):
        if cost + suf_pl[step] >= best_cost[0]:
            return
        if step == n:
            best_cost[0] = cost
            best_assign[0] = assign[:]
            return
        i = order[step]
        pi = place[i]
        ii = inter[i]
        for s in allowed[i]:
            if used[s]:
                continue
            add = pi[s]
            ds = dist[s]
            for prev_step in range(step):
                j = order[prev_step]
                add += ii[j] * ds[assign[j]]
            if cost + add + suf_pl[step + 1] >= best_cost[0]:
                continue
            assign[i] = s
            used[s] = True
            dfs(step + 1, cost + add)
            used[s] = False
            assign[i] = -1

    dfs(0, 0)
    assert best_assign[0] is not None, 'No placement found'
    return f"{','.join(map(str, best_assign[0]))}|{best_cost[0]}"


def solve_subset_transcript(hdr, files):
    data = json.loads(files[0][1])
    weights = data['weights']
    target_sum = data['sum']
    target_chk = data['check']
    want_sha = data.get('answer_sha256')
    n = len(weights)
    m = re.search(r'exactly\s+(\d+)\s+set bits', hdr['specification'])
    need_k = int(m.group(1)) if m else 15
    cubes = [(i + 1) ** 3 for i in range(n)]

    mid = n // 2
    left = {}
    # Enumerate subsets of [0, mid)
    for mask in range(1 << mid):
        cnt = mask.bit_count()
        if cnt > need_k:
            continue
        s = 0
        c = 0
        mm = mask
        while mm:
            lb = mm & -mm
            i = lb.bit_length() - 1
            s += weights[i]
            c += cubes[i]
            mm ^= lb
        if s > target_sum or c > target_chk:
            continue
        left[(s, cnt, c)] = mask

    rn = n - mid
    for mask in range(1 << rn):
        cnt = mask.bit_count()
        if cnt > need_k:
            continue
        rem_k = need_k - cnt
        if rem_k > mid:
            continue
        s = 0
        c = 0
        mm = mask
        while mm:
            lb = mm & -mm
            i = mid + lb.bit_length() - 1
            s += weights[i]
            c += cubes[i]
            mm ^= lb
        if s > target_sum or c > target_chk:
            continue
        key = (target_sum - s, rem_k, target_chk - c)
        if key in left:
            full = left[key] | (mask << mid)
            idxs = [str(i) for i in range(n) if (full >> i) & 1]
            ans = ','.join(idxs)
            if not want_sha or hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha:
                return ans
    raise RuntimeError('Subset Transcript failed')


def solve_reordered_alphabet(hdr, files):
    import base64
    card = None
    recs = None
    for name, body in files:
        o = json.loads(body)
        if isinstance(o, list):
            recs = o
        else:
            card = o

    std_b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    mp = {}
    for ex in card['examples']:
        raw = bytes.fromhex(ex['raw'])
        std = base64.b32encode(raw).decode('ascii').rstrip('=')
        enc = ex['encoded']
        for a, b in zip(enc, std):
            if a in mp:
                assert mp[a] == b
            else:
                mp[a] = b

    # Keep CRC-valid records, sort by order, deduplicate by order
    by_order = {}
    for r in recs:
        content = r['content']
        if (zlib.crc32(content.encode('utf-8')) & 0xffffffff) == r['crc32']:
            by_order[r['order']] = content
    joined = ''.join(by_order[k] for k in sorted(by_order))
    std_str = ''.join(mp[ch] for ch in joined)
    pad = (-len(std_str)) % 8
    out = base64.b32decode(std_str + '=' * pad)

    want_sha = card['archive_sha256']
    assert hashlib.sha256(out).hexdigest() == want_sha, 'SHA mismatch'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def solve_numbered_shares(hdr, files):
    import random
    data = json.loads(files[0][1])
    p = data['p']
    want_sha = data.get('answer_sha256')
    pos_map = {}
    for x in range(1, 101):
        pos_map[((x * x + 17 * x + 9) % p, (x * x * x + 3 * x) % p)] = x
    pts = [(pos_map[(a, b)], y) for a, b, y in data['shares']]
    m = re.search(r'degree-(\d+)', hdr['specification'])
    deg = int(m.group(1)) if m else 11
    k = deg + 1

    def eval_poly(cs, x):
        val = 0
        pw = 1
        for c in cs:
            val = (val + c * pw) % p
            pw = (pw * x) % p
        return val

    rng = random.Random(42)
    idxs = list(range(len(pts)))
    # Check up to 5000 random subsets of size k
    best_cs = None
    best_ag = -1
    for _ in range(5000):
        samp = rng.sample(idxs, k)
        xs = [pts[i][0] for i in samp]
        ys = [pts[i][1] for i in samp]
        cs = _interp_coeffs(xs, ys, p)
        ag = sum(1 for x, y in pts if eval_poly(cs, x) == y)
        if ag > best_ag:
            best_ag = ag
            best_cs = cs
        if ag >= len(pts) - 10:
            ans = ','.join(map(str, cs))
            if not want_sha or hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha:
                return ans
    ans = ','.join(map(str, best_cs))
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_mixed_radix(hdr, files):
    data = json.loads(files[0][1])
    bases = data['bases']
    n = len(bases)
    want_sha = data.get('answer_sha256')

    def to_digits(val):
        ds = []
        for b in bases:
            ds.append(val % b)
            val //= b
        return ds

    def from_digits(ds):
        val = 0
        mul = 1
        for d, b in zip(ds, bases):
            val += d * mul
            mul *= b
        return val

    cand = [set(range(n)) for _ in range(n)]
    for val, exp in data['probes']:
        ds = to_digits(val)
        for j in range(n):
            cand[j] &= {i for i in range(n) if ds[i] == exp[j]}
    assert all(len(s) == 1 for s in cand), f'Ambiguous perm: {cand}'
    perm = [next(iter(s)) for s in cand]

    target = data['target']
    ds = [0] * n
    for j in range(n):
        ds[perm[j]] = target[j]
    ans = str(from_digits(ds))
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_unglossed_register(hdr, files):
    lex = insc = None
    for name, body in files:
        o = json.loads(body)
        if 'examples' in o:
            lex = o
        else:
            insc = o

    examples = lex['examples']
    min_l = lex['minimum_lexeme_length']
    max_l = lex['maximum_lexeme_length']
    syms = lex['symbols']

    # Start with candidate set per symbol from prefix (gloss[0]) and suffix (gloss[-1])
    cand = {s: None for s in syms}
    for ex in examples:
        g, enc = ex['gloss'], ex['encoded']
        p0 = {enc[:L] for L in range(min_l, max_l + 1) if L <= len(enc)}
        cand[g[0]] = p0 if cand[g[0]] is None else (cand[g[0]] & p0)
        p2 = {enc[-L:] for L in range(min_l, max_l + 1) if L <= len(enc)}
        cand[g[-1]] = p2 if cand[g[-1]] is None else (cand[g[-1]] & p2)

    # Also filter using middle symbols
    for ex in examples:
        g, enc = ex['gloss'], ex['encoded']
        if len(g) == 3:
            c0 = cand[g[0]] or set()
            c2 = cand[g[2]] or set()
            mids = set()
            for a in c0:
                if enc.startswith(a):
                    for c in c2:
                        if enc.endswith(c) and len(a) + len(c) < len(enc):
                            mid = enc[len(a):len(enc) - len(c)]
                            if min_l <= len(mid) <= max_l:
                                mids.add(mid)
            if mids:
                cand[g[1]] = mids if cand[g[1]] is None else (cand[g[1]] & mids)

    # Iteratively prune using full example consistency
    changed = True
    while changed:
        changed = False
        for ex in examples:
            g, enc = ex['gloss'], ex['encoded']
            if len(g) == 3:
                v0, v1, v2 = set(), set(), set()
                for a in cand[g[0]]:
                    if not enc.startswith(a):
                        continue
                    rem = enc[len(a):]
                    for b in cand[g[1]]:
                        if not rem.startswith(b):
                            continue
                        c = rem[len(b):]
                        if c in cand[g[2]]:
                            v0.add(a); v1.add(b); v2.add(c)
                if len(v0) < len(cand[g[0]]):
                    cand[g[0]] = v0; changed = True
                if len(v1) < len(cand[g[1]]):
                    cand[g[1]] = v1; changed = True
                if len(v2) < len(cand[g[2]]):
                    cand[g[2]] = v2; changed = True
        # Prefix-free pruning for fixed singletons
        fixed = {next(iter(v)) for v in cand.values() if len(v) == 1}
        for s in syms:
            if len(cand[s]) > 1:
                nf = {w for w in cand[s] if not any(w == f or w.startswith(f) or f.startswith(w) for f in fixed)}
                if len(nf) < len(cand[s]):
                    cand[s] = nf; changed = True

    assert all(len(cand[s]) == 1 for s in syms), f'Unresolved lexicon: {cand}'
    mp = {s: next(iter(cand[s])) for s in syms}
    inv = {v: k for k, v in mp.items()}

    # Decode long inscription
    enc = insc['encoded']
    out = []
    pos = 0
    while pos < len(enc):
        matched = False
        for L in range(min_l, max_l + 1):
            sub = enc[pos:pos + L]
            if sub in inv:
                out.append(inv[sub])
                pos += L
                matched = True
                break
        assert matched, f'Decode stuck at pos {pos}: {enc[pos:pos+12]}'
    msg = ''.join(out)
    assert len(msg) == insc['symbol_count'], f'Len mismatch: {len(msg)} != {insc["symbol_count"]}'
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == insc['crc32'], 'CRC mismatch'
    lex_list = ','.join(mp[s] for s in syms)
    return f'{msg}|{lex_list}'


def solve_erased_stripes(hdr, files):
    card = None
    shards = []
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            shards.append(body)

    data_lanes = card['data_lanes']
    block_bytes = card['block_bytes']
    size = card['size']
    want_sha = card['archive_sha256']

    stripes = defaultdict(dict)
    for raw in shards:
        sidx, lane = struct.unpack('>HB', raw[:3])
        blk = raw[3:3 + block_bytes]
        crc_s = struct.unpack('>I', raw[3 + block_bytes:7 + block_bytes])[0]
        if (zlib.crc32(raw[:3 + block_bytes]) & 0xffffffff) == crc_s:
            stripes[sidx][lane] = blk

    stream = bytearray()
    for sidx in sorted(stripes):
        lanes = stripes[sidx]
        missing = [l for l in range(data_lanes + 1) if l not in lanes]
        if len(missing) == 1:
            ml = missing[0]
            rec = bytearray(block_bytes)
            for l, blk in lanes.items():
                for i in range(block_bytes):
                    rec[i] ^= blk[i]
            lanes[ml] = bytes(rec)
        for l in range(data_lanes):
            stream.extend(lanes[l])

    out = bytes(stream[:size])
    assert hashlib.sha256(out).hexdigest() == want_sha, 'SHA mismatch'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def solve_overlapping_export(hdr, files):
    data = json.loads(files[0][1])
    want_sha = data.get('answer_sha256')
    m = re.search(r'(\d+)-cell source', hdr['specification'])
    N = int(m.group(1)) if m else 101
    for direction in ('right', 'left'):
        src = [None] * N
        ok = True
        for start, rot, frag in data['records']:
            r = rot % len(frag)
            if direction == 'right':
                unrot = frag[-r:] + frag[:-r] if r else frag
            else:
                unrot = frag[r:] + frag[:r]
            for j, v in enumerate(unrot):
                idx = (start + j) % N
                if src[idx] is None:
                    src[idx] = v
                elif src[idx] != v:
                    ok = False
                    break
            if not ok:
                break
        if ok:
            ans = ','.join(str(src[i]) for i in data['indices'])
            if not want_sha or hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha:
                return ans
    raise RuntimeError('Overlapping Export failed')


def solve_residue_mirror(hdr, files):
    data = json.loads(files[0][1])
    want_sha = data.get('answer_sha256')
    congs = []
    for p, rsum, rprod, a, b, qtag, ctag in data['rows']:
        hits = []
        for v in range(p):
            if (v * v - rsum * v + rprod) % p == 0:
                if (a * v * v + b * v) % p == qtag and (v * v * v + 3 * v + 5) % p == ctag:
                    hits.append(v)
        assert len(hits) == 1, f'Expected 1 root mod {p}, got {hits}'
        congs.append((hits[0], p))
    # CRT
    x = 0
    M = 1
    for r, m in congs:
        # x + k*M == r (mod m)
        k = ((r - x) * pow(M, -1, m)) % m
        x += k * M
        M *= m
    ans = str(x)
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_hidden_dendrite(hdr, files):
    data = json.loads(files[0][1])
    leaves = sorted(data['leaves'])
    reps = defaultdict(list)
    for a, b, h in data['replicates']:
        if a > b:
            a, b = b, a
        reps[(a, b)].append(h)

    dist = {}
    for pair, vals in reps.items():
        val, cnt = Counter(vals).most_common(1)[0]
        dist[pair] = val

    # Agglomerative clustering: repeatedly merge pair with minimum height
    clusters = [[lf] for lf in leaves]
    merges = []
    while len(clusters) > 1:
        best_h = float('inf')
        best_pair = None
        for i in range(len(clusters)):
            for j in range(i + 1, len(clusters)):
                a = clusters[i][0]
                b = clusters[j][0]
                h = dist[(a, b) if a < b else (b, a)]
                if h < best_h:
                    best_h = h
                    best_pair = (i, j)
        i, j = best_pair
        merged = sorted(clusters[i] + clusters[j])
        merges.append((best_h, merged))
        clusters[i] = merged
        clusters.pop(j)

    merges.sort(key=lambda x: x[0])
    return ';'.join(f"{h}:{','.join(ms)}" for h, ms in merges)


def solve_threefold_budget(hdr, files):
    data = json.loads(files[0][1])
    items = sorted(data['items'], key=lambda x: x['id'])
    b0, b1, b2 = data['budgets']
    n = len(items)
    ids = [it['id'] for it in items]
    c0 = [it['costs'][0] for it in items]
    c1 = [it['costs'][1] for it in items]
    c2 = [it['costs'][2] for it in items]
    vs = [it['value'] for it in items]

    # Sort processing order by density, keep original index for lex tie-break
    order = sorted(range(n), key=lambda i: -(vs[i] / (c0[i]/b0 + c1[i]/b1 + c2[i]/b2 + 1e-9)))
    oc0 = [c0[i] for i in order]
    oc1 = [c1[i] for i in order]
    oc2 = [c2[i] for i in order]
    ovs = [vs[i] for i in order]
    # Suffix value sum for quick check + 1D fractional upper bound on each dim
    suf_v = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_v[i] = suf_v[i + 1] + ovs[i]

    # Pre-sorted indices by value/cost in each dimension for tight upper bound
    # Actually simple weighted-sum fractional bound is super fast and tight!
    def ub(idx, r0, r1, r2):
        # Upper bound using min of 3 1D fractional bounds is fast, or single avg constraint
        # Fast exact 1D bound using current order? No, items must be sorted by v/w.
        # Use min over normalized capacity bound:
        rem = 0.0
        cap = (r0 / b0 + r1 / b1 + r2 / b2)
        if cap <= 0:
            return 0
        # Since order is sorted descending by v / (c0/b0 + c1/b1 + c2/b2), this is exact fractional bound!
        for k in range(idx, n):
            w = oc0[k] / b0 + oc1[k] / b1 + oc2[k] / b2
            if w <= cap:
                cap -= w
                rem += ovs[k]
            else:
                rem += ovs[k] * (cap / w)
                break
        return int(rem + 1e-9)

    best_v = [-1]
    best_mask = [0]

    def dfs(k, cur_v, r0, r1, r2, mask):
        if k == n:
            if cur_v > best_v[0]:
                best_v[0] = cur_v
                best_mask[0] = mask
            elif cur_v == best_v[0]:
                # Compare sorted ID lists
                cur_ids = [ids[i] for i in range(n) if (mask >> i) & 1]
                bst_ids = [ids[i] for i in range(n) if (best_mask[0] >> i) & 1]
                if cur_ids < bst_ids:
                    best_mask[0] = mask
            return
        if cur_v + suf_v[k] < best_v[0]:
            return
        if cur_v + ub(k, r0, r1, r2) < best_v[0]:
            return
        if oc0[k] <= r0 and oc1[k] <= r1 and oc2[k] <= r2:
            dfs(k + 1, cur_v + ovs[k], r0 - oc0[k], r1 - oc1[k], r2 - oc2[k], mask | (1 << order[k]))
        dfs(k + 1, cur_v, r0, r1, r2, mask)

    dfs(0, 0, b0, b1, b2, 0)
    chosen = [ids[i] for i in range(n) if (best_mask[0] >> i) & 1]
    return f"{best_v[0]}|{','.join(chosen)}"


def solve_rotated_bit_bus(hdr, files):
    data = json.loads(files[0][1])
    probes = data['probes']
    target = data['target']
    want_sha = data.get('answer_sha256')

    perm_pol = {}
    for j in range(32):
        best_sc = -1
        best_kp = None
        for k in range(32):
            for p in (0, 1):
                sc = sum(1 for x, y in probes if ((y >> j) & 1) == (((x >> k) & 1) ^ p))
                if sc > best_sc:
                    best_sc = sc
                    best_kp = (k, p)
        perm_pol[j] = best_kp

    assert len(set(k for k, _ in perm_pol.values())) == 32, 'Non-bijective 32-bit perm'

    out = bytearray()
    for y in target:
        x = 0
        for j in range(32):
            k, p = perm_pol[j]
            orig_bit = ((y >> j) & 1) ^ p
            x |= (orig_bit << k)
        out.extend(struct.pack('<I', x))

    ans = out.decode('ascii')
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_twofold_inventory(hdr, files):
    from itertools import combinations
    data = json.loads(files[0][1])
    items = data['items']
    tm = data['total_mass']
    tf = data['total_flux']
    cc = data['class_counts']
    ncls = len(cc)

    by_cls = [[] for _ in range(ncls)]
    for it in items:
        by_cls[it['class']].append(it)

    # Precompute combinations per class: list of (mass, flux, tuple_of_ids)
    cls_combos = []
    for c in range(ncls):
        cs = []
        for comb in combinations(by_cls[c], cc[c]):
            cs.append((sum(x['mass'] for x in comb), sum(x['flux'] for x in comb), tuple(x['id'] for x in comb)))
        cls_combos.append(cs)

    # Partition classes into left and right balancing product of sizes
    best_split = 1
    best_max = float('inf')
    for sp in range(1, ncls):
        lp = 1
        for c in range(sp):
            lp *= len(cls_combos[c])
        rp = 1
        for c in range(sp, ncls):
            rp *= len(cls_combos[c])
        if max(lp, rp) < best_max:
            best_max = max(lp, rp)
            best_split = sp

    def gen(cls_range):
        cur = [(0, 0, ())]
        for c in cls_range:
            nxt = []
            for m, f, ids in cur:
                for dm, df, dids in cls_combos[c]:
                    nxt.append((m + dm, f + df, ids + dids))
            cur = nxt
        return cur

    left_list = gen(range(0, best_split))
    right_list = gen(range(best_split, ncls))
    left_map = {(m, f): ids for m, f, ids in left_list}

    for m, f, rids in right_list:
        key = (tm - m, tf - f)
        if key in left_map:
            chosen = sorted(left_map[key] + rids)
            return ','.join(chosen)

    raise RuntimeError('Twofold Inventory: no match found')


def _gen_line_masks(runs, total, n):
    # Expand null runs (0, 1, or 2 nulls)
    null_idxs = [i for i, r in enumerate(runs) if r is None]
    expansions = []
    if len(null_idxs) == 0:
        expansions.append(runs)
    else:
        rem = total - sum(r for r in runs if r is not None)
        def rec(k, left, cur):
            if k == len(null_idxs) - 1:
                if left >= 1:
                    nr = cur[:]
                    nr[null_idxs[k]] = left
                    expansions.append(nr)
                return
            max_v = left - (len(null_idxs) - 1 - k)
            for v in range(1, max_v + 1):
                nr = cur[:]
                nr[null_idxs[k]] = v
                rec(k + 1, left - v, nr)
        rec(0, rem, runs[:])

    masks = set()
    for rs in expansions:
        k = len(rs)
        suf = [0] * (k + 1)
        for i in range(k - 1, -1, -1):
            suf[i] = suf[i + 1] + rs[i] + (1 if i < k - 1 else 0)
        def place(idx, pos, cur):
            if idx == k:
                masks.add(cur)
                return
            ln = rs[idx]
            run_bits = ((1 << ln) - 1) << pos
            max_start = n - suf[idx]
            for st in range(pos, max_start + 1):
                b = ((1 << ln) - 1) << st
                nxt_pos = st + ln + (1 if idx < k - 1 else 0)
                place(idx + 1, nxt_pos, cur | b)
        place(0, 0, 0)
    return list(masks)


def solve_ivory_mosaic(hdr, files):
    data = json.loads(files[0][1])
    N = data['size']
    full = (1 << N) - 1
    half = N // 2
    rows_info = data['rows']
    cols_info = data['columns']
    q_targets = data['quadrants']   # TL, TR, BL, BR
    d_main, d_anti = data['diagonals']

    row_masks_init = [_gen_line_masks(r['runs'], r['total'], N) for r in rows_info]
    col_masks_init = [_gen_line_masks(c['runs'], c['total'], N) for c in cols_info]

    # Precompute quadrant/diag cell lists
    quad_cells = [
        [(r, c) for r in range(half) for c in range(half)],
        [(r, c) for r in range(half) for c in range(half, N)],
        [(r, c) for r in range(half, N) for c in range(half)],
        [(r, c) for r in range(half, N) for c in range(half, N)],
    ]
    main_cells = [(i, i) for i in range(N)]
    anti_cells = [(i, N - 1 - i) for i in range(N)]
    extra_cons = [(quad_cells[i], q_targets[i]) for i in range(4)] + [
        (main_cells, d_main),
        (anti_cells, d_anti),
    ]

    def propagate(rm, cm, r_on, r_off, c_on, c_off):
        # r_on[r]: bitmask of forced 1s in row r; r_off[r]: forced 0s
        changed = True
        while changed:
            changed = False
            # Filter and tighten rows
            for r in range(N):
                on = r_on[r]
                off = r_off[r]
                ms = [m for m in rm[r] if (m & on) == on and (m & off) == 0]
                if not ms:
                    return None
                if len(ms) < len(rm[r]):
                    rm[r] = ms
                a_on = full
                a_off = full
                for m in ms:
                    a_on &= m
                    a_off &= (full ^ m)
                new_on = a_on & ~on
                new_off = a_off & ~off
                if new_on or new_off:
                    r_on[r] |= new_on
                    r_off[r] |= new_off
                    mm = new_on
                    while mm:
                        lb = mm & -mm
                        c = lb.bit_length() - 1
                        c_on[c] |= (1 << r)
                        if c_on[c] & c_off[c]:
                            return None
                        mm ^= lb
                    mm = new_off
                    while mm:
                        lb = mm & -mm
                        c = lb.bit_length() - 1
                        c_off[c] |= (1 << r)
                        if c_on[c] & c_off[c]:
                            return None
                        mm ^= lb
                    changed = True
            # Filter and tighten cols
            for c in range(N):
                on = c_on[c]
                off = c_off[c]
                ms = [m for m in cm[c] if (m & on) == on and (m & off) == 0]
                if not ms:
                    return None
                if len(ms) < len(cm[c]):
                    cm[c] = ms
                a_on = full
                a_off = full
                for m in ms:
                    a_on &= m
                    a_off &= (full ^ m)
                new_on = a_on & ~on
                new_off = a_off & ~off
                if new_on or new_off:
                    c_on[c] |= new_on
                    c_off[c] |= new_off
                    mm = new_on
                    while mm:
                        lb = mm & -mm
                        r = lb.bit_length() - 1
                        r_on[r] |= (1 << c)
                        if r_on[r] & r_off[r]:
                            return None
                        mm ^= lb
                    mm = new_off
                    while mm:
                        lb = mm & -mm
                        r = lb.bit_length() - 1
                        r_off[r] |= (1 << c)
                        if r_on[r] & r_off[r]:
                            return None
                        mm ^= lb
                    changed = True
            # Extra counts (quadrants + diagonals)
            for cells, tgt in extra_cons:
                ones = 0
                unk = []
                for r, c in cells:
                    if (r_on[r] >> c) & 1:
                        ones += 1
                    elif not ((r_off[r] >> c) & 1):
                        unk.append((r, c))
                if ones > tgt or ones + len(unk) < tgt:
                    return None
                if unk:
                    if ones == tgt:
                        for r, c in unk:
                            r_off[r] |= (1 << c)
                            c_off[c] |= (1 << r)
                        changed = True
                    elif ones + len(unk) == tgt:
                        for r, c in unk:
                            r_on[r] |= (1 << c)
                            c_on[c] |= (1 << r)
                        changed = True
        return rm, cm, r_on, r_off, c_on, c_off

    def search(rm, cm, r_on, r_off, c_on, c_off):
        res = propagate(rm, cm, r_on, r_off, c_on, c_off)
        if res is None:
            return None
        rm, cm, r_on, r_off, c_on, c_off = res
        # Check if solved
        if all((r_on[r] | r_off[r]) == full for r in range(N)):
            return r_on
        # Pick row/col with smallest > 1 candidate count
        best = None
        for r in range(N):
            if len(rm[r]) > 1:
                if best is None or len(rm[r]) < best[0]:
                    best = (len(rm[r]), 'r', r)
        for c in range(N):
            if len(cm[c]) > 1:
                if best is None or len(cm[c]) < best[0]:
                    best = (len(cm[c]), 'c', c)
        _, kind, idx = best
        if kind == 'r':
            for m in rm[idx]:
                nr_on = r_on[:]; nr_off = r_off[:]
                nc_on = c_on[:]; nc_off = c_off[:]
                nr_on[idx] = m; nr_off[idx] = full ^ m
                for c in range(N):
                    if (m >> c) & 1: nc_on[c] |= (1 << idx)
                    else: nc_off[c] |= (1 << idx)
                ans = search(rm[:], cm[:], nr_on, nr_off, nc_on, nc_off)
                if ans is not None:
                    return ans
        else:
            for m in cm[idx]:
                nr_on = r_on[:]; nr_off = r_off[:]
                nc_on = c_on[:]; nc_off = c_off[:]
                nc_on[idx] = m; nc_off[idx] = full ^ m
                for r in range(N):
                    if (m >> r) & 1: nr_on[r] |= (1 << idx)
                    else: nr_off[r] |= (1 << idx)
                ans = search(rm[:], cm[:], nr_on, nr_off, nc_on, nc_off)
                if ans is not None:
                    return ans
        return None

    sol = search(row_masks_init, col_masks_init, [0]*N, [0]*N, [0]*N, [0]*N)
    assert sol is not None, 'Nonogram solve failed'
    return ''.join('1' if (sol[r] >> c) & 1 else '0' for r in range(N) for c in range(N))


def _hamming74_encode(nib):
    d1 = (nib >> 3) & 1
    d2 = (nib >> 2) & 1
    d3 = (nib >> 1) & 1
    d4 = nib & 1
    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p4 = d2 ^ d3 ^ d4
    return [p1, p2, d1, p4, d2, d3, d4]


def _hamming74_decode(cw):
    # cw is 7 bits at positions 1..7 (0-indexed 0..6)
    p1, p2, d1, p4, d2, d3, d4 = cw
    s1 = p1 ^ d1 ^ d2 ^ d4
    s2 = p2 ^ d1 ^ d3 ^ d4
    s4 = p4 ^ d2 ^ d3 ^ d4
    syn = s1 | (s2 << 1) | (s4 << 2)
    if syn:
        cw = cw[:]
        cw[syn - 1] ^= 1
        p1, p2, d1, p4, d2, d3, d4 = cw
    return (d1 << 3) | (d2 << 2) | (d3 << 1) | d4


def solve_sheared_codebook(hdr, files):
    cap = cal = None
    for name, body in files:
        o = json.loads(body)
        if 'training' in o:
            cal = o
        else:
            cap = o

    training = cal['training']
    # Precompute canonical 7-bit codeword for each training sample
    canon = [(_hamming74_encode(nib), obs) for nib, obs in training]

    # Recover perm[j] (canonical index for exported bit j) and pol[j]
    perm = []
    pol = []
    for j in range(7):
        best_sc = -1
        best_kp = None
        for k in range(7):
            for p in (0, 1):
                sc = sum(1 for cw, obs in canon if obs[j] == (cw[k] ^ p))
                if sc > best_sc:
                    best_sc = sc
                    best_kp = (k, p)
        perm.append(best_kp[0])
        pol.append(best_kp[1])
    assert len(set(perm)) == 7, f'Non-bijective hamming perm: {perm}'

    bits = cap['bits']
    nw = len(bits) // 7
    raw_planes = [bits[j * nw:(j + 1) * nw] for j in range(7)]
    if 'plane_tags' in cal and 'planes' in cap:
        tag_to_plane = {tag: raw_planes[i] for i, tag in enumerate(cap['planes'])}
        pt_sorted = sorted(cal['plane_tags'], key=lambda x: x['actual_plane'])
        planes = [tag_to_plane[x['tag']] for x in pt_sorted]
    else:
        planes = raw_planes

    nibbles = []
    for i in range(nw):
        cw = [0] * 7
        for j in range(7):
            cw[perm[j]] = int(planes[j][i]) ^ pol[j]
        nibbles.append(_hamming74_decode(cw))

    raw = bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles), 2))
    msg_bytes = raw[:-4]
    crc_stored = struct.unpack('>I', raw[-4:])[0]
    crc_calc = zlib.crc32(msg_bytes) & 0xffffffff
    assert crc_calc == crc_stored, f'CRC mismatch: {crc_calc} != {crc_stored}'
    msg = msg_bytes.decode('ascii')
    return f"{msg}|{','.join(map(str, perm))}|{''.join(map(str, pol))}"


def solve_circular_bloom(hdr, files):
    pr = sr = None
    for name, body in files:
        o = json.loads(body)
        if 'bridges' in o:
            pr = o
        else:
            sr = o

    tr = str.maketrans('ACGT', 'TGCA')
    def rc(s):
        return s.translate(tr)[::-1]

    L = sr['length']
    k = sr['k']
    depth = sr['nominal_depth']
    anchor = sr['anchor']
    bridges = pr['bridges']

    # Canonical k-mer counts
    cnts = Counter(min(r, rc(r)) for r in sr['reads'])
    mult = {}
    for km, c in cnts.items():
        m = round(c / depth)
        if m > 0:
            mult[km] = m
    assert sum(mult.values()) == L, f'Sum mult {sum(mult.values())} != {L}'

    # Build directed adjacency from (k-1)-mer prefix -> list of (next_kmer, canon_kmer)
    # Using both orientations of each canonical k-mer
    adj = defaultdict(list)
    for km in mult:
        for orient in (km, rc(km)):
            adj[orient[:-1]].append((orient, km))
        if km == rc(km):
            # avoid double-adding palindromes
            adj[km[:-1]].pop()

    # Track remaining multiplicity per canonical k-mer
    # Start walking from anchor; greedily advance along forced single-option steps!
    rem = dict(mult)
    start_canon = min(anchor, rc(anchor))
    rem[start_canon] -= 1
    assert rem[start_canon] >= 0

    def check_bridges(seq):
        # seq is full circular string of length L
        dbl = seq + seq
        for br in bridges:
            lf, rt, sd = br['left'], br['right'], br['start_distance']
            rlf, rrt = rc(rt), rc(lf)
            ok = False
            # Forward
            p = dbl.find(lf, 0, L)
            while p != -1:
                if dbl[p + sd:p + sd + len(rt)] == rt:
                    ok = True
                    break
                p = dbl.find(lf, p + 1, L)
            if not ok:
                # Reverse-complemented and swapped
                p = dbl.find(rlf, 0, L)
                while p != -1:
                    if dbl[p + sd:p + sd + len(rrt)] == rrt:
                        ok = True
                        break
                    p = dbl.find(rlf, p + 1, L)
            if not ok:
                return False
        return True

    # DFS with greedy compression of forced moves
    def dfs(cur_suf, chars):
        undo = []
        while len(chars) < L:
            opts = [(km, ck) for km, ck in adj[cur_suf] if rem[ck] > 0]
            if not opts:
                for ck in undo:
                    rem[ck] += 1
                return None
            if len(opts) == 1:
                km, ck = opts[0]
                rem[ck] -= 1
                undo.append(ck)
                chars.append(km[-1])
                cur_suf = km[1:]
            else:
                # Branch!
                for km, ck in opts:
                    rem[ck] -= 1
                    chars.append(km[-1])
                    res = dfs(km[1:], chars)
                    if res is not None:
                        return res
                    chars.pop()
                    rem[ck] += 1
                for ck in undo:
                    rem[ck] += 1
                return None
        # Check closure back to anchor[:k-1]
        if cur_suf == anchor[:-1]:
            seq = ''.join(chars[:L])
            # Re-check: wait, chars starts with anchor (len k) and we added L-k chars,
            # so cur_suf is the suffix after L-k steps, which is anchor[:k-1] iff circular!
            # Actually len(chars) == L means chars has L bases, covering k-mers 0..L-k!
            # Remaining k-1 k-mers wrap around from seq[L-k+1:] + seq[:k-1]!
            # Verify all k-mers match mult!
            dbl = seq + seq[:k - 1]
            got = Counter(min(dbl[i:i + k], rc(dbl[i:i + k])) for i in range(L))
            if got == mult and check_bridges(seq):
                return seq
        for ck in undo:
            rem[ck] += 1
        return None

    # Wait: the loop above stops when len(chars) == L, which doesn't consume the last k-1 wrapping k-mers!
    # We should only stop when sum(rem) == 0 (all L k-mers consumed), i.e. total steps = L - 1 after anchor!
    # Re-write cleanly: track step count `steps` from 1 to L (k-mers placed).
    rem = dict(mult)
    rem[start_canon] -= 1

    def dfs_euler(cur_suf, chars, steps):
        undo = []
        undo_c = 0
        while steps < L:
            opts = [(km, ck) for km, ck in adj[cur_suf] if rem[ck] > 0]
            if not opts:
                for ck in undo:
                    rem[ck] += 1
                for _ in range(undo_c):
                    chars.pop()
                return None
            if len(opts) == 1:
                km, ck = opts[0]
                rem[ck] -= 1
                undo.append(ck)
                chars.append(km[-1])
                undo_c += 1
                cur_suf = km[1:]
                steps += 1
            else:
                for km, ck in opts:
                    rem[ck] -= 1
                    chars.append(km[-1])
                    res = dfs_euler(km[1:], chars, steps + 1)
                    if res is not None:
                        return res
                    chars.pop()
                    rem[ck] += 1
                for ck in undo:
                    rem[ck] += 1
                for _ in range(undo_c):
                    chars.pop()
                return None
        # steps == L: verify wrap matches anchor
        if cur_suf == anchor[:-1]:
            seq = ''.join(chars[:L])
            if seq[:k] == anchor and check_bridges(seq):
                return seq
        for ck in undo:
            rem[ck] += 1
        for _ in range(undo_c):
            chars.pop()
        return None

    ans = dfs_euler(anchor[1:], list(anchor), 1)
    assert ans is not None, 'Circular Bloom assembly failed'
    return ans


def solve_unwritten_parities(hdr, files):
    data = json.loads(files[0][1])
    w = data['width']
    total = w * w
    known = {int(k): v for k, v in data['known'].items()}
    unknowns = [i for i in range(total) if i not in known]
    uidx = {cell: i for i, cell in enumerate(unknowns)}
    m = len(unknowns)

    # Gaussian elimination over GF(2) on m unknowns
    pivots = {}
    for eq in data['parities']:
        rhs = eq['parity']
        row = 0
        for c in eq['cells']:
            if c in known:
                rhs ^= known[c]
            else:
                row |= (1 << uidx[c])
        x = row | ((rhs & 1) << m)
        while True:
            low = x & ((1 << m) - 1)
            if low == 0:
                break
            pb = low.bit_length() - 1
            if pb in pivots:
                x ^= pivots[pb]
            else:
                pivots[pb] = x
                break

    assert len(pivots) == m, f'Underdetermined: {len(pivots)}/{m}'
    sol = 0
    for pb in sorted(pivots.keys()):
        row = pivots[pb]
        rhs = (row >> m) & 1
        val = rhs ^ ((row & sol).bit_count() & 1)
        if val:
            sol |= (1 << pb)

    bits = []
    for i in range(total):
        if i in known:
            bits.append(str(known[i]))
        else:
            bits.append(str((sol >> uidx[i]) & 1))
    ans = ''.join(bits)
    want_crc = data.get('checksum')
    if want_crc is not None:
        got_crc = zlib.crc32(ans.encode('ascii')) & 0xffffffff
        assert got_crc == want_crc, f'CRC mismatch: {got_crc} != {want_crc}'
    return ans


def solve_factory_interlock(hdr, files):
    data = json.loads(files[0][1])
    M = data['machines']
    jobs = data['jobs']
    J = len(jobs)
    total_ops = sum(len(j) for j in jobs)

    # Precompute remaining job duration and remaining machine work
    rem_job = [[0] * (len(jobs[j]) + 1) for j in range(J)]
    for j in range(J):
        for k in range(len(jobs[j]) - 1, -1, -1):
            rem_job[j][k] = rem_job[j][k + 1] + jobs[j][k][1]

    best_ms = [float('inf')]
    best_seq = [None]
    seq = []

    def dfs(step, j_idx, j_ready, m_ready, m_rem):
        # Lower bound
        lb = 0
        for j in range(J):
            v = j_ready[j] + rem_job[j][j_idx[j]]
            if v > lb:
                lb = v
        for m in range(M):
            v = m_ready[m] + m_rem[m]
            if v > lb:
                lb = v
        if lb > best_ms[0]:
            return
        if step == total_ops:
            ms = max(j_ready)
            if ms < best_ms[0] or (ms == best_ms[0] and tuple(seq) < best_seq[0]):
                best_ms[0] = ms
                best_seq[0] = tuple(seq)
            return
        # Try jobs 0..J-1 in order (lex-smallest first!)
        for j in range(J):
            k = j_idx[j]
            if k >= len(jobs[j]):
                continue
            mac, dur = jobs[j][k]
            comp = max(j_ready[j], m_ready[mac]) + dur
            if comp + rem_job[j][k + 1] > best_ms[0]:
                continue
            oj, om, omr = j_ready[j], m_ready[mac], m_rem[mac]
            j_idx[j] = k + 1
            j_ready[j] = comp
            m_ready[mac] = comp
            m_rem[mac] = omr - dur
            seq.append(j)
            dfs(step + 1, j_idx, j_ready, m_ready, m_rem)
            seq.pop()
            j_idx[j] = k
            j_ready[j] = oj
            m_ready[mac] = om
            m_rem[mac] = omr

    m_rem0 = [0] * M
    for j in range(J):
        for mac, dur in jobs[j]:
            m_rem0[mac] += dur

    init_lb = max(max(rem_job[j][0] for j in range(J)), max(m_rem0))
    for target_ms in range(init_lb, sum(m_rem0) + 1):
        failed = set()

        def iddfs(step, j_idx, j_ready, m_ready, m_rem):
            if step == total_ops:
                return []
            state = (tuple(j_idx), tuple(j_ready), tuple(m_ready))
            if state in failed:
                return None
            # Quick lower bound
            for j in range(J):
                if j_ready[j] + rem_job[j][j_idx[j]] > target_ms:
                    failed.add(state)
                    return None
            for m in range(M):
                if m_ready[m] + m_rem[m] > target_ms:
                    failed.add(state)
                    return None
            for j in range(J):
                k = j_idx[j]
                if k >= len(jobs[j]):
                    continue
                mac, dur = jobs[j][k]
                comp = max(j_ready[j], m_ready[mac]) + dur
                if comp + rem_job[j][k + 1] > target_ms:
                    continue
                oj, om, omr = j_ready[j], m_ready[mac], m_rem[mac]
                j_idx[j] = k + 1
                j_ready[j] = comp
                m_ready[mac] = comp
                m_rem[mac] = omr - dur
                res = iddfs(step + 1, j_idx, j_ready, m_ready, m_rem)
                j_idx[j] = k
                j_ready[j] = oj
                m_ready[mac] = om
                m_rem[mac] = omr
                if res is not None:
                    return [j] + res
            failed.add(state)
            return None

        res = iddfs(0, [0] * J, [0] * J, [0] * M, m_rem0[:])
        if res is not None:
            return f"{target_ms}|{','.join(map(str, res))}"
    raise RuntimeError('Job shop failed')


def solve_state_echo(hdr, files):
    cal = rec = None
    for name, body in files:
        o = json.loads(body)
        if 'traces' in o:
            cal = o
        else:
            rec = o

    states = cal['states']
    alpha = cal['input_symbols']
    traces = cal['traces']

    # Step 1: all first emissions are trusted!
    out_map = {}  # (state, input) -> output byte
    for tr in traces:
        key = (tr['start'], tr['inputs'][0])
        if key in out_map:
            assert out_map[key] == tr['outputs'][0]
        else:
            out_map[key] = tr['outputs'][0]

    assert len(out_map) == len(states) * len(alpha), f'Missing first outputs: {len(out_map)}'

    # Step 2: infer next_state[(s, ch)] by majority vote on second emission + full trace consistency
    # Precompute for each (ch, output_byte) which states emit that byte on ch
    emits = defaultdict(set)
    for (s, ch), ob in out_map.items():
        emits[(ch, ob)].add(s)

    votes = defaultdict(Counter)
    for tr in traces:
        if len(tr['inputs']) >= 2:
            s0 = tr['start']
            c0 = tr['inputs'][0]
            c1 = tr['inputs'][1]
            o1 = tr['outputs'][1]
            for ns in emits[(c1, o1)]:
                votes[(s0, c0)][ns] += 1

    # Also refine with multi-step traces using current table
    next_map = {}
    for s in states:
        for ch in alpha:
            cands = votes[(s, ch)].most_common()
            assert cands, f'No votes for {(s, ch)}'
            next_map[(s, ch)] = cands[0][0]

    # Verify/refine against trace endpoints (if any tie exists)
    # Build inverse table: (state, out_byte) -> (input_ch, next_state)
    inv_map = {}
    for s in states:
        for ch in alpha:
            ob = out_map[(s, ch)]
            inv_map[(s, ob)] = (ch, next_map[(s, ch)])

    cur = rec['initial']
    decoded = []
    for ob in rec['encoded']:
        ch, ns = inv_map[(cur, ob)]
        decoded.append(ch)
        cur = ns
    msg = ''.join(decoded)

    # Check end state if provided
    if 'final' in rec:
        assert cur == rec['final'], f'Final state mismatch: {cur} != {rec["final"]}'
    elif 'end' in rec:
        assert cur == rec['end'], f'End state mismatch: {cur} != {rec["end"]}'

    # Serialize transition table: newline-separated state,input,output,nextstate
    lines = []
    for s in sorted(states):
        for ch in alpha:
            lines.append(f'{s},{ch},{out_map[(s, ch)]},{next_map[(s, ch)]}')
    digest = hashlib.sha256('\n'.join(lines).encode('utf-8')).hexdigest()
    return f'{msg}|{digest}'


def solve_ghost_instrument(hdr, files):
    import random, numpy as np
    cal = inst_a = inst_b = None
    for name, body in files:
        o = json.loads(body)
        if 'feature_pairs' in o:
            cal = o
        elif 'instrument-a' in name:
            inst_a = o
        elif 'instrument-b' in name:
            inst_b = o

    # 1. Recover B permutation: perm[j] = canonical index stored at B index j
    fp = cal['feature_pairs']
    nfeat = len(fp[0]['canonical'])
    perm = []
    for j in range(nfeat):
        votes = Counter()
        for pair in fp:
            bv = pair['sensor_b'][j]
            for k, cv in enumerate(pair['canonical']):
                if bv == cv:
                    votes[k] += 1
        perm.append(votes.most_common(1)[0][0])
    assert len(set(perm)) == nfeat, f'Non-bijective sensor B perm: {perm}'

    # 2. Recover gain, bias
    gc = cal['gain_calibration']
    q = cal['quantum']
    blo, bhi = cal['bias_bounds']
    g_target = len(gc) - cal['gain_faults']
    gain_bias = None
    for g in cal['gain_options']:
        for b in range(blo, bhi + 1):
            hits = sum(1 for row in gc if ((g * row['level'] + b) // q) * q == row['reading'])
            if hits == g_target:
                gain_bias = (g, b)
                break
        if gain_bias:
            break
    assert gain_bias is not None, 'Failed to recover gain/bias'
    gain, bias = gain_bias

    # 3. Recover 9 integer coefficients in [-27, 27] from A (sampling 9 rows)
    rows_a = inst_a['rows']
    rows_b = inst_b['rows']
    good_a = len(rows_a) - inst_a['bad_count']
    good_b = len(rows_b) - inst_b['bad_count']

    # Unpermute B features into canonical order
    inv_perm = [0] * nfeat
    for j, k in enumerate(perm):
        inv_perm[k] = j
    b_feats = [[r['features'][inv_perm[k]] for k in range(nfeat)] for r in rows_b]
    b_reads = [r['reading'] for r in rows_b]
    a_feats = [r['features'] for r in rows_a]
    a_reads = [r['reading'] for r in rows_a]

    rng = random.Random(2025)
    idxs = list(range(len(rows_a)))
    found = None
    for _ in range(200000):
        samp = rng.sample(idxs, nfeat + 1)
        M = np.array([[1] + a_feats[i] for i in samp], dtype=np.float64)
        if abs(np.linalg.det(M)) < 1e-6:
            continue
        y = np.array([a_reads[i] for i in samp], dtype=np.float64)
        sol = np.linalg.solve(M, y)
        cs = [int(round(v)) for v in sol]
        if any(abs(c) > 27 for c in cs):
            continue
        # Quick check on sample
        if not all(cs[0] + sum(cs[k + 1] * a_feats[i][k] for k in range(nfeat)) == a_reads[i] for i in samp):
            continue
        # Count matches in A
        ma = sum(1 for i in range(len(rows_a)) if cs[0] + sum(cs[k + 1] * a_feats[i][k] for k in range(nfeat)) == a_reads[i])
        if ma != good_a:
            continue
        # Count matches in B
        mb = sum(1 for i in range(len(rows_b)) if ((gain * (cs[0] + sum(cs[k + 1] * b_feats[i][k] for k in range(nfeat))) + bias) // q) * q == b_reads[i])
        if mb == good_b:
            found = cs
            break

    assert found is not None, 'Failed to recover genuine affine model'
    cs = found
    rej = []
    for i, r in enumerate(rows_a):
        if cs[0] + sum(cs[k + 1] * a_feats[i][k] for k in range(nfeat)) != a_reads[i]:
            rej.append(r['id'])
    for i, r in enumerate(rows_b):
        if ((gain * (cs[0] + sum(cs[k + 1] * b_feats[i][k] for k in range(nfeat))) + bias) // q) * q != b_reads[i]:
            rej.append(r['id'])
    rej.sort()
    return f"{','.join(map(str, cs))}|{','.join(map(str, perm))}|{gain},{bias}|{','.join(rej)}"


def solve_last_logbook(hdr, files):
    amber = obsidian = hdrs = None
    for name, body in files:
        o = json.loads(body)
        if 'amber' in name:
            amber = o['fragments']
        elif 'obsidian' in name:
            obsidian = o['fragments']
        else:
            hdrs = o

    # 1. Clock offsets: raw - trusted
    offs = defaultdict(Counter)
    for row in hdrs['clock_calibration']:
        offs[row['medium']][row['raw'] - row['trusted']] += 1
    amb_off = offs['amber'].most_common(1)[0][0]
    obs_off = offs['obsidian'].most_common(1)[0][0]

    # Index fragments by corrected time
    amb_by_t = defaultdict(list)
    for f in amber:
        amb_by_t[f['raw_time'] - amb_off].append(f['fragment'])
    obs_by_t = defaultdict(list)
    for f in obsidian:
        obs_by_t[f['raw_time'] - obs_off].append(f['fragment'])

    # 2. Group headers by digest (duplicates exist with corrupted fields!)
    by_dig = defaultdict(list)
    for h in hdrs['headers']:
        by_dig[h['digest']].append(h)

    genesis = hdrs['genesis']
    # Walk backwards from terminal, validating each header against amber+obsidian payloads
    rev_ids = []
    rev_payloads = []
    cur = hdrs['terminal']
    while cur != genesis:
        matched_h = None
        matched_pl = None
        for h in by_dig[cur]:
            t = h['time']
            a_cands = [fr for dt in range(-2, 3) for fr in amb_by_t[t + dt]]
            o_cands = [fr for dt in range(-2, 3) for fr in obs_by_t[t + dt]]
            prefix = f"{h['id']}|{h['sequence']}|{t}|"
            suffix = f"|{h['parent']}"
            for af in a_cands:
                for of in o_cands:
                    pl = af + of
                    if hashlib.sha256((prefix + pl + suffix).encode('utf-8')).hexdigest() == cur:
                        matched_h = h
                        matched_pl = pl
                        break
                if matched_pl is not None:
                    break
            if matched_h is not None:
                break
        assert matched_h is not None, f'No valid header+payload for digest {cur}'
        rev_ids.append(matched_h['id'])
        rev_payloads.append(matched_pl)
        cur = matched_h['parent']

    ids = list(reversed(rev_ids))
    payloads = list(reversed(rev_payloads))
    pl_sha = hashlib.sha256(''.join(payloads).encode('utf-8')).hexdigest()
    return f"{','.join(ids)}|{pl_sha}"


def solve_interaction_ghost(hdr, files):
    import random, numpy as np
    from itertools import combinations
    data = json.loads(files[0][1])
    nf = data['features']
    bound = data['bound']
    rows = data['rows']
    good_n = len(rows) - data['corrupt_rows']
    rng = random.Random(7)
    idxs = list(range(len(rows)))

    for p, q in combinations(range(nf), 2):
        # Augmented feature vector: [1, f0..f_{nf-1}, f_p * f_q]
        X = np.array([[1] + r['features'] + [r['features'][p] * r['features'][q]] for r in rows], dtype=np.float64)
        y = np.array([r['output'] for r in rows], dtype=np.float64)
        for _ in range(500):
            samp = rng.sample(idxs, nf + 2)
            M = X[samp]
            if abs(np.linalg.det(M)) < 1e-6:
                continue
            sol = np.linalg.solve(M, y[samp])
            cs = [int(round(v)) for v in sol]
            if any(abs(c) > bound for c in cs):
                continue
            # Vectorized exact check
            pred = X.astype(np.int64) @ np.array(cs, dtype=np.int64)
            matches = (pred == y.astype(np.int64))
            if int(matches.sum()) == good_n:
                bad = sorted(rows[i]['id'] for i in range(len(rows)) if not matches[i])
                return f"{p},{q}|{','.join(map(str, cs))}|{','.join(bad)}"
    raise RuntimeError('Interaction Ghost failed')


def solve_signed_road_register(hdr, files):
    import random
    data = json.loads(files[0][1])
    cons = data['constraints']
    want_sha = data.get('answer_sha256')
    # Determine number of false constraints from spec
    m = re.search(r'Exactly\s+(\w+)\s+extra constraints are false', hdr['specification'])
    word_map = {'one':1,'two':2,'three':3,'four':4,'five':5,'six':6,'seven':7,'eight':8,'nine':9,'ten':10}
    bad_n = 6
    if m:
        w = m.group(1).lower()
        bad_n = int(w) if w.isdigit() else word_map.get(w, 6)
    target_ok = len(cons) - bad_n

    nodes = sorted(set(u for u, v, _ in cons) | set(v for u, v, _ in cons))
    adj = defaultdict(list)
    for idx, (u, v, d) in enumerate(cons):
        adj[u].append((v, d, idx))
        adj[v].append((u, -d, idx))

    # Build consensus spanning tree: assign weights to edges by triangle consistency!
    # An edge (u, v, d) is clean if there exist many intermediates w with d(u, w) + d(w, v) == d!
    edge_map = defaultdict(list)
    for u, v, d in cons:
        edge_map[(u, v)].append(d)
        edge_map[(v, u)].append(-d)

    clean_score = []
    for idx, (u, v, d) in enumerate(cons):
        sc = 0
        for w in nodes:
            if w == u or w == v:
                continue
            if (u, w) in edge_map and (w, v) in edge_map:
                if any(a + b == d for a in edge_map[(u, w)] for b in edge_map[(w, v)]):
                    sc += 1
        clean_score.append((sc, idx))
    clean_score.sort(reverse=True)

    # First try deterministic BFS using highest-scoring edges
    def try_edges(order_idxs):
        pos = {nodes[0]: 0}
        # Union-find / Kruskal style
        for idx in order_idxs:
            u, v, d = cons[idx]
            if u in pos and v not in pos:
                pos[v] = pos[u] + d
            elif v in pos and u not in pos:
                pos[u] = pos[v] - d
        # Wait: better to do BFS over only selected edges!
        g = defaultdict(list)
        parent = {x: x for x in nodes}
        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for idx in order_idxs:
            u, v, d = cons[idx]
            ru, rv = find(u), find(v)
            if ru != rv:
                parent[ru] = rv
                g[u].append((v, d))
                g[v].append((u, -d))
        pos = {nodes[0]: 0}
        stack = [nodes[0]]
        while stack:
            u = stack.pop()
            for v, d in g[u]:
                if v not in pos:
                    pos[v] = pos[u] + d
                    stack.append(v)
        if len(pos) < len(nodes):
            return None
        ok = sum(1 for u, v, d in cons if pos[v] - pos[u] == d)
        if ok >= target_ok:
            return pos
        return None

    pos = try_edges([idx for _, idx in clean_score])
    if pos is None:
        rng = random.Random(123)
        pool = [idx for _, idx in clean_score]
        for _ in range(2000):
            rng.shuffle(pool)
            pos = try_edges(pool)
            if pos is not None:
                break
    assert pos is not None, 'Signed Road Register failed'
    # Test both pos[v] - pos[u] == d (above) — order west to east (ascending pos)
    ans = ','.join(sorted(nodes, key=lambda x: pos[x]))
    if want_sha:
        if hashlib.sha256(ans.encode('utf-8')).hexdigest() != want_sha:
            ans_rev = ','.join(sorted(nodes, key=lambda x: -pos[x]))
            assert hashlib.sha256(ans_rev.encode('utf-8')).hexdigest() == want_sha
            return ans_rev
    return ans


def solve_field_of_mirrors(hdr, files):
    import random
    bench = mirrors = None
    for name, body in files:
        o = json.loads(body)
        if 'register_tests' in o:
            bench = o
        else:
            mirrors = o

    # 1. Recover prime in prime_interval
    lo, hi = bench['prime_interval']
    rtests = bench['register_tests']
    r_need = len(rtests) - bench['register_faults']

    def is_prime(n):
        if n < 2: return False
        if n % 2 == 0: return n == 2
        d = 3
        while d * d <= n:
            if n % d == 0: return False
            d += 2
        return True

    prime = None
    for cand in range(lo, hi + 1):
        if not is_prime(cand):
            continue
        if sum(1 for a, b, c, res in rtests if (a * b + c) % cand == res) == r_need:
            prime = cand
            break
    assert prime is not None, 'Prime not found'
    p = prime

    # 2. Recover (gain, bias) from tag_calibration
    tcal = bench['tag_calibration']
    t_need = len(tcal) - bench['tag_faults']
    gb = None
    for i in range(len(tcal)):
        x1, t1 = tcal[i]
        for j in range(i + 1, len(tcal)):
            x2, t2 = tcal[j]
            dx = (x2 - x1) % p
            if dx == 0:
                continue
            g = ((t2 - t1) * pow(dx, -1, p)) % p
            b = (t1 - g * x1) % p
            if sum(1 for x, t in tcal if (g * x + b) % p == t) == t_need:
                gb = (g, b)
                break
        if gb is not None:
            break
    assert gb is not None, 'Gain/bias not found'
    gain, bias = gb
    g_inv = pow(gain, -1, p)

    # 3. Unmap mirror rows to (x, v1, v2)
    deg = mirrors['degree']
    k = deg + 1
    bad_n = mirrors['corrupted_pairs']
    need = len(mirrors['rows']) - bad_n
    pts = []
    for r in mirrors['rows']:
        x = ((r['tag'] - bias) * g_inv) % p
        v1, v2 = r['pair']
        pts.append((x, v1, v2, (v1 + v2) % p, (v1 * v2) % p))

    def eval_poly(cs, x):
        val = 0
        pw = 1
        for c in cs:
            val = (val + c * pw) % p
            pw = (pw * x) % p
        return val

    # Recover S(x) = P(x) + Q(x) (degree <= deg) to identify exact clean rows
    rng = random.Random(99)
    idxs = list(range(len(pts)))
    clean_idxs = None
    S_cs = None
    for _ in range(5000):
        samp = rng.sample(idxs, k)
        xs = [pts[i][0] for i in samp]
        ys = [pts[i][3] for i in samp]
        cs = _interp_coeffs(xs, ys, p)
        matches = [i for i in range(len(pts)) if eval_poly(cs, pts[i][0]) == pts[i][3]]
        if len(matches) == need:
            clean_idxs = matches
            S_cs = cs
            break
    assert clean_idxs is not None, 'Could not recover S(x)'

    # Split clean rows into P(x) and Q(x) by trying 2^k assignments on first k clean rows
    # Wait: even better, check with one extra clean row (k+1) using linear constraint:
    # P(x_ext) is determined by Lagrange coefficients on the first k points!
    base_pts = [pts[i] for i in clean_idxs[:k]]
    check_pts = [pts[i] for i in clean_idxs[k:]]
    bxs = [pt[0] for pt in base_pts]

    # Precompute k Lagrange basis polynomials (or just values at check_pts[0][0])
    # Wait: check_pts[0] has pair (cv1, cv2). Evaluating at check_pts[0][0]:
    L0 = []
    for i in range(k):
        num = 1
        den = 1
        xi = bxs[i]
        for j in range(k):
            if i == j: continue
            xj = bxs[j]
            num = (num * (check_pts[0][0] - xj)) % p
            den = (den * (xi - xj)) % p
        L0.append((num * pow(den, -1, p)) % p)

    P_cs = None
    Q_cs = None
    for mask in range(1 << k):
        # Compute P(check_pts[0][0]) quickly before full interpolation
        val0 = 0
        for i in range(k):
            yi = base_pts[i][1 + ((mask >> i) & 1)]
            val0 = (val0 + yi * L0[i]) % p
        if val0 != check_pts[0][1] and val0 != check_pts[0][2]:
            continue
        ys = [base_pts[i][1 + ((mask >> i) & 1)] for i in range(k)]
        cs = _interp_coeffs(bxs, ys, p)
        if all(eval_poly(cs, pt[0]) in (pt[1], pt[2]) for pt in check_pts):
            P_cs = cs
            Q_cs = [(S_cs[i] - P_cs[i]) % p for i in range(k)]
            break
    assert P_cs is not None, 'Failed to split P and Q'

    if P_cs > Q_cs:
        P_cs, Q_cs = Q_cs, P_cs
    clean_set = set(clean_idxs)
    bad_xs = sorted(pts[i][0] for i in range(len(pts)) if i not in clean_set)
    return f"{p},{gain},{bias}|{','.join(map(str, P_cs))}|{','.join(map(str, Q_cs))}|{','.join(map(str, bad_xs))}"


def solve_lane_permutation(hdr, files):
    card = None
    lanes = {}
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            m = re.search(r'(\d+)\.bin$', name)
            if m:
                lanes[int(m.group(1))] = body

    W = card['width']
    size = card['size']
    want_sha = card['archive_sha256']
    cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card['calibration']]

    # Recover (in_idx, mask) for each output lane j
    perm_mask = []
    for j in range(W):
        best_sc = -1
        best_km = None
        for k in range(W):
            mc = Counter(b[j] ^ a[k] for a, b in cal)
            msk, cnt = mc.most_common(1)[0]
            if cnt > best_sc:
                best_sc = cnt
                best_km = (k, msk)
        perm_mask.append(best_km)
    assert len(set(k for k, _ in perm_mask)) == W, f'Non-bijective lane perm: {perm_mask}'

    nwords = len(lanes[0])
    out = bytearray()
    for wi in range(nwords):
        word = bytearray(W)
        for j in range(W):
            k, msk = perm_mask[j]
            word[k] = lanes[j][wi] ^ msk
        out.extend(word)
    out = bytes(out[:size])
    assert hashlib.sha256(out).hexdigest() == want_sha, 'SHA mismatch'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def solve_calibration_film(hdr, files):
    card = ppm = None
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            ppm = body

    w, h, px = _parse_ppm(ppm)
    assert w == card['width'] and h == card['height']
    protos = [(sum(c['samples']) / len(c['samples']), c['nibble']) for c in card['calibration']]
    # Lookup red -> nearest nibble
    red_map = [min(protos, key=lambda pr: abs(r - pr[0]))[1] for r in range(256)]

    shifts = card['row_left_shifts']
    nibbles = []
    for y in range(h):
        row = [red_map[px[(y * w + x) * 3]] for x in range(w)]
        sh = shifts[y] % w
        if sh:
            # undo cyclic left shift -> shift right
            row = row[-sh:] + row[:-sh]
        nibbles.extend(row)

    out = bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles) - 1, 2))
    out = out[:card['size']]
    assert hashlib.sha256(out).hexdigest() == card['archive_sha256'], 'SHA mismatch'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def solve_causal_order(hdr, files):
    data = json.loads(files[0][1])
    events = data['events']
    n = len(events)
    eidx = {e: i for i, e in enumerate(events)}
    want_crc = data['order_crc32']

    preds = [set() for _ in range(n)]
    succs = [set() for _ in range(n)]
    for a, b in data['precedence']:
        ai, bi = eidx[a], eidx[b]
        preds[bi].add(ai)
        succs[ai].add(bi)

    # Transitive closure for tightest precedence bounds
    for k in range(n):
        for i in range(n):
            if k in succs[i]:
                succs[i] |= succs[k]
        for i in range(n):
            if k in preds[i]:
                preds[i] |= preds[k]

    # Groups: each event belongs to a group
    groups = []
    ev_grp = [-1] * n
    ev_rank = [0] * n
    for gi, g in enumerate(data['groups']):
        ms = sorted(g['members'])
        midxs = [eidx[m] for m in ms]
        ranks = [r + 1 for r in range(len(ms))]
        for m_i, rk in zip(midxs, ranks):
            ev_grp[m_i] = gi
            ev_rank[m_i] = rk
        groups.append((midxs, ranks, g['slot_sum'], g['weighted']))

    # Compute initial [lo, hi] domains from precedence
    dom = [set(range(len(preds[i]), n - len(succs[i]))) for i in range(n)]

    # Assign events slot-by-slot (0..n-1) or by group? Slot-by-slot with group bounds is tiny!
    # Even better: propagate group min/max slot sum & weighted bounds before backtracking!
    def check_group_partial(gi, pos):
        midxs, ranks, ss, ws = groups[gi]
        used_s = 0
        used_w = 0
        rem_m = []
        rem_r = []
        for m_i, rk in zip(midxs, ranks):
            if pos[m_i] != -1:
                used_s += pos[m_i]
                used_w += rk * pos[m_i]
            else:
                rem_m.append(m_i)
                rem_r.append(rk)
        if not rem_m:
            return used_s == ss and used_w == ws
        need_s = ss - used_s
        need_w = ws - used_w
        # Available slots for remaining members
        if need_s < sum(min(dom[m_i]) for m_i in rem_m) or need_s > sum(max(dom[m_i]) for m_i in rem_m):
            return False
        if need_w < sum(rk * min(dom[m_i]) for m_i, rk in zip(rem_m, rem_r)) or need_w > sum(rk * max(dom[m_i]) for m_i, rk in zip(rem_m, rem_r)):
            return False
        return True

    # Sort groups by slot_sum ascending -> assign each group's 4 members together!
    # Wait: first find which candidate slot assignments are valid for EACH group independently!
    from itertools import permutations
    # Group 0..5 are disjoint and cover all 24 events.
    # For each event, keep list of (earliest, latest) from precedence
    lo = [len(preds[i]) for i in range(n)]
    hi = [n - 1 - len(succs[i]) for i in range(n)]

    # Solve by placing slot s = 0..n-1 using exact group tracking!
    pos = [-1] * n
    seq = [None] * n
    g_cnt = [0] * len(groups)
    g_s = [0] * len(groups)
    g_w = [0] * len(groups)

    def dfs(s):
        if s == n:
            ans = ','.join(events[i] for i in seq)
            if (zlib.crc32(ans.encode('ascii')) & 0xffffffff) == want_crc:
                return ans
            return None
        # Eligible events for slot s: unassigned, all preds assigned, lo[i] <= s <= hi[i]
        for i in range(n):
            if pos[i] != -1:
                continue
            if s < lo[i] or s > hi[i]:
                continue
            if not all(pos[p] != -1 for p in preds[i]):
                continue
            gi = ev_grp[i]
            rk = ev_rank[i]
            midxs, ranks, ss, ws = groups[gi]
            nc = g_cnt[gi] + 1
            ns = g_s[gi] + s
            nw = g_w[gi] + rk * s
            rem = len(midxs) - nc
            if rem == 0:
                if ns != ss or nw != ws:
                    continue
            else:
                # Tight lower bound: remaining slots are >= s+1, distinct
                min_s = rem * (s + 1) + rem * (rem - 1) // 2
                max_s = rem * (n - 1) - rem * (rem - 1) // 2
                if ns + min_s > ss or ns + max_s < ss:
                    continue
                rem_rks = sorted(r for m_i, r in zip(midxs, ranks) if pos[m_i] == -1 and m_i != i)
                min_slots = [s + 1 + j for j in range(rem)]
                max_slots = [n - rem + j for j in range(rem)]
                min_w = sum(a * b for a, b in zip(sorted(rem_rks, reverse=True), min_slots))
                max_w = sum(a * b for a, b in zip(rem_rks, max_slots))
                if nw + min_w > ws or nw + max_w < ws:
                    continue
            pos[i] = s
            seq[s] = i
            g_cnt[gi] = nc; g_s[gi] = ns; g_w[gi] = nw
            res = dfs(s + 1)
            if res is not None:
                return res
            g_cnt[gi] = nc - 1; g_s[gi] = ns - s; g_w[gi] = nw - rk * s
            pos[i] = -1
        return None

    ans = dfs(0)
    assert ans is not None, 'Causal Order failed'
    return ans


def solve_perspective_survey(hdr, files):
    import random, numpy as np
    from fractions import Fraction
    data = json.loads(files[0][1])
    want_sha = data.get('answer_sha256')
    pts = [(x, y, Fraction(u), Fraction(v)) for x, y, u, v in data['control']]
    tu, tv = Fraction(data['photograph'][0]), Fraction(data['photograph'][1])

    # Build 2*len(pts) equations in 8 unknowns (a, b, c, d, e, f, g, h) with const=101
    # a*x + b*y + c - g*x*u - h*y*u = 101*u
    # d*x + e*y + f - g*x*v - h*y*v = 101*v
    A_all = []
    b_all = []
    for x, y, u, v in pts:
        uf, vf = float(u), float(v)
        A_all.append([x, y, 1, 0, 0, 0, -x * uf, -y * uf])
        b_all.append(101.0 * uf)
        A_all.append([0, 0, 0, x, y, 1, -x * vf, -y * vf])
        b_all.append(101.0 * vf)
    A_all = np.array(A_all, dtype=np.float64)
    b_all = np.array(b_all, dtype=np.float64)

    rng = random.Random(11)
    idxs = list(range(len(pts)))
    best_h = None
    best_ag = -1
    for _ in range(5000):
        samp = rng.sample(idxs, 4)
        rows = [r for i in samp for r in (2 * i, 2 * i + 1)]
        M = A_all[rows]
        if abs(np.linalg.det(M)) < 1e-6:
            continue
        sol = np.linalg.solve(M, b_all[rows])
        hs = [int(round(v)) for v in sol]
        a, b, c, d, e, f, g, h = hs
        ag = 0
        for x, y, u, v in pts:
            den = g * x + h * y + 101
            if den != 0 and Fraction(a * x + b * y + c, den) == u and Fraction(d * x + e * y + f, den) == v:
                ag += 1
        if ag > best_ag:
            best_ag = ag
            best_h = hs
        if ag >= len(pts) - 5:
            break

    assert best_h is not None and best_ag >= len(pts) - 5, f'Homography best_ag={best_ag}'
    a, b, c, d, e, f, g, h = best_h
    for x in range(1, 12):
        for y in range(1, 12):
            den = g * x + h * y + 101
            if den != 0 and Fraction(a * x + b * y + c, den) == tu and Fraction(d * x + e * y + f, den) == tv:
                ans = f'{x},{y}'
                if not want_sha or hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha:
                    return ans
    raise RuntimeError('Perspective Survey: coordinate not found')


def solve_projection_calc(hdr, files):
    import random, numpy as np
    data = json.loads(files[0][1])
    W = data['width']
    H = data['height']
    N = W * H
    max_c = data['max_cell']
    rt = data['row_totals']
    ct = data['column_totals']
    meas = data['measurements']
    need = len(meas) - data['faults']

    # Fixed row/col constraints
    A_fix = []
    b_fix = []
    for r in range(H):
        row = [0] * N
        for c in range(W):
            row[r * W + c] = 1
        A_fix.append(row)
        b_fix.append(rt[r])
    for c in range(W):
        row = [0] * N
        for r in range(H):
            row[r * W + c] = 1
        A_fix.append(row)
        b_fix.append(ct[c])
    A_fix = np.array(A_fix, dtype=np.float64)
    b_fix = np.array(b_fix, dtype=np.float64)

    A_m = np.array([m['mask'] for m in meas], dtype=np.float64)
    b_m = np.array([m['reading'] for m in meas], dtype=np.float64)
    A_mi = A_m.astype(np.int64)
    b_mi = b_m.astype(np.int64)

    # Number of extra measurement rows to get a full-rank square system (actually overdetermined is even better)
    k = N - (W + H - 1)  # row + col totals have rank W + H - 1
    rng = random.Random(55)
    idxs = list(range(len(meas)))
    for _ in range(10000):
        samp = rng.sample(idxs, k + 4)
        M = np.vstack([A_fix, A_m[samp]])
        y = np.concatenate([b_fix, b_m[samp]])
        sol, _, rank, _ = np.linalg.lstsq(M, y, rcond=None)
        if rank < N:
            continue
        xs = np.rint(sol).astype(np.int64)
        if xs.min() < 0 or xs.max() > max_c:
            continue
        # Verify row/col totals
        grid = xs.reshape((H, W))
        if not (np.array_equal(grid.sum(axis=1), rt) and np.array_equal(grid.sum(axis=0), ct)):
            continue
        matches = (A_mi @ xs == b_mi)
        if int(matches.sum()) == need:
            bad = sorted(meas[i]['id'] for i in range(len(meas)) if not matches[i])
            return f"{''.join(str(v) for v in xs)}|{','.join(bad)}"
    raise RuntimeError('Projection Calc failed')


def solve_sequence_alignment(hdr, files):
    data = json.loads(files[0][1])
    A = data['first']
    B = data['second']
    sub = data['substitution']
    dels = data['deletion']
    inss = data['insertion']
    n, m = len(A), len(B)

    INF = 10**18
    dp = [[INF] * (m + 1) for _ in range(n + 1)]
    choice = [[''] * (m + 1) for _ in range(n + 1)]
    dp[n][m] = 0
    for i in range(n - 1, -1, -1):
        dp[i][m] = dels[A[i]] + dp[i + 1][m]
        choice[i][m] = 'D'
    for j in range(m - 1, -1, -1):
        dp[n][j] = inss[B[j]] + dp[n][j + 1]
        choice[n][j] = 'I'
    for i in range(n - 1, -1, -1):
        ai = A[i]
        di = dels[ai]
        subi = sub[ai]
        for j in range(m - 1, -1, -1):
            bj = B[j]
            # Order D < I < M so strict '<' keeps lex-smallest!
            cd = di + dp[i + 1][j]
            ci = inss[bj] + dp[i][j + 1]
            cm = subi[bj] + dp[i + 1][j + 1]
            best = cd
            ch = 'D'
            if ci < best:
                best = ci
                ch = 'I'
            if cm < best:
                best = cm
                ch = 'M'
            dp[i][j] = best
            choice[i][j] = ch

    ops = []
    i = j = 0
    while i < n or j < m:
        c = choice[i][j]
        ops.append(c)
        if c == 'D':
            i += 1
        elif c == 'I':
            j += 1
        else:
            i += 1
            j += 1
    return f"{dp[0][0]}|{''.join(ops)}"


def solve_differential_stream(hdr, files):
    card = None
    blocks = []
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            blocks.append(body)

    valid = {}  # (seq, prev_crc) -> (pt_crc, pt_bytes)
    for raw in blocks:
        if len(raw) < 12:
            continue
        seq, prev_crc, plen, pt_crc = struct.unpack('>HIHI', raw[:12])
        if 12 + plen != len(raw):
            continue
        ct = raw[12:]
        mask = (prev_crc ^ (seq * 41)) & 0xff
        pt = bytearray(plen)
        prev_pt = 0
        for i, b in enumerate(ct):
            val = b ^ prev_pt ^ mask
            pt[i] = val
            prev_pt = val
        if (zlib.crc32(pt) & 0xffffffff) == pt_crc:
            valid[(seq, prev_crc)] = (pt_crc, bytes(pt))

    stream = bytearray()
    seq = 0
    prev_crc = 0
    while (seq, prev_crc) in valid:
        pt_crc, pt = valid[(seq, prev_crc)]
        stream.extend(pt)
        prev_crc = pt_crc
        seq += 1

    assert prev_crc == card['terminal_crc'], f'Terminal CRC mismatch: {prev_crc} != {card["terminal_crc"]}'
    out = bytes(stream[:card['size']])
    assert hashlib.sha256(out).hexdigest() == card['archive_sha256'], 'SHA mismatch'

    spec = hdr['specification']
    m = re.search(r'(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)', spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode('ascii')


def solve_nonlinear_parity(hdr, files):
    import random
    from itertools import combinations
    data = json.loads(files[0][1])
    W = data['width']
    deg = data['algebraic_degree_bound']
    examples = data['examples']
    ct = data['ciphertext']
    want_crc = data.get('crc32')

    # Build monomial masks of degree <= deg
    monos = [0]
    for d in range(1, deg + 1):
        for comb in combinations(range(W), d):
            m = 0
            for b in comb:
                m |= (1 << b)
            monos.append(m)
    M = len(monos)

    def feat_vec(x):
        v = 0
        for i, m in enumerate(monos):
            if (x & m) == m:
                v |= (1 << i)
        return v

    # Precompute feature vector for every byte 0..255
    f_all = [feat_vec(x) for x in range(256)]
    xs = [x for x, _ in examples]
    ys = [y for _, y in examples]
    f_ex = [f_all[x] for x in xs]
    idxs = list(range(len(examples)))
    rhs_bit = 1 << M

    def solve_gf2_M(rows):
        pivots = {}
        for r in rows:
            x = r
            while x:
                low = x & ((1 << M) - 1)
                if low == 0:
                    return None
                pb = low.bit_length() - 1
                if pb in pivots:
                    x ^= pivots[pb]
                else:
                    pivots[pb] = x
                    break
        if len(pivots) < M:
            return None
        sol = 0
        for pb in sorted(pivots.keys()):
            row = pivots[pb]
            rhs = (row >> M) & 1
            val = rhs ^ ((row & sol).bit_count() & 1)
            if val:
                sol |= (1 << pb)
        return sol

    rng = random.Random(77)
    funcs = []
    for j in range(W):
        yb = [(y >> j) & 1 for y in ys]
        best_sol = None
        best_ag = -1
        for _ in range(3000):
            samp = rng.sample(idxs, M)
            rows = [f_ex[i] | (rhs_bit if yb[i] else 0) for i in samp]
            sol = solve_gf2_M(rows)
            if sol is None:
                continue
            ag = sum(1 for i in range(len(examples)) if ((f_ex[i] & sol).bit_count() & 1) == yb[i])
            if ag > best_ag:
                best_ag = ag
                best_sol = sol
            if ag >= len(examples) - 20:
                # Keep checking a few more? Actually if >= 90% clean, pick best among >= 10 hits or check uniqueness
                if ag == len(examples) or ag >= len(examples) - 15:
                    break
        funcs.append(best_sol)

    # Evaluate permutation 0..255
    perm = []
    for x in range(256):
        fx = f_all[x]
        y = 0
        for j in range(W):
            if (fx & funcs[j]).bit_count() & 1:
                y |= (1 << j)
        perm.append(y)
    assert len(set(perm)) == 256, f'Non-bijective permutation (unique={len(set(perm))})'
    inv = [0] * 256
    for x, y in enumerate(perm):
        inv[y] = x

    msg_bytes = bytes(inv[b] for b in ct)
    if want_crc is not None:
        got_crc = zlib.crc32(msg_bytes) & 0xffffffff
        assert got_crc == want_crc, f'CRC mismatch: {got_crc} != {want_crc}'
    msg = msg_bytes.decode('ascii')
    return f'{msg}|{bytes(perm).hex()}'


def _gauss_mod_p(mat, rhs, p):
    n = len(mat)
    aug = [mat[i][:] + [rhs[i]] for i in range(n)]
    for col in range(n):
        piv = -1
        for r in range(col, n):
            if aug[r][col] % p != 0:
                piv = r
                break
        if piv == -1:
            return None
        aug[col], aug[piv] = aug[piv], aug[col]
        inv = pow(aug[col][col], -1, p)
        aug[col] = [(v * inv) % p for v in aug[col]]
        for r in range(n):
            if r == col:
                continue
            f = aug[r][col]
            if f:
                aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
    return [aug[i][n] for i in range(n)]


def solve_congruence_matrix(hdr, files):
    import random
    data = json.loads(files[0][1])
    want_sha = data.get('answer_sha256')
    tables = data['tables']
    nvars = len(tables[0]['rows'][0]) - 1
    rng = random.Random(314)

    sols_per_p = []
    for tbl in tables:
        p = tbl['p']
        rows = tbl['rows']
        need = len(rows) - 3
        idxs = list(range(len(rows)))
        found = None
        for _ in range(5000):
            samp = rng.sample(idxs, nvars)
            mat = [rows[i][:nvars] for i in samp]
            rhs = [rows[i][nvars] for i in samp]
            sol = _gauss_mod_p(mat, rhs, p)
            if sol is None:
                continue
            ag = sum(1 for r in rows if sum(r[j] * sol[j] for j in range(nvars)) % p == r[nvars])
            if ag == need:
                found = sol
                break
        assert found is not None, f'Congruence solve failed mod {p}'
        sols_per_p.append((p, found))

    vals = []
    for j in range(nvars):
        x = 0
        M = 1
        for p, sol in sols_per_p:
            r = sol[j]
            k = ((r - x) * pow(M, -1, p)) % p
            x += k * M
            M *= p
        vals.append(str(x))
    ans = ','.join(vals)
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_interference_spectrum(hdr, files):
    data = json.loads(files[0][1])
    costs = data['costs']
    n = len(costs)
    K = len(costs[0])
    adj = [0] * n
    for u, v in data['edges']:
        adj[u] |= (1 << v)
        adj[v] |= (1 << u)

    # Suffix min cost lower bound
    min_c = [min(costs[i]) for i in range(n)]
    suf = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf[i] = suf[i + 1] + min_c[i]

    # Dynamic color ordering: MRV / degree, wait: if we assign in vertex order 0..n-1
    # we can keep lex-smallest ties easily. Use degree order with full tie-check!
    order = sorted(range(n), key=lambda i: (-adj[i].bit_count(), i))
    # Precompute bitmask of earlier neighbors in order
    rank = [0] * n
    for idx, v in enumerate(order):
        rank[v] = idx

    # Even better: simple vertex-order 0..n-1 with MRV? Check vertex-order first with tight LB!
    # Also seed best_cost with a quick greedy coloring
    col = [-1] * n
    best_cost = [float('inf')]
    best_col = [None]

    # Forward-checking domain masks: avail[v] has bit c set if color c is still allowed
    avail = [(1 << K) - 1] * n

    def dfs(step, cur_cost):
        if cur_cost + suf[step] > best_cost[0]:
            return
        if step == n:
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and tuple(col) < best_col[0]):
                best_cost[0] = cur_cost
                best_col[0] = tuple(col)
            return
        # Pick unassigned vertex with fewest available colors (MRV); break ties by smallest index
        v = -1
        best_d = K + 1
        for u in range(n):
            if col[u] == -1:
                d = avail[u].bit_count()
                if d == 0:
                    return
                if d < best_d:
                    best_d = d
                    v = u
        av = avail[v]
        # Try colors in ascending cost order to find tight bound quickly
        cands = sorted((costs[v][c], c) for c in range(K) if (av >> c) & 1)
        nb = adj[v]
        # Compute incremental lower bound adjustment (not needed beyond global suf if we use global avail min)
        # Recompute tight LB from avail of unassigned vertices
        lb = cur_cost
        for u in range(n):
            if col[u] == -1:
                au = avail[u]
                m_u = min(costs[u][c] for c in range(K) if (au >> c) & 1)
                lb += m_u
                if lb > best_cost[0]:
                    return
        for cv, c in cands:
            col[v] = c
            changed = []
            mm = nb
            bit = 1 << c
            ok = True
            while mm:
                lbb = mm & -mm
                u = lbb.bit_length() - 1
                if col[u] == -1 and (avail[u] & bit):
                    avail[u] ^= bit
                    changed.append(u)
                    if avail[u] == 0:
                        ok = False
                        break
                mm ^= lbb
            if ok:
                dfs(step + 1, cur_cost + cv)
            for u in changed:
                avail[u] |= bit
            col[v] = -1

    # Remove wrong suf[step] check in dfs (since step is not vertex order!)
    # Replace suf[step] with 0
    suf[:] = [0] * (n + 1)
    dfs(0, 0)
    assert best_col[0] is not None, 'No valid coloring'
    return f"{best_cost[0]}|{''.join(str(c) for c in best_col[0])}"


def solve_archive_of_echoes(hdr, files):
    card = None
    frags = []
    for name, body in files:
        if name.endswith('.json'):
            card = json.loads(body)
        else:
            frags.append(body)

    n_blocks = card['blocks']
    term_crc = card['terminal_crc32']
    want_sha = card['archive_sha256']

    # Parse valid candidate blocks (deduplicate by (ord, ptag, crc, pt))
    by_key = defaultdict(list)  # (ordinal, parent_tag) -> list of (crc, pt_bytes)
    seen = set()

    def try_decode(rev, ptag, ordinal, plen, crc_s, payload):
        if len(payload) != plen or (plen % 2) != 0:
            return
        mask = (ptag ^ (ordinal * 29)) & 0xff
        unw = bytes(b ^ mask for b in payload)
        # Expand RLE
        deltas = bytearray()
        if rev == 'A':
            for i in range(0, plen, 2):
                cnt, val = unw[i], unw[i + 1]
                if cnt == 0:
                    return
                deltas.extend([val] * cnt)
        else:
            for i in range(0, plen, 2):
                val, cnt = unw[i], unw[i + 1]
                if cnt == 0:
                    return
                deltas.extend([val] * cnt)
        # Undo XOR-delta
        pt = bytearray(len(deltas))
        prev = 0
        for i, d in enumerate(deltas):
            v = d ^ prev
            pt[i] = v
            prev = v
        if (zlib.crc32(pt) & 0xffffffff) == crc_s:
            pt_b = bytes(pt)
            sig = (ordinal, ptag, crc_s, pt_b)
            if sig not in seen:
                seen.add(sig)
                by_key[(ordinal, ptag)].append((crc_s, pt_b))

    for raw in frags:
        if len(raw) < 8:
            continue
        payload = raw[8:]
        # Rev A: little-endian parent_tag:u8, ordinal:u8, plen:u16, crc:u32
        ptag, ordinal, plen, crc_s = struct.unpack('<BBHI', raw[:8])
        try_decode('A', ptag, ordinal, plen, crc_s, payload)
        # Rev B: big-endian crc:u32, ordinal:u8, parent_tag:u8, plen:u16
        crc_s, ordinal, ptag, plen = struct.unpack('>IBBH', raw[:8])
        try_decode('B', ptag, ordinal, plen, crc_s, payload)

    def dfs(step, ptag, last_crc, parts):
        if step == n_blocks:
            if last_crc == term_crc:
                full = b''.join(parts)
                if hashlib.sha256(full).hexdigest() == want_sha:
                    return full.decode('utf-8')
            return None
        ord_i = step % 8
        for crc_s, pt_b in by_key.get((ord_i, ptag), ()):
            parts.append(pt_b)
            res = dfs(step + 1, crc_s & 0xff, crc_s, parts)
            if res is not None:
                return res
            parts.pop()
        return None

    ans = dfs(0, 0, 0, [])
    assert ans is not None, 'Archive of Echoes: no chain found'
    return ans


def solve_relative_datum(hdr, files):
    import random, numpy as np
    from itertools import permutations
    from fractions import Fraction
    br = rc = None
    for name, body in files:
        o = json.loads(body)
        if 'stations' in o:
            br = o
        else:
            rc = o

    scales = rc['scales']
    gframe = rc['global_frame']
    need_pair = rc['genuine_per_pair']
    ties_by_pair = defaultdict(list)
    for t in rc['ties']:
        ties_by_pair[(t['a'], t['b'])].append(t)

    # Helper to fit a_local[j] = (sa/sb) * sign[j] * b_local[perm[j]] + off[j]
    # Wait: could transform be local_a = scale * R * local_b + off where scale in {sa/sb for sa,sb in scales}?
    # Use Fraction for exactness!
    scale_ratios = sorted(set(Fraction(a, b) for a in scales for b in scales))
    def fit_pair(ts):
        for perm in permutations(range(3)):
            for sm in range(8):
                signs = [1 if ((sm >> j) & 1) else -1 for j in range(3)]
                for sc in scale_ratios:
                    offs = []
                    min_cnt = len(ts)
                    for j in range(3):
                        p = perm[j]
                        sg = signs[j]
                        oc = Counter(Fraction(t['a_local'][j]) - sc * sg * t['b_local'][p] for t in ts)
                        off, cnt = oc.most_common(1)[0]
                        offs.append(off)
                        if cnt < min_cnt:
                            min_cnt = cnt
                    if min_cnt >= need_pair:
                        hits = sum(1 for t in ts if all(
                            Fraction(t['a_local'][j]) == sc * signs[j] * t['b_local'][perm[j]] + offs[j]
                            for j in range(3)
                        ))
                        if hits == need_pair:
                            return perm, signs, sc, offs
        return None

    # Build directed affine transform map b -> a as (M_3x3, t_3) using Fractions
    # a = M * b + t
    def make_xf(perm, signs, sc, offs):
        M = [[Fraction(0)] * 3 for _ in range(3)]
        for j in range(3):
            M[j][perm[j]] = sc * signs[j]
        return M, offs

    def compose(xf1, xf2):
        # xf1(xf2(x)) = M1(M2 x + t2) + t1
        M1, t1 = xf1
        M2, t2 = xf2
        M = [[sum(M1[i][k] * M2[k][j] for k in range(3)) for j in range(3)] for i in range(3)]
        t = [sum(M1[i][k] * t2[k] for k in range(3)) + t1[i] for i in range(3)]
        return M, t

    def invert_xf(xf):
        M, t = xf
        # M is a scaled signed permutation matrix!
        Mi = [[Fraction(0)] * 3 for _ in range(3)]
        for i in range(3):
            for j in range(3):
                if M[i][j] != 0:
                    Mi[j][i] = Fraction(1, M[i][j])
        ti = [-sum(Mi[i][k] * t[k] for k in range(3)) for i in range(3)]
        return Mi, ti

    def apply_xf(xf, v):
        M, t = xf
        return [sum(M[i][k] * v[k] for k in range(3)) + t[i] for i in range(3)]

    adj = defaultdict(list)
    for (a, b), ts in ties_by_pair.items():
        fit = fit_pair(ts)
        assert fit is not None, f'Failed to fit frame pair {(a, b)}'
        xf_b_to_a = make_xf(*fit)
        adj[a].append((b, xf_b_to_a))
        adj[b].append((a, invert_xf(xf_b_to_a)))

    # BFS from global_frame to get xf[f] mapping f_local -> global
    id_xf = ([[Fraction(1 if i == j else 0) for j in range(3)] for i in range(3)], [Fraction(0)] * 3)
    to_global = {gframe: id_xf}
    queue = [gframe]
    while queue:
        u = queue.pop(0)
        for v, xf_v_to_u in adj[u]:
            if v not in to_global:
                to_global[v] = compose(to_global[u], xf_v_to_u)
                queue.append(v)

    # Identify corrupted ties
    bad_ties = []
    for t in rc['ties']:
        ga = apply_xf(to_global[t['a']], t['a_local'])
        gb = apply_xf(to_global[t['b']], t['b_local'])
        if ga != gb:
            bad_ties.append(t['id'])
    bad_ties.sort()

    # Transform stations to global frame (exact integers!)
    stations = br['stations']
    need_r = br['genuine_ranges']
    blo, bhi = br['bounds']
    gs = []
    r2s = []
    for st in stations:
        gv = apply_xf(to_global[st['frame']], st['local'])
        assert all(c.denominator == 1 for c in gv), f'Non-integer global station: {gv}'
        gs.append([int(c) for c in gv])
        r2s.append(st['squared_range'])

    def sq_dist(a, b):
        return (a[0]-b[0])**2 + (a[1]-b[1])**2 + (a[2]-b[2])**2

    rng = random.Random(29)
    idxs = list(range(len(stations)))
    found = None
    for _ in range(50000):
        samp = rng.sample(idxs, 4)
        g0 = gs[samp[0]]
        c0 = g0[0]**2 + g0[1]**2 + g0[2]**2 - r2s[samp[0]]
        M = []
        y = []
        for idx in samp[1:]:
            gi = gs[idx]
            ci = gi[0]**2 + gi[1]**2 + gi[2]**2 - r2s[idx]
            M.append([2*(gi[0]-g0[0]), 2*(gi[1]-g0[1]), 2*(gi[2]-g0[2])])
            y.append(ci - c0)
        M = np.array(M, dtype=np.float64)
        if abs(np.linalg.det(M)) < 1e-6:
            continue
        sol = np.linalg.solve(M, np.array(y, dtype=np.float64))
        B = [int(round(v)) for v in sol]
        if any(v < blo or v > bhi for v in B):
            continue
        hits = sum(1 for i in range(len(stations)) if sq_dist(gs[i], B) == r2s[i])
        if hits == need_r:
            found = B
            break
    assert found is not None, 'True beacon not found'
    bad_ranges = sorted(stations[i]['id'] for i in range(len(stations)) if sq_dist(gs[i], found) != r2s[i])
    return f"{','.join(map(str, found))}|{','.join(bad_ties)}|{','.join(bad_ranges)}"


def solve_network_projection(hdr, files):
    import random, numpy as np
    data = json.loads(files[0][1])
    nodes = data['nodes']
    n = len(nodes)
    lcal = data['label_calibration']
    probes = data['probe_tests']
    max_bad = data['max_corrupt_per_channel']
    min_agree = len(probes) - max_bad

    # 1. Recover export permutation: perm[j] = canonical index at exported slot j
    perm = []
    for j in range(n):
        votes = Counter()
        for canon, exp in lcal:
            ev = exp[j]
            for k, cv in enumerate(canon):
                if ev == cv:
                    votes[k] += 1
        perm.append(votes.most_common(1)[0][0])
    assert len(set(perm)) == n, f'Non-bijective export perm: {perm}'
    inv_perm = [0] * n
    for j, k in enumerate(perm):
        inv_perm[k] = j

    # 2. Build probe input matrix X (m x n) and unpermuted output matrix Y (m x n)
    X = np.array([p['probe'] for p in probes], dtype=np.float64)
    Y = np.array([[p['measured'][inv_perm[k]] for k in range(n)] for p in probes], dtype=np.float64)
    Xi = X.astype(np.int64)
    Yi = Y.astype(np.int64)
    m = len(probes)
    idxs = list(range(m))
    rng = random.Random(101)

    adj = np.zeros((n, n), dtype=np.int64)
    for v in range(n):
        cols = [c for c in range(n) if c != v]
        Xv = X[:, cols]
        Xvi = Xi[:, cols]
        yv = Y[:, v]
        yvi = Yi[:, v]
        found = None
        for _ in range(5000):
            samp = rng.sample(idxs, n - 1)
            M = Xv[samp]
            if abs(np.linalg.det(M)) < 1e-6:
                continue
            sol = np.linalg.solve(M, yv[samp])
            w = np.rint(sol).astype(np.int64)
            if w.min() < 0 or w.max() > 1:
                continue
            ag = int((Xvi @ w == yvi).sum())
            if ag >= min_agree:
                found = w
                break
        assert found is not None, f'Failed to recover row {v}'
        for ci, c in enumerate(cols):
            adj[v, c] = found[ci]

    assert np.array_equal(adj, adj.T), 'Adjacency matrix not symmetric!'
    edges = []
    for i in range(n):
        for j in range(i + 1, n):
            if adj[i, j]:
                edges.append(f'{nodes[i]}>{nodes[j]}')
    edges.sort()
    return f"{','.join(edges)}|{','.join(map(str, perm))}"


def _invert_mod_p(mat, p):
    n = len(mat)
    aug = [mat[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = -1
        for r in range(col, n):
            if aug[r][col] % p != 0:
                piv = r
                break
        assert piv != -1, 'Singular matrix mod p'
        aug[col], aug[piv] = aug[piv], aug[col]
        inv = pow(aug[col][col], -1, p)
        aug[col] = [(v * inv) % p for v in aug[col]]
        for r in range(n):
            if r == col:
                continue
            f = aug[r][col]
            if f:
                aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(2 * n)]
    return [aug[i][n:] for i in range(n)]


def solve_composite_register(hdr, files):
    import random
    data = json.loads(files[0][1])
    p = data['p']
    probes = data['probes']
    targets = data['target']
    want_sha = data.get('answer_sha256')
    d = len(probes[0][0])
    m = len(probes)
    rng = random.Random(30)
    idxs = list(range(m))

    A = []
    b = []
    for j in range(d):
        best = None
        best_ag = -1
        for _ in range(1000):
            samp = rng.sample(idxs, d + 1)
            mat = [probes[i][0] + [1] for i in samp]
            rhs = [probes[i][1][j] for i in samp]
            sol = _gauss_mod_p(mat, rhs, p)
            if sol is None:
                continue
            ag = sum(1 for x, y in probes if (sum(x[k] * sol[k] for k in range(d)) + sol[d]) % p == y[j])
            if ag > best_ag:
                best_ag = ag
                best = sol
            if ag >= m - 5:
                break
        assert best is not None
        A.append(best[:d])
        b.append(best[d])

    Ainv = _invert_mod_p(A, p)
    raw = bytearray()
    for blk in targets:
        yb = [(blk[j] - b[j]) % p for j in range(d)]
        for i in range(d):
            val = sum(Ainv[i][j] * yb[j] for j in range(d)) % p
            raw.append(val)
    ans = bytes(raw).rstrip(b'\x00').decode('ascii')
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_circular_multiplication(hdr, files):
    data = json.loads(files[0][1])
    p = data['p']
    probes = data['probes']
    targets = data['target']
    want_sha = data.get('answer_sha256')
    L = len(probes[0][0])

    # Recover kernel h[0..L-1] such that y[i] = sum_k h[k] * x[(i - k) % L] (mod p)
    x0, y0 = probes[0]
    mat = [[x0[(i - k) % L] for k in range(L)] for i in range(L)]
    h = _gauss_mod_p(mat, y0, p)
    assert h is not None, 'Failed to recover circular kernel'
    # Verify on all probes
    for x, y in probes:
        assert all(sum(h[k] * x[(i - k) % L] for k in range(L)) % p == y[i] for i in range(L))

    H = [[h[(i - k) % L] for k in range(L)] for i in range(L)]
    Hinv = _invert_mod_p(H, p)
    raw = bytearray()
    for blk in targets:
        for i in range(L):
            raw.append(sum(Hinv[i][j] * blk[j] for j in range(L)) % p)
    ans = bytes(raw).rstrip(b'\x00').decode('ascii')
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_meridian_ash(hdr, files):
    import random, numpy as np
    from itertools import permutations
    cp = sv = None
    for name, body in files:
        o = json.loads(body)
        if 'ties' in o:
            cp = o
        else:
            sv = o

    scales = cp['scales']
    need_f = cp['valid_per_frame']
    ties_by_f = defaultdict(list)
    for t in cp['ties']:
        ties_by_f[t['frame']].append(t)

    # Fit global[j] = scale * sign[j] * local[perm[j]] + off[j]
    xforms = {}
    for fr, ts in ties_by_f.items():
        found = None
        for perm in permutations(range(2)):
            for sm in range(4):
                signs = [1 if ((sm >> j) & 1) else -1 for j in range(2)]
                for sc in scales:
                    offs = []
                    mc = len(ts)
                    for j in range(2):
                        p = perm[j]; sg = signs[j]
                        oc = Counter(t['global'][j] - sc * sg * t['local'][p] for t in ts)
                        off, cnt = oc.most_common(1)[0]
                        offs.append(off)
                        if cnt < mc: mc = cnt
                    if mc >= need_f:
                        hits = sum(1 for t in ts if all(
                            t['global'][j] == sc * signs[j] * t['local'][perm[j]] + offs[j] for j in range(2)
                        ))
                        if hits == need_f:
                            found = (perm, signs, sc, offs)
                            break
                if found: break
            if found: break
        assert found is not None, f'Failed to fit frame {fr}'
        xforms[fr] = found

    bad_ties = []
    for t in cp['ties']:
        perm, signs, sc, offs = xforms[t['frame']]
        if not all(t['global'][j] == sc * signs[j] * t['local'][perm[j]] + offs[j] for j in range(2)):
            bad_ties.append(t['id'])
    bad_ties.sort()

    stations = sv['stations']
    gs = []
    r2s = []
    for st in stations:
        perm, signs, sc, offs = xforms[st['frame']]
        loc = st['local']
        gs.append([sc * signs[j] * loc[perm[j]] + offs[j] for j in range(2)])
        r2s.append(st['square_range'])

    m = re.search(r'Exactly\s+(\w+)\s+readings', hdr['specification'])
    word_map = {'nineteen':19,'eighteen':18,'twenty':20,'seventeen':17,'sixteen':16}
    need_r = sv.get('genuine_readings', sv.get('valid_ranges', 19))
    if m and 'genuine_readings' not in sv:
        w = m.group(1).lower()
        need_r = int(w) if w.isdigit() else word_map.get(w, 19)

    def sq_dist(a, b):
        return (a[0]-b[0])**2 + (a[1]-b[1])**2

    rng = random.Random(31)
    idxs = list(range(len(stations)))
    found = None
    for _ in range(50000):
        samp = rng.sample(idxs, 3)
        g0 = gs[samp[0]]
        c0 = g0[0]**2 + g0[1]**2 - r2s[samp[0]]
        M = []
        y = []
        for idx in samp[1:]:
            gi = gs[idx]
            ci = gi[0]**2 + gi[1]**2 - r2s[idx]
            M.append([2*(gi[0]-g0[0]), 2*(gi[1]-g0[1])])
            y.append(ci - c0)
        M = np.array(M, dtype=np.float64)
        if abs(np.linalg.det(M)) < 1e-6:
            continue
        sol = np.linalg.solve(M, np.array(y, dtype=np.float64))
        B = [int(round(v)) for v in sol]
        if any(abs(v) > 2048 for v in B):
            continue
        hits = sum(1 for i in range(len(stations)) if sq_dist(gs[i], B) == r2s[i])
        if hits == need_r:
            found = B
            break
    assert found is not None, 'True 2D beacon not found'
    bad_r = sorted(stations[i]['id'] for i in range(len(stations)) if sq_dist(gs[i], found) != r2s[i])
    return f"{found[0]},{found[1]}|{','.join(bad_ties)}|{','.join(bad_r)}"


def _ibwt(L, primary):
    n = len(L)
    # Standard LF-mapping: F is sorted(L) with stable indices
    order = sorted(range(n), key=lambda i: (L[i], i))
    # Build inverse in reverse or forward:
    # next_row = order[i] maps F[i] -> L[order[i]]!
    res = bytearray(n)
    idx = primary
    for i in range(n):
        idx = order[idx]
        res[i] = L[idx]
    return bytes(res)


def solve_textile_codec(hdr, files):
    card = cal = None
    weaves = []
    for name, body in files:
        if name.endswith('archive-card.json'):
            card = json.loads(body)
        elif name.endswith('codec-calibration.json'):
            cal = json.loads(body)
        else:
            weaves.append(body)

    # 1. Recover initial MTF table from witnesses
    init_mtf = [0] * len(cal['witnesses'])
    for w in cal['witnesses']:
        val, _ = Counter(w['observations']).most_common(1)[0]
        init_mtf[w['index']] = val

    parts = card['parts']
    term_crc = card['terminal_crc32']
    want_sha = card['archive_sha256']

    # 2. Decode each valid weave file
    by_key = defaultdict(list)  # (chunk_idx, parent_tag) -> list of (crc, msg_66)
    seen = set()
    for raw in weaves:
        if len(raw) < 7:
            continue
        crc_s, sz, ptag = struct.unpack('>IHB', raw[:7])
        rle = raw[7:]
        if len(rle) % 2 != 0:
            continue
        # Expand RLE (count, index)
        mtf_idxs = []
        ok = True
        for i in range(0, len(rle), 2):
            cnt, idx = rle[i], rle[i + 1]
            if cnt == 0 or idx >= len(init_mtf):
                ok = False
                break
            mtf_idxs.extend([idx] * cnt)
        if not ok or len(mtf_idxs) != sz:
            continue
        # Invert MTF
        tbl = init_mtf[:]
        bwt = bytearray(sz)
        for i, idx in enumerate(mtf_idxs):
            ch = tbl.pop(idx)
            tbl.insert(0, ch)
            bwt[i] = ch
        bwt_b = bytes(bwt)
        # Try all primary rows
        for prim in range(sz):
            pt = _ibwt(bwt_b, prim)
            if pt[2:3] == b'|' and pt[:2].isdigit():
                if (zlib.crc32(pt) & 0xffffffff) == crc_s:
                    cidx = int(pt[:2])
                    msg = pt[3:]
                    sig = (cidx, ptag, crc_s, msg)
                    if sig not in seen:
                        seen.add(sig)
                        by_key[(cidx, ptag)].append((crc_s, msg))

    def dfs(step, ptag, last_crc, acc):
        if step == parts:
            if last_crc == term_crc:
                full = b''.join(acc)
                if hashlib.sha256(full).hexdigest() == want_sha:
                    return full.decode('ascii')
            return None
        for crc_s, msg in by_key.get((step, ptag), ()):
            acc.append(msg)
            res = dfs(step + 1, crc_s & 0xff, crc_s, acc)
            if res is not None:
                return res
            acc.pop()
        return None

    ans = dfs(0, 0, 0, [])
    assert ans is not None, 'Textile Codec: no valid chain found'
    return ans


def solve_single_pass_itinerary(hdr, files):
    data = json.loads(files[0][1])
    costs = data['costs']
    n = len(costs)
    m = n - 2  # intermediate nodes 1..n-2 mapped to bits 0..m-1
    goal = n - 1

    # Predecessor bitmasks among intermediate nodes
    pred = [0] * n
    for a, b in data['precedence']:
        if 1 <= a <= n - 2:
            pred[b] |= (1 << (a - 1))

    # Held-Karp forward DP: dp[(mask, u)] = (min_cost, lex_path_tuple)
    # Note: forward DP on (cost, path_tuple) is exact for lex-smallest because
    # when two paths reach the same (mask, u), they have the exact same length!
    # So appending the same suffix preserves their lexicographical order!
    full = (1 << m) - 1
    dp = {}
    for i in range(m):
        u = i + 1
        c = costs[0][u]
        if c is not None and pred[u] == 0:
            dp[(1 << i, u)] = (c, (0, u))

    # Process by popcount
    by_pc = defaultdict(list)
    for mask in range(1, full + 1):
        by_pc[mask.bit_count()].append(mask)

    for pc in range(1, m):
        for mask in by_pc[pc]:
            for i in range(m):
                if not ((mask >> i) & 1):
                    continue
                u = i + 1
                st = dp.get((mask, u))
                if st is None:
                    continue
                uc, up = st
                cu = costs[u]
                for j in range(m):
                    if (mask >> j) & 1:
                        continue
                    v = j + 1
                    w = cu[v]
                    if w is None or (mask & pred[v]) != pred[v]:
                        continue
                    nmask = mask | (1 << j)
                    nc = uc + w
                    key = (nmask, v)
                    old = dp.get(key)
                    if old is None or nc < old[0]:
                        dp[key] = (nc, up + (v,))
                    elif nc == old[0]:
                        np_ = up + (v,)
                        if np_ < old[1]:
                            dp[key] = (nc, np_)

    best_c = float('inf')
    best_p = None
    for i in range(m):
        u = i + 1
        st = dp.get((full, u))
        if st is None:
            continue
        w = costs[u][goal]
        if w is None:
            continue
        nc = st[0] + w
        np_ = st[1] + (goal,)
        if nc < best_c or (nc == best_c and np_ < best_p):
            best_c = nc
            best_p = np_
    assert best_p is not None, 'Single-Pass Itinerary: no route found'
    return f"{best_c}|{','.join(map(str, best_p))}"


def solve_drifted_public_clocks(hdr, files):
    from itertools import combinations
    from fractions import Fraction
    data = json.loads(files[0][1])
    want_sha = data.get('answer_sha256')
    by_ch = defaultdict(list)
    for ch, t, y in data['tie_points']:
        by_ch[ch].append((t, y))

    # Fit exact integer quadratic y = a*t^2 + b*t + c (a > 0) per channel
    models = {}
    for ch, pts in by_ch.items():
        # Deduplicate points
        pts = list(set(pts))
        best = None
        best_ag = -1
        for p1, p2, p3 in combinations(pts, 3):
            t1, y1 = p1; t2, y2 = p2; t3, y3 = p3
            if t1 == t2 or t2 == t3 or t1 == t3:
                continue
            # Lagrange exact quadratic coeffs
            d1 = (t1 - t2) * (t1 - t3)
            d2 = (t2 - t1) * (t2 - t3)
            d3 = (t3 - t1) * (t3 - t2)
            a = Fraction(y1, d1) + Fraction(y2, d2) + Fraction(y3, d3)
            if a.denominator != 1 or a.numerator <= 0:
                continue
            b = Fraction(-y1 * (t2 + t3), d1) + Fraction(-y2 * (t1 + t3), d2) + Fraction(-y3 * (t1 + t2), d3)
            if b.denominator != 1:
                continue
            c = Fraction(y1 * t2 * t3, d1) + Fraction(y2 * t1 * t3, d2) + Fraction(y3 * t1 * t2, d3)
            if c.denominator != 1:
                continue
            ai, bi, ci = int(a), int(b), int(c)
            ag = sum(1 for t, y in by_ch[ch] if ai * t * t + bi * t + ci == y)
            if ag > best_ag:
                best_ag = ag
                best = (ai, bi, ci)
            if ag >= len(by_ch[ch]) - 2 and ag >= 4:
                break
        assert best is not None, f'Failed to fit clock {ch}'
        models[ch] = best

    out = []
    for ch, y in data['targets']:
        a, b, c = models[ch]
        disc = b * b - 4 * a * (c - y)
        s = math.isqrt(disc)
        assert s * s == disc, f'Non-square discriminant for {ch}'
        found = []
        for sign in (1, -1):
            num = -b + sign * s
            if num % (2 * a) == 0:
                t = num // (2 * a)
                if 0 <= t < 100000:
                    found.append(t)
        assert len(found) == 1, f'Ambiguous tick for {ch}: {found}'
        out.append(str(found[0]))
    ans = ','.join(out)
    if want_sha:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want_sha, f'SHA mismatch: {ans}'
    return ans


def solve_residue_chronicle(hdr, files):
    import random
    cap = cal = None
    for name, body in files:
        o = json.loads(body)
        if 'channels' in o:
            cal = o
        else:
            cap = o

    # 1. Recover (gain, bias) per channel
    ch_info = {}
    for ch in cal['channels']:
        cid = ch['channel']
        p = ch['modulus']
        tv = ch['test_vectors']
        need = len(tv) - 2
        found = None
        for i in range(len(tv)):
            x1, y1 = tv[i]
            for j in range(i + 1, len(tv)):
                x2, y2 = tv[j]
                dx = (x2 - x1) % p
                if dx == 0:
                    continue
                g = ((y2 - y1) * pow(dx, -1, p)) % p
                if g == 0:
                    continue
                b = (y1 - g * x1) % p
                if sum(1 for x, y in tv if (g * x + b) % p == y) >= need:
                    found = (p, g, b)
                    break
            if found:
                break
        assert found is not None, f'Failed to calibrate {cid}'
        ch_info[cid] = found

    # 2. Invert captured residues
    res = []
    for r in cap['records']:
        cid = r['channel']
        p, g, b = ch_info[cid]
        val = ((r['captured'] - b) * pow(g, -1, p)) % p
        res.append((cid, p, val))

    bit_limit = cap['bit_limit']
    limit = 1 << bit_limit
    want_nbytes = (bit_limit + 7) // 8
    want_sha = cap['sha256']
    need_ok = len(res) - cap['faults']

    # Sample subsets of 15 (product > 2^150) and compute CRT
    rng = random.Random(33)
    idxs = list(range(len(res)))
    for _ in range(50000):
        samp = rng.sample(idxs, 15)
        x = 0
        M = 1
        for idx in samp:
            _, p, r = res[idx]
            k = ((r - x) * pow(M, -1, p)) % p
            x += k * M
            M *= p
        if x >= limit:
            continue
        ok = sum(1 for _, p, r in res if x % p == r)
        if ok == need_ok:
            if hashlib.sha256(x.to_bytes(want_nbytes, 'big')).hexdigest() == want_sha:
                bad = sorted(cid for cid, p, r in res if x % p != r)
                return f"{x}|{','.join(bad)}"
    raise RuntimeError('Residue Chronicle failed')


def solve_drift_register(hdr, files):
    data = json.loads(files[0][1])
    gain_opts = data['gain_options']
    plo, phi = data['step_period_bounds']
    bad_per = data['bad_per_device']

    by_dev = defaultdict(list)
    for row in data['calibration']:
        by_dev[row['device']].append((row['reference'], row['raw']))

    devs = sorted(by_dev.keys())
    models = {}
    for d in devs:
        pts = by_dev[d]
        need = len(pts) - bad_per
        found = None
        for g in gain_opts:
            for per in range(plo, phi + 1):
                bc = Counter(raw - g * t - (t // per) for t, raw in pts)
                b, cnt = bc.most_common(1)[0]
                if cnt == need:
                    found = (g, b, per)
                    break
            if found:
                break
        assert found is not None, f'Failed to fit device {d}'
        models[d] = found

    def invert_raw(d, raw):
        g, b, per = models[d]
        # f(t) = g*t + b + t//per is strictly increasing
        lo = (raw - b) // (g + 1) - 5
        hi = (raw - b) // g + 5
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + b + (mid // per)
            if val == raw:
                return mid
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise RuntimeError(f'Could not invert raw={raw} for {d}')

    evs = []
    for ev in data['events']:
        t = invert_raw(ev['device'], ev['raw'])
        evs.append((t, ev['id']))
    evs.sort()
    ev_str = ','.join(eid for _, eid in evs)
    cal_str = ';'.join(f'{d}:{models[d][0]},{models[d][1]},{models[d][2]}' for d in devs)
    return f'{ev_str}|{cal_str}'


def solve_scarred_inscription(hdr, files):
    data = json.loads(files[0][1])
    L = data['original_length']
    recs = sorted(data['records'], key=lambda r: r['index'])

    def align_to_len(s, target_len):
        # Return set of length-L strings obtained by 1 deletion (if len==L+1) or 1 insertion of '?' (if len==L-1)
        out = []
        if len(s) == target_len + 1:
            for i in range(len(s)):
                out.append(s[:i] + s[i + 1:])
        elif len(s) == target_len - 1:
            for i in range(len(s) + 1):
                out.append(s[:i] + '?' + s[i:])
        return out

    def edit_dist_le2(a, b):
        # Fast exact check: edit distance between len L and len L±1 is <= 2
        if len(a) == len(b) + 1:
            a, b = b, a
        # len(a) == L, len(b) == L + 1
        # With 1 insertion in a (to match b), remaining positions can have <= 1 mismatch
        # Try skipping each position i in b — wait, O(L^2) is tiny (23*23)!
        if len(b) == len(a) + 1:
            for i in range(len(b)):
                mism = 0
                for j in range(len(a)):
                    bj = b[j] if j < i else b[j + 1]
                    if a[j] != bj:
                        mism += 1
                        if mism > 1:
                            break
                if mism <= 1:
                    return True
            return False
        return False

    parts = []
    for rec in recs:
        copies = rec['copies']
        want_crc = rec['crc32']
        # Pick consensus by counting majority of each aligned position:
        # Actually, take copies[0] and align every other copy against each candidate alignment of copies[0]!
        # Better: for each position k in 0..L-1, majority vote across copies shifted by prefix/suffix!
        found = None
        for cand0 in set(align_to_len(copies[0], L)):
            # Score every position i using copies that match cand0 well
            # Actually just align each copy to cand0 picking the shift minimizing mismatches
            votes = [Counter() for _ in range(L)]
            for cp in copies:
                best_m = L + 1
                best_al = None
                for al in align_to_len(cp, L):
                    mm = sum(1 for i in range(L) if cand0[i] != '?' and al[i] != '?' and cand0[i] != al[i])
                    if mm < best_m:
                        best_m = mm
                        best_al = al
                for i in range(L):
                    if best_al[i] != '?':
                        votes[i][best_al[i]] += 1
            guess = ''.join(v.most_common(1)[0][0] for v in votes)
            if (zlib.crc32(guess.encode('ascii')) & 0xffffffff) == want_crc:
                if all(edit_dist_le2(guess, cp) for cp in copies):
                    found = guess
                    break
        if found is None:
            # Try with copies[1] too in case copies[0] had weird coincidence
            for c_base in copies[1:]:
                for cand0 in set(align_to_len(c_base, L)):
                    votes = [Counter() for _ in range(L)]
                    for cp in copies:
                        best_m = L + 1
                        best_al = None
                        for al in align_to_len(cp, L):
                            mm = sum(1 for i in range(L) if cand0[i] != '?' and al[i] != '?' and cand0[i] != al[i])
                            if mm < best_m:
                                best_m = mm
                                best_al = al
                        for i in range(L):
                            if best_al[i] != '?':
                                votes[i][best_al[i]] += 1
                    guess = ''.join(v.most_common(1)[0][0] for v in votes)
                    if (zlib.crc32(guess.encode('ascii')) & 0xffffffff) == want_crc:
                        if all(edit_dist_le2(guess, cp) for cp in copies):
                            found = guess
                            break
                if found is not None:
                    break
        assert found is not None, f'Scarred Inscription failed for index {rec["index"]}'
        parts.append(found)
    return ''.join(parts)


def solve_red_dispatch(hdr, files):
    data = json.loads(files[0][1])
    jobs = data['jobs']
    crews = data['crews']
    fees = data['fees']
    init_tr = data['initial_travel']
    tr_time = data['transfer_time']
    tr_fee = data['transfer_fee']
    tr_chg = data['travel_charge']

    C = len(crews)
    J = len(jobs)

    # Precompute valid ordered pairs (j1, j2) per crew sorted by lex (j1_id, j2_id)
    crew_pairs = []
    min_pair_cost = []
    for c in range(C):
        ready = crews[c]['ready']
        ps = []
        for j1 in range(J):
            f1 = fees[c][j1]
            if f1 is None:
                continue
            jb1 = jobs[j1]
            it1 = init_tr[c][j1]
            s1 = max(jb1['earliest'], ready + it1)
            fin1 = s1 + jb1['duration']
            if fin1 > jb1['latest_finish']:
                continue
            rig1 = 0
            if jb1['equipment']:
                rig1 = ((1 << jb1['duration']) - 1) << s1
            for j2 in range(J):
                if j2 == j1:
                    continue
                f2 = fees[c][j2]
                if f2 is None:
                    continue
                jb2 = jobs[j2]
                s2 = max(jb2['earliest'], fin1 + tr_time[j1][j2])
                fin2 = s2 + jb2['duration']
                if fin2 > jb2['latest_finish']:
                    continue
                rig = rig1
                if jb2['equipment']:
                    rig2 = ((1 << jb2['duration']) - 1) << s2
                    if rig & rig2:
                        continue
                    rig |= rig2
                cost = f1 + f2 + tr_fee[j1][j2] + it1 * tr_chg
                jmask = (1 << j1) | (1 << j2)
                ps.append((cost, j1, j2, jmask, rig, f'{jobs[j1]["id"]}>{jobs[j2]["id"]}'))
        # Sort by cost ascending for fast bound tightening (ties broken by lex label)
        ps.sort(key=lambda x: (x[0], x[5]))
        crew_pairs.append(ps)
        min_pair_cost.append(ps[0][0])

    suf_min = [0] * (C + 1)
    for c in range(C - 1, -1, -1):
        suf_min[c] = suf_min[c + 1] + min_pair_cost[c]

    best_cost = [float('inf')]
    best_vec = [None]
    chosen = [None] * C

    def dfs(c, cur_cost, used_j, used_rig):
        if cur_cost + suf_min[c] > best_cost[0]:
            return
        if c == C:
            vec = tuple(chosen)
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
                best_cost[0] = cur_cost
                best_vec[0] = vec
            return
        for cost, j1, j2, jmask, rig, lbl in crew_pairs[c]:
            if cur_cost + cost + suf_min[c + 1] > best_cost[0]:
                break
            if (used_j & jmask) or (used_rig & rig):
                continue
            chosen[c] = lbl
            dfs(c + 1, cur_cost + cost, used_j | jmask, used_rig | rig)

    dfs(0, 0, 0, 0)
    assert best_vec[0] is not None, 'Red Dispatch failed'
    parts = [f'{crews[c]["id"]}:{best_vec[0][c]}' for c in range(C)]
    return f"{'|'.join(parts)}|{best_cost[0]}"


def solve_prism_matrix(hdr, files):
    import random
    cal = cap = None
    for name, body in files:
        o = json.loads(body)
        if 'channel_labels' in o:
            cal = o
        else:
            cap = o

    p = cal['modulus']
    lcal = cal['channel_labels']
    d = len(lcal[0]['canonical'])

    # 1. Recover export perm: perm[j] = canonical index at exported slot j
    perm = []
    for j in range(d):
        votes = Counter()
        for pair in lcal:
            ev = pair['exported'][j]
            for k, cv in enumerate(pair['canonical']):
                if ev == cv:
                    votes[k] += 1
        perm.append(votes.most_common(1)[0][0])
    assert len(set(perm)) == d, f'Non-bijective perm: {perm}'
    inv_perm = [0] * d
    for j, k in enumerate(perm):
        inv_perm[k] = j

    # 2. Recover affine map y = A x + b (mod p) on unpermuted outputs
    samples = cal['samples']
    need = len(samples) - cal['sample_faults']
    xs = [s['stimulus'] for s in samples]
    ys = [[s['exported'][inv_perm[k]] for k in range(d)] for s in samples]
    idxs = list(range(len(samples)))
    rng = random.Random(35)

    # First identify clean sample indices using channel 0, then verify all channels
    clean_idxs = None
    for _ in range(5000):
        samp = rng.sample(idxs, d + 1)
        mat = [xs[i] + [1] for i in samp]
        rhs = [ys[i][0] for i in samp]
        sol = _gauss_mod_p(mat, rhs, p)
        if sol is None:
            continue
        matches = [i for i in idxs if (sum(xs[i][k] * sol[k] for k in range(d)) + sol[d]) % p == ys[i][0]]
        if len(matches) == need:
            clean_idxs = matches
            break
    assert clean_idxs is not None, 'Prism Matrix: could not find clean samples'

    # Fit all d rows on clean_idxs
    base = clean_idxs[:d + 1]
    mat = [xs[i] + [1] for i in base]
    A = []
    b = []
    for j in range(d):
        sol = _gauss_mod_p(mat, [ys[i][j] for i in base], p)
        assert sol is not None
        A.append(sol[:d])
        b.append(sol[d])

    # Identify exact bad calibration IDs
    bad = []
    for i, s in enumerate(samples):
        if not all((sum(xs[i][k] * A[j][k] for k in range(d)) + b[j]) % p == ys[i][j] for j in range(d)):
            bad.append(s['id'])
    bad.sort()
    assert len(bad) == cal['sample_faults'], f'Bad count {len(bad)} != {cal["sample_faults"]}'

    # Invert on capture blocks
    Ainv = _invert_mod_p(A, p)
    alpha = cap['alphabet']
    prev = cap['initial_feedback']
    chars = []
    for eblk in cap['blocks']:
        y = [eblk[inv_perm[k]] for k in range(d)]
        yb = [(y[j] - b[j]) % p for j in range(d)]
        pre = [sum(Ainv[i][j] * yb[j] for j in range(d)) % p for i in range(d)]
        pt = [(pre[i] - prev[i]) % p for i in range(d)]
        for v in pt:
            chars.append(alpha[v])
        prev = y
    msg = ''.join(chars)
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == cap['crc32'], 'CRC mismatch'
    return f"{msg}|{','.join(bad)}"


def solve_adjacent_powers(hdr, files):
    data = json.loads(files[0][1])
    inv = {}
    for _, pk, pk1 in data['probes']:
        inv[pk1] = pk
    ans = ','.join(str(inv[t]) for t in data['target'])
    want = data.get('answer_sha256')
    if want:
        assert hashlib.sha256(ans.encode('utf-8')).hexdigest() == want, f'SHA mismatch: {ans}'
    return ans


def solve_phase_mesh(hdr, files):
    data = json.loads(files[0][1])
    p = data['modulus']
    nodes = data['nodes']
    nidx = {u: i for i, u in enumerate(nodes)}
    n = len(nodes)
    anc_id, anc_val = data['anchor']
    anc = nidx[anc_id]

    readings = data['readings']
    dmat = [[None] * n for _ in range(n)]
    for r in readings:
        a, b, d = nidx[r['a']], nidx[r['b']], r['delta'] % p
        dmat[a][b] = d
        dmat[b][a] = (-d) % p

    # Step 1: estimate initial phase of each node via 2-hop consensus from anchor
    phase = [0] * n
    phase[anc] = anc_val % p
    for v in range(n):
        if v == anc:
            continue
        c = Counter()
        for w in range(n):
            if w != anc and w != v and dmat[anc][w] is not None and dmat[w][v] is not None:
                c[(anc_val + dmat[anc][w] + dmat[w][v]) % p] += 1
        phase[v] = c.most_common(1)[0][0]

    # Step 2: iterative 1-hop majority vote refinement until convergence
    for _ in range(20):
        changed = False
        for v in range(n):
            if v == anc:
                continue
            c = Counter()
            for u in range(n):
                if u != v and dmat[u][v] is not None:
                    c[(phase[u] + dmat[u][v]) % p] += 1
            best_val = c.most_common(1)[0][0]
            if best_val != phase[v]:
                phase[v] = best_val
                changed = True
        if not changed:
            break

    bad = sorted(r['id'] for r in readings if (phase[nidx[r['b']]] - phase[nidx[r['a']]]) % p != r['delta'] % p)
    return f"{','.join(map(str, phase))}|{','.join(bad)}"


def solve_anonymous_scans(hdr, files):
    from itertools import permutations
    data = json.loads(files[0][1])
    glob = [tuple(pt) for pt in data['global']]
    scans = sorted(data['scans'], key=lambda s: s['id'])
    need = data.get('matches_per_scan', 21)

    m = re.search(r'exactly\s+(\d+)\s+matching points', hdr['specification'])
    if m and 'matches_per_scan' not in data:
        need = int(m.group(1))

    orientations = []
    for perm in permutations(range(3)):
        for sm in range(8):
            signs = (1 if (sm & 1) else -1, 1 if (sm & 2) else -1, 1 if (sm & 4) else -1)
            orientations.append((perm, signs))

    out = []
    for sc in scans:
        loc = sc['points']
        found = None
        for perm, signs in orientations:
            p0, p1, p2 = perm
            s0, s1, s2 = signs
            c = Counter()
            for pt in loc:
                rx = s0 * pt[p0]
                ry = s1 * pt[p1]
                rz = s2 * pt[p2]
                for gx, gy, gz in glob:
                    c[(gx - rx, gy - ry, gz - rz)] += 1
            off, cnt = c.most_common(1)[0]
            if cnt == need:
                found = (perm, signs, off)
                break
        assert found is not None, f'Scan {sc["id"]} not aligned'
        perm, signs, off = found
        vals = list(perm) + list(signs) + list(off)
        out.append(f"{sc['id']}:{','.join(map(str, vals))}")
    return ';'.join(out)


def solve_polyform_foundry(hdr, files):
    data = json.loads(files[0][1])
    W = data['width']
    H = data['height']
    holes = set(tuple(h) for h in data['holes'])
    pieces = data['pieces']
    anchors = data['anchors']
    pids = sorted(pieces.keys())

    # Valid board mask
    board_mask = 0
    for y in range(H):
        for x in range(W):
            if (x, y) not in holes:
                board_mask |= (1 << (y * W + x))

    def orientations(cells):
        seen = set()
        out = []
        for flip in (1, -1):
            for rot in range(4):
                pts = []
                for x, y in cells:
                    xx, yy = x * flip, y
                    for _ in range(rot):
                        xx, yy = -yy, xx
                    pts.append((xx, yy))
                mx = min(p[0] for p in pts)
                my = min(p[1] for p in pts)
                norm = tuple(sorted((p[0] - mx, p[1] - my) for p in pts))
                if norm not in seen:
                    seen.add(norm)
                    out.append(norm)
        return out

    # Precompute valid placement bitmasks for each piece (must cover its anchor & avoid holes & other anchors)
    anchor_cells = {tuple(anchors[pid]): pid for pid in pids}
    cands = []
    for pi, pid in enumerate(pids):
        ax, ay = anchors[pid]
        p_masks = []
        for ori in orientations(pieces[pid]):
            for cx, cy in ori:
                dx = ax - cx
                dy = ay - cy
                mask = 0
                ok = True
                for px, py in ori:
                    gx, gy = px + dx, py + dy
                    if not (0 <= gx < W and 0 <= gy < H):
                        ok = False
                        break
                    if (gx, gy) in holes:
                        ok = False
                        break
                    ac = anchor_cells.get((gx, gy))
                    if ac is not None and ac != pid:
                        ok = False
                        break
                    mask |= (1 << (gy * W + gx))
                if ok and mask not in p_masks:
                    p_masks.append(mask)
        cands.append(p_masks)

    placed = [0] * len(pids)
    def dfs(used_mask, rem_pieces):
        if not rem_pieces:
            return used_mask == board_mask
        # MRV: pick remaining piece with fewest valid placements
        best_pi = -1
        best_ms = None
        for pi in rem_pieces:
            ms = [m for m in cands[pi] if (m & used_mask) == 0]
            if not ms:
                return False
            if best_ms is None or len(ms) < len(best_ms):
                best_pi = pi
                best_ms = ms
        nxt_rem = [pi for pi in rem_pieces if pi != best_pi]
        for m in best_ms:
            placed[best_pi] = m
            if dfs(used_mask | m, nxt_rem):
                return True
        return False

    assert dfs(0, list(range(len(pids)))), 'Polyform Foundry: no tiling found'
    out = []
    for pi, pid in enumerate(pids):
        m = placed[pi]
        coords = []
        for y in range(H):
            for x in range(W):
                if (m >> (y * W + x)) & 1:
                    coords.append(f'{x}.{y}')
        out.append(f"{pid}:{','.join(coords)}")
    return '|'.join(out)


def solve_blackout_timetable(hdr, files):
    gexp = net = None
    for name, body in files:
        o = json.loads(body)
        if 'gates' in o:
            gexp = o
        else:
            net = o

    plo, phi = gexp['period_range']
    gates = {}
    for g in gexp['gates']:
        gid = g['gate']
        obs = g['observations']
        best = None
        best_ag = -1
        for p in range(plo, phi + 1):
            for a in range(p):
                for s in range(1, p):
                    ag = sum(1 for t, v in obs if (1 if ((t - a) % p) < s else 0) == v)
                    if ag > best_ag:
                        best_ag = ag
                        best = (p, a, s)
        assert best is not None
        gates[gid] = best

    # Expand network edges with inferred (period, phase, span) and reuse solve_violet_transit!
    net_exp = dict(net)
    new_edges = []
    for eid, u, v, toll, dur, eng, rsk, col, gid in net['edges']:
        p, a, s = gates[gid]
        new_edges.append([eid, u, v, toll, dur, eng, rsk, col, p, a, s])
    net_exp['edges'] = new_edges
    route_ans = solve_violet_transit(hdr, [('network.json', json.dumps(net_exp).encode('utf-8'))])

    gstr = ';'.join(f'{gid}:{gates[gid][0]},{gates[gid][1]},{gates[gid][2]}' for gid in sorted(gates))
    return f'{gstr}|{route_ans}'


def solve_copper_ledger(hdr, files):
    bal = clr = mer = None
    for name, body in files:
        o = json.loads(body)
        if 'opening' in o:
            bal = o
        elif 'credits' in o:
            clr = o
        else:
            mer = o

    # 1. Clock offset (raw - trusted) per terminal by mode
    offs_cnt = defaultdict(Counter)
    for row in clr['clock_calibration']:
        offs_cnt[row['terminal']][row['raw'] - row['trusted']] += 1
    offs = {t: c.most_common(1)[0][0] for t, c in offs_cnt.items()}

    rates = clr['rates']
    def conv(amt, rid):
        n, d = rates[rid]
        return (2 * n * amt + d) // (2 * d)

    # 2. Deduplicate by event ID
    events = {e['id']: e for e in mer['events']}
    credits = {c['id']: c for c in clr['credits']}
    refunds = {r['id']: r for r in mer['refunds']}

    # 3. Group by (terminal, auth, rate, settled_minor) and match in time order
    pay_groups = defaultdict(list)
    for e in events.values():
        s_amt = conv(e['minor'], e['rate'])
        pay_groups[(e['terminal'], e['auth'], e['rate'], s_amt)].append(e)

    cred_groups = defaultdict(list)
    for c in credits.values():
        cred_groups[(c['terminal'], c['auth'], c['rate'], c['settled_minor'])].append(c)

    acct = dict(bal['opening'])
    pay_dest = {}
    for key, ps in pay_groups.items():
        cs = cred_groups[key]
        assert len(ps) == len(cs), f'Group mismatch for {key}: {len(ps)} vs {len(cs)}'
        ps.sort(key=lambda e: (e['time'], e['id']))
        cs.sort(key=lambda c: (c['raw_time'] - offs[c['terminal']], c['id']))
        for e, c in zip(ps, cs):
            ct = c['raw_time'] - offs[c['terminal']]
            assert ct in (e['time'], e['time'] + 1), f'Time mismatch for {e["id"]}'
            acct[e['source']] -= e['minor']
            acct[c['destination']] += c['settled_minor']
            pay_dest[e['id']] = (e['source'], c['destination'], e['rate'])

    for r in refunds.values():
        src, dst, rid = pay_dest[r['payment']]
        acct[src] += r['minor']
        acct[dst] -= conv(r['minor'], rid)

    diffs = []
    for ac in sorted(bal['reported_close'].keys()):
        d = bal['reported_close'][ac] - acct[ac]
        if d != 0:
            diffs.append(f'{ac}:{d}')
    return ','.join(diffs)


SOLVERS = {
    'Trajectory Forge': solve_trajectory_forge,
    'Column Cipher': solve_column_cipher,
    'State Bus': solve_state_bus,
    'Serpentine Film': solve_serpentine_film,
    'Balanced Severance': solve_balanced_severance,
    'Sealed Cargo': solve_sealed_cargo,
    'Stripe Morgue': solve_stripe_morgue,
    'Sable Grammar: Fractured Dialects': solve_sable_grammar,
    'Latent Channel': solve_latent_channel,
    'Fractional Press': solve_fractional_press,
    'Glass Orchard: False Plates': solve_glass_orchard,
    'Broken Telegraph: Lost Codebook': solve_broken_telegraph,
    'Transposed Bitplanes': solve_transposed_bitplanes,
    'Weighted Syntax': solve_weighted_syntax,
    'Affine Transport': solve_affine_transport,
    'Mosaic of Salt: Damaged Tesserae': solve_mosaic_of_salt,
    'Violet Transit: Curfew Network': solve_violet_transit,
    'Matching Vault': solve_matching_vault,
    'Mutual Preference': solve_mutual_preference,
    'Fragmented Seating': solve_fragmented_seating,
    'Binary Lattice': solve_binary_lattice,
    'Coupled Placement': solve_coupled_placement,
    'Subset Transcript': solve_subset_transcript,
    'Reordered Alphabet': solve_reordered_alphabet,
    'Numbered Shares': solve_numbered_shares,
    'Mixed Radix': solve_mixed_radix,
    'Unglossed Register': solve_unglossed_register,
    'Erased Stripes': solve_erased_stripes,
    'Overlapping Export': solve_overlapping_export,
    'Residue Mirror': solve_residue_mirror,
    'Hidden Dendrite': solve_hidden_dendrite,
    'Threefold Budget': solve_threefold_budget,
    'Rotated Bit Bus': solve_rotated_bit_bus,
    'Twofold Inventory': solve_twofold_inventory,
    'Ivory Mosaic: Missing Runs': solve_ivory_mosaic,
    'Sheared Codebook': solve_sheared_codebook,
    'Circular Bloom: Repeated Islands': solve_circular_bloom,
    'Unwritten Parities': solve_unwritten_parities,
    'Factory Interlock': solve_factory_interlock,
    'State Echo': solve_state_echo,
    'Ghost Instrument: Coupled Sensors': solve_ghost_instrument,
    'Last Logbook: Anonymous Media': solve_last_logbook,
    'Interaction Ghost': solve_interaction_ghost,
    'Signed Road Register': solve_signed_road_register,
    'Field of Mirrors': solve_field_of_mirrors,
    'Lane Permutation': solve_lane_permutation,
    'Calibration Film': solve_calibration_film,
    'Causal Order': solve_causal_order,
    'Perspective Survey': solve_perspective_survey,
    'Projection Calc': solve_projection_calc,
    'Sequence Alignment': solve_sequence_alignment,
    'Differential Stream': solve_differential_stream,
    'Nonlinear Parity': solve_nonlinear_parity,
    'Congruence Matrix': solve_congruence_matrix,
    'Interference Spectrum': solve_interference_spectrum,
    'Archive of Echoes: Broken Directory': solve_archive_of_echoes,
    'Relative Datum': solve_relative_datum,
    'Network Projection': solve_network_projection,
    'Composite Register': solve_composite_register,
    'Circular Multiplication': solve_circular_multiplication,
    'Meridian Ash: Broken Datum': solve_meridian_ash,
    'Textile Codec': solve_textile_codec,
    'Single-Pass Itinerary': solve_single_pass_itinerary,
    'Drifted Public Clocks': solve_drifted_public_clocks,
    'Residue Chronicle': solve_residue_chronicle,
    'Drift Register': solve_drift_register,
    'Scarred Inscription': solve_scarred_inscription,
    'Red Dispatch: Shared Rig': solve_red_dispatch,
    'Prism Matrix': solve_prism_matrix,
    'Adjacent Powers': solve_adjacent_powers,
    'Phase Mesh': solve_phase_mesh,
    'Anonymous Scans': solve_anonymous_scans,
    'Polyform Foundry': solve_polyform_foundry,
    'Blackout Timetable': solve_blackout_timetable,
    'Copper Ledger: Split Settlement': solve_copper_ledger,
}
