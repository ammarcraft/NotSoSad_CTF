from collections import Counter, defaultdict

def solve_itinerary(j):
    costs = j["costs"]
    n = len(costs)
    prec = j["precedence"]
    # prereq[b] = bitmask of nodes that must be visited before b
    prereq = [0] * n
    for a, b in prec:
        prereq[b] |= (1 << a)
    
    INF = 10**18
    full = (1 << n) - 1
    # dp[mask][u] = (best_cost, tuple_path)
    dp = [{} for _ in range(1 << n)]
    dp[1][0] = (0, (0,))
    
    for mask in range(1, 1 << n):
        cur = dp[mask]
        if not cur:
            continue
        for u, (c, path) in cur.items():
            for v in range(n):
                if (mask >> v) & 1:
                    continue
                if v == n - 1 and (mask | (1 << v)) != full:
                    continue
                w = costs[u][v]
                if w is None:
                    continue
                if (prereq[v] & mask) != prereq[v]:
                    continue
                nm = mask | (1 << v)
                nc = c + w
                np = path + (v,)
                prev = dp[nm].get(v)
                if prev is None or (nc, np) < prev:
                    dp[nm][v] = (nc, np)
    
    best_cost, best_path = dp[full][n - 1]
    return f"{best_cost}|" + ",".join(map(str, best_path))

_RC = str.maketrans("ACGT", "TGCA")
def rc(s):
    return s.translate(_RC)[::-1]

def canon(s):
    r = rc(s)
    return s if s < r else r

def solve_circular_bloom(js):
    bridges = js[0]["json"]["bridges"]
    sr = js[1]["json"]
    L = sr["length"]
    k = sr["k"]
    depth = sr["nominal_depth"]
    anchor = sr["anchor"]
    reads = sr["reads"]
    
    # Count canonical k-mers
    cnt = Counter(canon(r) for r in reads)
    mult = {}
    for ck, c in cnt.items():
        m = round(c / depth)
        if m > 0:
            mult[ck] = m
    
    total_edges = sum(mult.values())
    assert total_edges == L, f"total_edges={total_edges} vs L={L}"
    
    # Check anchor multiplicity
    ca = canon(anchor)
    assert mult.get(ca, 0) >= 1
    
    # Build oriented bridge lookup: left -> list of (right, dist)
    # Also include reverse-complemented swapped bridge
    # First build a set of valid k-mers (either orientation)
    def next_kmers(u):
        suf = u[1:]
        out = []
        for ch in "ACGT":
            v = suf + ch
            cv = canon(v)
            if mult.get(cv, 0) > 0:
                out.append((v, cv))
        return out
    
    # Index bridges by (left, dist) -> set of rights, and check consistency on the fly!
    # A bridge (l, r, d) is satisfied if at position p where seq[p:p+k] == l, seq[(p+d)%L : (p+d)%L+k] == r
    # OR in the reverse orientation: when seq[p:p+k] == rc(r), seq[(p+d)%L...] == rc(l)
    # Wait: the problem says "a pair may have been reverse-complemented and its two reads swapped as a unit."
    # That means for each bridge record, either (l, r, d) appears in the forward strand, OR (rc(r), rc(l), d) appears!
    b_req = defaultdict(list) # left -> [(dist, right)]
    # Better: for each unique bridge pair, we enforce both? No, we only know one of the two orientations is on the forward strand!
    # So we store bridge_list and for backtracking, we precompute for each k-mer u, the set of valid k-mers d ahead (or behind).
    # Actually, let's check both directions! At any step pos where we know s[0..pos+k-1],
    # for each bridge record i, store its two possible oriented forms: (l, r, d) and (rc(r), rc(l), d).
    # Wait: if a k-mer u is UNIQUE (mult == 1), then if u == l or u == rc(r) we KNOW the exact forward bridge target!
    # Even better: unitig-compress the de Bruijn graph or simply DFS with fast constraint propagation!
    
    # Build forward/reverse bridge constraints per k-mer for pruning:
    b_pairs = []
    for br in bridges:
        l, r, d = br["left"], br["right"], br["start_distance"]
        b_pairs.append(((l, r, d), (rc(r), rc(l), d)))
    
    # For each bridge, check which orientation matches the anchor or unique k-mers — actually just check during DFS!
    # Build a fast lookup: for each k-mer u and distance d, if a bridge's ONLY matching orientation is (u, r, d)
    # Wait: let's track remaining canonical multiplicities AND the sequence of k-mers `seq_k[0..L-1]`.
    # At step `pos` (choosing `seq_k[pos]` given `seq_k[pos-1]`):
    # We check all bridges that end at `pos`! Wait: most bridges have start_distance=55, so we know `seq_k[pos-55]`.
    # Build map: r -> list of (d, l) from ALL oriented bridges (both forms)
    # For safety: just check that at the end, ALL bridges are satisfied in at least one orientation.
    # To prune EARLY in DFS: for each bridge, if its `left` is unique in the molecule (or for a small set of candidates), enforce it!
    # Even better: count how many times each `left` appears in `b_pairs` and build `forward_allowed[(l, d)] = set of possible r`
    # Wait: two bridges could share `l`, so let's be careful NOT to over-prune with single-bridge sets.
    # Instead, in the graph, every genuine bridge gives a directed link `(l -> r)` at distance `d` on the forward strand,
    # OR `(rc(r) -> rc(l))` on the forward strand. Since the anchor is fixed and reads cover the whole circle,
    # let's check how many branches even exist in the de Bruijn graph first!
    
    # Unitig compression on the oriented graph of k-mers with mult > 0:
    rem = dict(mult)
    rem[ca] -= 1
    seq = [None] * L
    seq[0] = anchor
    
    # Precompute neighbors
    nbrs = {}
    for ck in mult:
        for u in (ck, rc(ck)):
            if u not in nbrs:
                nbrs[u] = next_kmers(u)
    
    # Bridge check map: left -> list of (d, right, bid)
    # Wait: if a bridge is checked with "must have at least one orientation matching in the completed circle",
    # we can simply do DFS compressing deterministic forced steps (only 1 available next k-mer!).
    # Whenever we hit a branch (2+ available next k-mers), check how many branches exist.
    
    # Build forward-strand bridge sets: for each bridge, does it have a unique forward candidate?
    # Note: if `l` occurs on forward strand (mult[canon(l)] > 0) and `r` matches at distance `d`, record it.
    bridge_by_left = defaultdict(list)
    for bid, ((l1, r1, d1), (l2, r2, d2)) in enumerate(b_pairs):
        bridge_by_left[l1].append((d1, r1, bid))
        bridge_by_left[l2].append((d2, r2, bid))
    
    # For a quick pruning: maintain a counter of how many times each bridge is satisfied? No, even faster:
    # check if ANY bridge (l1, r1, d1) / (l2, r2, d2) is "forced" to satisfy at pos (Wait: only if left is unique).
    # Let's track which bridge is forced when `u` is placed at `pos`? No, because a repeat might not satisfy a bridge if it's the *other* copy!
    # So we only prune when we finish placing `L` k-mers, OR check that every `left` that is UNIQUE (`mult[canon(left)] == 1`)
    # matches its bridge when placed (Wait: what if it's on the reverse strand? If we're at pos >= d and seq[pos-d] is unique, we check!).
    # Even better: check if every *copy* of a k-mer can actually still finish all bridges?
    # First let's see how many solutions the pure Eulerian walk has!
    
    # Precompute suffix-to-anchor compatibility at pos == L-1:
    # seq[L-1][1:] + anchor[k-1]? No, seq[L-1][1:] must equal anchor[:-1]!
    target_end = anchor[:-1]
    
    # Bridge verification helper:
    def check_bridges(full_seq):
        # map k-mer -> set of positions
        pos_map = defaultdict(set)
        for i, u in enumerate(full_seq):
            pos_map[u].add(i)
        for (l1, r1, d1), (l2, r2, d2) in b_pairs:
            ok = False
            for p in pos_map.get(l1, ()):
                if full_seq[(p + d1) % L] == r1:
                    ok = True
                    break
            if not ok:
                for p in pos_map.get(l2, ()):
                    if full_seq[(p + d2) % L] == r2:
                        ok = True
                        break
            if not ok:
                return False
        return True
    
    # Build per-bridge allowed forward k-mer pairs: for unique-occurrence bridges,
    # Wait: if a bridge has left=l1, right=r1, dist=d, and we check at pos:
    # If mult[canon(l1)] == 1, the ONLY possible orientation of that bridge in the final sequence is whichever
    # one actually uses l1 or rc(r1) on the forward strand. Since the anchor determines strand,
    # let's check if ANY bridge has only one copy in `full_seq`! We can do that in a fast DFS with unit-step compression.
    
    # Actually, let's build a bridge-guided DFS: maintain `seen_pos[u]` and prune only with guaranteed checks.
    # To avoid exponential blowup on repeats, first find the deterministic unitigs (maximally non-branching paths).
    # Each decision point is just choosing among remaining outgoing edges of the current k-mer!
    # Wait: if `b` connects `(u, v, d)` where `d == 55` and the molecule has length 742,
    # checking `v in allowed_at[pos]` where `allowed_at[pos]` comes from bridges starting at `seq[pos - d]` works
    # whenever a bridge is KNOWN to start at `seq[pos - d]`!
    # When is a bridge `(l, r, d)` guaranteed to start at `p`? Whenever `l` is unique (`mult[canon(l)] == 1`)
    # AND its paired reverse `l2 = rc(r)` does NOT appear at any other place! Wait: `l2` and `l1` might both appear? No, in DNA the forward strand usually doesn't contain its own exact reverse complement at all!
    # So if a bridge has `mult[canon(l1)] == 1` and `l1` appears at `p`, then unless `l2` also appears on the forward strand (rare!), `seq[(p+d)%L]` MUST be `r1`!
    
    sol = [None]
    # Collect strong constraints: (left_kmer -> list of (d, right_kmer)) for pairs that are unambiguous
    # We'll test with `strict_pairs` first (if a bridge gives a match for `l1`, require `r1` at `+d`).
    # For safety, we can fall back to non-strict if strict finds 0.
    def run_dfs(use_strict):
        rem_m = dict(mult)
        rem_m[ca] -= 1
        seq_k = [None] * L
        seq_k[0] = anchor
        
        # Map l -> list of (d, set of possible r)
        must = defaultdict(list)
        if use_strict:
            # Group bridges by (l, d): if a bridge's reverse-comp left is never needed, no:
            # safer: group ALL oriented forms by (l, d) -> set of r
            # Actually if we see `l` at pos, at least ONE of the `(d, r)` starting at `l` (no, ALL bridges with `l` uniquely on forward strand must match!)
            # Simple safe rule: if `l` has `mult[canon(l)] == 1` and NO other orientation shares `canon(l)`, check against the set of all r for `(l, d)`!
            by_ld = defaultdict(set)
            for (l1, r1, d1), (l2, r2, d2) in b_pairs:
                by_ld[(l1, d1)].add(r1)
                by_ld[(l2, d2)].add(r2)
            for (l, d), rs in by_ld.items():
                if mult.get(canon(l), 0) == 1:
                    must[l].append((d, rs))
        
        # Iterative DFS with forced-move compression
        def dfs(pos):
            if sol[0] is not None:
                return
            forced = []
            while pos < L:
                u = seq_k[pos - 1]
                cands = []
                for v, cv in nbrs[u]:
                    if rem_m.get(cv, 0) > 0:
                        if pos == L - 1 and v[1:] != target_end:
                            continue
                        # Check must constraints from pos - d
                        if use_strict:
                            ok = True
                            for l_src, rules in ():
                                pass
                            # Better: check if we have a must rule at pos - d
                            # (only check d == 55 or iterate unique distances)
                            for d in unique_ds:
                                if pos >= d:
                                    p_l = seq_k[pos - d]
                                    if p_l in must_ld and d in must_ld[p_l]:
                                        if v not in must_ld[p_l][d]:
                                            ok = False
                                            break
                            if not ok:
                                continue
                        cands.append((v, cv))
                if not cands:
                    # backtrack forced
                    for p_i, cv_i in reversed(forced):
                        rem_m[cv_i] += 1
                        seq_k[p_i] = None
                    return
                if len(cands) == 1:
                    v, cv = cands[0]
                    seq_k[pos] = v
                    rem_m[cv] -= 1
                    forced.append((pos, cv))
                    pos += 1
                else:
                    for v, cv in cands:
                        seq_k[pos] = v
                        rem_m[cv] -= 1
                        dfs(pos + 1)
                        if sol[0] is not None:
                            return
                        rem_m[cv] += 1
                        seq_k[pos] = None
                    for p_i, cv_i in reversed(forced):
                        rem_m[cv_i] += 1
                        seq_k[p_i] = None
                    return
            # Reached pos == L
            if check_bridges(seq_k):
                sol[0] = seq_k[:]
                return
            for p_i, cv_i in reversed(forced):
                rem_m[cv_i] += 1
                seq_k[p_i] = None
        
        must_ld = defaultdict(dict)
        unique_ds = sorted({d for br in bridges for d in (br["start_distance"],)})
        if use_strict:
            by_ld = defaultdict(set)
            for (l1, r1, d1), (l2, r2, d2) in b_pairs:
                by_ld[(l1, d1)].add(r1)
                by_ld[(l2, d2)].add(r2)
            for (l, d), rs in by_ld.items():
                if mult.get(canon(l), 0) == 1:
                    must_ld[l][d] = rs
        dfs(1)
    
    run_dfs(True)
    if sol[0] is None:
        run_dfs(False)
    assert sol[0] is not None, "Circular Bloom assembly failed"
    # Reconstruct circular string from seq[0..L-1] (first char of each k-mer)
    ans = "".join(u[0] for u in sol[0])
    assert len(ans) == L
    return ans
