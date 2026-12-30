import zlib

def solve_unglossed_register(js):
    by_name = {x["name"]: x["json"] for x in js}
    cl = by_name["compound-lexicon.json"]
    li = by_name["long-inscription.json"]
    syms = cl["symbols"]
    lmin = cl["minimum_lexeme_length"]
    lmax = cl["maximum_lexeme_length"]
    examples = [(ex["gloss"], ex["encoded"]) for ex in cl["examples"]]
    
    # Map each symbol to examples containing it
    sym_ex = {s: [] for s in syms}
    for ei, (g, enc) in enumerate(examples):
        for s in set(g):
            sym_ex[s].append(ei)
    
    # Assign dict: sym -> lexeme
    assign = {}
    used_lex = set()
    
    def is_prefix_free_with(lex):
        for u in used_lex:
            if u.startswith(lex) or lex.startswith(u):
                return False
        return True
    
    def check_example(g, enc):
        # Compute min/max possible length matching assigned symbols
        pos = 0
        # Backtrack along the 3 symbols of g (only 3 symbols!)
        def match(idx, p):
            if idx == len(g):
                return p == len(enc)
            s = g[idx]
            rem_syms = len(g) - idx - 1
            if s in assign:
                lex = assign[s]
                if not enc.startswith(lex, p):
                    return False
                np = p + len(lex)
                rem_len = len(enc) - np
                if rem_syms * lmin <= rem_len <= rem_syms * lmax:
                    return match(idx + 1, np)
                return False
            else:
                for L in range(lmin, lmax + 1):
                    np = p + L
                    rem_len = len(enc) - np
                    if rem_syms * lmin <= rem_len <= rem_syms * lmax:
                        if match(idx + 1, np):
                            return True
                return False
        return match(0, 0)
    
    def get_cands_for_sym(s):
        # Intersect possible substrings for s across all examples containing s
        cands = None
        for ei in sym_ex[s]:
            g, enc = examples[ei]
            sc = set()
            def collect(idx, p, found):
                if idx == len(g):
                    if p == len(enc):
                        sc.update(found)
                    return
                ch = g[idx]
                rem_syms = len(g) - idx - 1
                if ch in assign:
                    lex = assign[ch]
                    if enc.startswith(lex, p):
                        np = p + len(lex)
                        rem_len = len(enc) - np
                        if rem_syms * lmin <= rem_len <= rem_syms * lmax:
                            collect(idx + 1, np, found)
                elif ch == s:
                    for L in range(lmin, lmax + 1):
                        np = p + L
                        rem_len = len(enc) - np
                        if rem_syms * lmin <= rem_len <= rem_syms * lmax:
                            sub = enc[p:np]
                            if not found or sub == found[0]:
                                if is_prefix_free_with(sub):
                                    collect(idx + 1, np, found + [sub])
                else:
                    for L in range(lmin, lmax + 1):
                        np = p + L
                        rem_len = len(enc) - np
                        if rem_syms * lmin <= rem_len <= rem_syms * lmax:
                            collect(idx + 1, np, found)
            collect(0, 0, [])
            if cands is None:
                cands = sc
            else:
                cands &= sc
            if not cands:
                return []
        return sorted(cands) if cands is not None else []
    
    sol = [None]
    def bt():
        if sol[0] is not None:
            return
        rem = [s for s in syms if s not in assign]
        if not rem:
            sol[0] = dict(assign)
            return
        # MRV: pick symbol with fewest valid candidates
        best = None
        for s in rem:
            cs = get_cands_for_sym(s)
            if not cs:
                return
            if best is None or len(cs) < len(best[1]):
                best = (s, cs)
                if len(cs) == 1:
                    break
        s, cs = best
        for lex in cs:
            if not is_prefix_free_with(lex):
                continue
            assign[s] = lex
            used_lex.add(lex)
            bt()
            if sol[0] is not None:
                return
            used_lex.remove(lex)
            del assign[s]
    
    bt()
    assert sol[0] is not None, "Unglossed Register not solved"
    lex_map = sol[0]
    inv = {v: k for k, v in lex_map.items()}
    enc = li["encoded"]
    pos = 0
    dec = []
    while pos < len(enc):
        matched = None
        for L in range(lmin, lmax + 1):
            sub = enc[pos:pos + L]
            if sub in inv:
                matched = (inv[sub], L)
                break
        assert matched is not None, f"cannot decode at {pos}: {enc[pos:pos+10]}"
        dec.append(matched[0])
        pos += matched[1]
    msg = "".join(dec)
    assert len(msg) == li["symbol_count"], f"len {len(msg)} != {li['symbol_count']}"
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == li["crc32"], "CRC mismatch"
    return msg + "|" + ",".join(lex_map[s] for s in syms)

def solve_fracture_plane(j):
    n = j["vertices"]
    dc = j["diagonal_cost"]
    
    # dp[i][k] = (min_cost, sorted_tuple_of_internal_diagonals) for polygon [i, i+1, ..., k]
    # Note: edge (i, k) is a boundary only when (i, k) == (0, n-1); otherwise it's an internal diagonal
    dp = [[(0, ()) for _ in range(n)] for _ in range(n)]
    
    for length in range(2, n):
        for i in range(n - length):
            k = i + length
            best = None
            for m in range(i + 1, k):
                c = dp[i][m][0] + dp[m][k][0]
                diags = list(dp[i][m][1]) + list(dp[m][k][1])
                if m - i >= 2:
                    c += dc[i][m]
                    diags.append((i, m))
                if k - m >= 2:
                    c += dc[m][k]
                    diags.append((m, k))
                if best is None or c < best[0]:
                    diags.sort()
                    best = (c, tuple(diags))
                elif c == best[0]:
                    diags.sort()
                    dt = tuple(diags)
                    if dt < best[1]:
                        best = (c, dt)
            dp[i][k] = best
    
    cost, diags = dp[0][n - 1]
    assert len(diags) == n - 3
    return f"{cost}|" + ",".join(f"{a}-{b}" for a, b in diags)
