import json
import sys
import zlib
from s2_lib import S2_PT, decrypt_s2, inspect_record

def solve_reversible_loom(case):
    d = case["observations"][0]["json"]
    W = d["width"]
    MASK = (1 << W) - 1
    cals = d["calibration"]

    def rot_l_idx(x, r):
        # bit indices increasing left-to-right: rotate left by r means new[i] = old[(i+r)%W]
        r %= W
        return ((x >> r) | (x << (W - r))) & MASK

    def rot_l_num(x, r):
        # numeric left shift rotation: new[i] = old[(i-r)%W]
        r %= W
        return ((x << r) | (x >> (W - r))) & MASK

    def apply_F(b, rule):
        out = 0
        # Build vectorized bit masks for left, center, right
        left = ((b << 1) | (b >> (W - 1))) & MASK
        center = b
        right = ((b >> 1) | (b << (W - 1))) & MASK
        for pat in range(8):
            if (rule >> pat) & 1:
                ml = left if (pat & 4) else (MASK ^ left)
                mc = center if (pat & 2) else (MASK ^ center)
                mr = right if (pat & 1) else (MASK ^ right)
                out |= (ml & mc & mr)
        return out

    def step_fwd(a, b, rule, steps):
        for _ in range(steps):
            a, b = b, a ^ apply_F(b, rule)
        return a, b

    def step_rev(a, b, rule, steps):
        for _ in range(steps):
            a, b = b ^ apply_F(a, rule), a
        return a, b

    # Check calibration against both rotation conventions!
    c0 = cals[0]
    matches = []
    for rot_name, rot_fn in [("idx", rot_l_idx), ("num", rot_l_num)]:
        for rule in range(256):
            a, b = step_fwd(c0["initial"][0], c0["initial"][1], rule, c0["steps"])
            exp_a, exp_b = c0["exported"]
            for r in range(W):
                if rot_fn(a, r) == exp_a and rot_fn(b, r) == exp_b:
                    # Check all calibrations
                    ok = True
                    for c in cals[1:]:
                        ca, cb = step_fwd(c["initial"][0], c["initial"][1], rule, c["steps"])
                        if rot_fn(ca, r) != c["exported"][0] or rot_fn(cb, r) != c["exported"][1]:
                            ok = False
                            break
                    if ok:
                        matches.append((rot_name, rule, r))
    # Both rotations are inverses of each other; try preferred ('num' first, or override via case arg)
    by_name = {m[0]: m for m in matches}
    rot_name, rule, r = by_name.get("num", matches[0])
    rot_fn = rot_l_idx if rot_name == "idx" else rot_l_num
    # Unrotate exported_terminal
    inv_r = (W - r) % W
    ta = rot_fn(d["exported_terminal"][0], inv_r)
    tb = rot_fn(d["exported_terminal"][1], inv_r)
    a0, b0 = step_rev(ta, tb, rule, d["main_steps"])
    # Verify forward
    va, vb = step_fwd(a0, b0, rule, d["main_steps"])
    assert rot_fn(va, r) == d["exported_terminal"][0]
    assert rot_fn(vb, r) == d["exported_terminal"][1]
    ans = f"{rule},{r},{a0},{b0}"
    print(f"  Reversible Loom ({rot_name}): {ans}")
    return ans

def solve_unwritten_parities(case):
    d = case["observations"][0]["json"]
    W = d["width"]
    N = W * W
    known = {int(k): int(v) for k, v in d["known"].items()}
    missing = [i for i in range(N) if i not in known]
    midx = {cell: i for i, cell in enumerate(missing)}
    M = len(missing)
    # Build GF(2) augmented system: rhs at bit M
    pivots = {}
    parities = d["parities"]
    for p in parities:
        if isinstance(p, dict):
            cells = p.get("cells") or p.get("indices")
            val = int(p.get("parity", p.get("value")))
        else:
            cells, val = p[0], int(p[1])
        rhs = val
        row = 0
        for c in cells:
            if c in known:
                rhs ^= known[c]
            else:
                row |= (1 << midx[c])
        r = row | (rhs << M)
        for col in range(M - 1, -1, -1):
            if (r >> col) & 1:
                if col in pivots:
                    r ^= pivots[col]
                else:
                    pivots[col] = r
                    break
        else:
            if (r >> M) & 1:
                raise ValueError("Inconsistent parity system!")
    assert len(pivots) == M, f"Underdetermined: rank={len(pivots)}/{M}"
    cols = sorted(pivots.keys())
    for i, col in enumerate(cols):
        for other in cols[i + 1:]:
            if (pivots[other] >> col) & 1:
                pivots[other] ^= pivots[col]
    img = [known.get(i, 0) for i in range(N)]
    for col in range(M):
        if (pivots[col] >> M) & 1:
            img[missing[col]] = 1
    bits = "".join(str(b) for b in img)
    crc = zlib.crc32(bits.encode("ascii")) & 0xFFFFFFFF
    exp = d["checksum"]
    assert crc == exp, f"CRC mismatch: {crc} != {exp}"
    print(f"  Unwritten Parities CRC OK: {crc}")
    return bits

def solve_twin_choirs(case):
    d = case["observations"][0]["json"]
    p = d["modulus"]
    deg = d["degree_each"]
    e_cnt = d["bad_pairs"]
    rows = d["rows"]
    # Filter only surviving rows (with unordered_pair)
    pts = [(r["x"] % p, r["unordered_pair"][0] % p, r["unordered_pair"][1] % p)
           for r in rows if r.get("unordered_pair") is not None]
    n = len(pts)

    def solve_linear_mod(A, b):
        m = len(A)
        k = len(A[0])
        M = [row[:] + [bv % p] for row, bv in zip(A, b)]
        r = 0
        piv_cols = []
        for c in range(k):
            piv = None
            for i in range(r, m):
                if M[i][c] % p != 0:
                    piv = i
                    break
            if piv is None:
                continue
            M[r], M[piv] = M[piv], M[r]
            inv = pow(M[r][c], p - 2, p)
            M[r] = [(v * inv) % p for v in M[r]]
            for i in range(m):
                if i != r and M[i][c] != 0:
                    fac = M[i][c]
                    M[i] = [(M[i][j] - fac * M[r][j]) % p for j in range(k + 1)]
            piv_cols.append(c)
            r += 1
        assert len(piv_cols) == k, f"Rank deficient: {len(piv_cols)}/{k}"
        sol = [0] * k
        for i, c in enumerate(piv_cols):
            sol[c] = M[i][k]
        return sol

    # Polynomial helpers over F_p (constant term first)
    def poly_eval(poly, x):
        acc = 0
        for c in reversed(poly):
            acc = (acc * x + c) % p
        return acc

    def poly_mul(a, b):
        res = [0] * (len(a) + len(b) - 1)
        for i, ai in enumerate(a):
            for j, bj in enumerate(b):
                res[i + j] = (res[i + j] + ai * bj) % p
        return res

    def poly_divmod(num, den):
        num = num[:]
        while len(num) > 1 and num[-1] == 0:
            num.pop()
        den = den[:]
        while len(den) > 1 and den[-1] == 0:
            den.pop()
        dn = len(den) - 1
        inv_ld = pow(den[-1], p - 2, p)
        q = [0] * max(1, len(num) - dn)
        while len(num) - 1 >= dn and any(num):
            shift = len(num) - 1 - dn
            coef = (num[-1] * inv_ld) % p
            q[shift] = coef
            for i, dv in enumerate(den):
                num[shift + i] = (num[shift + i] - coef * dv) % p
            while len(num) > 1 and num[-1] == 0:
                num.pop()
        return q, num

    def poly_shift(poly, x0):
        # Compute poly(x0 + u) in powers of u via Horner / synthetic division
        cur = poly[:]
        out = []
        nlen = len(cur)
        for k in range(nlen):
            val = 0
            nxt = [0] * len(cur)
            for i in range(len(cur) - 1, -1, -1):
                if i == len(cur) - 1:
                    val = cur[i]
                else:
                    nxt[i] = val
                    val = (val * x0 + cur[i]) % p
            out.append(val)
            cur = nxt[:-1] if len(nxt) > 1 else [0]
        return out

    # Step 1: Berlekamp-Welch on S(x) = P(x) + Q(x), degree <= deg, errors <= e_cnt
    # Q(x_i) = E(x_i) * s_i, where E monic of deg e, Q of deg <= deg + e
    # Unknowns: E[0..e-1] (e vars), Q[0..deg+e] (deg+e+1 vars)
    k_q = deg + e_cnt + 1
    e = e_cnt
    S = None
    # Try exact e errors downward just in case
    for ee in range(e_cnt, -1, -1):
        A = []
        b = []
        for x, y1, y2 in pts:
            si = (y1 + y2) % p
            row = []
            xp = 1
            for j in range(ee):
                row.append((-si * xp) % p)
                xp = (xp * x) % p
            e_top = xp  # x^ee
            xp = 1
            for j in range(deg + ee + 1):
                row.append(xp)
                xp = (xp * x) % p
            A.append(row)
            b.append((si * e_top) % p)
        try:
            sol = solve_linear_mod(A, b)
        except AssertionError:
            continue
        E_poly = sol[:ee] + [1]
        Q_poly = sol[ee:]
        S_cand, rem = poly_divmod(Q_poly, E_poly)
        if all(v == 0 for v in rem) and len(S_cand) <= deg + 1:
            S = S_cand + [0] * (deg + 1 - len(S_cand))
            break
    assert S is not None, "Berlekamp-Welch failed on S(x)"

    # Identify clean and bad points using S(x)
    clean = []
    bad_xs = []
    for x, y1, y2 in pts:
        if (y1 + y2) % p == poly_eval(S, x):
            clean.append((x, y1, y2))
        else:
            bad_xs.append(x)
    assert len(bad_xs) == e_cnt, f"Expected {e_cnt} bad pairs, got {len(bad_xs)}"

    # Step 2: Interpolate R(x) = P(x)*Q(x) (degree 2*deg) from clean points
    deg_r = 2 * deg
    A = []
    b = []
    for x, y1, y2 in clean[:deg_r + 1]:
        xp = 1
        row = []
        for _ in range(deg_r + 1):
            row.append(xp)
            xp = (xp * x) % p
        A.append(row)
        b.append((y1 * y2) % p)
    R = solve_linear_mod(A, b)
    for x, y1, y2 in clean:
        assert poly_eval(R, x) == (y1 * y2) % p

    # Step 3: Compute Delta(x) = S(x)^2 - 4*R(x) = (P(x) - Q(x))^2
    S2 = poly_mul(S, S)
    Delta = [(S2[i] - 4 * R[i]) % p for i in range(len(S2))]
    # Pick clean point x0 with y1 != y2
    x0, y1_0, y2_0 = next(t for t in clean if t[1] != t[2])
    Delta_u = poly_shift(Delta, x0)
    d0 = (y1_0 - y2_0) % p
    assert (d0 * d0) % p == Delta_u[0]
    inv2d0 = pow((2 * d0) % p, p - 2, p)
    D_u = [d0]
    for k in range(1, deg + 1):
        s = sum(D_u[j] * D_u[k - j] for j in range(1, k)) % p
        D_u.append(((Delta_u[k] - s) * inv2d0) % p)
    # Shift back: D(x) = D_u(x - x0)
    D = poly_shift(D_u, (-x0) % p)
    D2 = poly_mul(D, D)
    assert D2 == Delta, "Square root check failed!"

    inv2 = pow(2, p - 2, p)
    P = [((S[i] + D[i]) * inv2) % p for i in range(deg + 1)]
    Q = [((S[i] - D[i]) * inv2) % p for i in range(deg + 1)]
    assert P[-1] != 0 and Q[-1] != 0 and P[-1] != Q[-1]
    # Verify all clean points match {P(x), Q(x)}
    for x, y1, y2 in clean:
        assert {poly_eval(P, x), poly_eval(Q, x)} == {y1, y2}
    # Verify all bad points differ in BOTH sum and product
    for x, y1, y2 in pts:
        if x in bad_xs:
            pv, qv = poly_eval(P, x), poly_eval(Q, x)
            assert (y1 + y2) % p != (pv + qv) % p
            assert (y1 * y2) % p != (pv * qv) % p

    p1, p2 = sorted([P, Q])
    bad_xs.sort()
    ans = ",".join(map(str, p1)) + "|" + ",".join(map(str, p2)) + "|" + ",".join(map(str, bad_xs))
    print(f"  Twin Choirs OK! bad_xs={bad_xs}")
    return ans

def solve_latent_channel(case):
    d = case["observations"][0]["json"]
    alpha = d["states"]
    tc = d["transition_cost"]
    ec = d["emission_cost"]
    start = d["start"]
    term = d["terminal"]
    obs = d["observations"]
    S = len(alpha)
    if isinstance(start, str): start = alpha.index(start)
    if isinstance(term, str): term = alpha.index(term)
    # dp[j] = (cost, path_str)
    dp = [None] * S
    for j in range(S):
        c = tc[start][j] + ec[j][obs[0]]
        dp[j] = (c, alpha[j])
    for o in obs[1:]:
        ndp = [None] * S
        for j in range(S):
            best = None
            eo = ec[j][o]
            ch = alpha[j]
            for i in range(S):
                ci, pi = dp[i]
                cand = (ci + tc[i][j] + eo, pi + ch)
                if best is None or cand < best:
                    best = cand
            ndp[j] = best
        dp = ndp
    cost, path = dp[term]
    ans = f"{cost}|{path}"
    print(f"  Latent Channel: {ans}")
    return ans

def solve_clockwork_oracle(case):
    import itertools
    cal = case["observations"][0]["json"]
    prog = case["observations"][1]["json"]
    R = cal["registers"]
    traces = cal["compound_traces"]
    # Collect all opcodes
    all_ops = set()
    reg_to_reg_ok = {}
    for t in traces:
        for op, a, b in t["instructions"]:
            all_ops.add(op)
            if op not in reg_to_reg_ok:
                reg_to_reg_ok[op] = True
            if b >= R or b == a:
                reg_to_reg_ok[op] = False
    for op, a, b in prog["instructions"]:
        all_ops.add(op)
        if op not in reg_to_reg_ok:
            reg_to_reg_ok[op] = True
        if b >= R or b == a:
            reg_to_reg_ok[op] = False
    op_list = sorted(all_ops)
    assert len(op_list) == 7
    r2r_names = {"SWAP", "MIX", "XORMIX"}
    imm_names = {"XOR", "ADD", "ROL", "MUL"}
    all_names = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]

    def exec_inst(r, name, a, b):
        if name == "XOR":
            r[a] ^= b
        elif name == "ADD":
            r[a] = (r[a] + b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] + r[b]) & 0xFF
        elif name == "MUL":
            r[a] = (r[a] * (b | 1)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    def inv_inst(r, name, a, b):
        if name == "XOR":
            r[a] ^= b
        elif name == "ADD":
            r[a] = (r[a] - b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] - r[b]) & 0xFF
        elif name == "MUL":
            r[a] = (r[a] * pow(b | 1, -1, 256)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    parsed_traces = [(list(bytes.fromhex(t["before"])), t["instructions"], list(bytes.fromhex(t["exported_after"])))
                     for t in traces]
    # Pre-check which opcodes can be r2r
    r2r_ops = [op for op in op_list if reg_to_reg_ok[op]]
    found = []
    # Iterate over choosing 3 distinct r2r_ops for SWAP, MIX, XORMIX, and 4 remaining for imm_names
    for r2r_assign in itertools.permutations(r2r_ops, 3):
        rem_ops = [op for op in op_list if op not in r2r_assign]
        for imm_assign in itertools.permutations(rem_ops, 4):
            opmap = {
                r2r_assign[0]: "SWAP",
                r2r_assign[1]: "MIX",
                r2r_assign[2]: "XORMIX",
                imm_assign[0]: "XOR",
                imm_assign[1]: "ADD",
                imm_assign[2]: "ROL",
                imm_assign[3]: "MUL",
            }
            # Fast multiset check on first few traces
            ok = True
            cands = [(1 << R) - 1] * R  # bitmask of canonical indices allowed for export slot s
            for bef, insts, exp_aft in parsed_traces:
                r = bef[:]
                for op, a, b in insts:
                    exec_inst(r, opmap[op], a, b)
                if sorted(r) != sorted(exp_aft):
                    ok = False
                    break
                # Value-to-mask map
                val_mask = {}
                for idx, val in enumerate(r):
                    val_mask[val] = val_mask.get(val, 0) | (1 << idx)
                for s in range(R):
                    cands[s] &= val_mask.get(exp_aft[s], 0)
                    if cands[s] == 0:
                        ok = False
                        break
                if not ok:
                    break
            if ok:
                # Extract unique permutation via unit propagation
                perm = [None] * R
                masks = cands[:]
                while True:
                    progressed = False
                    for s in range(R):
                        if perm[s] is None and masks[s].bit_count() == 1:
                            c = masks[s].bit_length() - 1
                            perm[s] = c
                            bit = ~(1 << c)
                            for s2 in range(R):
                                if perm[s2] is None:
                                    masks[s2] &= bit
                            progressed = True
                    if not progressed:
                        break
                if all(p is not None for p in perm) and len(set(perm)) == R:
                    found.append((opmap, perm))
    assert len(found) == 1, f"Expected unique solution, got {len(found)}"
    opmap, perm = found[0]
    exp_term = list(bytes.fromhex(prog["exported_terminal"]))
    term = [0] * R
    for s in range(R):
        term[perm[s]] = exp_term[s]
    r = term[:]
    for op, a, b in reversed(prog["instructions"]):
        inv_inst(r, opmap[op], a, b)
    init = r[:]
    # Forward verify
    chk = init[:]
    for op, a, b in prog["instructions"]:
        exec_inst(chk, opmap[op], a, b)
    assert [chk[perm[s]] for s in range(R)] == exp_term
    init_hex = bytes(init).hex()
    perm_str = ",".join(map(str, perm))
    op_str = ",".join(f"{op}:{opmap[op]}" for op in sorted(opmap))
    ans = f"{init_hex}|{perm_str}|{op_str}"
    print(f"  Clockwork Oracle OK! init={init_hex}, perm={perm_str}, ops={op_str}")
    return ans

def solve_predicate_machine(case):
    import hashlib, itertools
    d = case["observations"][0]["json"]
    probes = d["probes"]
    ops = sorted({inst[0] for _, insts, _ in probes for inst in insts} | {inst[0] for inst in d["program"]})
    assert len(ops) == 4
    def run_prog(state, insts, opmap):
        r = state[:]
        for op, a, b, c in insts:
            m = opmap[op]
            if (r[b] % m) < (r[c] % m):
                r[a] = (r[a] + r[b]) & 0xFF
            else:
                r[a] ^= r[c]
        return r
    def inv_prog(state, insts, opmap):
        r = state[:]
        for op, a, b, c in reversed(insts):
            m = opmap[op]
            if (r[b] % m) < (r[c] % m):
                r[a] = (r[a] - r[b]) & 0xFF
            else:
                r[a] ^= r[c]
        return r
    matches = []
    for perm in itertools.permutations([3, 5, 7, 11]):
        opmap = dict(zip(ops, perm))
        if all(run_prog(inp, insts, opmap) == out for inp, insts, out in probes):
            matches.append(opmap)
    assert len(matches) == 1, f"Expected unique opmap, got {matches}"
    opmap = matches[0]
    init = inv_prog(d["terminal"], d["program"], opmap)
    assert run_prog(init, d["program"], opmap) == d["terminal"]
    ans = bytes(init).hex()
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  Predicate Machine OK! {ans} (opmap={opmap})")
    return ans

def solve_ivory_mosaic(case):
    d = case["observations"][0]["json"]
    N = d["size"]
    H = N // 2
    row_clues = d["rows"]
    col_clues = d["columns"]
    quad_targets = d["quadrants"]  # [TL, TR, BL, BR]
    diag_targets = d["diagonals"]  # [main, anti]

    def expand_runs(clue):
        runs = clue["runs"]
        total = clue["total"]
        nulls = [i for i, v in enumerate(runs) if v is None]
        if not nulls:
            return [tuple(runs)]
        known_sum = sum(v for v in runs if v is not None)
        rem = total - known_sum
        if len(nulls) == 1:
            r = list(runs)
            r[nulls[0]] = rem
            return [tuple(r)]
        elif len(nulls) == 2:
            out = []
            i1, i2 = nulls
            for a in range(1, rem):
                b = rem - a
                r = list(runs)
                r[i1] = a
                r[i2] = b
                out.append(tuple(r))
            return out
        else:
            raise ValueError(f"Unexpected null count: {len(nulls)}")

    row_run_opts = [expand_runs(c) for c in row_clues]
    col_run_opts = [expand_runs(c) for c in col_clues]

    # Exact DP for a single line given fixed run tuple and current line state (-1 unk, 0 empty, 1 filled)
    # Returns (can_0_mask, can_1_mask) or None if impossible
    def solve_line_for_runs(line, runs):
        K = len(runs)
        if K == 0:
            if 1 in line:
                return None
            return ((1 << N) - 1, 0)
        # Prefix/suffix feasibility:
        # fwd[i][k] = True if first i cells can validly place first k runs
        # Also track minimum length needed for remaining runs
        rem_min = [0] * (K + 1)
        for k in range(K - 1, -1, -1):
            rem_min[k] = runs[k] + (1 if k < K - 1 else 0) + rem_min[k + 1]
        # Build prefix counts of 0s and 1s for O(1) placement check
        p0 = [0] * (N + 1)
        p1 = [0] * (N + 1)
        for i in range(N):
            p0[i + 1] = p0[i] + (1 if line[i] == 0 else 0)
            p1[i + 1] = p1[i] + (1 if line[i] == 1 else 0)

        # Forward DP: bitmask of valid states at position i (0..N) for run k (0..K)
        # Use fwd[k] as an integer bitmask over positions i=0..N where run k has just ended (with separator if k < K)
        # More cleanly: fwd[k] bit i means first k runs are placed within line[0:i], ending at or before i-1 (so i is free to start run k)
        # Transition: to place run k of length L at position s:
        #   - line[s:s+L] has no 0s
        #   - if k < K-1: line[s+L] != 1 (separator empty) and next start is s+L+1
        #   - else: line[s+L:N] has no 1s and next state is done
        # Also skipping cell i (making it 0) requires line[i] != 1
        # Wait: standard DP table of size (N+1) x (K+1) is super simple and tiny (25 x 8 = 200)!
        # Let's compute fwd[k][i] = can place runs[0:k] in line[0:i] (if k>0 and i<N, cell i-1 was end of run or 0, wait: separator!)
        # Even cleaner: placement of run k at start s requires gap from previous run's end.
        # Define fwd[k][i]: runs 0..k-1 placed within [0..i-1], and if k < K, cell i-1 (if i>0) can be separator (or wait: just enforce separator right after run!).
        fwd = [[False] * (N + 2) for _ in range(K + 1)]
        fwd[0][0] = True
        for k in range(K + 1):
            for i in range(N + 1):
                if not fwd[k][i]:
                    continue
                # Option 1: put 0 at cell i (if i < N and line[i] != 1)
                if i < N and line[i] != 1:
                    fwd[k][i + 1] = True
                # Option 2: place run k starting at i
                if k < K:
                    L = runs[k]
                    if i + L <= N and (p0[i + L] - p0[i] == 0):
                        if k < K - 1:
                            if i + L < N and line[i + L] != 1:
                                fwd[k + 1][i + L + 1] = True
                        else:
                            # last run: mark end at i+L
                            fwd[k + 1][i + L] = True
        if not fwd[K][N]:
            return None
        # Backward DP to find which cells can be 0 / can be 1!
        bwd = [[False] * (N + 2) for _ in range(K + 1)]
        bwd[K][N] = True
        can0 = 0
        can1 = 0
        for k in range(K, -1, -1):
            for i in range(N, -1, -1):
                if not fwd[k][i]:
                    continue
                ok = False
                # Transition 1: 0 at i
                if i < N and line[i] != 1 and bwd[k][i + 1]:
                    ok = True
                    can0 |= (1 << i)
                # Transition 2: run k starting at i
                if k < K:
                    L = runs[k]
                    if i + L <= N and (p0[i + L] - p0[i] == 0):
                        if k < K - 1:
                            if i + L < N and line[i + L] != 1 and bwd[k + 1][i + L + 1]:
                                ok = True
                                can1 |= ((1 << L) - 1) << i
                                can0 |= (1 << (i + L))
                        else:
                            if bwd[k + 1][i + L]:
                                ok = True
                                can1 |= ((1 << L) - 1) << i
                if ok:
                    bwd[k][i] = True
        return (can0, can1)

    def propagate_line(line, run_opts):
        can0 = 0
        can1 = 0
        valid_opts = []
        for runs in run_opts:
            res = solve_line_for_runs(line, runs)
            if res is not None:
                c0, c1 = res
                can0 |= c0
                can1 |= c1
                valid_opts.append(runs)
        if not valid_opts:
            return None, None
        new_line = line[:]
        changed = []
        for i in range(N):
            if new_line[i] == -1:
                b0 = (can0 >> i) & 1
                b1 = (can1 >> i) & 1
                if b0 and not b1:
                    new_line[i] = 0
                    changed.append(i)
                elif b1 and not b0:
                    new_line[i] = 1
                    changed.append(i)
        return (new_line, changed), valid_opts

    def check_counts(grid):
        # Quadrants: TL, TR, BL, BR
        qs = [(0, H, 0, H), (0, H, H, N), (H, N, 0, H), (H, N, H, N)]
        forced = []
        for qi, (r0, r1, c0, c1) in enumerate(qs):
            t = quad_targets[qi]
            ones = 0
            unks = []
            for r in range(r0, r1):
                for c in range(c0, c1):
                    v = grid[r][c]
                    if v == 1:
                        ones += 1
                    elif v == -1:
                        unks.append((r, c))
            if ones > t or ones + len(unks) < t:
                return None
            if unks:
                if ones == t:
                    for rc in unks:
                        forced.append((rc[0], rc[1], 0))
                elif ones + len(unks) == t:
                    for rc in unks:
                        forced.append((rc[0], rc[1], 1))
        # Diagonals: main (r,r), anti (r, N-1-r)
        for di, cells in enumerate([[(r, r) for r in range(N)], [(r, N - 1 - r) for r in range(N)]]):
            t = diag_targets[di]
            ones = 0
            unks = []
            for r, c in cells:
                v = grid[r][c]
                if v == 1:
                    ones += 1
                elif v == -1:
                    unks.append((r, c))
            if ones > t or ones + len(unks) < t:
                return None
            if unks:
                if ones == t:
                    for rc in unks:
                        forced.append((rc[0], rc[1], 0))
                elif ones + len(unks) == t:
                    for rc in unks:
                        forced.append((rc[0], rc[1], 1))
        return forced

    def propagate(grid, r_opts, c_opts):
        grid = [row[:] for row in grid]
        r_opts = [list(x) for x in r_opts]
        c_opts = [list(x) for x in c_opts]
        dirty_r = set(range(N))
        dirty_c = set(range(N))
        while dirty_r or dirty_c:
            while dirty_r:
                r = dirty_r.pop()
                res, vopts = propagate_line(grid[r], r_opts[r])
                if vopts is None:
                    return None
                r_opts[r] = vopts
                new_line, ch = res
                grid[r] = new_line
                for c in ch:
                    dirty_c.add(c)
            while dirty_c:
                c = dirty_c.pop()
                col = [grid[r][c] for r in range(N)]
                res, vopts = propagate_line(col, c_opts[c])
                if vopts is None:
                    return None
                c_opts[c] = vopts
                new_col, ch = res
                for r in ch:
                    grid[r][c] = new_col[r]
                    dirty_r.add(r)
            if not dirty_r and not dirty_c:
                forced = check_counts(grid)
                if forced is None:
                    return None
                for r, c, val in forced:
                    if grid[r][c] == -1:
                        grid[r][c] = val
                        dirty_r.add(r)
                        dirty_c.add(c)
                    elif grid[r][c] != val:
                        return None
        return grid, r_opts, c_opts

    def search(grid, r_opts, c_opts):
        res = propagate(grid, r_opts, c_opts)
        if res is None:
            return None
        grid, r_opts, c_opts = res
        # Find an unknown cell (prefer line with fewest remaining run options & unknowns)
        best = None
        for r in range(N):
            for c in range(N):
                if grid[r][c] == -1:
                    score = (len(r_opts[r]) + len(c_opts[c]),
                             sum(1 for x in grid[r] if x == -1) + sum(1 for rr in range(N) if grid[rr][c] == -1))
                    if best is None or score < best[0]:
                        best = (score, r, c)
        if best is None:
            return grid
        _, r, c = best
        for val in (1, 0):
            g2 = [row[:] for row in grid]
            g2[r][c] = val
            sol = search(g2, r_opts, c_opts)
            if sol is not None:
                return sol
        return None

    init_grid = [[-1] * N for _ in range(N)]
    sol = search(init_grid, row_run_opts, col_run_opts)
    assert sol is not None, "Nonogram has no solution!"
    # Final full verification
    def runs_of(line):
        out = []
        c = 0
        for v in line:
            if v == 1:
                c += 1
            elif c:
                out.append(c)
                c = 0
        if c:
            out.append(c)
        return tuple(out)
    for r in range(N):
        assert runs_of(sol[r]) in row_run_opts[r]
        assert sum(sol[r]) == row_clues[r]["total"]
    for c in range(N):
        col = [sol[r][c] for r in range(N)]
        assert runs_of(col) in col_run_opts[c]
        assert sum(col) == col_clues[c]["total"]
    assert check_counts(sol) == []
    bits = "".join(str(sol[r][c]) for r in range(N) for c in range(N))
    assert len(bits) == N * N
    print(f"  Ivory Mosaic OK! ({len(bits)} bits, ones={bits.count('1')})")
    return bits

def solve_adjacent_powers(case):
    import hashlib
    d = case["observations"][0]["json"]
    p = {}
    for _, pk, pk1 in d["probes"]:
        if pk in p:
            assert p[pk] == pk1
        p[pk] = pk1
    inv_p = {v: k for k, v in p.items()}
    assert len(inv_p) == len(p)
    ans = ",".join(str(inv_p[t]) for t in d["target"])
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  Adjacent Powers OK! {ans}")
    return ans

def solve_twofold_inventory(case):
    import itertools
    d = case["observations"][0]["json"]
    items = d["items"]
    tm = d["total_mass"]
    tf = d["total_flux"]
    cc = d["class_counts"]
    by_cls = {}
    for it in items:
        by_cls.setdefault(it["class"], []).append((it["id"], it["mass"], it["flux"]))
    cls_ids = sorted(by_cls.keys())
    # Split classes into two balanced halves by combination count
    import math
    combs = {c: math.comb(len(by_cls[c]), cc[c]) for c in cls_ids}
    # Order classes by size and put into left/right balancing product
    ordered = sorted(cls_ids, key=lambda c: -combs[c])
    left_c, right_c = [], []
    pl, pr = 1, 1
    for c in ordered:
        if pl <= pr:
            left_c.append(c)
            pl *= combs[c]
        else:
            right_c.append(c)
            pr *= combs[c]
    def gen_combos(cs):
        per_c = [list(itertools.combinations(by_cls[c], cc[c])) for c in cs]
        for prod in itertools.product(*per_c):
            m = 0
            f = 0
            ids = []
            for grp in prod:
                for iid, im, ifl in grp:
                    m += im
                    f += ifl
                    ids.append(iid)
            yield m, f, ids
    # Store smaller side in dict
    if pr <= pl:
        small_c, big_c = right_c, left_c
    else:
        small_c, big_c = left_c, right_c
    table = {}
    for m, f, ids in gen_combos(small_c):
        table.setdefault((m, f), []).append(ids)
    hits = []
    for m, f, ids in gen_combos(big_c):
        key = (tm - m, tf - f)
        if key in table:
            for rids in table[key]:
                hits.append(sorted(ids + rids))
    assert len(hits) == 1, f"Expected unique subset, got {len(hits)}"
    ans = ",".join(hits[0])
    print(f"  Twofold Inventory OK! ({len(hits[0])} items): {ans}")
    return ans

def solve_coupled_placement(case):
    d = case["observations"][0]["json"]
    dist = d["distance"]
    place = d["placement"]
    inter = d["interaction"]
    n = len(dist)
    allowed = [[s for s in range(n) if place[i][s] is not None] for i in range(n)]
    # Precompute sorted nonzero interaction weights per instrument and sorted nonzero distances
    all_dists_sorted = sorted(dist[a][b] for a in range(n) for b in range(a + 1, n))
    # For Gilmore-Lawler style fast bound:
    # For unassigned instrument i, we can add min allowed (place[i][s] + sum_j assigned inter[i][j]*dist[s][pos[j]])
    # plus for unassigned pairs, sorted interactions matched with smallest available distances!
    row_inter = [[(inter[i][j], j) for j in range(n) if j != i and inter[i][j] > 0] for i in range(n)]
    sum_inter = [sum(w for w, _ in row_inter[i]) for i in range(n)]

    # Seed upper bound with greedy + 2-opt swap local search
    import random
    rng = random.Random(42)
    def eval_perm(perm):
        cost = 0
        for i in range(n):
            c = place[i][perm[i]]
            if c is None:
                return 10**18
            cost += c
        for i in range(n):
            pi = perm[i]
            for j in range(i + 1, n):
                w = inter[i][j]
                if w:
                    cost += w * dist[pi][perm[j]]
        return cost

    best_cost = 10**18
    best_perm = None
    # Quick random restarts with feasibility + 2-opt
    order_init = sorted(range(n), key=lambda i: len(allowed[i]))
    def random_feasible():
        used = [False] * n
        perm = [-1] * n
        for i in order_init:
            opts = [s for s in allowed[i] if not used[s]]
            if not opts:
                return None
            # pick weighted by low placement cost
            opts.sort(key=lambda s: place[i][s])
            s = opts[0] if rng.random() < 0.3 else rng.choice(opts[:max(1, len(opts) // 2 + 1)])
            perm[i] = s
            used[s] = True
        return perm
    for _ in range(300):
        perm = random_feasible()
        if perm is None:
            continue
        cur = eval_perm(perm)
        improved = True
        while improved:
            improved = False
            for a in range(n):
                for b in range(a + 1, n):
                    sa, sb = perm[a], perm[b]
                    if place[a][sb] is None or place[b][sa] is None:
                        continue
                    perm[a], perm[b] = sb, sa
                    nc = eval_perm(perm)
                    if nc < cur:
                        cur = nc
                        improved = True
                    else:
                        perm[a], perm[b] = sa, sb
        if cur < best_cost:
            best_cost = cur
            best_perm = perm[:]

    # Precompute for each pair (i, j) minimum distance? Better: Gilmore-Lawler via sorted arrays at each node!
    pos = [-1] * n
    used = [False] * n
    # Track exact linear contribution from already-assigned instruments to every (unassigned i, site s)
    lin = [list(0 if place[i][s] is None else place[i][s] for s in range(n)) for i in range(n)]
    # Exact GL half-sum for unassigned pair costs:
    # For each unassigned instrument i placed at site s, min interaction with other unassigned instruments is
    # dot(desc sorted inter[i][j for j unassigned], asc sorted dist[s][t for t unassigned, t != s])!
    # Sum of these over all unassigned i, divided by 2 (ceil), is an ADMISSIBLE lower bound!
    # And even stronger: take max of that and the direct minimum site-to-site assignment sum!
    # Even simpler & super fast: compute gl_cost[i][s] = lin[i][s] + 0.5 * dot(desc_w_i, asc_d_s)!
    # Then the sum of min_{free s} gl_cost[i][s] over unassigned i (or Hungarian via scipy.optimize.linear_sum_assignment!)
    # IS A TRUE ADMISSIBLE LOWER BOUND!
    from scipy.optimize import linear_sum_assignment
    import numpy as np
    BIG = 10**12
    # Precompute sorted distances from each site s
    dist_sorted_idx = [[t for t in sorted(range(n), key=lambda t: dist[s][t]) if t != s] for s in range(n)]
    # Wait: even faster without calling scipy at every single node:
    # First check simple row-min bound; only call Hungarian when row-min bound < best_cost!
    best_count = 0
    best_sols = []
    # Precompute list of all unassigned pairs
    def bnb(cur_cost, rem_mask, used_mask):
        nonlocal best_cost, best_sols
        if rem_mask == 0:
            if cur_cost < best_cost:
                best_cost = cur_cost
                best_sols = [pos[:]]
            elif cur_cost == best_cost:
                best_sols.append(pos[:])
            return
        if cur_cost >= best_cost:
            return
        rem_i = [i for i in range(n) if (rem_mask >> i) & 1]
        free_s = [s for s in range(n) if not ((used_mask >> s) & 1)]
        k = len(rem_i)
        if k == 1:
            i = rem_i[0]
            s = free_s[0]
            if place[i][s] is None:
                return
            nc = cur_cost + lin[i][s]
            if nc < best_cost:
                best_cost = nc
                pos[i] = s
                best_sols = [pos[:]]
                pos[i] = -1
            elif nc == best_cost:
                pos[i] = s
                best_sols.append(pos[:])
                pos[i] = -1
            return
        # Fast admissible lower bound using Gilmore-Lawler!
        # Compute gl_i_s = lin[i][s] + 0.5 * dot(desc_w_i, asc_d_s) (keep doubled to stay exact integer!)
        # Wait: even cheaper check first: min_s lin[i][s]
        cheap_lb = 0
        for i in rem_i:
            ms = BIG
            for s in free_s:
                if place[i][s] is not None and lin[i][s] < ms:
                    ms = lin[i][s]
            if ms == BIG:
                return
            cheap_lb += ms
        if cur_cost + cheap_lb > best_cost:
            return
        # Now exact Gilmore-Lawler matrix (doubled for unassigned-unassigned so integers stay exact)
        # To keep it exact: mat[a][b] = 2 * lin[i][s] + dot(desc_w[i], asc_d[s])
        # Sum of assignment >= 2 * true_remaining_cost!
        # Wait: if we divide by 2 (floor), true_rem >= (sum + 1) // 2!
        # Even tighter for small k: just enumerate remaining if k <= 4!
        if k >= 3:
            # Build sorted free distances for each free s
            desc_w = []
            for i in rem_i:
                ws = [inter[i][j] for j in rem_i if j != i and inter[i][j] > 0]
                ws.sort(reverse=True)
                desc_w.append(ws)
            asc_d = {}
            for s in free_s:
                ds = [dist[s][t] for t in free_s if t != s]
                ds.sort()
                asc_d[s] = ds
            # First do row-min of doubled GL before calling Hungarian!
            mat = []
            rmin_sum = 0
            for a, i in enumerate(rem_i):
                ws = desc_w[a]
                row = []
                rmin = BIG
                for s in free_s:
                    if place[i][s] is None:
                        row.append(BIG)
                    else:
                        ds = asc_d[s]
                        dot = 0
                        for idx_w in range(len(ws)):
                            dot += ws[idx_w] * ds[idx_w]
                        val = 2 * lin[i][s] + dot
                        row.append(val)
                        if val < rmin:
                            rmin = val
                if rmin >= BIG:
                    return
                rmin_sum += rmin
                mat.append(row)
            if cur_cost + (rmin_sum + 1) // 2 > best_cost:
                return
            ri, ci = linear_sum_assignment(mat)
            asgn_sum = 0
            for a, b in zip(ri, ci):
                if mat[a][b] >= BIG:
                    return
                asgn_sum += mat[a][b]
            lb = (asgn_sum + 1) // 2
            if cur_cost + lb > best_cost:
                return
            # Choose branching instrument: highest (2nd_min - 1st_min) regret!
            best_reg = -1
            branch_i = rem_i[0]
            branch_opts = None
            for a, i in enumerate(rem_i):
                opts = [(mat[a][b], free_s[b]) for b in range(k) if mat[a][b] < BIG]
                if not opts:
                    return
                opts.sort()
                if len(opts) == 1:
                    branch_i = i
                    branch_opts = [opts[0][1]]
                    break
                reg = opts[1][0] - opts[0][0]
                if reg > best_reg or (reg == best_reg and len(opts) < len(branch_opts)):
                    best_reg = reg
                    branch_i = i
                    branch_opts = [s for _, s in opts]
        else:
            # k == 2: just try both assignments directly!
            i0, i1 = rem_i[0], rem_i[1]
            s0, s1 = free_s[0], free_s[1]
            for p0, p1 in ((s0, s1), (s1, s0)):
                if place[i0][p0] is None or place[i1][p1] is None:
                    continue
                nc = cur_cost + lin[i0][p0] + lin[i1][p1] + inter[i0][i1] * dist[p0][p1]
                if nc < best_cost:
                    best_cost = nc
                    pos[i0], pos[i1] = p0, p1
                    best_sols = [pos[:]]
                    pos[i0] = pos[i1] = -1
                elif nc == best_cost:
                    pos[i0], pos[i1] = p0, p1
                    best_sols.append(pos[:])
                    pos[i0] = pos[i1] = -1
            return

        # Branch on branch_i
        nrem = rem_mask ^ (1 << branch_i)
        rem_others = [j for j in rem_i if j != branch_i]
        for s in branch_opts:
            add_cost = lin[branch_i][s]
            pos[branch_i] = s
            # Update lin for unassigned j
            for j in rem_others:
                w = inter[branch_i][j]
                if w:
                    for t in free_s:
                        if t != s and place[j][t] is not None:
                            lin[j][t] += w * dist[s][t]
            bnb(cur_cost + add_cost, nrem, used_mask | (1 << s))
            for j in rem_others:
                w = inter[branch_i][j]
                if w:
                    for t in free_s:
                        if t != s and place[j][t] is not None:
                            lin[j][t] -= w * dist[s][t]
            pos[branch_i] = -1

    # Bump best_cost by +1 so we verify uniqueness!
    seed_cost = best_cost
    best_cost = seed_cost + 1
    bnb(0, (1 << n) - 1, 0)
    assert len(best_sols) == 1, f"Expected unique optimum, got {len(best_sols)} at cost {best_cost}"
    perm = best_sols[0]
    assert eval_perm(perm) == best_cost
    ans = ",".join(map(str, perm)) + f"|{best_cost}"
    print(f"  Coupled Placement OK! {ans}")
    return ans

def solve_sealed_cargo(case):
    import math
    d = case["observations"][0]["json"]
    w = d["weights"]
    cap = d["capacity"]
    n = len(w)
    bad = [0] * n
    for a, b in d["incompatibilities"]:
        bad[a] |= (1 << b)
        bad[b] |= (1 << a)
    ALL = (1 << n) - 1
    # Generate all valid non-empty subsets (as (tuple_items, mask, weight))
    valid_by_min = [[] for _ in range(n)]
    def gen(start, cur_items, cur_mask, cur_w, forbid):
        if cur_items:
            valid_by_min[cur_items[0]].append((tuple(cur_items), cur_mask, cur_w))
        for i in range(start, n):
            if ((forbid >> i) & 1) == 0 and cur_w + w[i] <= cap:
                gen(i + 1, cur_items + [i], cur_mask | (1 << i), cur_w + w[i], forbid | bad[i])
    gen(0, [], 0, 0, 0)
    # Sort each bucket lexicographically by item tuple!
    for i in range(n):
        valid_by_min[i].sort(key=lambda x: x[0])

    total_w = sum(w)
    # Memoize impossible (rem_mask, rem_bins) states!
    min_k = math.ceil(total_w / cap)
    for K in range(min_k, n + 1):
        # First check feasibility with largest-first or memo
        bad_states = set()
        def solve(rem_mask, rem_w, rem_bins):
            if rem_mask == 0:
                return []
            if rem_bins == 0 or rem_w > rem_bins * cap:
                return None
            key = (rem_mask, rem_bins)
            if key in bad_states:
                return None
            # Smallest uncovered item MUST be first element of next container
            low = rem_mask & -rem_mask
            i = low.bit_length() - 1
            for tup, mask, sw in valid_by_min[i]:
                if (mask & rem_mask) == mask:
                    sub = solve(rem_mask ^ mask, rem_w - sw, rem_bins - 1)
                    if sub is not None:
                        return [tup] + sub
            bad_states.add(key)
            return None
        sol = solve(ALL, total_w, K)
        if sol is not None:
            assert len(sol) == K
            ans = f"{K}|" + ";".join(",".join(map(str, t)) for t in sol)
            print(f"  Sealed Cargo OK! {ans}")
            return ans
    raise RuntimeError("No bin packing found")

def solve_halfword_machine(case):
    import hashlib, itertools
    d = case["observations"][0]["json"]
    probes = d["probes"]
    prog = d["program"]
    R = len(probes[0][0])
    all_ops = set()
    r2r_ok = {}
    for _, insts, _ in probes:
        for op, a, b in insts:
            all_ops.add(op)
            if op not in r2r_ok:
                r2r_ok[op] = True
            if b >= R or b == a:
                r2r_ok[op] = False
    for op, a, b in prog:
        all_ops.add(op)
        if op not in r2r_ok:
            r2r_ok[op] = True
        if b >= R or b == a:
            r2r_ok[op] = False
    op_list = sorted(all_ops)
    assert len(op_list) == 7
    r2r_ops = [op for op in op_list if r2r_ok[op]]

    def exec_inst(r, name, a, b):
        if name == "XOR":
            r[a] ^= b
        elif name == "ADD":
            r[a] = (r[a] + b) & 0xFFFF
        elif name == "ROT":
            s = b & 15
            v = r[a]
            r[a] = ((v << s) | (v >> (16 - s))) & 0xFFFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] + r[b]) & 0xFFFF
        elif name == "MUL":
            r[a] = (r[a] * ((2 * b + 1) & 0xFFFF)) & 0xFFFF
        elif name == "ANDXOR":
            r[a] ^= (r[b] & 0xFFF0)

    def inv_inst(r, name, a, b):
        if name == "XOR":
            r[a] ^= b
        elif name == "ADD":
            r[a] = (r[a] - b) & 0xFFFF
        elif name == "ROT":
            s = b & 15
            v = r[a]
            r[a] = ((v >> s) | (v << (16 - s))) & 0xFFFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] - r[b]) & 0xFFFF
        elif name == "MUL":
            r[a] = (r[a] * pow((2 * b + 1) & 0xFFFF, -1, 65536)) & 0xFFFF
        elif name == "ANDXOR":
            r[a] ^= (r[b] & 0xFFF0)

    matches = []
    for r2r_assign in itertools.permutations(r2r_ops, 3):
        rem_ops = [op for op in op_list if op not in r2r_assign]
        for imm_assign in itertools.permutations(rem_ops, 4):
            opmap = {
                r2r_assign[0]: "SWAP",
                r2r_assign[1]: "MIX",
                r2r_assign[2]: "ANDXOR",
                imm_assign[0]: "XOR",
                imm_assign[1]: "ADD",
                imm_assign[2]: "ROT",
                imm_assign[3]: "MUL",
            }
            ok = True
            for inp, insts, out in probes:
                r = inp[:]
                for op, a, b in insts:
                    exec_inst(r, opmap[op], a, b)
                if r != out:
                    ok = False
                    break
            if ok:
                matches.append(opmap)
    assert len(matches) == 1, f"Expected unique opmap, got {len(matches)}"
    opmap = matches[0]
    r = d["terminal"][:]
    for op, a, b in reversed(prog):
        inv_inst(r, opmap[op], a, b)
    init = r[:]
    chk = init[:]
    for op, a, b in prog:
        exec_inst(chk, opmap[op], a, b)
    assert chk == d["terminal"]
    ans = ",".join(map(str, init))
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  Halfword Machine OK! {ans}")
    return ans

def solve_residue_chronicle(case):
    import hashlib, math
    from collections import Counter
    caps = case["observations"][0]["json"]
    cal = case["observations"][1]["json"]
    fpc = cal["faults_per_channel"]
    ch_info = {}
    for ch in cal["channels"]:
        name = ch["channel"]
        p = ch["modulus"]
        vecs = ch["test_vectors"]
        # Find (gain, bias) matching len(vecs) - fpc vectors
        best = None
        for i in range(len(vecs)):
            x1, y1 = vecs[i]
            for j in range(i + 1, len(vecs)):
                x2, y2 = vecs[j]
                dx = (x2 - x1) % p
                if dx == 0:
                    continue
                gain = ((y2 - y1) * pow(dx, p - 2, p)) % p
                if gain == 0:
                    continue
                bias = (y1 - gain * x1) % p
                bad = sum(1 for x, y in vecs if (gain * x + bias) % p != y)
                if bad == fpc:
                    best = (p, gain, bias)
                    break
            if best is not None:
                break
        assert best is not None, f"Calibration failed for {name}"
        ch_info[name] = best

    # Recover residues r_i = X mod p_i
    mods = []
    res = []
    names = []
    for rec in caps["records"]:
        name = rec["channel"]
        p, gain, bias = ch_info[name]
        r = ((rec["captured"] - bias) * pow(gain, p - 2, p)) % p
        names.append(name)
        mods.append(p)
        res.append(r)

    # Full CRT
    M = 1
    for p in mods:
        M *= p
    R = 0
    for r, p in zip(res, mods):
        Mi = M // p
        inv = pow(Mi % p, p - 2, p)
        R = (R + r * Mi * inv) % M

    bit_limit = caps["bit_limit"]
    faults = caps["faults"]
    exp_sha = caps["sha256"]
    B = 1 << bit_limit
    # Center X around B//2: target is (E*(2*X - B), E*B) wait keep exact integer:
    # Lattice of (E*X - k*M, E) with column 1 weighted by 2 and offset -B*E:
    # Actually simplest exact 2D CRT list-decoding:
    # (E*(2X - B), E*B) lies in L = Z*(2*M, 0) + Z*(2*R - B, B)
    # Wait: (M, 0) and (R, 1) -> reduced basis u, v of L = Z*(2*M, 0) + Z*(2*R - B, B)
    u = [2 * M, 0]
    v = [2 * R - B, B]
    def norm2(a):
        return a[0] * a[0] + a[1] * a[1]
    while True:
        if norm2(v) < norm2(u):
            u, v = v, u
        dot = u[0] * v[0] + u[1] * v[1]
        uu = norm2(u)
        q = (2 * dot + uu) // (2 * uu) if dot >= 0 else -((2 * (-dot) + uu) // (2 * uu))
        if q == 0:
            break
        v = [v[0] - q * u[0], v[1] - q * u[1]]
    # Enumerate small integer combinations a*u + b*v in the reduced 2D basis (exact CRT list-decoding)
    Emax = math.prod(sorted(mods)[-faults:])
    # Compute exact coordinate bounds for (c0, c1) with |c0| <= Emax*B, 0 < c1 <= Emax*B
    det = u[0] * v[1] - u[1] * v[0]
    assert det != 0
    # a = (c0*v1 - c1*v0)/det, b = (u0*c1 - u1*c0)/det
    abs_det = abs(det)
    R_box = Emax * B
    amax = (R_box * abs(v[1]) + R_box * abs(v[0])) // abs_det + 2
    bmax = (R_box * abs(u[0]) + R_box * abs(u[1])) // abs_det + 2
    print(f"  Residue Chronicle 2D lattice list-decode bounds: amax={amax}, bmax={bmax}")
    X_found = None
    bad_names = None
    for a in range(-amax, amax + 1):
        au0, au1 = a * u[0], a * u[1]
        for b in range(-bmax, bmax + 1):
            if a == 0 and b == 0:
                continue
            c1 = au1 + b * v[1]
            if c1 <= 0 or c1 > R_box:
                continue
            c0 = au0 + b * v[0]
            if abs(c0) > c1:
                continue
            # c1 = E*B, c0 = E*(2*X - B)
            if c1 % B != 0:
                continue
            E = c1 // B
            if c0 % E != 0:
                continue
            twoX_m_B = c0 // E
            if (twoX_m_B + B) & 1:
                continue
            X = (twoX_m_B + B) // 2
            if 0 <= X < B:
                bads = [name for name, p, r in zip(names, mods, res) if X % p != r]
                if len(bads) == faults:
                    sha = hashlib.sha256(X.to_bytes((bit_limit + 7) // 8, "big")).hexdigest()
                    if sha == exp_sha:
                        X_found = X
                        bad_names = sorted(bads)
                        break
        if X_found is not None:
            break
    assert X_found is not None, f"CRT decoding failed (n={len(mods)}, faults={faults})"
    ans = f"{X_found}|" + ",".join(bad_names)
    print(f"  Residue Chronicle OK! bad={bad_names}, X={X_found}")
    return ans

def solve_packed_oracle(case):
    import base64, itertools
    from collections import Counter
    fix_d = case["observations"][0]["json"]
    tr_d = case["observations"][1]["json"]
    prog_bytes = base64.b64decode(case["observations"][2]["base64"])
    term_hex = case["observations"][3]["json"]["exported"]
    fixtures = [(f["logical"], list(bytes.fromhex(f["packed"]))) for f in fix_d["fixtures"]]
    exp_faults = fix_d["faults"]
    # Recover field order and byte masks
    found_pack = []
    for order in itertools.permutations([0, 1, 2]):
        masks = []
        for pos in range(3):
            cnt = Counter(pk[pos] ^ lg[order[pos]] for lg, pk in fixtures)
            masks.append(cnt.most_common(1)[0][0])
        bad = sum(1 for lg, pk in fixtures if [lg[order[pos]] ^ masks[pos] for pos in range(3)] != pk)
        if bad == exp_faults:
            found_pack.append((list(order), masks))
    assert len(found_pack) == 1, f"Expected unique packing, got {found_pack}"
    order, masks = found_pack[0]

    def unpack_stream(raw: bytes):
        assert len(raw) % 3 == 0
        insts = []
        for i in range(0, len(raw), 3):
            log = [0, 0, 0]
            for pos in range(3):
                log[order[pos]] = raw[i + pos] ^ masks[pos]
            insts.append(log)
        return insts

    R = tr_d["registers"]
    parsed_traces = [
        (list(bytes.fromhex(t["before"])), unpack_stream(bytes.fromhex(t["packed_stream"])), list(bytes.fromhex(t["exported_after"])))
        for t in tr_d["traces"]
    ]
    prog_insts = unpack_stream(prog_bytes)

    all_ops = set()
    r2r_ok = {}
    for _, insts, _ in parsed_traces:
        for op, a, b in insts:
            all_ops.add(op)
            if op not in r2r_ok:
                r2r_ok[op] = True
            if b >= R or b == a:
                r2r_ok[op] = False
    for op, a, b in prog_insts:
        all_ops.add(op)
        if op not in r2r_ok:
            r2r_ok[op] = True
        if b >= R or b == a:
            r2r_ok[op] = False
    op_list = sorted(all_ops)
    assert len(op_list) == 7
    r2r_ops = [op for op in op_list if r2r_ok[op]]

    def exec_inst(r, name, a, b):
        if name == "XOR":
            r[a] ^= b
        elif name == "ADD":
            r[a] = (r[a] + b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] + r[b]) & 0xFF
        elif name == "MUL":
            r[a] = (r[a] * (b | 1)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    def inv_inst(r, name, a, b):
        if name == "XOR":
            r[a] ^= b
        elif name == "ADD":
            r[a] = (r[a] - b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] - r[b]) & 0xFF
        elif name == "MUL":
            r[a] = (r[a] * pow(b | 1, -1, 256)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    found = []
    for r2r_assign in itertools.permutations(r2r_ops, 3):
        rem_ops = [op for op in op_list if op not in r2r_assign]
        for imm_assign in itertools.permutations(rem_ops, 4):
            opmap = {
                r2r_assign[0]: "SWAP",
                r2r_assign[1]: "MIX",
                r2r_assign[2]: "XORMIX",
                imm_assign[0]: "XOR",
                imm_assign[1]: "ADD",
                imm_assign[2]: "ROL",
                imm_assign[3]: "MUL",
            }
            ok = True
            cands = [(1 << R) - 1] * R
            for bef, insts, exp_aft in parsed_traces:
                r = bef[:]
                for op, a, b in insts:
                    exec_inst(r, opmap[op], a, b)
                if sorted(r) != sorted(exp_aft):
                    ok = False
                    break
                val_mask = {}
                for idx, val in enumerate(r):
                    val_mask[val] = val_mask.get(val, 0) | (1 << idx)
                for s in range(R):
                    cands[s] &= val_mask.get(exp_aft[s], 0)
                    if cands[s] == 0:
                        ok = False
                        break
                if not ok:
                    break
            if ok:
                perm = [None] * R
                masks_p = cands[:]
                while True:
                    progressed = False
                    for s in range(R):
                        if perm[s] is None and masks_p[s].bit_count() == 1:
                            c = masks_p[s].bit_length() - 1
                            perm[s] = c
                            bit = ~(1 << c)
                            for s2 in range(R):
                                if perm[s2] is None:
                                    masks_p[s2] &= bit
                            progressed = True
                    if not progressed:
                        break
                if all(p is not None for p in perm) and len(set(perm)) == R:
                    found.append((opmap, perm))
    assert len(found) == 1, f"Expected unique opmap/perm, got {len(found)}"
    opmap, perm = found[0]
    exp_term = list(bytes.fromhex(term_hex))
    term = [0] * R
    for s in range(R):
        term[perm[s]] = exp_term[s]
    r = term[:]
    for op, a, b in reversed(prog_insts):
        inv_inst(r, opmap[op], a, b)
    init = r[:]
    chk = init[:]
    for op, a, b in prog_insts:
        exec_inst(chk, opmap[op], a, b)
    assert [chk[perm[s]] for s in range(R)] == exp_term
    init_hex = bytes(init).hex()
    order_str = ",".join(map(str, order))
    masks_str = ",".join(map(str, masks))
    perm_str = ",".join(map(str, perm))
    op_str = ",".join(f"{op}:{opmap[op]}" for op in sorted(opmap))
    ans = f"{init_hex}|{order_str}|{masks_str}|{perm_str}|{op_str}"
    print(f"  Packed Oracle OK! init={init_hex}, order={order_str}, masks={masks_str}")
    return ans

def solve_network_projection(case):
    import numpy as np
    from collections import Counter
    from scipy.optimize import linprog
    d = case["observations"][0]["json"]
    nodes = d["nodes"]
    N = len(nodes)
    cals = d["label_calibration"]
    max_bad = d["max_corrupt_per_channel"]
    # Step 1: recover permutation from label_calibration (mode)
    perm_votes = Counter()
    for inp, out in cals:
        if len(set(inp)) == N and set(inp) == set(out):
            pos = {v: i for i, v in enumerate(inp)}
            perm_votes[tuple(pos[v] for v in out)] += 1
    perm_tup, cnt = perm_votes.most_common(1)[0]
    assert cnt >= len(cals) - 2
    perm = list(perm_tup)
    # Step 2: unpermute probe_tests
    probes = d["probe_tests"]
    P = len(probes)
    X = np.array([p["probe"] for p in probes], dtype=float)
    Y_exp = np.array([p["measured"] for p in probes], dtype=float)
    Y = np.zeros_like(Y_exp)
    for s in range(N):
        Y[:, perm[s]] = Y_exp[:, s]
    # Step 3: solve L1 LP per vertex
    A = np.zeros((N, N), dtype=int)
    I = np.eye(P)
    for i in range(N):
        y = Y[:, i]
        # min sum t s.t. X a - y <= t, y - X a <= t, 0 <= a <= 1, a[i] = 0
        c = np.concatenate([np.zeros(N), np.ones(P)])
        A_ub = np.block([[X, -I], [-X, -I]])
        b_ub = np.concatenate([y, -y])
        bounds = [(0, 0) if j == i else (0, 1) for j in range(N)] + [(0, None)] * P
        sol = linprog(c, A_ub=A_ub, b_ub=b_ub, bounds=bounds, method="highs")
        assert sol.success
        a = np.rint(sol.x[:N]).astype(int)
        mism = int(np.sum(np.rint(X).astype(int) @ a != np.rint(y).astype(int)))
        assert mism <= max_bad, f"Vertex {i} mismatches {mism} > {max_bad}"
        A[i, :] = a
    assert np.array_equal(A, A.T), "Recovered adjacency matrix is not symmetric!"
    assert np.all(np.diag(A) == 0)
    edges = []
    for i in range(N):
        for j in range(i + 1, N):
            if A[i, j]:
                u, v = sorted([nodes[i], nodes[j]])
                edges.append(f"{u}>{v}")
    edges.sort()
    ans = ",".join(edges) + "|" + ",".join(map(str, perm))
    print(f"  Network Projection OK! ({len(edges)} edges)")
    return ans

def solve_fragmented_seating(case):
    d = case["observations"][0]["json"]
    names = d["names"]
    n = len(names)
    idx = {name: i for i, name in enumerate(names)}
    cons = []
    for c in d["constraints"]:
        cons.append((idx[c["a"]], idx[c["b"]], c["kind"], c["value"]))
    # Adjacency list of constraints for fast checking
    by_p = [[] for _ in range(n)]
    for a, b, kind, val in cons:
        by_p[a].append((b, kind, val, True))
        by_p[b].append((a, kind, val, False))

    pos = [-1] * n
    used = [False] * n
    sols = []
    def ok_pair(pa, pb, kind, val, is_ab):
        if not is_ab:
            pa, pb = pb, pa
        if kind == "distance":
            return abs(pa - pb) == val
        elif kind == "before":
            return pa < pb
        elif kind == "parity":
            return (abs(pa - pb) & 1) == val
        elif kind == "gap":
            return abs(pa - pb) >= val
        else:
            raise ValueError(f"Unknown constraint kind: {kind}")

    def bt(cnt):
        if cnt == n:
            sols.append(pos[:])
            return
        # MRV: pick unassigned person with fewest valid slots
        best_p = -1
        best_opts = None
        for p in range(n):
            if pos[p] != -1:
                continue
            opts = []
            for s in range(n):
                if used[s]:
                    continue
                ok = True
                for q, kind, val, is_ab in by_p[p]:
                    if pos[q] != -1 and not ok_pair(s, pos[q], kind, val, is_ab):
                        ok = False
                        break
                if ok:
                    opts.append(s)
            if not opts:
                return
            if best_opts is None or len(opts) < len(best_opts):
                best_opts = opts
                best_p = p
                if len(best_opts) == 1:
                    break
        for s in best_opts:
            pos[best_p] = s
            used[s] = True
            bt(cnt + 1)
            pos[best_p] = -1
            used[s] = False

    bt(0)
    assert len(sols) == 1, f"Expected unique seating, got {len(sols)}"
    order = [None] * n
    for p, s in enumerate(sols[0]):
        order[s] = names[p]
    ans = ",".join(order)
    print(f"  Fragmented Seating OK! {ans}")
    return ans

def solve_postfix_scriptorium(case):
    import itertools, zlib
    d = case["observations"][0]["json"]
    ops = d["operators"]
    faults = d["faults"]
    cals = d["calibration"]
    prog = d["program"]
    exp_crc = d["crc32"]
    op_fns = {
        "ADD": lambda a, b: (a + b) & 0xFF,
        "SUB": lambda a, b: (a - b) & 0xFF,
        "MUL": lambda a, b: (a * b) & 0xFF,
        "XOR": lambda a, b: a ^ b,
        "ROL": lambda a, b: ((a << (b & 7)) | (a >> (8 - (b & 7)))) & 0xFF if (b & 7) else a,
        "MIX": lambda a, b: (3 * a + 5 * b) & 0xFF,
    }
    names = list(op_fns.keys())
    def eval_expr(expr, opmap):
        st = []
        for tok in expr:
            if isinstance(tok, int):
                st.append(tok & 0xFF)
            else:
                b = st.pop()
                a = st.pop()
                st.append(op_fns[opmap[tok]](a, b))
        assert len(st) == 1
        return st[0]
    matches = []
    for perm in itertools.permutations(names):
        opmap = dict(zip(ops, perm))
        bad = 0
        for c in cals:
            if eval_expr(c["expression"], opmap) != c["result"]:
                bad += 1
                if bad > faults:
                    break
        if bad == faults:
            matches.append(opmap)
    assert len(matches) == 1, f"Expected unique opmap, got {len(matches)}"
    opmap = matches[0]
    bs = bytes(eval_expr(e, opmap) for e in prog)
    crc = zlib.crc32(bs) & 0xFFFFFFFF
    assert crc == exp_crc, f"CRC mismatch: {crc} != {exp_crc}"
    msg = bs.decode("ascii")
    op_str = ",".join(f"{t}:{opmap[t]}" for t in sorted(opmap))
    ans = f"{msg}|{op_str}"
    print(f"  Postfix Scriptorium OK! {ans}")
    return ans

def solve_cipher_cages(case):
    d = case["observations"][0]["json"]
    N = d["size"]
    FULL = (1 << (N + 1)) - 2  # bits 1..N
    cages = d["cages"]
    givens = d["givens"]
    cell_cage = [-1] * (N * N)
    for ci, cg in enumerate(cages):
        for cell in cg["cells"]:
            cell_cage[cell] = ci

    grid = [0] * (N * N)
    row_used = [0] * N
    col_used = [0] * N
    cage_sum = [0] * len(cages)
    cage_rem = [len(cg["cells"]) for cg in cages]
    cage_target = [cg["sum"] for cg in cages]

    def place(cell, val):
        r, c = divmod(cell, N)
        bit = 1 << val
        grid[cell] = val
        row_used[r] |= bit
        col_used[c] |= bit
        ci = cell_cage[cell]
        cage_sum[ci] += val
        cage_rem[ci] -= 1

    def unplace(cell, val):
        r, c = divmod(cell, N)
        bit = 1 << val
        grid[cell] = 0
        row_used[r] ^= bit
        col_used[c] ^= bit
        ci = cell_cage[cell]
        cage_sum[ci] -= val
        cage_rem[ci] += 1

    if isinstance(givens, dict):
        for k, v in givens.items():
            place(int(k), int(v))
    else:
        for k, v in givens:
            place(int(k), int(v))

    # Also apply singleton cages immediately
    for ci, cg in enumerate(cages):
        if len(cg["cells"]) == 1:
            cell = cg["cells"][0]
            if grid[cell] == 0:
                place(cell, cg["sum"])
            else:
                assert grid[cell] == cg["sum"]

    sols = []
    # Quick min/max possible sum for k cells using current domain masks
    def domain_mask(cell):
        r, c = divmod(cell, N)
        avail = FULL & ~(row_used[r] | col_used[c])
        ci = cell_cage[cell]
        rem_t = cage_target[ci] - cage_sum[ci]
        rem_k = cage_rem[ci]
        if rem_k == 1:
            if 1 <= rem_t <= N and (avail & (1 << rem_t)):
                return 1 << rem_t
            return 0
        # Bounds from other cells: each in [1, N]
        lo = max(1, rem_t - N * (rem_k - 1))
        hi = min(N, rem_t - (rem_k - 1))
        if lo > hi:
            return 0
        # Build mask [lo..hi]
        rng_m = ((1 << (hi + 1)) - 1) ^ ((1 << lo) - 1)
        return avail & rng_m

    def cages_ok():
        for ci, cg in enumerate(cages):
            rem_k = cage_rem[ci]
            rem_t = cage_target[ci] - cage_sum[ci]
            if rem_k == 0:
                if rem_t != 0:
                    return False
                continue
            if rem_t < rem_k or rem_t > rem_k * N:
                return False
            # Tighter bound using min/max of each unassigned cell's domain
            sum_lo = 0
            sum_hi = 0
            for cell in cg["cells"]:
                if grid[cell] == 0:
                    m = domain_mask(cell)
                    if m == 0:
                        return False
                    lo = (m & -m).bit_length() - 1
                    hi = m.bit_length() - 1
                    sum_lo += lo
                    sum_hi += hi
            if rem_t < sum_lo or rem_t > sum_hi:
                return False
        return True

    def bt():
        if not cages_ok():
            return
        # Find best cell (MRV) + check if any cell is forced (naked single)
        best_cell = -1
        best_m = 0
        best_cnt = 99
        best_rem = 99
        for cell in range(N * N):
            if grid[cell] != 0:
                continue
            m = domain_mask(cell)
            cnt = m.bit_count()
            if cnt == 0:
                return
            crem = cage_rem[cell_cage[cell]]
            if cnt < best_cnt or (cnt == best_cnt and crem < best_rem):
                best_cnt = cnt
                best_rem = crem
                best_cell = cell
                best_m = m
                if cnt == 1:
                    break
        if best_cell == -1:
            sols.append(grid[:])
            return
        m = best_m
        while m:
            low = m & -m
            m ^= low
            val = low.bit_length() - 1
            place(best_cell, val)
            bt()
            unplace(best_cell, val)
            if len(sols) > 1:
                return

    bt()
    assert len(sols) == 1, f"Expected unique grid, got {len(sols)}"
    g = sols[0]
    for r in range(N):
        assert sorted(g[r * N:(r + 1) * N]) == list(range(1, N + 1))
    for c in range(N):
        assert sorted(g[c::N]) == list(range(1, N + 1))
    for cg in cages:
        assert sum(g[cell] for cell in cg["cells"]) == cg["sum"]
    ans = "".join(map(str, g))
    print(f"  Cipher Cages OK! {ans}")
    return ans

def solve_physical_instruction_bus(case):
    import hashlib, itertools
    from collections import Counter
    d = case["observations"][0]["json"]
    asm = d["assembly"]
    # Step 1: recover order and masks from assembly (mode)
    best_pack = None
    for order in itertools.permutations([0, 1, 2, 3]):
        masks = []
        for pos in range(4):
            cnt = Counter(phys[pos] ^ log[order[pos]] for log, phys in asm)
            masks.append(cnt.most_common(1)[0][0])
        bad_bytes = sum(
            sum(1 for pos in range(4) if (log[order[pos]] ^ masks[pos]) != phys[pos])
            for log, phys in asm
        )
        if best_pack is None or bad_bytes < best_pack[0]:
            best_pack = (bad_bytes, list(order), masks)
    bad_bytes, order, masks = best_pack
    assert bad_bytes == 7, f"Expected 7 false bytes, got {bad_bytes}"

    def unpack(phys):
        log = [0, 0, 0, 0]
        for pos in range(4):
            log[order[pos]] = phys[pos] ^ masks[pos]
        return log

    traces = [(inp, [unpack(inst) for inst in insts], out) for inp, insts, out in d["traces"]]
    prog = [unpack(inst) for inst in d["program"]]
    ops = sorted({inst[0] for _, insts, _ in traces for inst in insts} | {inst[0] for inst in prog})
    assert len(ops) == 4

    def exec_inst(r, name, a, b, c):
        if name == "XOR3":
            r[a] ^= (r[b] ^ r[c])
        elif name == "ADDSUB":
            r[a] = (r[a] + r[b] - r[c]) & 0xFF
        elif name == "ROL":
            s = r[b] & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]

    def inv_inst(r, name, a, b, c):
        if name == "XOR3":
            r[a] ^= (r[b] ^ r[c])
        elif name == "ADDSUB":
            r[a] = (r[a] - r[b] + r[c]) & 0xFF
        elif name == "ROL":
            s = r[b] & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]

    matches = []
    for perm in itertools.permutations(["XOR3", "ADDSUB", "ROL", "SWAP"]):
        opmap = dict(zip(ops, perm))
        ok = True
        for inp, insts, out in traces:
            r = inp[:]
            for op, a, b, c in insts:
                exec_inst(r, opmap[op], a, b, c)
            if r != out:
                ok = False
                break
        if ok:
            matches.append(opmap)
    assert len(matches) == 1, f"Expected unique opmap, got {len(matches)}"
    opmap = matches[0]
    r = d["terminal"][:]
    for op, a, b, c in reversed(prog):
        inv_inst(r, opmap[op], a, b, c)
    init = r[:]
    chk = init[:]
    for op, a, b, c in prog:
        exec_inst(chk, opmap[op], a, b, c)
    assert chk == d["terminal"]
    ans = bytes(init).hex()
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  Physical Instruction Bus OK! {ans}")
    return ans

def solve_sheared_codebook(case):
    import struct, zlib
    cap = case["observations"][0]["json"]
    cal = case["observations"][1]["json"]
    training = cal["training"]
    plane_tags = cal["plane_tags"]

    def hamming_encode(nib):
        # nib bits MSB-first at 1-based positions 3, 5, 6, 7
        d1 = (nib >> 3) & 1
        d2 = (nib >> 2) & 1
        d3 = (nib >> 1) & 1
        d4 = nib & 1
        p1 = d1 ^ d2 ^ d4
        p2 = d1 ^ d3 ^ d4
        p4 = d2 ^ d3 ^ d4
        return [p1, p2, d1, p4, d2, d3, d4]

    def hamming_decode(bits):
        # 1-based syndrome
        p1, p2, d1, p4, d2, d3, d4 = bits
        s1 = p1 ^ d1 ^ d2 ^ d4
        s2 = p2 ^ d1 ^ d3 ^ d4
        s4 = p4 ^ d2 ^ d3 ^ d4
        syn = s1 | (s2 << 1) | (s4 << 2)
        b = bits[:]
        if syn != 0:
            b[syn - 1] ^= 1
        return (b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]

    # Recover (canon_idx, polarity) for each exported slot s in 0..6
    codes = [hamming_encode(n) for n, _ in training]
    perm = []
    pol = []
    for s in range(7):
        best = None
        for c in range(7):
            for pol_b in (0, 1):
                mism = sum(1 for (n, obs), cw in zip(training, codes) if (obs[s] ^ pol_b) != cw[c])
                if best is None or mism < best[0]:
                    best = (mism, c, pol_b)
        perm.append(best[1])
        pol.append(best[2])
    assert sorted(perm) == list(range(7)), f"Bad perm: {perm}"

    # Reorder captured planes from cap["planes"] into plane_tags order
    wc = cap["word_count"]
    bits_str = cap["bits"]
    assert len(bits_str) == 7 * wc
    cap_planes = {}
    for idx_p, tag in enumerate(cap["planes"]):
        cap_planes[tag] = [int(ch) for ch in bits_str[idx_p * wc:(idx_p + 1) * wc]]
    ordered_tags = [entry["tag"] for entry in sorted(plane_tags, key=lambda e: e["actual_plane"])]
    ordered_planes = [cap_planes[tag] for tag in ordered_tags]

    # Decode each word
    nibs = []
    for wi in range(wc):
        cw = [0] * 7
        for s in range(7):
            cw[perm[s]] = ordered_planes[s][wi] ^ pol[s]
        nibs.append(hamming_decode(cw))
    assert len(nibs) % 2 == 0
    raw = bytes((nibs[i] << 4) | nibs[i + 1] for i in range(0, len(nibs), 2))
    msg_bytes = raw[:-4]
    exp_crc = struct.unpack(">I", raw[-4:])[0]
    got_crc = zlib.crc32(msg_bytes) & 0xFFFFFFFF
    assert got_crc == exp_crc, f"CRC mismatch: {got_crc} != {exp_crc}"
    msg = msg_bytes.decode("ascii")
    perm_str = ",".join(map(str, perm))
    pol_str = "".join(map(str, pol))
    ans = f"{msg}|{perm_str}|{pol_str}"
    print(f"  Sheared Codebook OK! {ans}")
    return ans

def solve_sparse_quadratic(case):
    import hashlib, random
    d = case["observations"][0]["json"]
    p = d["p"]
    probes = d["probes"]
    exp_sha = d["answer_sha256"]
    n_var = len(probes[0][0])
    # Feature vector: [1, x0..x_{n-1}, x_i*x_j for i<j]
    pairs = [(i, j) for i in range(n_var) for j in range(i + 1, n_var)]
    K = 1 + n_var + len(pairs)  # 29
    inv = [0] + [pow(a, p - 2, p) for a in range(1, p)]
    feats = []
    ys = []
    for x, y in probes:
        f = [1] + x[:] + [(x[i] * x[j]) % p for i, j in pairs]
        feats.append(f)
        ys.append(y % p)
    N = len(probes)
    # Fast RANSAC using 29-row sample over F_p
    def solve_k(indices):
        M = [feats[idx][:] + [ys[idx]] for idx in indices]
        for c in range(K):
            piv = -1
            for r in range(c, K):
                if M[r][c] != 0:
                    piv = r
                    break
            if piv == -1:
                return None
            if piv != c:
                M[c], M[piv] = M[piv], M[c]
            iv = inv[M[c][c]]
            row_c = [(v * iv) % p for v in M[c]]
            M[c] = row_c
            for r in range(K):
                if r != c:
                    fac = M[r][c]
                    if fac != 0:
                        M[r] = [(M[r][j] - fac * row_c[j]) % p for j in range(K + 1)]
        return [M[c][K] for c in range(K)]

    rng = random.Random(1337)
    all_idx = list(range(N))
    for _ in range(10000):
        samp = rng.sample(all_idx, K)
        sol = solve_k(samp)
        if sol is None:
            continue
        # Count matches fast (early exit if > 20 mismatches)
        bad = 0
        for idx in all_idx:
            f = feats[idx]
            s = 0
            for j in range(K):
                s += sol[j] * f[j]
            if (s % p) != ys[idx]:
                bad += 1
                if bad > 20:
                    break
        if bad == 18:
            ans = ",".join(map(str, sol))
            if hashlib.sha256(ans.encode("ascii")).hexdigest() == exp_sha:
                print(f"  Sparse Quadratic OK! (bad={bad}, nz_cross={sum(1 for v in sol[1+n_var:] if v)})")
                return ans
    raise RuntimeError("Sparse quadratic recovery failed")

def solve_weighted_syntax(case):
    d = case["observations"][0]["json"]
    syms = d["symbols"]
    terms = d["terminals"]
    leaf_costs = d["leaf_costs"]
    rules = d["rules"]  # [parent, left, right, cost]
    root = d["root"]
    n = len(terms)
    # dp[i][j] = dict sym -> (cost, tree_str) for span [i, j) (1-based len = j-i)
    dp = [[{} for _ in range(n + 1)] for _ in range(n)]
    for i, t in enumerate(terms):
        for sym in syms:
            dp[i][i + 1][sym] = (leaf_costs[sym][t], f"{sym}({t})")
    # Group rules by (left, right) for speed
    by_lr = {}
    for par, lf, rt, cost in rules:
        by_lr.setdefault((lf, rt), []).append((par, cost))
    for length in range(2, n + 1):
        for i in range(0, n - length + 1):
            j = i + length
            cur = dp[i][j]
            for mid in range(i + 1, j):
                L = dp[i][mid]
                R = dp[mid][j]
                if not L or not R:
                    continue
                for (lf, rt), plist in by_lr.items():
                    if lf in L and rt in R:
                        lc, lt = L[lf]
                        rc, rt_str = R[rt]
                        base_c = lc + rc
                        for par, w in plist:
                            cand = (base_c + w, f"{par}({lt},{rt_str})")
                            prev = cur.get(par)
                            if prev is None or cand < prev:
                                cur[par] = cand
    cost, tree = dp[0][n][root]
    ans = f"{cost}|{tree}"
    print(f"  Weighted Syntax OK! cost={cost}")
    return ans

def solve_triangular_function(case):
    import hashlib
    d = case["observations"][0]["json"]
    W = d["width"]
    probes = d["probes"]
    target = d["target"]
    exp_sha = d["answer_sha256"]

    # For each bit i in 0..W-1, precompute base row mask: bit 0 = constant 1, bits 1..i = x[0..i-1]
    def solve_gf2_check(row_masks, rhs_bits, k):
        # Augmented row: rhs at bit k
        pivots = {}
        for m, b in zip(row_masks, rhs_bits):
            r = m | (b << k)
            for col in range(k - 1, -1, -1):
                if (r >> col) & 1:
                    if col in pivots:
                        r ^= pivots[col]
                    else:
                        pivots[col] = r
                        break
            else:
                if (r >> k) & 1:
                    return None
        if len(pivots) < k:
            return None
        cols = sorted(pivots.keys())
        for idx_c, col in enumerate(cols):
            for other in cols[idx_c + 1:]:
                if (pivots[other] >> col) & 1:
                    pivots[other] ^= pivots[col]
        sol_mask = 0
        for col in range(k):
            if (pivots[col] >> k) & 1:
                sol_mask |= (1 << col)
        return sol_mask

    params = []
    # Use first 60 probes for fast elimination, then verify on all 360
    sub_probes = probes[:60]
    for i in range(W):
        k = i + 1  # const + i lower bits
        base_rows = [1 | ((x & ((1 << i) - 1)) << 1) for x, _ in sub_probes]
        base_rhs = [((y >> i) ^ (x >> i)) & 1 for x, y in sub_probes]
        if i < 2:
            sol_m = solve_gf2_check(base_rows, base_rhs, k)
            assert sol_m is not None
            # Verify on all probes
            assert all(((1 | ((x & ((1 << i) - 1)) << 1)) & sol_m).bit_count() & 1 == (((y >> i) ^ (x >> i)) & 1) for x, y in probes)
            params.append((sol_m, None))
        else:
            found = []
            for a in range(i):
                for b in range(a + 1, i):
                    rhs = [rb ^ (((x >> a) & (x >> b)) & 1) for rb, (x, _) in zip(base_rhs, sub_probes)]
                    sol_m = solve_gf2_check(base_rows, rhs, k)
                    if sol_m is not None:
                        # Verify on all probes
                        if all((((1 | ((x & ((1 << i) - 1)) << 1)) & sol_m).bit_count() & 1) ^ (((x >> a) & (x >> b)) & 1) == (((y >> i) ^ (x >> i)) & 1) for x, y in probes):
                            found.append((sol_m, (a, b)))
            assert len(found) == 1, f"Bit {i}: expected unique (lin, pair), got {len(found)}"
            params.append(found[0])

    # Invert each target word
    raw = bytearray()
    for y in target:
        x = 0
        for i in range(W):
            sol_m, pair = params[i]
            row = 1 | ((x & ((1 << i) - 1)) << 1)
            f = (row & sol_m).bit_count() & 1
            if pair is not None:
                a, b = pair
                f ^= ((x >> a) & (x >> b)) & 1
            xi = ((y >> i) & 1) ^ f
            x |= (xi << i)
        raw.extend(x.to_bytes(3, "little"))
    msg = raw.rstrip(b"\x00").decode("ascii")
    assert hashlib.sha256(msg.encode("ascii")).hexdigest() == exp_sha
    print(f"  Triangular Function OK! {msg}")
    return msg

def solve_interference_spectrum(case):
    d = case["observations"][0]["json"]
    edges = d["edges"]
    costs = d["costs"]
    n = len(costs)
    K = len(costs[0])
    adj = [[] for _ in range(n)]
    for u, v in edges:
        adj[u].append(v)
        adj[v].append(u)

    # Seed upper bound with greedy + 1-opt/2-opt
    import random
    rng = random.Random(7)
    best_cost = 10**18
    best_col = None
    col = [-1] * n
    # DSATUR greedy restarts
    for trial in range(50):
        c_arr = [-1] * n
        av = [15] * n
        ok = True
        for _ in range(n):
            cands = [v for v in range(n) if c_arr[v] == -1]
            if trial == 0:
                v = max(cands, key=lambda u: (-av[u].bit_count(), len(adj[u])))
            else:
                v = min(cands, key=lambda u: (av[u].bit_count(), -len(adj[u]), rng.random()))
            m = av[v]
            if m == 0:
                ok = False
                break
            opts = [ch for ch in range(K) if (m >> ch) & 1]
            if trial == 0:
                ch = min(opts, key=lambda x: costs[v][x])
            else:
                opts.sort(key=lambda x: costs[v][x])
                ch = opts[0] if rng.random() < 0.7 else rng.choice(opts)
            c_arr[v] = ch
            bit = ~(1 << ch)
            for u in adj[v]:
                av[u] &= bit
        if ok:
            tot = sum(costs[v][c_arr[v]] for v in range(n))
            if tot < best_cost or (tot == best_cost and c_arr < best_col):
                best_cost = tot
                best_col = c_arr[:]

    # Exact Branch-and-Bound with DSATUR + regret + admissible row-min LB
    avail = [(1 << K) - 1] * n
    assign = [-1] * n
    best_cost = best_cost + 1
    best_col = None

    def bnb(cur_cost, rem):
        nonlocal best_cost, best_col
        if rem == 0:
            if cur_cost < best_cost or (cur_cost == best_cost and assign < best_col):
                best_cost = cur_cost
                best_col = assign[:]
            return
        # Compute lower bound & select branching vertex
        lb = cur_cost
        best_v = -1
        best_key = None
        best_opts = None
        for v in range(n):
            if assign[v] != -1:
                continue
            m = avail[v]
            if m == 0:
                return
            # Extract valid colors sorted by cost
            opts = []
            mm = m
            while mm:
                low = mm & -mm
                mm ^= low
                ch = low.bit_length() - 1
                opts.append((costs[v][ch], ch))
            if len(opts) == 1:
                lb += opts[0][0]
                if best_key is None or (1, -9999, -len(adj[v])) < best_key:
                    best_key = (1, -9999, -len(adj[v]))
                    best_v = v
                    best_opts = opts
            else:
                opts.sort()
                lb += opts[0][0]
                reg = opts[1][0] - opts[0][0]
                key = (len(opts), -reg, -len(adj[v]))
                if best_key is None or key < best_key:
                    best_key = key
                    best_v = v
                    best_opts = opts
        if lb > best_cost:
            return
        if lb == best_cost and best_col is not None:
            # Allow tie only if lexicographically smaller is possible; just let it explore
            pass
        v = best_v
        for w, ch in best_opts:
            if lb - best_opts[0][0] + w > best_cost:
                break
            assign[v] = ch
            changed = []
            bit = 1 << ch
            ok = True
            for u in adj[v]:
                if assign[u] == -1 and (avail[u] & bit):
                    avail[u] ^= bit
                    changed.append(u)
                    if avail[u] == 0:
                        ok = False
                        break
            if ok:
                bnb(cur_cost + w, rem - 1)
            for u in changed:
                avail[u] |= bit
            assign[v] = -1

    bnb(0, n)
    assert best_col is not None
    for u, v in edges:
        assert best_col[u] != best_col[v]
    assert sum(costs[v][best_col[v]] for v in range(n)) == best_cost
    ans = f"{best_cost}|" + "".join(map(str, best_col))
    print(f"  Interference Spectrum OK! {ans}")
    return ans

def solve_mutual_preference(case):
    d = case["observations"][0]["json"]
    lp = d["left_preferences"]
    rp = d["right_preferences"]
    costs = d["costs"]
    n = len(lp)
    lrank = [[0] * n for _ in range(n)]
    rrank = [[0] * n for _ in range(n)]
    for i in range(n):
        for r, j in enumerate(lp[i]):
            lrank[i][j] = r
        for r, j in enumerate(rp[i]):
            rrank[i][j] = r

    # Enumerate ALL stable matchings cleanly with Gale-Shapley bounds + backtracking!
    # First compute left-optimal and right-optimal stable matchings to tighten domains!
    def gale_shapley(prop_p, acc_rank):
        free = list(range(n))
        nxt = [0] * n
        partner = [-1] * n
        while free:
            p = free.pop()
            a = prop_p[p][nxt[p]]
            nxt[p] += 1
            if partner[a] == -1:
                partner[a] = p
            elif acc_rank[a][p] < acc_rank[a][partner[a]]:
                free.append(partner[a])
                partner[a] = p
            else:
                free.append(p)
        return partner

    # In left-optimal, r_partner[j] is the WORST partner j can ever have in any stable matching;
    # In right-optimal, l_partner[i] is the WORST partner i can ever have in any stable matching!
    r_of_lo = gale_shapley(lp, rrank)  # indexed by right -> left
    lo = [0] * n
    for j, i in enumerate(r_of_lo):
        lo[i] = j
    ro = gale_shapley(rp, lrank)  # indexed by left -> right
    # Allowed domain for left i: rank in [lrank[i][lo[i]], lrank[i][ro[i]]]
    dom = [
        [j for j in lp[i] if lrank[i][lo[i]] <= lrank[i][j] <= lrank[i][ro[i]]
         and rrank[j][ro[j] if False else r_of_lo[j]] >= rrank[j][i]]
        for i in range(n)
    ]
    # Note: for right j, in right-optimal matching, j gets its BEST partner:
    ro_r = [0] * n
    for i, j in enumerate(ro):
        ro_r[j] = i
    dom = [
        [j for j in lp[i] if lrank[i][lo[i]] <= lrank[i][j] <= lrank[i][ro[i]]
         and rrank[j][ro_r[j]] <= rrank[j][i] <= rrank[j][r_of_lo[j]]]
        for i in range(n)
    ]

    match_l = [-1] * n
    match_r = [-1] * n
    best = None  # (cost, tuple(match_l))
    def is_stable(ml, mr):
        for i in range(n):
            ji = ml[i]
            ri_cur = lrank[i][ji]
            for j in lp[i][:ri_cur]:
                if rrank[j][i] < rrank[j][mr[j]]:
                    return False
        return True

    def bt(i, cur_cost):
        nonlocal best
        if i == n:
            if is_stable(match_l, match_r):
                cand = (cur_cost, tuple(match_l))
                if best is None or cand < best:
                    best = cand
            return
        for j in dom[i]:
            if match_r[j] != -1:
                continue
            # Partial stability check against already assigned lefts < i
            ok = True
            for i2 in range(i):
                j2 = match_l[i2]
                # Does (i, j2) block?
                if lrank[i][j2] < lrank[i][j] and rrank[j2][i] < rrank[j2][i2]:
                    ok = False
                    break
                # Does (i2, j) block?
                if lrank[i2][j] < lrank[i2][j2] and rrank[j][i2] < rrank[j][i]:
                    ok = False
                    break
            if not ok:
                continue
            match_l[i] = j
            match_r[j] = i
            bt(i + 1, cur_cost + costs[i][j])
            match_l[i] = -1
            match_r[j] = -1

    bt(0, 0)
    assert best is not None
    cost, perm = best
    ans = f"{cost}|" + ",".join(map(str, perm))
    print(f"  Mutual Preference OK! {ans}")
    return ans

def solve_projection_calc(case):
    import numpy as np
    from scipy.optimize import linprog, milp, LinearConstraint, Bounds
    d = case["observations"][0]["json"]
    W = d["width"]
    H = d["height"]
    N = W * H
    max_c = d["max_cell"]
    rt = d["row_totals"]
    ct = d["column_totals"]
    meas = d["measurements"]
    faults = d["faults"]
    P = len(meas)
    M = np.array([m["mask"] for m in meas], dtype=float)
    y = np.array([m["reading"] for m in meas], dtype=float)
    # Build row/col equality constraints
    A_eq = []
    b_eq = []
    for r in range(H):
        row = np.zeros(N + P)
        row[r * W:(r + 1) * W] = 1.0
        A_eq.append(row)
        b_eq.append(rt[r])
    for c in range(W):
        row = np.zeros(N + P)
        row[c:N:W] = 1.0
        A_eq.append(row)
        b_eq.append(ct[c])
    A_eq = np.array(A_eq)
    b_eq = np.array(b_eq, dtype=float)
    I = np.eye(P)
    A_ub = np.block([[M, -I], [-M, -I]])
    b_ub = np.concatenate([y, -y])
    c_obj = np.concatenate([np.zeros(N), np.ones(P)])
    bounds = [(0, max_c)] * N + [(0, None)] * P
    sol = linprog(c_obj, A_ub=A_ub, b_ub=b_ub, A_eq=A_eq, b_eq=b_eq, bounds=bounds, method="highs")
    assert sol.success
    x = np.rint(sol.x[:N]).astype(int)
    def check_x(xv):
        M_i = np.rint(M).astype(int)
        y_i = np.rint(y).astype(int)
        ok_rc = (
            all(int(np.sum(xv[r * W:(r + 1) * W])) == rt[r] for r in range(H)) and
            all(int(np.sum(xv[c::W])) == ct[c] for c in range(W)) and
            bool(np.all((xv >= 0) & (xv <= max_c)))
        )
        bads = [meas[i]["id"] for i in range(P) if int(M_i[i] @ xv) != int(y_i[i])]
        return ok_rc, bads
    ok_rc, bads = check_x(x)
    if not (ok_rc and len(bads) == faults):
        # Solve exact MILP (integer x, continuous L1 residuals)
        integrality = np.concatenate([np.ones(N), np.zeros(P)])
        b_lo = np.concatenate([b_eq, np.full(2 * P, -np.inf)])
        b_hi = np.concatenate([b_eq, b_ub])
        A_all = np.vstack([A_eq, A_ub])
        lb_v = np.zeros(N + P)
        ub_v = np.concatenate([np.full(N, max_c), np.full(P, np.inf)])
        msol = milp(c=c_obj, integrality=integrality, bounds=Bounds(lb_v, ub_v), constraints=LinearConstraint(A_all, b_lo, b_hi))
        assert msol.success
        x = np.rint(msol.x[:N]).astype(int)
        ok_rc, bads = check_x(x)
    assert ok_rc and len(bads) == faults, f"Projection Calc failed: ok_rc={ok_rc}, bads={bads}"
    bads.sort()
    ans = "".join(map(str, x.tolist())) + "|" + ",".join(bads)
    print(f"  Projection Calc OK! bad={bads}")
    return ans

def solve_state_bus(case):
    import hashlib
    d = case["observations"][0]["json"]
    by_so = {}
    for st, inp, out, nxt in d["probes"]:
        key = (st, out)
        assert key not in by_so
        by_so[key] = (inp, nxt)
    st = 0
    inps = []
    for out in d["target"]:
        inp, st = by_so[(st, out)]
        inps.append(str(inp))
    ans = "".join(inps)
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  State Bus OK! len={len(ans)}")
    return ans

def solve_binary_lattice(case):
    import random
    d = case["observations"][0]["json"]
    W = d["width"]
    traces = d["traces"]
    capture = d["capture"]
    max_f = d["max_faults_per_output_bit"]
    K = W + 1  # bit 0 = const 1, bits 1..W = x[0..W-1]
    rows = [1 | (x << 1) for x, _ in traces]
    N = len(traces)

    def solve_gf2_k(indices, rhs_all):
        pivots = {}
        for idx in indices:
            r = rows[idx] | (rhs_all[idx] << K)
            for col in range(K - 1, -1, -1):
                if (r >> col) & 1:
                    if col in pivots:
                        r ^= pivots[col]
                    else:
                        pivots[col] = r
                        break
            else:
                return None
        if len(pivots) < K:
            return None
        for col in range(K):
            for other in range(col + 1, K):
                if (pivots[other] >> col) & 1:
                    pivots[other] ^= pivots[col]
        sol = 0
        for col in range(K):
            if (pivots[col] >> K) & 1:
                sol |= (1 << col)
        return sol

    rng = random.Random(2026)
    all_idx = list(range(N))
    A_rows = []
    b_vec = 0
    for bi in range(W):
        rhs = [(y >> bi) & 1 for _, y in traces]
        found = None
        for _ in range(20000):
            samp = rng.sample(all_idx, K)
            sol = solve_gf2_k(samp, rhs)
            if sol is None:
                continue
            bad = 0
            for idx in all_idx:
                if ((rows[idx] & sol).bit_count() & 1) != rhs[idx]:
                    bad += 1
                    if bad > max_f:
                        break
            if bad <= max_f:
                found = sol
                break
        assert found is not None, f"Failed to recover bit {bi}"
        b_vec |= ((found & 1) << bi)
        A_rows.append(found >> 1)

    # Invert W x W binary matrix A (A_rows[i] = row i)
    aug = [A_rows[i] | (1 << (W + i)) for i in range(W)]
    for c in range(W):
        piv = -1
        for r in range(c, W):
            if (aug[r] >> c) & 1:
                piv = r
                break
        assert piv != -1, "Singular matrix A!"
        aug[c], aug[piv] = aug[piv], aug[c]
        for r in range(W):
            if r != c and ((aug[r] >> c) & 1):
                aug[r] ^= aug[c]
    inv_rows = [aug[i] >> W for i in range(W)]

    res = []
    for y in capture:
        yt = y ^ b_vec
        x = 0
        for i in range(W):
            if (inv_rows[i] & yt).bit_count() & 1:
                x |= (1 << i)
        # Forward verify
        chk = b_vec
        for i in range(W):
            if (A_rows[i] & x).bit_count() & 1:
                chk ^= (1 << i)
        assert chk == y
        res.append(f"{x:0{W // 4}x}")
    ans = ",".join(res)
    print(f"  Binary Lattice OK! ({len(res)} blocks)")
    return ans

def solve_polyform_foundry(case):
    d = case["observations"][0]["json"]
    W = d["width"]
    H = d["height"]
    holes = {(x, y) for x, y in d["holes"]}
    pieces = d["pieces"]
    anchors = {k: (v[0], v[1]) for k, v in d["anchors"].items()}
    pids = sorted(pieces.keys())
    P = len(pids)
    board_cells = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]
    cell_idx = {xy: i for i, xy in enumerate(board_cells)}
    C = len(board_cells)
    assert sum(len(pieces[p]) for p in pids) == C

    def orientations(coords):
        res = set()
        for ref in (1, -1):
            for rot in range(4):
                pts = []
                for x, y in coords:
                    xx, yy = x * ref, y
                    for _ in range(rot):
                        xx, yy = -yy, xx
                    pts.append((xx, yy))
                mx = min(p[0] for p in pts)
                my = min(p[1] for p in pts)
                res.add(tuple(sorted((p[0] - mx, p[1] - my) for p in pts)))
        return list(res)

    # Generate valid placements per piece (as (cell_mask, sorted_xy_tuple))
    piece_opts = []
    for pi, pid in enumerate(pids):
        opts = []
        anc = anchors.get(pid)
        seen_masks = set()
        for ori in orientations(pieces[pid]):
            if anc is not None:
                ax, ay = anc
                for ox, oy in ori:
                    dx, dy = ax - ox, ay - oy
                    placed = [(x + dx, y + dy) for x, y in ori]
                    if all(0 <= x < W and 0 <= y < H and (x, y) not in holes for x, y in placed):
                        m = 0
                        for xy in placed:
                            m |= (1 << cell_idx[xy])
                        if m not in seen_masks:
                            seen_masks.add(m)
                            opts.append((m, tuple(sorted(placed, key=lambda p: (p[1], p[0])))))
            else:
                max_ox = max(x for x, y in ori)
                max_oy = max(y for x, y in ori)
                for dy in range(H - max_oy):
                    for dx in range(W - max_ox):
                        placed = [(x + dx, y + dy) for x, y in ori]
                        if all((x, y) not in holes for x, y in placed):
                            m = 0
                            for xy in placed:
                                m |= (1 << cell_idx[xy])
                            if m not in seen_masks:
                                seen_masks.add(m)
                                opts.append((m, tuple(sorted(placed, key=lambda p: (p[1], p[0])))))
        piece_opts.append(opts)

    ALL_C = (1 << C) - 1
    ALL_P = (1 << P) - 1
    chosen = [None] * P
    sols = []

    def bt(rem_c, rem_p):
        if rem_p == 0:
            if rem_c == 0:
                sols.append(chosen[:])
            return
        # MRV: check both unused pieces and uncovered cells!
        best_kind = None  # ("p", pi, opts) or ("c", ci, [(pi, m, pts)])
        best_len = 10**9
        # Check unused pieces
        pm = rem_p
        while pm:
            low = pm & -pm
            pm ^= low
            pi = low.bit_length() - 1
            valid = [o for o in piece_opts[pi] if (o[0] & rem_c) == o[0]]
            if not valid:
                return
            if len(valid) < best_len:
                best_len = len(valid)
                best_kind = ("p", pi, valid)
                if best_len == 1:
                    break
        if best_len > 1:
            # Also check uncovered cells
            cm = rem_c
            # Build quick count per uncovered cell
            while cm:
                low = cm & -cm
                cm ^= low
                ci = low.bit_length() - 1
                valid = []
                pm2 = rem_p
                while pm2:
                    lp = pm2 & -pm2
                    pm2 ^= lp
                    pi = lp.bit_length() - 1
                    for m, pts in piece_opts[pi]:
                        if (m & low) and (m & rem_c) == m:
                            valid.append((pi, m, pts))
                if not valid:
                    return
                if len(valid) < best_len:
                    best_len = len(valid)
                    best_kind = ("c", ci, valid)
                    if best_len == 1:
                        break
        if best_kind[0] == "p":
            pi, valid = best_kind[1], best_kind[2]
            np_m = rem_p ^ (1 << pi)
            for m, pts in valid:
                chosen[pi] = pts
                bt(rem_c ^ m, np_m)
                chosen[pi] = None
                if len(sols) > 1:
                    return
        else:
            valid = best_kind[2]
            for pi, m, pts in valid:
                chosen[pi] = pts
                bt(rem_c ^ m, rem_p ^ (1 << pi))
                chosen[pi] = None
                if len(sols) > 1:
                    return

    bt(ALL_C, ALL_P)
    assert len(sols) == 1, f"Expected unique exact cover, got {len(sols)}"
    sol = sols[0]
    parts = []
    for pi, pid in enumerate(pids):
        pts_str = ",".join(f"{x}.{y}" for x, y in sol[pi])
        parts.append(f"{pid}:{pts_str}")
    ans = "|".join(parts)
    print(f"  Polyform Foundry OK! ({len(pids)} pieces)")
    return ans

def solve_ghost_instrument(case):
    import numpy as np
    from collections import Counter
    from scipy.optimize import linprog
    cal = case["observations"][0]["json"]
    ia = case["observations"][1]["json"]
    ib = case["observations"][2]["json"]
    # Step 1: recover B permutation (at each B index s, which canonical index it stores)
    fp_votes = Counter()
    for fp in cal["feature_pairs"]:
        can = fp["canonical"]
        sb = fp["sensor_b"]
        if len(set(can)) == len(can) and set(can) == set(sb):
            pos = {v: i for i, v in enumerate(can)}
            fp_votes[tuple(pos[v] for v in sb)] += 1
    perm_tup, cnt = fp_votes.most_common(1)[0]
    assert cnt == len(cal["feature_pairs"]) - cal["feature_pair_faults"]
    perm = list(perm_tup)
    # Step 2: recover (gain, bias)
    q = cal["quantum"]
    blo, bhi = cal["bias_bounds"]
    gc = cal["gain_calibration"]
    gf = cal["gain_faults"]
    gb_matches = []
    for g in cal["gain_options"]:
        for b in range(blo, bhi + 1):
            bad = sum(1 for row in gc if ((g * row["level"] + b) // q) * q != row["reading"])
            if bad == gf:
                gb_matches.append((g, b))
    assert len(gb_matches) == 1, f"Expected unique (gain, bias), got {gb_matches}"
    gain, bias = gb_matches[0]
    # Step 3: unpermute B features (B[s] is canonical index perm[s])
    def unperm(feat_b):
        out = [0] * len(perm)
        for s, ci in enumerate(perm):
            out[ci] = feat_b[s]
        return out
    rows_a = ia["rows"]
    rows_b = ib["rows"]
    XA = np.array([[1] + r["features"] for r in rows_a], dtype=np.int64)
    yA = np.array([r["reading"] for r in rows_a], dtype=np.int64)
    XB = np.array([[1] + unperm(r["features"]) for r in rows_b], dtype=np.int64)
    yB = np.array([r["reading"] for r in rows_b], dtype=np.int64)
    # Step 4: L1 LP on B (66% genuine!)
    # yB <= gain * (XB @ w) + bias <= yB + q - 1
    # target midpoint: gain * (XB @ w) ≈ yB + (q - 1)/2 - bias
    P = len(rows_b)
    K = 9
    target = (yB.astype(float) + (q - 1) / 2.0 - bias) / gain
    X_f = XB.astype(float)
    I = np.eye(P)
    c_obj = np.concatenate([np.zeros(K), np.ones(P)])
    A_ub = np.block([[X_f, -I], [-X_f, -I]])
    b_ub = np.concatenate([target, -target])
    bounds = [(-27, 27)] * K + [(0, None)] * P
    sol = linprog(c_obj, A_ub=A_ub, b_ub=b_ub, bounds=bounds, method="highs")
    assert sol.success
    w = np.rint(sol.x[:K]).astype(np.int64)
    # Verify on A and B!
    bad_a = [rows_a[i]["id"] for i in range(len(rows_a)) if int(XA[i] @ w) != int(yA[i])]
    bad_b = [rows_b[i]["id"] for i in range(len(rows_b)) if ((gain * int(XB[i] @ w) + bias) // q) * q != int(yB[i])]
    assert len(bad_a) == ia["bad_count"], f"A bad={len(bad_a)} != {ia['bad_count']}"
    assert len(bad_b) == ib["bad_count"], f"B bad={len(bad_b)} != {ib['bad_count']}"
    all_bad = sorted(bad_a + bad_b)
    ans = ",".join(map(str, w.tolist())) + "|" + ",".join(map(str, perm)) + f"|{gain},{bias}|" + ",".join(all_bad)
    print(f"  Ghost Instrument OK! w={w.tolist()}, perm={perm}, g={gain}, b={bias}, bads={len(all_bad)}")
    return ans

def solve_serial_operators(case):
    import hashlib
    d = case["observations"][0]["json"]
    p = d["p"]
    by_op = {}
    for op, x, y in d["probes"]:
        by_op.setdefault(op, []).append((x % p, y % p))
    params = {}
    for op, pts in by_op.items():
        x1, y1 = pts[0]
        x2, y2 = next(t for t in pts[1:] if t[0] != x1)
        a = ((y2 - y1) * pow((x2 - x1) % p, p - 2, p)) % p
        b = (y1 - a * x1) % p
        for x, y in pts:
            assert (a * x + b) % p == y
        params[op] = (a, b)
    cur = d["terminal"] % p
    for op in reversed(d["program"]):
        a, b = params[op]
        cur = ((cur - b) * pow(a, p - 2, p)) % p
    chk = cur
    for op in d["program"]:
        a, b = params[op]
        chk = (a * chk + b) % p
    assert chk == d["terminal"] % p
    ans = str(cur)
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  Serial Operators OK! {ans}")
    return ans

def solve_integer_lifts(case):
    import hashlib
    d = case["observations"][0]["json"]
    arr = [int(v) for v in d["terminal"]]
    ops = d["operations"]
    for i, j, c in reversed(ops):
        assert i != j
        arr[i] -= c * arr[j] * arr[j]
    chk = arr[:]
    for i, j, c in ops:
        chk[i] += c * chk[j] * chk[j]
    assert chk == [int(v) for v in d["terminal"]]
    ans = ",".join(map(str, arr))
    assert hashlib.sha256(ans.encode("ascii")).hexdigest() == d["answer_sha256"]
    print(f"  Integer Lifts OK! {ans}")
    return ans

def solve_parity_coupled_perm(case):
    import hashlib, random
    d = case["observations"][0]["json"]
    probes = d["probes"]
    target = d["target"]
    exp_sha = d["answer_sha256"]
    W = 32
    K = W + 1
    N = len(probes)
    rows = [1 | (x << 1) for x, _ in probes]

    def solve_gf2_k(indices, rhs_all):
        pivots = {}
        for idx in indices:
            r = rows[idx] | (rhs_all[idx] << K)
            for col in range(K - 1, -1, -1):
                if (r >> col) & 1:
                    if col in pivots:
                        r ^= pivots[col]
                    else:
                        pivots[col] = r
                        break
            else:
                return None
        if len(pivots) < K:
            return None
        for col in range(K):
            for other in range(col + 1, K):
                if (pivots[other] >> col) & 1:
                    pivots[other] ^= pivots[col]
        sol = 0
        for col in range(K):
            if (pivots[col] >> K) & 1:
                sol |= (1 << col)
        return sol

    rng = random.Random(17)
    all_idx = list(range(N))
    A_rows = []
    b_vec = 0
    bad_probes = set()
    for bi in range(W):
        rhs = [(y >> bi) & 1 for _, y in probes]
        found = None
        for _ in range(5000):
            samp = rng.sample(all_idx, K)
            sol = solve_gf2_k(samp, rhs)
            if sol is None:
                continue
            bads = [idx for idx in all_idx if ((rows[idx] & sol).bit_count() & 1) != rhs[idx]]
            if len(bads) <= 17:
                # Verify it matches the form e_j ^ mask (high or low weight)
                found = sol
                bad_probes.update(bads)
                break
        assert found is not None, f"Failed to recover bit {bi}"
        b_vec |= ((found & 1) << bi)
        A_rows.append(found >> 1)

    # Invert W x W matrix A over GF(2)
    aug = [A_rows[i] | (1 << (W + i)) for i in range(W)]
    for c in range(W):
        piv = -1
        for r in range(c, W):
            if (aug[r] >> c) & 1:
                piv = r
                break
        assert piv != -1
        aug[c], aug[piv] = aug[piv], aug[c]
        for r in range(W):
            if r != c and ((aug[r] >> c) & 1):
                aug[r] ^= aug[c]
    inv_rows = [aug[i] >> W for i in range(W)]

    raw = bytearray()
    for y in target:
        yt = y ^ b_vec
        x = 0
        for i in range(W):
            if (inv_rows[i] & yt).bit_count() & 1:
                x |= (1 << i)
        # Forward verify
        chk = b_vec
        for i in range(W):
            if (A_rows[i] & x).bit_count() & 1:
                chk ^= (1 << i)
        assert chk == y
        raw.extend(x.to_bytes(4, "little"))
    msg = raw.rstrip(b"\x00").decode("ascii")
    assert hashlib.sha256(msg.encode("ascii")).hexdigest() == exp_sha
    print(f"  Parity-Coupled Permutation OK! (bad_probes={len(bad_probes)}): {msg}")
    return msg

def solve_subset_transcript(case):
    import hashlib
    d = case["observations"][0]["json"]
    w = d["weights"]
    tsum = d["sum"]
    tchk = d["check"]
    exp_sha = d["answer_sha256"]
    n = len(w)
    half = n // 2
    cubes = [(i + 1) ** 3 for i in range(n)]
    # Build left dictionary: (cnt, s, c) -> mask
    left_map = {}
    def dfs_l(i, end, cnt, s, c, mask):
        if cnt > 15 or s > tsum or c > tchk:
            return
        if i == end:
            left_map[(cnt, s, c)] = mask
            return
        dfs_l(i + 1, end, cnt, s, c, mask)
        dfs_l(i + 1, end, cnt + 1, s + w[i], c + cubes[i], mask | (1 << i))
    dfs_l(0, half, 0, 0, 0, 0)

    found = []
    def dfs_r(i, end, cnt, s, c, mask):
        if cnt > 15 or s > tsum or c > tchk:
            return
        if i == end:
            key = (15 - cnt, tsum - s, tchk - c)
            if key in left_map:
                full = left_map[key] | mask
                idxs = [k for k in range(n) if (full >> k) & 1]
                ans = ",".join(map(str, idxs))
                if hashlib.sha256(ans.encode("ascii")).hexdigest() == exp_sha:
                    found.append(ans)
            return
        dfs_r(i + 1, end, cnt, s, c, mask)
        dfs_r(i + 1, end, cnt + 1, s + w[i], c + cubes[i], mask | (1 << i))
    dfs_r(half, n, 0, 0, 0, 0)
    assert len(found) == 1, f"Expected unique subset, got {len(found)}"
    print(f"  Subset Transcript OK! {found[0]}")
    return found[0]

def solve_fracture_plane(case):
    d = case["observations"][0]["json"]
    n = d["vertices"]
    dc = d["diagonal_cost"]
    # dp[i][j] = (min_internal_cost, sorted tuple of internal diagonals strictly inside (i..j))
    dp = [[None] * n for _ in range(n)]
    for i in range(n):
        dp[i][i] = (0, ())
        if i + 1 < n:
            dp[i][i + 1] = (0, ())
    for length in range(2, n):
        for i in range(n - length):
            j = i + length
            best = None
            for k in range(i + 1, j):
                c1, d1 = dp[i][k]
                c2, d2 = dp[k][j]
                cost = c1 + c2
                extra = []
                if k - i > 1:
                    cost += dc[i][k]
                    extra.append((i, k))
                if j - k > 1:
                    cost += dc[k][j]
                    extra.append((k, j))
                if best is None or cost < best[0]:
                    diags = tuple(sorted(d1 + d2 + tuple(extra)))
                    best = (cost, diags)
                elif cost == best[0]:
                    diags = tuple(sorted(d1 + d2 + tuple(extra)))
                    if diags < best[1]:
                        best = (cost, diags)
            dp[i][j] = best
    cost, diags = dp[0][n - 1]
    assert len(diags) == n - 3
    ans = f"{cost}|" + ",".join(f"{a}-{b}" for a, b in diags)
    print(f"  Fracture Plane OK! cost={cost}, diags={len(diags)}")
    return ans

def solve_balanced_severance(case):
    d = case["observations"][0]["json"]
    n = d["vertices"]
    L = d["left_size"]
    edges = d["edges"]
    quotas = d["quotas"]
    # Build adjacency list and weight matrix
    adj = [[] for _ in range(n)]
    for u, v, w in edges:
        adj[u].append((v, w))
        adj[v].append((u, w))
    # Parse quotas (handle dict or list)
    q_list = []
    for q in quotas:
        if isinstance(q, dict):
            q_list.append((q["vertices"], q["left_count"]))
        else:
            q_list.append((q[0], q[1]))
    # Precompute which quota groups each vertex belongs to
    vq = [[] for _ in range(n)]
    q_need = []
    q_rem = []
    for qi, (grp, target) in enumerate(q_list):
        q_need.append(target)
        q_rem.append(len(grp))
        for v in grp:
            vq[v].append(qi)

    # Fix vertex 0 on left
    side = [-1] * n
    side[0] = 1
    for qi in vq[0]:
        q_need[qi] -= 1
        q_rem[qi] -= 1
    # Quick feasibility check
    for qi in range(len(q_list)):
        assert 0 <= q_need[qi] <= q_rem[qi]

    # Fast DFS over vertices 1..n-1 with exact quota pruning & cut-weight tracking
    best_cost = 10**18
    best_left = None

    def dfs(v, left_rem, right_rem, cur_cut):
        nonlocal best_cost, best_left
        if cur_cut > best_cost:
            return
        if v == n:
            if left_rem == 0 and right_rem == 0:
                lv = tuple(i for i in range(n) if side[i] == 1)
                if cur_cut < best_cost or (cur_cut == best_cost and lv < best_left):
                    best_cost = cur_cut
                    best_left = lv
            return
        # Try left (1) then right (0)
        for s in (1, 0):
            if s == 1 and left_rem == 0:
                continue
            if s == 0 and right_rem == 0:
                continue
            # Check quota feasibility
            ok = True
            for qi in vq[v]:
                nn = q_need[qi] - s
                nr = q_rem[qi] - 1
                if nn < 0 or nn > nr:
                    ok = False
                    break
            if not ok:
                continue
            # Cut contribution to already assigned vertices < v
            add_cut = 0
            for u, w in adj[v]:
                if u < v and side[u] != s:
                    add_cut += w
            if cur_cut + add_cut > best_cost:
                continue
            side[v] = s
            for qi in vq[v]:
                q_need[qi] -= s
                q_rem[qi] -= 1
            dfs(v + 1, left_rem - s, right_rem - (1 - s), cur_cut + add_cut)
            for qi in vq[v]:
                q_need[qi] += s
                q_rem[qi] += 1
            side[v] = -1

    dfs(1, L - 1, (n - L), 0)
    assert best_left is not None
    # Verify
    assert len(best_left) == L and best_left[0] == 0
    lset = set(best_left)
    assert sum(w for u, v, w in edges if (u in lset) != (v in lset)) == best_cost
    for grp, tgt in q_list:
        assert sum(1 for v in grp if v in lset) == tgt
    ans = f"{best_cost}|" + ",".join(map(str, best_left))
    print(f"  Balanced Severance OK! {ans}")
    return ans

def solve_nonlinear_parity(case):
    import random, zlib
    d = case["observations"][0]["json"]
    W = d["width"]
    examples = d["examples"]
    ct = bytes(d["ciphertext"]) if isinstance(d["ciphertext"], list) else bytes.fromhex(d["ciphertext"])
    exp_crc = d["crc32"]
    # Monomials of degree <= 2: constant (0), single bits (1<<i), pairs ((1<<i)|(1<<j))
    monos = [0] + [1 << i for i in range(W)] + [(1 << i) | (1 << j) for i in range(W) for j in range(i + 1, W)]
    K = len(monos)  # 37
    def feat_mask(x):
        m = 0
        for mi, mo in enumerate(monos):
            if (x & mo) == mo:
                m |= (1 << mi)
        return m
    rows = [feat_mask(x) for x, _ in examples]
    N = len(examples)

    def solve_gf2_k(indices, rhs_all):
        pivots = {}
        for idx in indices:
            r = rows[idx] | (rhs_all[idx] << K)
            for col in range(K - 1, -1, -1):
                if (r >> col) & 1:
                    if col in pivots:
                        r ^= pivots[col]
                    else:
                        pivots[col] = r
                        break
            else:
                return None
        if len(pivots) < K:
            return None
        for col in range(K):
            for other in range(col + 1, K):
                if (pivots[other] >> col) & 1:
                    pivots[other] ^= pivots[col]
        sol = 0
        for col in range(K):
            if (pivots[col] >> K) & 1:
                sol |= (1 << col)
        return sol

    rng = random.Random(19)
    all_idx = list(range(N))
    anfs = []
    for bi in range(W):
        rhs = [(y >> bi) & 1 for _, y in examples]
        best = None  # (bad_count, sol)
        for _ in range(5000):
            samp = rng.sample(all_idx, K)
            sol = solve_gf2_k(samp, rhs)
            if sol is None:
                continue
            bad = sum(1 for idx in all_idx if ((rows[idx] & sol).bit_count() & 1) != rhs[idx])
            if best is None or bad < best[0]:
                best = (bad, sol)
            if bad <= 4:
                break
        assert best is not None
        anfs.append(best[1])

    sbox = []
    for x in range(256):
        fm = feat_mask(x)
        y = 0
        for bi in range(W):
            if (fm & anfs[bi]).bit_count() & 1:
                y |= (1 << bi)
        sbox.append(y)
    assert len(set(sbox)) == 256, "Recovered mapping is not a bijection!"
    inv = [0] * 256
    for x, y in enumerate(sbox):
        inv[y] = x
    pt_bytes = bytes(inv[b] for b in ct)
    crc = zlib.crc32(pt_bytes) & 0xFFFFFFFF
    assert crc == exp_crc, f"CRC mismatch: {crc} != {exp_crc}"
    msg = pt_bytes.decode("ascii")
    ans = f"{msg}|" + bytes(sbox).hex()
    print(f"  Nonlinear Parity OK! {msg}")
    return ans

def solve_rotated_bit_bus(case):
    import hashlib
    d = case["observations"][0]["json"]
    probes = d["probes"]
    target = d["target"]
    exp_sha = d["answer_sha256"]
    W = 32
    perm = []
    mask = 0
    tot_bad = 0
    for s in range(W):
        best = None
        for c in range(W):
            for m in (0, 1):
                bad = sum(1 for x, y in probes if (((x >> c) & 1) ^ m) != ((y >> s) & 1))
                if best is None or bad < best[0]:
                    best = (bad, c, m)
        tot_bad += best[0]
        perm.append(best[1])
        mask |= (best[2] << s)
    assert sorted(perm) == list(range(W)), f"Bad perm: {perm}"
    assert tot_bad == 9, f"Expected 9 wrong bits, got {tot_bad}"
    raw = bytearray()
    for y in target:
        x = 0
        for s in range(W):
            bit = ((y >> s) & 1) ^ ((mask >> s) & 1)
            x |= (bit << perm[s])
        # Forward verify
        chk = mask
        for s in range(W):
            if (x >> perm[s]) & 1:
                chk ^= (1 << s)
        assert chk == y
        raw.extend(x.to_bytes(4, "little"))
    msg = raw.rstrip(b"\x00").decode("ascii")
    assert hashlib.sha256(msg.encode("ascii")).hexdigest() == exp_sha
    print(f"  Rotated Bit Bus OK! (bad={tot_bad}): {msg}")
    return msg

SOLVERS = {
    "Reversible Loom": solve_reversible_loom,
    "Unwritten Parities": solve_unwritten_parities,
    "Parity Cathedral: Twin Choirs": solve_twin_choirs,
    "Latent Channel": solve_latent_channel,
    "Clockwork Oracle: Scrambled Register Bus": solve_clockwork_oracle,
    "Predicate Machine": solve_predicate_machine,
    "Ivory Mosaic: Missing Runs": solve_ivory_mosaic,
    "Adjacent Powers": solve_adjacent_powers,
    "Twofold Inventory": solve_twofold_inventory,
    "Coupled Placement": solve_coupled_placement,
    "Sealed Cargo": solve_sealed_cargo,
    "Halfword Machine": solve_halfword_machine,
    "Residue Chronicle": solve_residue_chronicle,
    "Packed Oracle": solve_packed_oracle,
    "Network Projection": solve_network_projection,
    "Fragmented Seating": solve_fragmented_seating,
    "Postfix Scriptorium": solve_postfix_scriptorium,
    "Cipher Cages": solve_cipher_cages,
    "Physical Instruction Bus": solve_physical_instruction_bus,
    "Sheared Codebook": solve_sheared_codebook,
    "Sparse Quadratic Instrument": solve_sparse_quadratic,
    "Weighted Syntax": solve_weighted_syntax,
    "Triangular Function": solve_triangular_function,
    "Interference Spectrum": solve_interference_spectrum,
    "Mutual Preference": solve_mutual_preference,
    "Projection Calc": solve_projection_calc,
    "State Bus": solve_state_bus,
    "Binary Lattice": solve_binary_lattice,
    "Polyform Foundry": solve_polyform_foundry,
    "Ghost Instrument: Coupled Sensors": solve_ghost_instrument,
    "Serial Operators": solve_serial_operators,
    "Integer Lifts": solve_integer_lifts,
    "Parity-Coupled Permutation": solve_parity_coupled_perm,
    "Subset Transcript": solve_subset_transcript,
    "Fracture Plane": solve_fracture_plane,
    "Balanced Severance": solve_balanced_severance,
    "Nonlinear Parity": solve_nonlinear_parity,
    "Rotated Bit Bus": solve_rotated_bit_bus,
}

def solve_record(seq: int):
    r = json.loads((S2_PT / f"R{seq:02d}.txt").read_text(encoding="utf-8"))
    print(f"\n=== Solving R{seq:02d} (Batch {r['batch']}, {len(r['cases'])} cases) ===")
    ans_list = []
    for i, c in enumerate(r["cases"]):
        name = c["record"]
        if name not in SOLVERS:
            print(f"UNKNOWN CASE {i}: {name}")
            inspect_record(seq)
            return False
        ans_list.append(SOLVERS[name](c))
    prev_str = "\n".join(ans_list)
    nxt = decrypt_s2(seq + 1, prev_str)
    print(f"R{seq:02d} -> R{seq+1:02d} DECRYPTED OK! (len={len(nxt)})")
    if seq + 1 <= 20:
        inspect_record(seq + 1)
    else:
        print("FINAL FLAG:", repr(nxt))
    return True

if __name__ == "__main__":
    cur = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    while cur <= 19 and solve_record(cur):
        cur += 1
