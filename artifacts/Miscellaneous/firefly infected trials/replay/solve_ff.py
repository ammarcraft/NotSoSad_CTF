import json, sys, itertools
from collections import Counter, defaultdict
from ff_lib import decrypt_record, canon_json, PT_DIR

GATES = {
    "AND": lambda a, b: a & b,
    "OR": lambda a, b: a | b,
    "XOR": lambda a, b: a ^ b,
    "NAND": lambda a, b: 1 - (a & b),
    "NOR": lambda a, b: 1 - (a | b),
    "XNOR": lambda a, b: 1 - (a ^ b),
}

def solve_L05(rec):
    d = rec["data"]
    ic = d["input_count"]
    edges = d["edges"]
    nom = d["nominal"]
    obs = d["observations"]
    faults = []
    for gi, ((u, v), n_op) in enumerate(zip(edges, nom)):
        # Check which gate ops match ALL observations using recorded internal bits!
        good_ops = []
        for name, fn in GATES.items():
            ok = True
            for inp, out in obs:
                wire = inp + out
                if fn(wire[u], wire[v]) != out[gi]:
                    ok = False
                    break
            if ok:
                good_ops.append(name)
        assert len(good_ops) == 1, f"Gate {gi}: {good_ops}"
        if good_ops[0] != n_op:
            faults.append([gi, good_ops[0]])
    assert len(faults) == 2, f"Expected 2 faults, got {faults}"
    return sorted(faults)

def solve_L01_like(rec):
    # Anonymous gate bench (1 false internal bit per k trace rows)
    d = rec["data"]
    ic = d["input_count"]
    wires = d["wires"]
    trace = d["trace"]
    # For each gate, pick op with minimum mismatches against recorded trace
    ops = []
    for gi, (u, v) in enumerate(wires):
        best = min((sum(1 for row in trace if fn(row[u], row[v]) != row[ic + gi]), name) for name, fn in GATES.items())
        ops.append(best[1])
    return ops

def solve_L02_like(rec):
    # Unlabeled circuit inputs: each gate has known op, unknown pair (u, v), some false output bits
    d = rec["data"]
    ic = d["input_count"]
    ops = d["gates"]
    probes = d["probes"]
    res = []
    for gi, op in enumerate(ops):
        fn = GATES[op]
        best = None
        lim = ic + gi
        for u in range(lim):
            for v in range(u + 1, lim):
                mism = sum(1 for row in probes if fn(row[u], row[v]) != row[ic + gi])
                if best is None or mism < best[0]:
                    best = (mism, [u, v])
        res.append(best[1])
    return res

def solve_L03_like(rec):
    d = rec["data"]
    ic = d["input_count"]
    wires = d["wires"]
    probes = d["probes"]
    # Some observations have errors or exact
    ops = []
    for gi, (u, v) in enumerate(wires):
        best = min((sum(1 for inp, out in probes if fn( (inp+out)[u], (inp+out)[v] ) != out[gi]), name) for name, fn in GATES.items())
        ops.append(best[1])
    return ops

def solve_L04_like(rec):
    d = rec["data"]
    ops = d["operations"]
    probes = d["probes"]
    term = d["terminal"]
    n = len(term)
    def v2i(v):
        x = 0
        for i, b in enumerate(v):
            if b: x |= (1 << i)
        return x
    def i2v(x):
        return [(x >> i) & 1 for i in range(n)]
    def apply_op(op, x):
        kind, a, b, c = op
        if kind == "CNOT":
            if (x >> a) & 1: x ^= (1 << c)
        elif kind == "TOFFOLI":
            if ((x >> a) & 1) and ((x >> b) & 1): x ^= (1 << c)
        elif kind == "FREDKIN":
            if (x >> a) & 1:
                if ((x >> b) & 1) != ((x >> c) & 1):
                    x ^= (1 << b) | (1 << c)
        return x
    ins = [v2i(p[0]) for p in probes]
    outs = [v2i(p[1]) for p in probes]
    t_int = v2i(term)
    m = len(ops)
    half = m // 2
    k = min(6, len(ins))
    fwd_map = {}
    for perm in itertools.permutations(range(m), half):
        key = []
        for x in ins[:k]:
            for idx in perm: x = apply_op(ops[idx], x)
            key.append(x)
        fwd_map.setdefault(tuple(key), []).append(perm)
    for perm_b in itertools.permutations(range(m), m - half):
        sb = set(perm_b)
        key = []
        for y in outs[:k]:
            for idx in reversed(perm_b): y = apply_op(ops[idx], y)
            key.append(y)
        kt = tuple(key)
        if kt in fwd_map:
            for perm_f in fwd_map[kt]:
                if sb.isdisjoint(perm_f):
                    full = perm_f + perm_b
                    if all((lambda x: (x_out := x) == y)(y) for x, y in [(0,0)]):
                        ok = True
                        for x, y in zip(ins, outs):
                            z = x
                            for idx in full: z = apply_op(ops[idx], z)
                            if z != y:
                                ok = False
                                break
                        if ok:
                            inv_t = t_int
                            for idx in reversed(full):
                                inv_t = apply_op(ops[idx], inv_t)
                            return i2v(inv_t)
    raise RuntimeError("No reversible order found")

def solve_L06_like(rec):
    d = rec["data"]
    n = d["variables"]
    truth = d["truth"]
    assert len(truth) == (1 << n)
    counts = []
    for lvl in range(n):
        size = 1 << (n - lvl)
        half = size >> 1
        seen = set()
        for i in range(0, len(truth), size):
            chunk = truth[i:i + size]
            if chunk[:half] != chunk[half:]:
                seen.add(chunk)
        counts.append(len(seen))
    return counts

def solve_L07_like(rec):
    import math
    d = rec["data"]
    nums = d["input_true_numerators"]
    edges = d["edges"]
    ops = d["operations"]
    n = len(nums)
    # Build vectorized or bitwise truth table over all 2^n inputs (as Python ints of 2^n bits!)
    ALL = (1 << (1 << n)) - 1
    wires = []
    for i in range(n):
        # bit k is (k >> i) & 1
        period = 1 << (i + 1)
        half = 1 << i
        block = ((1 << half) - 1) << half
        m = 0
        for start in range(0, 1 << n, period):
            m |= (block << start)
        wires.append(m)
    for (u, v), op in zip(edges, ops):
        a, b = wires[u], wires[v]
        if op == "AND": w = a & b
        elif op == "OR": w = a | b
        elif op == "XOR": w = a ^ b
        elif op == "NAND": w = ALL ^ (a & b)
        elif op == "NOR": w = ALL ^ (a | b)
        elif op == "XNOR": w = ALL ^ (a ^ b)
        else: raise ValueError(op)
        wires.append(w)
    out = wires[-1]
    # Exact probability via integer weights using numpy!
    import numpy as np
    probs = np.array([1], dtype=np.int64)
    for p in nums:
        probs = np.concatenate([probs * (10 - p), probs * p])
    # Extract bits of out into bool array
    # k-th entry of probs corresponds to bit k of out
    acc = 0
    # Process in chunks or direct int loop over 8192? With n=13, 8192 is super fast, even faster with byte unpacking!
    ob = out.to_bytes((1 << n) // 8, "little")
    bits = np.unpackbits(np.frombuffer(ob, dtype=np.uint8), bitorder="little")
    num = int(np.sum(probs[bits == 1]))
    den = 10 ** n
    g = math.gcd(num, den)
    return [num // g, den // g]

def solve_L08_like(rec):
    d = rec["data"]
    n = d["variables"]
    trues = set(d["true_minterms"])
    dcs = set(d["dont_care"])
    allowed = trues | dcs
    # Generate all prime implicants (as (val, dash_mask) -> covered true mask)
    def fmt(val, dash):
        s = []
        for b in range(n - 1, -1, -1):
            if (dash >> b) & 1: s.append("-")
            else: s.append("1" if ((val >> b) & 1) else "0")
        return "".join(s)
    # Quine-McCluskey
    cur = {(m, 0) for m in allowed}
    primes = set()
    while cur:
        used = set()
        nxt = set()
        cur_list = list(cur)
        for i in range(len(cur_list)):
            v1, d1 = cur_list[i]
            for j in range(i + 1, len(cur_list)):
                v2, d2 = cur_list[j]
                if d1 == d2:
                    diff = v1 ^ v2
                    if diff and (diff & (diff - 1)) == 0:
                        used.add((v1, d1))
                        used.add((v2, d2))
                        nxt.add((v1 & ~diff, d1 | diff))
        for item in cur_list:
            if item not in used:
                primes.add(item)
        cur = nxt
    true_list = sorted(trues)
    t_idx = {m: i for i, m in enumerate(true_list)}
    ALL = (1 << len(true_list)) - 1
    pis = []
    for v, dash in primes:
        cov = 0
        for m in true_list:
            if (m & ~dash) == v:
                cov |= (1 << t_idx[m])
        if cov:
            tstr = fmt(v, dash)
            lits = n - dash.bit_count()
            pis.append((cov, lits, tstr))
    # Sort PIs nicely
    pis.sort(key=lambda x: (-x[0].bit_count(), x[1], x[2]))
    # Remove strictly dominated PIs? No, keep tie-breaking exact by keeping all covering at least 1!
    best = None  # (term_cnt, lit_cnt, tuple(sorted terms))
    def bt(covered, chosen, lits):
        nonlocal best
        if best is not None:
            if len(chosen) > best[0]:
                return
            if len(chosen) == best[0] and lits > best[1]:
                return
        if covered == ALL:
            cand = (len(chosen), lits, tuple(sorted(pis[i][2] for i in chosen)))
            if best is None or cand < best:
                best = cand
            return
        # Pick uncovered minterm covered by fewest PIs (MRV)
        rem = ALL ^ covered
        best_bit = -1
        best_opts = None
        m = rem
        while m:
            low = m & -m
            m ^= low
            opts = [i for i, p in enumerate(pis) if p[0] & low]
            if best_opts is None or len(opts) < len(best_opts):
                best_opts = opts
                best_bit = low
        for i in best_opts:
            bt(covered | pis[i][0], chosen + [i], lits + pis[i][1])
    bt(0, [], 0)
    return [best[0], best[1], list(best[2])]

def solve_L09_like(rec):
    d = rec["data"]
    n = d["variables"]
    clauses = d["clauses"]
    assign = [None] * n
    for idx, val in d["fixed"]:
        assign[idx] = val

    def dpll(assign):
        assign = assign[:]
        while True:
            progressed = False
            for cl in clauses:
                sat = False
                unk = []
                for lit in cl:
                    v = abs(lit) - 1
                    want = 1 if lit > 0 else 0
                    av = assign[v]
                    if av is None:
                        unk.append((v, want))
                    elif av == want:
                        sat = True
                        break
                if sat:
                    continue
                if not unk:
                    return None
                if len(unk) == 1:
                    v, want = unk[0]
                    assign[v] = want
                    progressed = True
            if not progressed:
                break
        # Find unassigned var occurring most often
        counts = [0] * n
        for cl in clauses:
            sat = False
            for lit in cl:
                v = abs(lit) - 1
                want = 1 if lit > 0 else 0
                if assign[v] == want:
                    sat = True
                    break
            if not sat:
                for lit in cl:
                    v = abs(lit) - 1
                    if assign[v] is None:
                        counts[v] += 1
        mx = max(counts)
        if mx == 0:
            return [0 if a is None else a for a in assign]
        v = counts.index(mx)
        for val in (1, 0):
            a2 = assign[:]
            a2[v] = val
            res = dpll(a2)
            if res is not None:
                return res
        return None

    sol = dpll(assign)
    assert sol is not None
    # Verify
    for cl in clauses:
        assert any((sol[abs(l) - 1] == (1 if l > 0 else 0)) for l in cl)
    for idx, val in d["fixed"]:
        assert sol[idx] == val
    return sol

GATES3 = {
    "MIN": lambda a, b: min(a, b),
    "MAX": lambda a, b: max(a, b),
    "ADD3": lambda a, b: (a + b) % 3,
    "MUL3": lambda a, b: (a * b) % 3,
    "SUB3": lambda a, b: (a - b) % 3,
    "EQ": lambda a, b: int(a == b),
}

def solve_L10_like(rec):
    d = rec["data"]
    edges = d["edges"]
    probes = d["probes"]
    ops = []
    tot_mism = 0
    for gi, (u, v) in enumerate(edges):
        best = sorted(
            (sum(1 for inp, out in probes if fn((inp + out)[u], (inp + out)[v]) != out[gi]), name)
            for name, fn in GATES3.items()
        )
        assert best[0][0] < best[1][0], f"Ambiguous gate {gi}: {best[:2]}"
        tot_mism += best[0][0]
        ops.append(best[0][1])
    print(f"L10 total mismatches: {tot_mism}, ops: {ops}")
    return ops

def solve_L11_like(rec):
    import numpy as np
    d = rec["data"]
    n_in = d["inputs"]
    probes = d["probes"]
    X = np.array([p[0] for p in probes], dtype=np.uint8)  # (P, n_in)
    Y = np.array([p[1] for p in probes], dtype=np.uint8)  # (P, n_out)
    n_out = Y.shape[1]
    res = []
    tot_mism = 0
    for oi in range(n_out):
        y = Y[:, oi]
        best = None
        second = None
        for c in range(n_in):
            sel = X[:, c]
            m1 = (sel == 1)
            m0 = ~m1
            y1 = y[m1]
            y0 = y[m0]
            # For each a != c, count mismatches on c==1; for each b != c, count mismatches on c==0
            e1 = [(int(np.sum(X[m1, a] != y1)), a) for a in range(n_in) if a != c]
            e0 = [(int(np.sum(X[m0, b] != y0)), b) for b in range(n_in) if b != c]
            e1.sort()
            e0.sort()
            for c1, a in e1[:3]:
                for c0, b in e0[:3]:
                    if a == b:
                        continue
                    cand = (c1 + c0, [a, b, c])
                    if best is None or cand[0] < best[0]:
                        second = best
                        best = cand
                    elif second is None or cand[0] < second[0]:
                        second = cand
        assert best is not None and (second is None or best[0] < second[0]), f"Ambiguous out {oi}: {best}, {second}"
        tot_mism += best[0]
        res.append(best[1])
    print(f"L11 total mismatches: {tot_mism}")
    return res

def solve_L12_like(rec):
    d = rec["data"]
    comps = d["comparators"]
    bits = d["swap_bits"]
    arr = list(d["terminal"])
    assert len(comps) == len(bits)
    for (a, b), sb in zip(reversed(comps), reversed(bits)):
        if sb == "1":
            arr[a], arr[b] = arr[b], arr[a]
    # Forward verify
    chk = list(arr)
    for (a, b), sb in zip(comps, bits):
        did = "1" if chk[a] > chk[b] else "0"
        assert did == sb, f"Mismatch at {(a,b)}: got {did} want {sb}"
        if chk[a] > chk[b]:
            chk[a], chk[b] = chk[b], chk[a]
    assert chk == d["terminal"]
    return arr

def solve_L13_like(rec):
    d = rec["data"]
    mod = d["modulus"]
    ker = d["kernel"]
    outs = d["outputs"]
    def gf2_divmod(a, b):
        q = 0
        db = b.bit_length()
        while a.bit_length() >= db:
            shift = a.bit_length() - db
            q ^= (1 << shift)
            a ^= (b << shift)
        return q, a
    def gf2_mul(a, b):
        res = 0
        while b:
            if b & 1:
                res ^= a
            a <<= 1
            b >>= 1
        return res
    def gf2_mulmod(a, b, m):
        return gf2_divmod(gf2_mul(a, b), m)[1]
    def gf2_inv(a, m):
        r0, r1 = m, a
        t0, t1 = 0, 1
        while r1:
            q, r2 = gf2_divmod(r0, r1)
            r0, r1 = r1, r2
            t0, t1 = t1, t0 ^ gf2_mul(q, t1)
        assert r0 == 1
        return t0
    inv = gf2_inv(ker, mod)
    assert gf2_mulmod(ker, inv, mod) == 1
    res = [gf2_mulmod(y, inv, mod) for y in outs]
    for x, y in zip(res, outs):
        assert gf2_mulmod(x, ker, mod) == y
    return res

def solve_L14_like(rec):
    d = rec["data"]
    inputs = d["inputs"]
    ops = d["operations"]
    pinned = dict(d["pinned"])
    n = len(inputs)
    def fixed_point(init_val):
        state = [pinned.get(i, init_val) for i in range(n)]
        while True:
            nxt = []
            for i in range(n):
                if i in pinned:
                    nxt.append(pinned[i])
                else:
                    vals = [state[j] for j in inputs[i]]
                    nxt.append(1 if (any(vals) if ops[i] == "OR" else all(vals)) else 0)
            if nxt == state:
                return state
            state = nxt
    lfp = fixed_point(0)
    gfp = fixed_point(1)
    return [lfp, gfp]

def solve_L15_like(rec):
    import numpy as np
    d = rec["data"]
    n = d["variables"]
    clauses = d["clauses"]
    w = np.array(d["true_weights"], dtype=np.int64)
    # Enumerate all 2^n assignments exactly with Python big ints for weights (no overflow!)
    total_states = 1 << n
    idx = np.arange(total_states, dtype=np.uint32)
    sat = np.ones(total_states, dtype=bool)
    for cl in clauses:
        csat = np.zeros(total_states, dtype=bool)
        for lit in cl:
            v = abs(lit) - 1
            bit = (idx >> v) & 1
            if lit > 0:
                csat |= (bit == 1)
            else:
                csat |= (bit == 0)
        sat &= csat
    sat_idx = idx[sat]
    cnt = int(len(sat_idx))
    # Compute exact integer weight with object/Python int to guarantee zero overflow
    w_py = [int(x) for x in d["true_weights"]]
    tot_w = 0
    for x in sat_idx.tolist():
        prod = 1
        for i in range(n):
            if (x >> i) & 1:
                prod *= w_py[i]
        tot_w += prod
    print(f"L15 count={cnt}, total_weight={tot_w}")
    return [cnt, tot_w]

def solve_L16_like(rec, only_on_change=True):
    import heapq
    d = rec["data"]
    ic = d["input_count"]
    edges = d["edges"]
    ops = d["operations"]
    delays = d["delays"]
    input_events = d["input_events"]
    G = len(edges)
    wires = [0] * (ic + G)
    fanout = defaultdict(list)
    for gi, (u, v) in enumerate(edges):
        wires[ic + gi] = GATES[ops[gi]](wires[u], wires[v])
        fanout[u].append(gi)
        if v != u:
            fanout[v].append(gi)
    last_wire = ic + G - 1
    pq = []
    seq = 0
    for t, w, val in input_events:
        heapq.heappush(pq, (t, seq, w, val))
        seq += 1
    transitions = []
    while pq:
        t = pq[0][0]
        batch = []
        while pq and pq[0][0] == t:
            batch.append(heapq.heappop(pq))
        affected = set()
        for _, _, w, val in batch:
            changed = (wires[w] != val)
            if changed:
                wires[w] = val
                if w == last_wire:
                    transitions.append([t, w, val])
            if (not only_on_change) or changed:
                for gi in fanout[w]:
                    affected.add(gi)
        for gi in sorted(affected):
            u, v = edges[gi]
            new_val = GATES[ops[gi]](wires[u], wires[v])
            heapq.heappush(pq, (t + delays[gi], seq, ic + gi, new_val))
            seq += 1
    print(f"L16 transitions ({len(transitions)}): {transitions[:10]}...")
    return transitions

def solve_L17_like(rec):
    import numpy as np
    from scipy.optimize import linprog
    d = rec["data"]
    cal = d["calibration"]
    X = np.array([p[0] + [1] for p in cal], dtype=float)  # (P, n+1)
    Y = np.array([p[1] for p in cal], dtype=float)        # (P, m)
    P, k = X.shape
    m = Y.shape[1]
    res = []
    tot_off = 0
    for oi in range(m):
        y = Y[:, oi]
        # L1 regression: min sum t_i s.t. Xw - y <= t, y - Xw <= t
        c = np.concatenate([np.zeros(k), np.ones(P)])
        I = np.eye(P)
        A_ub = np.block([[X, -I], [-X, -I]])
        b_ub = np.concatenate([y, -y])
        sol = linprog(c, A_ub=A_ub, b_ub=b_ub, bounds=[(None, None)] * k + [(0, None)] * P, method="highs")
        assert sol.success
        w = np.rint(sol.x[:k]).astype(np.int64)
        diff = np.abs(np.rint(X).astype(np.int64) @ w - np.rint(y).astype(np.int64))
        assert np.all(diff <= 1), f"Out {oi} max diff {diff.max()}"
        tot_off += int(np.sum(diff == 1))
        res.append(w.tolist())
    print(f"L17 total off-by-one cells: {tot_off}")
    return res

def solve_L18_like(rec):
    rows = rec["data"]["rows"]
    matches = []
    for m in range(256):
        for b in (0, 1):
            errs = sum(1 for x, y in rows if (((x & m).bit_count() & 1) ^ b) != y)
            if errs == 13:
                matches.append([m, b])
    assert len(matches) == 1, f"Expected unique match, got {matches}"
    print(f"L18 match: {matches[0]}")
    return matches[0]

def solve_L19_like(rec):
    d = rec["data"]
    costs = d["costs"]
    groups = d["groups"]
    n = len(costs)
    gmasks = []
    for g in groups:
        gm = 0
        for i in g:
            gm |= (1 << i)
        gmasks.append(gm)
    if n <= 20:
        best = None
        for mask in range(1 << n):
            cost = sum(costs[i] for i in range(n) if (mask >> i) & 1)
            if best is not None and (cost, mask) >= best:
                continue
            if all((mask & gm) != 0 for gm in gmasks):
                best = (cost, mask)
        assert best is not None
        print(f"L19 best: {list(best)}")
        return [best[0], best[1]]
    raise RuntimeError(f"n={n} too large for direct mask scan")

def solve_L20_like(rec):
    d = rec["data"]
    weights = d["weights"]
    pairs = d["pairs"]
    n = len(weights)
    adj = [0] * n
    for u, v in pairs:
        adj[u] |= (1 << v)
        adj[v] |= (1 << u)
    best = None  # (-weight, mask)
    if n <= 20:
        for mask in range(1 << n):
            ok = True
            for u, v in pairs:
                if ((mask >> u) & 1) and ((mask >> v) & 1):
                    ok = False
                    break
            if not ok:
                continue
            w = sum(weights[i] for i in range(n) if (mask >> i) & 1)
            cand = (-w, mask)
            if best is None or cand < best:
                best = cand
        assert best is not None
        print(f"L20 best: [{-best[0]}, {best[1]}]")
        return [-best[0], best[1]]
    raise RuntimeError(f"n={n} too large for direct mask scan")

def solve_L21_like(rec):
    d = rec["data"]
    n = d["variables"]
    W = d["spectrum"]
    N = 1 << n
    assert len(W) == N
    a = W[:]
    h = 1
    while h < N:
        for i in range(0, N, h * 2):
            for j in range(i, i + h):
                x, y = a[j], a[j + h]
                a[j] = x + y
                a[j + h] = x - y
        h *= 2
    tt = []
    for val in a:
        assert val in (N, -N), f"Unexpected WHT inverse value: {val}"
        tt.append(0 if val == N else 1)
    # Verify forward transform
    chk = [1 if b == 0 else -1 for b in tt]
    h = 1
    while h < N:
        for i in range(0, N, h * 2):
            for j in range(i, i + h):
                x, y = chk[j], chk[j + h]
                chk[j] = x + y
                chk[j + h] = x - y
        h *= 2
    assert chk == W
    return tt

def solve_L22_like(rec):
    seq = rec["data"]["sequence"]
    init = sum(seq[i] << i for i in range(9))
    matches = []
    for m in range(512):
        st = init
        ok = True
        for b in seq:
            if (st & 1) != b:
                ok = False
                break
            fb = (st & m).bit_count() & 1
            st = (st >> 1) | (fb << 8)
        if ok:
            matches.append([init, m, st])
    assert len(matches) == 1, f"Expected unique match, got {matches}"
    print(f"L22 match: {matches[0]}")
    return matches[0]

def solve_L23_like(rec):
    d = rec["data"]
    inputs = d["inputs"]
    edges = d["edges"]
    ops = d["operations"]
    ic = len(inputs)
    G = len(edges)
    nom = list(inputs)
    for (u, v), op in zip(edges, ops):
        nom.append(GATES[op](nom[u], nom[v]))
    total = ic + G
    masks = []
    for f in range(total):
        w = list(inputs)
        if f < ic:
            w[f] ^= 1
        for gi, ((u, v), op) in enumerate(zip(edges, ops)):
            val = GATES[op](w[u], w[v])
            if ic + gi == f:
                val ^= 1
            w.append(val)
        mask = 0
        for i in range(total):
            if w[i] != nom[i]:
                mask |= (1 << i)
        masks.append(mask)
    return masks

def solve_L24_like(rec):
    d = rec["data"]
    A = d["A"]
    B = d["B"]
    n = len(A)
    p = [B[A[x]] for x in range(n)]
    seen = [False] * n
    cycles = []
    for i in range(n):
        if not seen[i]:
            c = 0
            cur = i
            while not seen[cur]:
                seen[cur] = True
                cur = p[cur]
                c += 1
            cycles.append(c)
    cycles.sort()
    assert sum(cycles) == n
    print(f"L24 cycles: {cycles}")
    return cycles

def solve_L25_like(rec):
    from collections import deque
    d = rec["data"]
    tr = d["transition"]
    out = d["output"]
    n = len(tr)
    res = []
    for i in range(n):
        for j in range(i + 1, n):
            q = deque([(i, j, "")])
            seen = {(i, j)}
            found = None
            while q:
                a, b, w = q.popleft()
                if out[a] != out[b]:
                    found = w
                    break
                for sym in (0, 1):
                    na, nb = tr[a][sym], tr[b][sym]
                    st = (na, nb) if na <= nb else (nb, na)
                    if na != nb and st not in seen:
                        seen.add(st)
                        q.append((st[0], st[1], w + str(sym)))
            res.append(found)
    print(f"L25 res: {res}")
    return res

def solve_L26_like(rec):
    d = rec["data"]
    n = d["variables"]
    monos = d["monomial_masks"]
    N = 1 << n
    f = [0] * N
    for x in range(N):
        v = 0
        for m in monos:
            if (x & m) == m:
                v ^= 1
        f[x] = v
    res = [sum(1 for x in range(N) if f[x] != f[x ^ (1 << i)]) for i in range(n)]
    print(f"L26 res: {res}")
    return res

def solve_L27_like(rec):
    d = rec["data"]
    edges = d["edges"]
    ops = d["ops"]
    obs = d["observations"]
    G = len(edges)
    gate_traces = [[] for _ in range(G)]
    for inp, _ in obs:
        w = list(inp)
        for gi, ((u, v), op) in enumerate(zip(edges, ops)):
            val = GATES[op](w[u], w[v])
            w.append(val)
            gate_traces[gi].append(val)
    trace_to_gi = {}
    for gi, tr in enumerate(gate_traces):
        t = tuple(tr)
        if t not in trace_to_gi:
            trace_to_gi[t] = gi
    ncols = len(obs[0][1])
    res = []
    for ci in range(ncols):
        col = tuple(out[ci] for _, out in obs)
        assert col in trace_to_gi, f"Column {ci} not matched"
        res.append(trace_to_gi[col])
    print(f"L27 res: {res}")
    return res

def solve_L28_like(rec):
    d = rec["data"]
    nodes = d["nodes"]
    res = [(nodes[u] ^ nodes[v]).bit_count() for u, v in d["edges"]]
    print(f"L28 res: {res}")
    return res

def solve_L29_like(rec):
    d = rec["data"]
    st = d["initial"]
    masks = d["masks"]
    bias = d["bias"]
    n = len(masks)
    seen = {}
    idx = 0
    while st not in seen:
        seen[st] = idx
        nxt = 0
        for i in range(n):
            b = ((st & masks[i]).bit_count() & 1) ^ ((bias >> i) & 1)
            nxt |= (b << i)
        st = nxt
        idx += 1
    first_idx = seen[st]
    cyc_len = idx - first_idx
    print(f"L29 res: {[st, first_idx, cyc_len]}")
    return [st, first_idx, cyc_len]

def solve_L30_like(rec):
    import numpy as np
    d = rec["data"]
    n = d["variables"]
    clauses = d["clauses"]
    N = 1 << n
    idx = np.arange(N, dtype=np.uint32)
    sat = np.ones(N, dtype=bool)
    for cl in clauses:
        csat = np.zeros(N, dtype=bool)
        for lit in cl:
            v = abs(lit) - 1
            bit = (idx >> v) & 1
            if lit > 0:
                csat |= (bit == 1)
            else:
                csat |= (bit == 0)
        sat &= csat
    models = idx[sat].tolist()
    assert len(models) > 0
    ALL = N - 1
    always_true = ALL
    always_false = ALL
    for m in models:
        always_true &= m
        always_false &= (ALL ^ m)
    res = [always_true, always_false, len(models)]
    print(f"L30 res: {res}")
    return res

def solve_L31_like(rec):
    MOD = 1000000007
    d = rec["data"]
    tr = d["transition"]
    acc = set(d["accepting"])
    n = len(tr)
    dp = [0] * n
    dp[0] = 1
    res = []
    for _ in range(45):
        nxt = [0] * n
        for s in range(n):
            if dp[s]:
                for ns in tr[s]:
                    nxt[ns] = (nxt[ns] + dp[s]) % MOD
        dp = nxt
        res.append(sum(dp[s] for s in acc) % MOD)
    print(f"L31 res[:5]={res[:5]}, len={len(res)}")
    return res

def solve_L32_like(rec):
    d = rec["data"]
    n = d["variables"]
    groups = d["groups"]
    thresholds = d["thresholds"]
    weights = d["weights"]
    observed = d["observed"]
    gmasks = []
    for g in groups:
        gm = 0
        for i in g:
            gm |= (1 << i)
        gmasks.append(gm)
    best = None
    for mask in range(1 << n):
        cost = 0
        for gm, th, w, obs in zip(gmasks, thresholds, weights, observed):
            val = 1 if (mask & gm).bit_count() >= th else 0
            if val != obs:
                cost += w
        cand = (cost, mask)
        if best is None or cand < best:
            best = cand
    print(f"L32 res: {list(best)}")
    return [best[0], best[1]]

def solve_L33_like(rec):
    d = rec["data"]
    n = d["variables"]
    cons = d["constraints"]
    res = [m for m in range(1 << n) if all((((m >> a) & 1) ^ ((m >> b) & 1)) == v for a, b, v in cons)]
    print(f"L33 res: {res}")
    return res

def solve_and_step(num):
    rec = json.loads((PT_DIR / f"L{num:02d}.txt").read_text())
    rtype = rec["record"]
    print(f"\n--- Solving {rec['id']}: {rtype} ---")
    if rtype == "Faulted controller":
        ans = solve_L05(rec)
    elif rtype == "Anonymous gate bench":
        ans = solve_L01_like(rec)
    elif rtype == "Unlabeled circuit inputs":
        ans = solve_L02_like(rec)
    elif rtype == "Opaque combinational module":
        ans = solve_L03_like(rec)
    elif rtype == "Unordered reversible gates":
        ans = solve_L04_like(rec)
    elif rtype == "Decision register":
        ans = solve_L06_like(rec)
    elif rtype == "Signal reliability":
        ans = solve_L07_like(rec)
    elif rtype == "Minimal sum of products":
        ans = solve_L08_like(rec)
    elif rtype == "Safety interlock":
        ans = solve_L09_like(rec)
    elif rtype == "Three-valued gate bank":
        ans = solve_L10_like(rec)
    elif rtype == "Unlabeled multiplexers":
        ans = solve_L11_like(rec)
    elif rtype == "Comparator memory":
        ans = solve_L12_like(rec)
    elif rtype == "Carryless cell bus":
        ans = solve_L13_like(rec)
    elif rtype == "Stable interlock states":
        ans = solve_L14_like(rec)
    elif rtype == "Weighted interlock count":
        ans = solve_L15_like(rec)
    elif rtype == "Transport-delay waveform":
        ans = solve_L16_like(rec)
    elif rtype == "Threshold cell calibration":
        ans = solve_L17_like(rec)
    elif rtype == "Corrupted parity cell":
        ans = solve_L18_like(rec)
    elif rtype == "Emergency contacts":
        ans = solve_L19_like(rec)
    elif rtype == "Mutually exclusive switches":
        ans = solve_L20_like(rec)
    elif rtype == "Signed Boolean spectrum":
        ans = solve_L21_like(rec)
    elif rtype == "Unknown shift recurrence":
        ans = solve_L22_like(rec)
    elif rtype == "Single-fault propagation":
        ans = solve_L23_like(rec)
    elif rtype == "Switch permutation cycles":
        ans = solve_L24_like(rec)
    elif rtype == "Distinguishing sequences":
        ans = solve_L25_like(rec)
    elif rtype == "Toggle sensitivity":
        ans = solve_L26_like(rec)
    elif rtype == "Probe column assignment":
        ans = solve_L27_like(rec)
    elif rtype == "Hamming interconnect":
        ans = solve_L28_like(rec)
    elif rtype == "Affine latch orbit":
        ans = solve_L29_like(rec)
    elif rtype == "Backbone interlocks":
        ans = solve_L30_like(rec)
    elif rtype == "Automaton word counts":
        ans = solve_L31_like(rec)
    elif rtype == "Noisy majority calibration":
        ans = solve_L32_like(rec)
    elif rtype == "Parity compatibility":
        ans = solve_L33_like(rec)
    else:
        print("UNKNOWN TYPE! Full record:")
        print(json.dumps(rec)[:3000])
        return False
    pt, sha = decrypt_record(num + 1, canon_json(ans))
    print(f"L{num:02d} -> L{num+1:02d} OK! sha256={sha}")
    nxt = json.loads(pt) if pt.startswith("{") else pt
    if isinstance(nxt, dict):
        print(f"Next: {nxt['id']}: {nxt['record']} | spec: {nxt['specification'][:220]}")
        print("Data keys:", list(nxt["data"].keys()) if isinstance(nxt["data"], dict) else type(nxt["data"]))
    else:
        print("FINAL TOKEN:", repr(nxt))
    return True

if __name__ == "__main__":
    start = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    cur = start
    while cur <= 33 and solve_and_step(cur):
        cur += 1
