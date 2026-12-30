import json
import os
import sys
sys.path.insert(0, '.')
import lib

CACHE_PATH = 'solved.json'

def load_cache():
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH) as f:
            return {int(k): v for k, v in json.load(f).items()}
    return {}

def save_cache(cache):
    with open(CACHE_PATH, 'w') as f:
        json.dump(cache, f, indent=2)

def solve_A02(obs):
    P, Q = obs['P'], obs['Q']
    n = len(P[0])
    for y0 in range(n):
        S = [-1] * n
        S[0] = y0
        used = {y0}
        stack = [0]
        ok = True
        while stack and ok:
            x = stack.pop()
            for Pi, Qi in zip(P, Q):
                nx = Pi[x]
                ny = Qi[S[x]]
                if S[nx] == -1:
                    if ny in used:
                        ok = False
                        break
                    S[nx] = ny
                    used.add(ny)
                    stack.append(nx)
                elif S[nx] != ny:
                    ok = False
                    break
        if ok and len(used) == n:
            # Verify all
            for Pi, Qi in zip(P, Q):
                assert all(Qi[S[x]] == S[Pi[x]] for x in range(n))
            return S
    raise ValueError("A02 not solved")

def poly_divmod_mod(num, den, p):
    """num, den are constant-first lists mod p. Returns (q, r)."""
    num = num[:]
    while len(num) > 1 and num[-1] == 0:
        num.pop()
    while len(den) > 1 and den[-1] == 0:
        den.pop()
    if len(num) < len(den):
        return [0], num
    inv_lead = pow(den[-1], -1, p)
    q = [0] * (len(num) - len(den) + 1)
    for i in range(len(q) - 1, -1, -1):
        c = (num[i + len(den) - 1] * inv_lead) % p
        q[i] = c
        if c:
            for j in range(len(den)):
                num[i + j] = (num[i + j] - c * den[j]) % p
    while len(num) > 1 and num[-1] == 0:
        num.pop()
    return q, num

def poly_eval_mod(poly, x, p):
    val = 0
    for c in reversed(poly):
        val = (val * x + c) % p
    return val

def berlekamp_welch(samples, d, e, p):
    """Recover polynomial F of degree <= d from (x, y) samples with <= e errors over F_p."""
    # E(x) = x^e + sum_{j=0}^{e-1} e_j x^j
    # Q(x) = sum_{j=0}^{d+e} q_j x^j
    # Q(x_i) - y_i * E(x_i) = 0
    # Unknowns: q_0..q_{d+e} (d+e+1), e_0..e_{e-1} (e)
    # RHS: y_i * x_i^e
    num_q = d + e + 1
    num_e = e
    A = []
    b = []
    for x, y in samples:
        row = [0] * (num_q + num_e)
        xp = 1
        for j in range(num_q):
            row[j] = xp
            xp = (xp * x) % p
        xp = 1
        for j in range(num_e):
            row[num_q + j] = (-y * xp) % p
            xp = (xp * x) % p
        A.append(row)
        b.append((y * xp) % p)
    # Use least-unknowns system (take augmented RREF)
    aug = [row[:] + [bi] for row, bi in zip(A, b)]
    n = num_q + num_e
    M, pivots = lib.mod_rref(aug, p)
    for r in range(len(M)):
        if all(M[r][c] == 0 for c in range(n)) and M[r][n] != 0:
            raise ValueError("BW inconsistent")
    # Pick any solution (free vars = 0)
    sol = [0] * n
    for r, pc in enumerate(pivots):
        if pc < n:
            sol[pc] = M[r][n]
    Q = sol[:num_q]
    E = sol[num_q:] + [1]
    F, rem = poly_divmod_mod(Q, E, p)
    assert rem == [0], f"BW non-zero remainder: {rem}"
    return F

def solve_A03(obs):
    p = obs['p']
    samples = obs['samples']
    F = berlekamp_welch(samples, d=15, e=7, p=p)
    errors = sum(1 for x, y in samples if poly_eval_mod(F, x, p) != y)
    assert errors == 7, f"Expected 7 errors, got {errors}"
    # Pad F to length 16
    F = F + [0] * (16 - len(F))
    g5 = F[15]
    inv_g5 = pow(g5, -1, p)
    # coeff of x^14 in g5*(x^3 + h2*x^2 + h1*x)^5 is 5*g5*h2
    h2 = (F[14] * inv_g5 * pow(5, -1, p)) % p
    # coeff of x^13 is g5*(5*h1 + 10*h2^2)
    h1 = ((F[13] * inv_g5 - 10 * h2 * h2) * pow(5, -1, p)) % p
    h = [0, h1, h2, 1]
    # Decompose F in basis of h
    cur = F[:]
    g = []
    while True:
        q, r = poly_divmod_mod(cur, h, p)
        assert len(r) == 1, f"Non-constant remainder: {r}"
        g.append(r[0])
        if q == [0]:
            break
        cur = q
    assert len(g) == 6
    # Verify on all matching samples
    for x, y in samples:
        hx = poly_eval_mod(h, x, p)
        ghx = poly_eval_mod(g, hx, p)
        if ghx != poly_eval_mod(F, x, p):
            raise AssertionError("Composition mismatch")
    return [h, g]

def solve_A04(obs):
    from itertools import combinations
    p = obs['p']
    rows = obs['rows']
    n_deg = 12  # degree 11 -> 12 coeffs
    def eqs_for_row(x, y, yp):
        e1 = [pow(x, j, p) for j in range(n_deg)] + [y % p]
        e2 = [0] + [(j * pow(x, j - 1, p)) % p for j in range(1, n_deg)] + [yp % p]
        return [e1, e2]
    all_eqs = [eqs_for_row(*r) for r in rows]
    for good in combinations(range(len(rows)), len(rows) - 3):
        aug = []
        for idx in good:
            aug.extend(all_eqs[idx])
        M, pivots = lib.mod_rref(aug, p)
        if len(pivots) == n_deg and n_deg not in pivots:
            # unique consistent solution
            coeffs = [M[r][n_deg] for r in range(n_deg)]
            # verify
            bad = 0
            for x, y, yp in rows:
                vy = poly_eval_mod(coeffs, x, p)
                dcoeffs = [(j * coeffs[j]) % p for j in range(1, n_deg)]
                vyp = poly_eval_mod(dcoeffs, x, p)
                if vy != y % p or vyp != yp % p:
                    bad += 1
            if bad == 3:
                return coeffs
    raise ValueError("A04 not solved")

def solve_A05(obs):
    p = obs['p']
    ps = [0] + [t % p for t in obs['traces']]  # 1-indexed
    n = len(obs['traces'])
    e = [0] * (n + 1)
    e[0] = 1
    for k in range(1, n + 1):
        s = 0
        for i in range(1, k + 1):
            term = (e[k - i] * ps[i]) % p
            if (i - 1) % 2 == 1:
                term = -term
            s = (s + term) % p
        e[k] = (s * pow(k, -1, p)) % p
    # chi(x) = sum_{j=0}^{n} (-1)^j e_j x^{n-j}
    # constant-first coeffs:
    coeffs = [(((-1) ** (n - m)) * e[n - m]) % p for m in range(n + 1)]
    roots = [x for x in range(1, 20000) if poly_eval_mod(coeffs, x, p) == 0]
    assert len(roots) == n, f"Expected {n} roots, got {len(roots)}"
    # verify traces
    for k in range(1, n + 1):
        assert sum(pow(r, k, p) for r in roots) % p == ps[k]
    return sorted(roots)

def solve_A06(obs):
    from itertools import product
    from sympy.ntheory.residue_ntheory import sqrt_mod
    from sympy.ntheory.modular import crt
    primes = [r[0] for r in obs['rows']]
    roots = [sqrt_mod(r[1], r[0], all_roots=True) for r in obs['rows']]
    cm = obs['check_modulus']
    chk = obs['check']
    matches = []
    for choice in product(*roots):
        val, mod = crt(primes, list(choice))
        if val % cm == chk:
            matches.append(int(val))
    assert len(matches) == 1, f"Expected 1 match, got {matches}"
    return matches[0]

def solve_A07(obs):
    from sympy.ntheory import discrete_log
    p = obs['p']
    g = obs['g']
    res = []
    for y in obs['witnesses']:
        x = int(discrete_log(p, y, g))
        assert pow(g, x, p) == y
        res.append(x)
    return res

def solve_A08(obs):
    p = obs['p']
    A, B, C = obs['A'], obs['B'], obs['C']
    n = len(A)
    eqs = []
    rhs = []
    for i in range(n):
        for j in range(n):
            row = [0] * (n * n)
            for k in range(n):
                row[k * n + j] = (row[k * n + j] + A[i][k]) % p
                row[i * n + k] = (row[i * n + k] - B[k][j]) % p
            eqs.append(row)
            rhs.append(C[i][j] % p)
    sol = lib.mod_solve(eqs, rhs, p)
    assert sol is not None
    return sol

def solve_A09(obs):
    from itertools import combinations
    p = obs['p']
    probes = obs['probes']
    def to_proj(val):
        return (1, 0) if val == p else (val % p, 1)
    def from_proj(u, v):
        return p if v % p == 0 else (u * pow(v, -1, p)) % p
    def apply_mat(M, val):
        u, v = to_proj(val)
        nu = (M[0][0] * u + M[0][1] * v) % p
        nv = (M[1][0] * u + M[1][1] * v) % p
        return from_proj(nu, nv)
    def eq_for(x, y):
        ux, vx = to_proj(x)
        uy, vy = to_proj(y)
        # vy*(a*ux + b*vx) - uy*(c*ux + d*vx) = 0
        return [(vy * ux) % p, (vy * vx) % p, (-uy * ux) % p, (-uy * vx) % p]

    M_found = None
    for comb in combinations(range(len(probes)), 3):
        eqs = [eq_for(*probes[i]) for i in comb]
        ns = lib.mod_nullspace(eqs, p)
        if len(ns) == 1:
            a, b, c, d = ns[0]
            if (a * d - b * c) % p == 0:
                continue
            M = [[a, b], [c, d]]
            matches = sum(1 for x, y in probes if apply_mat(M, x) == y)
            if matches == 10:
                M_found = M
                break
    assert M_found is not None
    # Matrix exponentiation mod p
    def mat_pow(M, e):
        res = [[1, 0], [0, 1]]
        base = M
        while e > 0:
            if e & 1:
                res = lib.mod_matmul(res, base, p)
            base = lib.mod_matmul(base, base, p)
            e >>= 1
        return res
    Ms = mat_pow(M_found, obs['steps'])
    return [apply_mat(Ms, t) for t in obs['target']]

def solve_A10(obs):
    p, a = obs['p'], obs['a']
    def ec_add(P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
        else:
            lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    targets = {tuple(pt): i for i, pt in enumerate(obs['points'])}
    found = {}
    G = tuple(obs['G'])
    cur = None
    for k in range(16000):
        if cur in targets and targets[cur] not in found:
            found[targets[cur]] = k
            if len(found) == len(targets):
                break
        cur = ec_add(cur, G)
    assert len(found) == len(targets)
    return [found[i] for i in range(len(obs['points']))]

def solve_A11(obs):
    p = obs['p']
    A = [x % p for x in obs['A']]
    B = [x % p for x in obs['B']]
    while B != [0]:
        _, r = poly_divmod_mod(A, B, p)
        A, B = B, r
    inv = pow(A[-1], -1, p)
    return [(x * inv) % p for x in A]

def solve_A12(obs):
    p = obs['p']
    u_perp = lib.mod_nullspace(obs['left'], p)
    v_perp = lib.mod_nullspace(obs['right'], p)
    combined = u_perp + v_perp
    inter = lib.mod_nullspace(combined, p)
    M, pivots = lib.mod_rref(inter, p)
    return [row for row in M if any(row)]

def mod_mat_inv(M, p):
    n = len(M)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]
    R, pivots = lib.mod_rref(aug, p)
    assert len(pivots) == n and pivots == list(range(n))
    return [row[n:] for row in R]

def solve_A13(obs):
    p = obs['p']
    probes = obs['probes']
    n = len(probes[0][0])
    eqs = []
    rhs = []
    for M, det_mx in probes:
        det_m = lib.mod_det(M, p)
        inv_m = mod_mat_inv(M, p)
        # adj(M)[j][i] = det(M) * inv(M)[j][i]
        row = [(det_m * inv_m[j][i]) % p for i in range(n) for j in range(n)]
        eqs.append(row)
        rhs.append((det_mx - det_m) % p)
    sol = lib.mod_solve(eqs, rhs, p)
    assert sol is not None
    # Verify on all probes
    X = [sol[i * n:(i + 1) * n] for i in range(n)]
    for M, det_mx in probes:
        MX = [[(M[i][j] + X[i][j]) % p for j in range(n)] for i in range(n)]
        assert lib.mod_det(MX, p) == det_mx % p
    return sol

def solve_A14(obs):
    p, d = obs['p'], obs['d']
    ZERO = (0, 0)
    ONE = (1, 0)
    def add(u, v): return ((u[0] + v[0]) % p, (u[1] + v[1]) % p)
    def sub(u, v): return ((u[0] - v[0]) % p, (u[1] - v[1]) % p)
    def neg(u): return ((-u[0]) % p, (-u[1]) % p)
    def mul(u, v):
        return ((u[0] * v[0] + d * u[1] * v[1]) % p, (u[0] * v[1] + u[1] * v[0]) % p)
    def inv(u):
        norm = (u[0] * u[0] - d * u[1] * u[1]) % p
        ni = pow(norm, -1, p)
        return ((u[0] * ni) % p, (-u[1] * ni) % p)
    def rref_ext(A):
        M = [[x for x in row] for row in A]
        m, n = len(M), len(M[0])
        pivots = []
        r = 0
        for c in range(n):
            piv = next((i for i in range(r, m) if M[i][c] != ZERO), None)
            if piv is None:
                continue
            M[r], M[piv] = M[piv], M[r]
            iv = inv(M[r][c])
            M[r] = [mul(x, iv) for x in M[r]]
            for i in range(m):
                if i != r and M[i][c] != ZERO:
                    fac = M[i][c]
                    M[i] = [sub(M[i][j], mul(fac, M[r][j])) for j in range(n)]
            pivots.append(c)
            r += 1
            if r == m:
                break
        return M, pivots
    def poly_divmod_ext(num, den):
        num = num[:]
        while len(num) > 1 and num[-1] == ZERO: num.pop()
        while len(den) > 1 and den[-1] == ZERO: den.pop()
        if len(num) < len(den): return [ZERO], num
        il = inv(den[-1])
        q = [ZERO] * (len(num) - len(den) + 1)
        for i in range(len(q) - 1, -1, -1):
            c = mul(num[i + len(den) - 1], il)
            q[i] = c
            if c != ZERO:
                for j in range(len(den)):
                    num[i + j] = sub(num[i + j], mul(c, den[j]))
        while len(num) > 1 and num[-1] == ZERO: num.pop()
        return q, num
    def poly_eval_ext(poly, x):
        v = ZERO
        for c in reversed(poly):
            v = add(mul(v, x), c)
        return v

    rows = [(tuple(x), tuple(y)) for x, y in obs['rows']]
    deg, e = 6, 3
    nq, ne = deg + e + 1, e
    aug = []
    for x, y in rows:
        row = [ZERO] * (nq + ne + 1)
        xp = ONE
        for j in range(nq):
            row[j] = xp
            xp = mul(xp, x)
        xp = ONE
        for j in range(ne):
            row[nq + j] = neg(mul(y, xp))
            xp = mul(xp, x)
        row[nq + ne] = mul(y, xp)
        aug.append(row)
    M, pivots = rref_ext(aug)
    sol = [ZERO] * (nq + ne)
    for r, pc in enumerate(pivots):
        if pc < nq + ne:
            sol[pc] = M[r][nq + ne]
    Q = sol[:nq]
    E = sol[nq:] + [ONE]
    F, rem = poly_divmod_ext(Q, E)
    assert rem == [ZERO]
    errors = sum(1 for x, y in rows if poly_eval_ext(F, x) != y)
    assert errors == 3, f"Expected 3 errors, got {errors}"
    F = F + [ZERO] * (deg + 1 - len(F))
    return [[c[0], c[1]] for c in F]

def solve_A15(obs):
    p = obs['p']
    A = [x % p for x in obs['A']]
    B = [x % p for x in obs['B']]
    n = len(A)
    # Modulus: t^17 - t - 1
    mod_poly = [(-1) % p, (-1) % p] + [0] * (n - 2) + [1]
    def poly_mul_mod(u, v):
        res = [0] * (len(u) + len(v) - 1)
        for i, a in enumerate(u):
            for j, b in enumerate(v):
                res[i + j] = (res[i + j] + a * b) % p
        _, r = poly_divmod_mod(res, mod_poly, p)
        return r + [0] * (n - len(r))
    M = [[0] * n for _ in range(n)]
    cur = A[:]
    for j in range(n):
        for i in range(n):
            M[i][j] = cur[i]
        # multiply cur by t mod (t^17 - t - 1)
        nxt = [0] * n
        for i in range(n - 1):
            nxt[i + 1] = cur[i]
        top = cur[n - 1]
        nxt[0] = (nxt[0] + top) % p
        nxt[1] = (nxt[1] + top) % p
        cur = nxt
    sol = lib.mod_solve(M, B, p)
    assert sol is not None
    assert poly_mul_mod(A, sol) == B
    return sol

def solve_A16(obs):
    import random
    p = obs['p']
    rows = obs['rows']
    def eqs_for_row(x, y, yp):
        # P(x) - y*(q1*x + q2*x^2 + q3*x^3) = y
        x2, x3, x4 = (x * x) % p, pow(x, 3, p), pow(x, 4, p)
        e1 = [1, x, x2, x3, x4, (-y * x) % p, (-y * x2) % p, (-y * x3) % p]
        b1 = y % p
        # P'(x) - (y'*x + y)*q1 - (y'*x^2 + 2*y*x)*q2 - (y'*x^3 + 3*y*x^2)*q3 = y'
        e2 = [0, 1, (2 * x) % p, (3 * x2) % p, (4 * x3) % p,
              (-(yp * x + y)) % p, (-(yp * x2 + 2 * y * x)) % p, (-(yp * x3 + 3 * y * x2)) % p]
        b2 = yp % p
        return (e1, b1), (e2, b2)

    all_eqs = [eqs_for_row(*r) for r in rows]
    rng = random.Random(0)
    idxs = list(range(len(rows)))
    for _ in range(500):
        sample = rng.sample(idxs, 4)
        eqs, rhs = [], []
        for i in sample:
            (e1, b1), (e2, b2) = all_eqs[i]
            eqs.extend([e1, e2])
            rhs.extend([b1, b2])
        sol = lib.mod_solve(eqs, rhs, p)
        if sol is None:
            continue
        P = sol[:5]
        Q = [1] + sol[5:]
        dP = [(j * P[j]) % p for j in range(1, 5)]
        dQ = [(j * Q[j]) % p for j in range(1, 4)]
        good = 0
        for x, y, yp in rows:
            qx = poly_eval_mod(Q, x, p)
            if qx == 0:
                continue
            px = poly_eval_mod(P, x, p)
            if (px - y * qx) % p == 0:
                dpx = poly_eval_mod(dP, x, p)
                dqx = poly_eval_mod(dQ, x, p)
                if (dpx - yp * qx - y * dqx) % p == 0:
                    good += 1
        if good == 16:
            return [P, Q]
    raise ValueError("A16 not solved")

def solve_A17(obs):
    import random
    p = obs['p']
    rows = obs['rows']
    def eqs_for(s, t):
        sx, sy, sz = s
        tx, ty, tz = t
        # tz*(h0*sx+h1*sy+h2*sz) - tx*(h6*sx+h7*sy+sz) = 0
        e1 = [(tz*sx)%p, (tz*sy)%p, (tz*sz)%p, 0, 0, 0, (-tx*sx)%p, (-tx*sy)%p]
        b1 = (tx * sz) % p
        e2 = [0, 0, 0, (tz*sx)%p, (tz*sy)%p, (tz*sz)%p, (-ty*sx)%p, (-ty*sy)%p]
        b2 = (ty * sz) % p
        return (e1, b1), (e2, b2)

    all_eqs = [eqs_for(s, t) for s, t in rows]
    rng = random.Random(0)
    idxs = list(range(len(rows)))
    for _ in range(1000):
        sample = rng.sample(idxs, 4)
        eqs, rhs = [], []
        for i in sample:
            (e1, b1), (e2, b2) = all_eqs[i]
            eqs.extend([e1, e2])
            rhs.extend([b1, b2])
        sol = lib.mod_solve(eqs, rhs, p)
        if sol is None:
            continue
        H = [sol[0:3], sol[3:6], sol[6:8] + [1]]
        if lib.mod_det(H, p) == 0:
            continue
        matches = 0
        for s, t in rows:
            u = [sum(H[r][c] * s[c] for c in range(3)) % p for r in range(3)]
            # cross product u x t == 0
            c0 = (u[1] * t[2] - u[2] * t[1]) % p
            c1 = (u[2] * t[0] - u[0] * t[2]) % p
            c2 = (u[0] * t[1] - u[1] * t[0]) % p
            if c0 == 0 and c1 == 0 and c2 == 0 and any(u):
                matches += 1
        if matches == 18:
            return sol + [1]
    raise ValueError("A17 not solved")

def solve_A18(obs):
    p = obs['p']
    F = obs['F']
    N = obs['truncation']
    def mul_trunc(u, v):
        res = [0] * N
        for i in range(min(len(u), N)):
            if u[i] == 0: continue
            for j in range(min(len(v), N - i)):
                res[i + j] = (res[i + j] + u[i] * v[j]) % p
        return res
    def compose_trunc(P, Q):
        # P(Q(t)) mod t^N
        res = [0] * N
        qp = [1] + [0] * (N - 1)
        for k in range(min(len(P), N)):
            c = P[k]
            if c:
                for i in range(N):
                    res[i] = (res[i] + c * qp[i]) % p
            qp = mul_trunc(qp, Q)
        return res
    G = [0] * N
    inv_f1 = pow(F[1], -1, p)
    G[1] = inv_f1
    for k in range(2, N):
        cur = compose_trunc(F, G)
        G[k] = (-cur[k] * inv_f1) % p
    check = compose_trunc(F, G)
    assert check == [0, 1] + [0] * (N - 2)
    return G

def solve_A19(obs):
    from sympy.ntheory.residue_ntheory import sqrt_mod
    p = obs['p']
    M = obs['M']
    n = len(M)
    eigs = obs['eigenvalues']
    cols = []
    sqrts = []
    for lam in eigs:
        A = [[(M[i][j] - (lam if i == j else 0)) % p for j in range(n)] for i in range(n)]
        ns = lib.mod_nullspace(A, p)
        assert len(ns) == 1
        cols.append(ns[0])
        sqrts.append(min(sqrt_mod(lam, p, all_roots=True)))
    P = [[cols[j][i] for j in range(n)] for i in range(n)]
    P_inv = mod_mat_inv(P, p)
    PD = [[(P[i][j] * sqrts[j]) % p for j in range(n)] for i in range(n)]
    R = lib.mod_matmul(PD, P_inv, p)
    assert lib.mod_matmul(R, R, p) == M
    assert lib.mod_matmul(R, M, p) == lib.mod_matmul(M, R, p)
    return [x for row in R for x in row]

def solve_A20(obs):
    from collections import Counter
    rem = Counter(obs['pair_sums'])
    x = [obs['minimum']]
    while len(x) < 9:
        s = min(rem.keys())
        nxt = s - x[0]
        assert nxt > x[-1]
        for prev in x:
            ps = prev + nxt
            assert rem[ps] > 0
            rem[ps] -= 1
            if rem[ps] == 0:
                del rem[ps]
        x.append(nxt)
    assert not rem
    assert x[-1] == obs['maximum']
    assert sum(x) == obs['total']
    return x

def solve_A21(obs):
    p = obs['p']
    A, B, U, V = obs['A'], obs['B'], obs['U'], obs['V']
    A_inv = mod_mat_inv(A, p)
    B_inv = mod_mat_inv(B, p)
    X = lib.mod_matmul(lib.mod_matmul(A_inv, U, p), B_inv, p)
    assert lib.mod_matmul(lib.mod_matmul(B, X, p), A, p) == V
    return [x for row in X for x in row]

def solve_A22(obs):
    from sympy.ntheory.modular import crt
    mods, rems = [], []
    for p, q, g, y in obs['rows']:
        cur = 1
        found = None
        for r in range(q):
            if cur == y:
                found = r
                break
            cur = (cur * g) % p
        assert found is not None
        mods.append(q)
        rems.append(found)
    val, _ = crt(mods, rems)
    return int(val)

def solve_A23(obs):
    p = obs['p']
    poly = obs['polynomial']
    factors = []
    for c0 in range(p):
        for c1 in range(p):
            q = [c0, c1, 1]
            _, r = poly_divmod_mod(poly, q, p)
            if r == [0]:
                # verify irreducible (no roots in F_p)
                if not any(poly_eval_mod(q, x, p) == 0 for x in range(p)):
                    factors.append(q)
    assert len(factors) == 7
    return sorted(factors)

def solve_A24(obs):
    p = obs['p']
    rows = obs['rows']
    # Recover A from exact col 1
    eqs = [[pow(r[0], j, p) for j in range(8)] for r in rows[:8]]
    rhs = [r[1] % p for r in rows[:8]]
    A = lib.mod_solve(eqs, rhs, p)
    assert all(poly_eval_mod(A, r[0], p) == r[1] % p for r in rows)
    # Recover C = B + k*A via Berlekamp-Welch (d=7, e=6, n=24)
    samples = [(r[0], r[2]) for r in rows]
    C = berlekamp_welch(samples, d=7, e=6, p=p)
    C = C + [0] * (8 - len(C))
    errs = sum(1 for x, y in samples if poly_eval_mod(C, x, p) != y)
    assert errs == 6
    idx, b_val = obs['B_anchor']
    k = ((C[idx] - b_val) * pow(A[idx], -1, p)) % p
    B = [(C[i] - k * A[i]) % p for i in range(8)]
    return [k, A, B]

def solve_A25(obs):
    from itertools import product
    p = obs['p']
    rows = obs['rows']
    e1 = berlekamp_welch([(r[0], r[1]) for r in rows], d=3, e=4, p=p)
    e2 = berlekamp_welch([(r[0], r[2]) for r in rows], d=6, e=4, p=p)
    e3 = berlekamp_welch([(r[0], r[3]) for r in rows], d=9, e=4, p=p)
    # Verify exactly 4 bad rows
    bad = 0
    for x, s1, s2, s3 in rows:
        if (poly_eval_mod(e1, x, p) != s1 or
            poly_eval_mod(e2, x, p) != s2 or
            poly_eval_mod(e3, x, p) != s3):
            bad += 1
    assert bad == 4, f"Expected 4 bad rows, got {bad}"
    # Find roots of T^3 - e1(x)*T^2 + e2(x)*T - e3(x) for x in 0..18
    def roots_at(x):
        c1, c2, c3 = poly_eval_mod(e1, x, p), poly_eval_mod(e2, x, p), poly_eval_mod(e3, x, p)
        return [t for t in range(p) if (t**3 - c1*t**2 + c2*t - c3) % p == 0]
    root_sets = [set(roots_at(x)) for x in range(19)]
    # Precompute inverse Vandermonde for x = 0,1,2,3
    V = [[pow(x, j, p) for j in range(4)] for x in range(4)]
    V_inv = mod_mat_inv(V, p)
    def interp(ys):
        return [sum(V_inv[i][j] * ys[j] for j in range(4)) % p for i in range(4)]
    found = []
    for r0 in sorted(root_sets[0]):
        for r1, r2, r3 in product(root_sets[1], root_sets[2], root_sets[3]):
            f = interp([r0, r1, r2, r3])
            if all(poly_eval_mod(f, x, p) in root_sets[x] for x in range(4, 19)):
                found.append(f)
    assert len(found) == 3, f"Expected 3 polys, got {len(found)}"
    # Verify exact match of elementary symmetric sums on all x=0..18
    for x in range(19):
        vs = [poly_eval_mod(f, x, p) for f in found]
        assert sum(vs) % p == poly_eval_mod(e1, x, p)
        assert (vs[0]*vs[1] + vs[0]*vs[2] + vs[1]*vs[2]) % p == poly_eval_mod(e2, x, p)
        assert (vs[0]*vs[1]*vs[2]) % p == poly_eval_mod(e3, x, p)
    return sorted(found, key=lambda f: f[0])

def solve_A26(obs):
    p = obs['p']
    P, Q = obs['P'], obs['Q']
    matches = []
    for s in range(p):
        if all(poly_eval_mod(Q, t, p) == poly_eval_mod(P, (t + s) % p, p) for t in range(len(P) + 2)):
            matches.append(s)
    assert len(matches) == 1
    s = matches[0]
    return [s, poly_eval_mod(P, s, p), poly_eval_mod(P, (2 * s) % p, p), poly_eval_mod(Q, 1, p)]

def solve_A27(obs):
    p = obs['p']
    F = obs['F']
    Q, R = obs['Q'], obs['R']
    L = max(len(Q), len(R))
    D = [((Q[i] if i < len(Q) else 0) - (R[i] if i < len(R) else 0)) % p for i in range(L)]
    A, B = F[:], D[:]
    while B != [0]:
        _, r = poly_divmod_mod(A, B, p)
        A, B = B, r
    inv = pow(A[-1], -1, p)
    G = [(x * inv) % p for x in A]
    assert len(G) == 5
    return G

def solve_A28(obs):
    import random
    p = obs['p']
    A, B, C, D = obs['A'], obs['B'], obs['C'], obs['D']
    n = len(A)
    # Check rank of C
    _, pivots = lib.mod_rref(C, p)
    if len(pivots) == n:
        X = lib.mod_matmul(mod_mat_inv(C, p), D, p)
        AXA = lib.mod_matmul(lib.mod_matmul(A, X, p), A, p)
        wrong = sum(1 for i in range(n) for j in range(n) if AXA[i][j] != B[i][j])
        assert wrong == 7
        return X
    # General case: C*X = D is exact, parameterize X column-by-column or flat (36 vars)
    # Build linear eqs for C*X = D
    aug = []
    for i in range(n):
        for j in range(n):
            row = [0] * (n * n + 1)
            for k in range(n):
                row[k * n + j] = (row[k * n + j] + C[i][k]) % p
            row[n * n] = D[i][j] % p
            aug.append(row)
    M, pivots = lib.mod_rref(aug, p)
    piv_set = set(pivots)
    free = [c for c in range(n * n) if c not in piv_set]
    x0 = [0] * (n * n)
    for r, pc in enumerate(pivots):
        x0[pc] = M[r][n * n]
    basis = []
    for fcol in free:
        v = [0] * (n * n)
        v[fcol] = 1
        for r, pc in enumerate(pivots):
            v[pc] = (-M[r][fcol]) % p
        basis.append(v)
    def to_mat(vec):
        return [vec[i * n:(i + 1) * n] for i in range(n)]
    X0 = to_mat(x0)
    AX0A = lib.mod_matmul(lib.mod_matmul(A, X0, p), A, p)
    AKAs = [lib.mod_matmul(lib.mod_matmul(A, to_mat(v), p), A, p) for v in basis]
    m = len(basis)
    rng = random.Random(0)
    entries = [(i, j) for i in range(n) for j in range(n)]
    for _ in range(2000):
        samp = rng.sample(entries, m)
        eqs = [[AKAs[t][i][j] for t in range(m)] for i, j in samp]
        rhs = [(B[i][j] - AX0A[i][j]) % p for i, j in samp]
        alphas = lib.mod_solve(eqs, rhs, p)
        if alphas is None:
            continue
        # Check number of wrong entries in B
        wrong = 0
        for i, j in entries:
            val = (AX0A[i][j] + sum(alphas[t] * AKAs[t][i][j] for t in range(m))) % p
            if val != B[i][j]:
                wrong += 1
                if wrong > 7:
                    break
        if wrong == 7:
            xvec = [(x0[idx] + sum(alphas[t] * basis[t][idx] for t in range(m))) % p for idx in range(n * n)]
            return to_mat(xvec)
    raise ValueError("A28 not solved")

def solve_A29(obs):
    p = obs['p']
    A, B = obs['A'], obs['B']
    n = len(A)
    diag_A = {A[i][i]: i for i in range(n)}
    assert len(diag_A) == n
    perm = [diag_A[B[i][i]] for i in range(n)]
    w = [0] * n
    w[0] = 1
    for j in range(1, n):
        # B[0][j] = w[0] * A[perm[0]][perm[j]] / w[j]
        w[j] = (w[0] * A[perm[0]][perm[j]] * pow(B[0][j], -1, p)) % p
    # Verify B[i][j] == w[i] * A[perm[i]][perm[j]] / w[j]
    for i in range(n):
        for j in range(n):
            assert (B[i][j] * w[j]) % p == (w[i] * A[perm[i]][perm[j]]) % p
    return [perm, w]

def solve_A30(obs):
    p = obs['p']
    rows = obs['rows']
    eqs = [[pow(r[0], j, p) for j in range(4)] for r in rows[:4]]
    rhs = [r[1] % p for r in rows[:4]]
    F = lib.mod_solve(eqs, rhs, p)
    assert all(poly_eval_mod(F, r[0], p) == r[1] % p for r in rows)
    x0 = rows[0][0]
    fr = obs['first_relabel']
    matches = []
    for a in range(p):
        b = (fr - a * x0) % p
        if all(poly_eval_mod(F, (a * x + b) % p, p) == y2 % p for x, _, y2 in rows):
            matches.append((a, b))
    assert len(matches) == 1
    a, b = matches[0]
    return [a, b, F]

def solve_A31(obs):
    sol = lib.mod_solve(obs['rows'], obs['right'], obs['p'])
    assert sol is not None
    return sol

def solve_A32(obs):
    p = obs['p']
    rows = obs['rows']
    F = berlekamp_welch(rows, d=7, e=6, p=p)
    F = F + [0] * (8 - len(F))
    bad = [i for i, (x, y) in enumerate(rows) if poly_eval_mod(F, x, p) != y]
    assert len(bad) == 6
    return [F, bad]

def solve_A33(obs):
    p = obs['p']
    ps = [0] + [t % p for t in obs['moments']]
    n = len(obs['moments'])
    e = [0] * (n + 1)
    e[0] = 1
    for k in range(1, n + 1):
        s = 0
        for i in range(1, k + 1):
            term = (e[k - i] * ps[i]) % p
            if (i - 1) % 2 == 1:
                term = -term
            s = (s + term) % p
        e[k] = (s * pow(k, -1, p)) % p
    coeffs = [(((-1) ** (n - m)) * e[n - m]) % p for m in range(n + 1)]
    idxs = [i for i, v in enumerate(obs['items']) if poly_eval_mod(coeffs, v, p) == 0]
    assert len(idxs) == n
    for k in range(1, n + 1):
        assert sum(pow(obs['items'][i], k, p) for i in idxs) % p == ps[k]
    return idxs

def solve_A34(obs):
    p = obs['p']
    h, y = obs['h'], obs['y']
    n = len(h)
    M = [[h[(i - j) % n] % p for j in range(n)] for i in range(n)]
    sol = lib.mod_solve(M, y, p)
    assert sol is not None
    return sol

def solve_A35(obs):
    p = obs['p']
    m = obs['moments']
    s = obs['support_size']
    H = [[m[k + i] % p for i in range(s)] for k in range(s)]
    rhs = [(-m[k + s]) % p for k in range(s)]
    c = lib.mod_solve(H, rhs, p)
    poly = c + [1]
    xs = sorted(x for x in range(p) if poly_eval_mod(poly, x, p) == 0)
    assert len(xs) == s
    V = [[pow(x, k, p) for x in xs] for k in range(s)]
    ws = lib.mod_solve(V, m[:s], p)
    for k in range(len(m)):
        assert sum(w * pow(x, k, p) for x, w in zip(xs, ws)) % p == m[k] % p
    return [[x, w] for x, w in zip(xs, ws)]

def solve_A36(obs):
    p = obs['p']
    st = obs['states']
    n = len(st[0])
    A = [st[t][:] for t in range(n)]
    M = []
    for i in range(n):
        rhs = [st[t + 1][i] for t in range(n)]
        row = lib.mod_solve(A, rhs, p)
        assert row is not None
        M.append(row)
    for t in range(len(st) - 1):
        for i in range(n):
            assert sum(M[i][j] * st[t][j] for j in range(n)) % p == st[t + 1][i] % p
    return [x for row in M for x in row]

def solve_A37(obs):
    p = obs['p']
    S, T = obs['S'], obs['T']
    n = len(S)
    A = [0] * n
    B = [0] * n
    A[0] = obs['A0'] % p
    B[0] = (S[0] - A[0]) % p
    assert (A[0] * B[0]) % p == T[0] % p
    diff = (B[0] - A[0]) % p
    assert diff != 0
    inv_d = pow(diff, -1, p)
    for k in range(1, n):
        known = sum(A[i] * B[k - i] for i in range(1, k)) % p
        # T[k] = known + A[0]*S[k] + A[k]*(B[0] - A[0])
        A[k] = ((T[k] - known - A[0] * S[k]) * inv_d) % p
        B[k] = (S[k] - A[k]) % p
    # Verify full product
    prod = [0] * (2 * n - 1)
    for i in range(n):
        for j in range(n):
            prod[i + j] = (prod[i + j] + A[i] * B[j]) % p
    assert prod == [x % p for x in T]
    return [A, B]

def solve_A38(obs):
    p = obs['p']
    P, Q = obs['P'], obs['Q']
    s = (Q[1] * pow(P[1], -1, p)) % p
    for k in range(len(P)):
        assert (P[k] * pow(s, k, p)) % p == Q[k] % p
    return [s, [poly_eval_mod(P, (s * i) % p, p) for i in range(1, 8)]]

def solve_A39(obs):
    p = obs['p']
    vals = obs['values']
    n = len(vals)
    V = [[pow(x, j, p) for j in range(n)] for x in range(n)]
    coeffs = lib.mod_solve(V, vals, p)
    t = obs['t']
    vt = poly_eval_mod(coeffs, t, p)
    dcoeffs = [(j * coeffs[j]) % p for j in range(1, n)]
    vpt = poly_eval_mod(dcoeffs, t, p)
    ws = sum(w * c for w, c in zip(obs['weights'], coeffs)) % p
    return [vt, vpt, ws]

def solve_A40(obs):
    p = obs['p']
    A, B, C = obs['A'], obs['B'], obs['C']
    n = len(A)
    eqs, rhs = [], []
    for i in range(n):
        for j in range(n):
            row = [0] * (n * n)
            for k in range(n):
                row[k * n + j] = (row[k * n + j] + A[i][k]) % p
                row[i * n + k] = (row[i * n + k] + B[k][j]) % p
            eqs.append(row)
            rhs.append(C[i][j] % p)
    sol = lib.mod_solve(eqs, rhs, p)
    assert sol is not None
    return [sol[i * n:(i + 1) * n] for i in range(n)]

def solve_A41(obs):
    p = obs['p']
    A = obs['A']
    n = len(A)
    AT = [[A[j][i] for j in range(n)] for i in range(n)]
    D = lib.mod_matmul(A, AT, p)
    v = lib.mod_solve(D, obs['output'], p)
    assert v is not None
    q = sum(v[i] * obs['output'][i] for i in range(n)) % p
    return [v, q]

def solve_A42(obs):
    p = obs['p']
    rows = obs['rows']
    V = [[pow(r[0], j, p) for j in range(7)] for r in rows[:7]]
    F = lib.mod_solve(V, [r[1] for r in rows[:7]], p)
    assert all(poly_eval_mod(F, r[0], p) == r[1] % p for r in rows)
    (x1, y1), (x2, y2) = obs['anchors']
    b = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
    a = (y1 - b * x1) % p
    assert all(poly_eval_mod(F, (a + b * r[0]) % p, p) == r[2] % p for r in rows)
    qres = [poly_eval_mod(F, (a + b * q) % p, p) for q in obs['query']]
    return [a, b, qres]

def solve_A43(obs):
    p = obs['p']
    n = obs['positions']
    eqs, rhs = [], []
    for i, j, s in obs['rows']:
        row = [0] * n
        row[i] = (row[i] + 1) % p
        row[j] = (row[j] + 1) % p
        eqs.append(row)
        rhs.append(s % p)
    sol = lib.mod_solve(eqs, rhs, p)
    assert sol is not None
    return sol

def solve_A44(obs):
    p = obs['p']
    A, B, D = obs['A'], obs['B'], obs['D']
    n = len(A)
    AB = lib.mod_matmul(A, B, p)
    R = [[(D[i][j] - AB[i][j]) % p for j in range(n)] for i in range(n)]
    v = R[0][:]
    nz = next(j for j in range(n) if v[j] != 0)
    inv_v = pow(v[nz], -1, p)
    u = [(R[i][nz] * inv_v) % p for i in range(n)]
    assert u[0] == 1
    for i in range(n):
        for j in range(n):
            assert (u[i] * v[j]) % p == R[i][j]
    return [u, v]

SOLVERS = {
    'A01': lib.solve_A01,
    'A02': solve_A02,
    'A03': solve_A03,
    'A04': solve_A04,
    'A05': solve_A05,
    'A06': solve_A06,
    'A07': solve_A07,
    'A08': solve_A08,
    'A09': solve_A09,
    'A10': solve_A10,
    'A11': solve_A11,
    'A12': solve_A12,
    'A13': solve_A13,
    'A14': solve_A14,
    'A15': solve_A15,
    'A16': solve_A16,
    'A17': solve_A17,
    'A18': solve_A18,
    'A19': solve_A19,
    'A20': solve_A20,
    'A21': solve_A21,
    'A22': solve_A22,
    'A23': solve_A23,
    'A24': solve_A24,
    'A25': solve_A25,
    'A26': solve_A26,
    'A27': solve_A27,
    'A28': solve_A28,
    'A29': solve_A29,
    'A30': solve_A30,
    'A31': solve_A31,
    'A32': solve_A32,
    'A33': solve_A33,
    'A34': solve_A34,
    'A35': solve_A35,
    'A36': solve_A36,
    'A37': solve_A37,
    'A38': solve_A38,
    'A39': solve_A39,
    'A40': solve_A40,
    'A41': solve_A41,
    'A42': solve_A42,
    'A43': solve_A43,
    'A44': solve_A44,
}

def main():
    cache = load_cache()
    # Page 1
    page = lib.DATA['first_experiment']
    pnum = 1
    while True:
        pid = page['id']
        if pnum in cache:
            res = cache[pnum]
        elif pid in SOLVERS:
            res = SOLVERS[pid](page['observations'])
            cache[pnum] = res
            save_cache(cache)
            print(f"[+] Solved {pnum:02d} {pid} ({page['record']})")
        else:
            print(f"\n=== UNSOLVED PAGE {pnum:02d}: {pid} - {page['record']} ===")
            print("Spec:", page['specification'])
            print("Obs:", json.dumps(page['observations'], indent=2))
            return
        next_num = pnum + 1
        if next_num not in lib.SEALED:
            print(f"All pages solved? Next {next_num} not in SEALED.")
            return
        if next_num == 45:
            token = lib.decrypt_page(45, res).decode('ascii')
            print(f"\n[!!!] PAGE 45 TOKEN: {token!r}")
            raw = lib.decrypt_archive(token)
            out_path = lib.DATA['sealed_archive']['descriptor']['filename']
            with open(out_path, 'wb') as f:
                f.write(raw)
            print(f"[!!!] Wrote archive to {out_path} ({len(raw)} bytes)")
            return
        page = lib.decrypt_json_page(next_num, res)
        pnum = next_num

if __name__ == '__main__':
    main()
