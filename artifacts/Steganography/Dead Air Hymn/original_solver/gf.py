def gauss_solve(A, b, p):
    """Solve A x = b mod p. Returns x or None if singular/inconsistent."""
    m = len(A)
    n = len(A[0])
    M = [([v % p for v in A[i]] + [b[i] % p]) for i in range(m)]
    pivots = []
    r = 0
    for c in range(n):
        piv = None
        for i in range(r, m):
            if M[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], p - 2, p)
        row = M[r]
        for j in range(c, n + 1):
            row[j] = (row[j] * inv) % p
        for i in range(m):
            if i != r and M[i][c] != 0:
                fac = M[i][c]
                mrow = M[i]
                for j in range(c, n + 1):
                    mrow[j] = (mrow[j] - fac * row[j]) % p
        pivots.append(c)
        r += 1
        if r == m:
            break
    for i in range(r, m):
        if M[i][n] != 0:
            return None
    x = [0] * n
    for i, c in enumerate(pivots):
        x[c] = M[i][n]
    return x

def poly_eval(coeffs, x, p):
    val = 0
    for c in reversed(coeffs):
        val = (val * x + c) % p
    return val

def poly_trim(a, p):
    a = [x % p for x in a]
    while a and a[-1] == 0:
        a.pop()
    return a

def poly_divmod(a, b, p):
    a = poly_trim(a, p)
    b = poly_trim(b, p)
    if not b:
        raise ZeroDivisionError
    q = [0] * max(0, len(a) - len(b) + 1)
    inv_b = pow(b[-1], p - 2, p)
    while len(a) >= len(b):
        coef = (a[-1] * inv_b) % p
        shift = len(a) - len(b)
        q[shift] = coef
        for i in range(len(b)):
            a[shift + i] = (a[shift + i] - coef * b[i]) % p
        a = poly_trim(a, p)
    return q, a

def berlekamp_welch(points, deg, max_err, p):
    """Recover polynomial of degree <= deg from points (x, y) with <= max_err errors mod p.
    Returns (coeffs_len_deg+1, bad_indices) or None."""
    # Q(x) = E(x)*P(x) has degree <= deg + e, E(x) monic of degree e
    # Try e from max_err down to 0
    for e in range(max_err, -1, -1):
        # Unknowns: Q[0..deg+e], E[0..e-1]
        nq = deg + e + 1
        A = []
        b = []
        for x, y in points:
            row = [pow(x, k, p) for k in range(nq)]
            for k in range(e):
                row.append((-y * pow(x, k, p)) % p)
            A.append(row)
            b.append((y * pow(x, e, p)) % p)
        sol = gauss_solve(A, b, p)
        if sol is None:
            continue
        Q = sol[:nq]
        E = sol[nq:] + [1]
        P, rem = poly_divmod(Q, E, p)
        if rem or len(P) > deg + 1:
            continue
        P = P + [0] * (deg + 1 - len(P))
        bad = [i for i, (x, y) in enumerate(points) if poly_eval(P, x, p) != y % p]
        if len(bad) <= max_err:
            return P, bad
    return None

def poly_from_points(points, deg, p):
    A = [[pow(x, k, p) for k in range(deg + 1)] for x, _ in points]
    b = [y % p for _, y in points]
    return gauss_solve(A, b, p)
