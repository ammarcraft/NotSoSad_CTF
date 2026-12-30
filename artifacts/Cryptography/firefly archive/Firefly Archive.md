# BYPASS CTF 2026 — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Firefly Archive | Cryptography *(inferred from challenge structure; explicit category label not provided in prompt)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}`) | Verbatim terminal outputs, HMAC verification (`MAC match: True`), complete solver scripts (`extract_jets.py`, `solve_cremona.py`) |

> **Note on platform acceptance:** The conversation contains cryptographic verification via the challenge's built-in HMAC (`MAC match: True`) and a well-formed plaintext flag matching `BYPASS_CTF{...}`. No evidence of submission or acceptance on the competition scoreboard platform is present in this conversation.

---

## B. Category-wise Technical Writeups

# Cryptography

## 1. Firefly Archive

### Challenge Description

> Firefly Archive
> 200
> Author: jasuskixd
> Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- `firefly-archive.zip` containing:
  - `challenge.py` (6,259 bytes) — archive generation, geometry, 2-jet transformation, and moment encoding logic
  - `jet_spec.py` (2,568 bytes) — finite field arithmetic $\mathbb{F}_p[i]$, key derivation (`key_for`), and authenticated encryption (`seal`)
  - `instance.json` (12,384 bytes) — challenge instance (`format: "jet-switch-1"`, `vellum`, `glass`, and `seal`)

*(Note: An unrelated file `The_Shifting_Transmission.avi` was also present in the initial workspace directory but was not part of `firefly-archive.zip` and was not analyzed in this conversation.)*

### Solution

#### Challenge Overview

The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \mathbb{F}_p[i]$, where $p = 2^{31} - 1 = 2147483647$. Both archives share the same underlying 21 intersection points and first-order slopes, but differ in their second-order curvatures (`curve_a` vs. `curve_b`). Before encoding `glass`, a secret $\mathbb{F}_p$-rational quadratic Cremona transformation $T = L \circ Q \circ R$ is applied to its 2-jets.

The objective is to:
1. Recover all 21 2-jets $(x, y, \text{slope}, \text{curve})$ from both `vellum` and `glass`.
2. Recover the Cremona chart change $T$ (up to chart equivalence) to pull the `glass` jets back into `vellum`'s coordinate chart.
3. Compute the curvature differences `curve_b - curve_a` at all 21 points to derive the key and decrypt the flag.

#### Tools Used

- Python 3.14.10
- Standard library modules: `json`, `math`, `random`, `itertools`, `hashlib`, `hmac`, `struct`, `pathlib`, `dataclasses`
- `unzip` (for extracting `firefly-archive.zip`)
- `numpy` 2.4.6 *(checked for availability during setup, not used by the final solver scripts)*
- Challenge helper modules: `jet_spec.py`, `challenge.py`

#### Initial Observations

Inspection of `firefly-archive.zip` and its extracted files revealed:

1. **Field and parameters (`jet_spec.py`):**
   - Prime $p = 2147483647 = 2^{31} - 1 \equiv 3 \pmod 4$, so $K = \mathbb{F}_p[i]$ with $i^2 = -1$ is the quadratic extension field $\mathbb{F}_{p^2}$.
   - `DEGREE = 25`, `LINES = 7`, `POINTS = 7 * 6 // 2 = 21`.
   - Note: The docstring of `key_for` mentions `"all 15 intersections"`, whereas the actual constant in `jet_spec.py` is `POINTS = 21`.
2. **Underlying geometry (`challenge.py:geometry`):**
   - 7 lines in the plane: 3 complex-conjugate pairs over $K$ and 1 rational line over $\mathbb{F}_p$.
   - Their $\binom{7}{2} = 21$ pairwise intersections have distinct $x$-coordinates and form a Galois-invariant set consisting of 3 $\mathbb{F}_p$-rational points (intersections of each conjugate pair with itself) and 9 conjugate pairs (18 non-rational points).
3. **2-jet construction (`challenge.py:make_jets`):**
   - Archives A (`vellum`) and B (`glass`) share the exact same points $(x, y)$ and slopes `slope`, differing only in curvature (`curve_a` vs. `curve_b`).
   - The flag key is computed by `key_for(records)` over `records = [(x, y, b[x, y][3] - a[x, y][3]) for x, y in points]` sorted by `(x.pair(), y.pair())`.
4. **Cremona transformation (`challenge.py:change_chart`):**
   - `glass` transforms every jet via $T = L \circ Q \circ R$, where $L, R \in \mathrm{PGL}_3(\mathbb{F}_p)$ and $Q$ is the standard Cremona involution $[u:v:1] \mapsto [v:u:uv]$.
   - Under $T$, the 7 lines in chart A become 7 conics in chart B that all pass through the 3 $\mathbb{F}_p$-rational base points of $T^{-1}$.
5. **Moment encoding (`challenge.py:encode`):**
   - Each jet $(x, y, s, c)$ defines truncated power series $X(t) = x + t$ and $Y(t) = y + st + ct^2 \pmod{t^3}$.
   - For all monomials $x^a y^b$ with $a + b \le 25$, the archive stores:
     $$\text{coeff}[a, b] = \binom{25}{a}\binom{25-a}{b} \cdot \Lambda(x^a y^b) \bmod p$$
     where $\Lambda$ is a Galois-invariant weighted functional over the 21 jets with nonzero top-order weights $w_2 \ne 0$:
     $$\Lambda(F) = \sum_{j=1}^{21} \left( w_{j,0} f_{j,0} + w_{j,1} f_{j,1} + w_{j,2} f_{j,2} \right)$$
     and $F(x_j+t, y_j+s_j t+c_j t^2) \equiv f_{j,0} + f_{j,1} t + f_{j,2} t^2 \pmod{t^3}$.

#### Technical Analysis

1. **Jet recovery via Catalecticant (Hankel) matrices:**
   Because $\Lambda$ vanishes on the ideal $I_Z$ of the length-$63$ fat-jet scheme $Z = \bigcup_{j=1}^{21} \mathcal{J}_j$, the Catalecticant matrix $H_{d_1, d_2}[m_1, m_2] = \Lambda(m_1 m_2)$ for $d_1 + d_2 \le 25$ has rank at most $63$. Choosing $d_1 = 11$ ($\binom{13}{2} = 78$ rows) and $d_2 = 12$ ($\binom{14}{2} = 91$ columns) gives $d_1 + d_2 + 1 = 24 \le 25$ and yields exact rank $63$ for both archives.

   Selecting a $63 \times 63$ invertible submatrix $H[R, C]$ defines a basis for the quotient algebra $A = \mathbb{F}_p[x, y]/I_Z$, allowing direct computation of the multiplication operators:
   $$M_x = H[R, C]^{-1} H[R, xC], \qquad M_y = H[R, C]^{-1} H[R, yC]$$
   Since all 21 points have distinct $x$-coordinates and each length-3 jet acts as a $3 \times 3$ Jordan block for $M_x$ with eigenvalue $x_j$:
   - The square-free part of the characteristic polynomial $\chi(M_x) / \gcd(\chi(M_x), \chi'(M_x))$ equals $\prod_{j=1}^{21}(T - x_j)$, which factors over $\mathbb{F}_p$ into 3 linear factors and 9 irreducible quadratics.
   - On each 3D generalized eigenspace $E_j = \ker((M_x - x_j I)^3)$, letting $t = M_x - x_j I$, the operator $M_y$ satisfies:
     $$M_y|_{E_j} = y_j I + s_j t + c_j t^2$$
     Picking $v \in E_j$ with $t^2 v \ne 0$ and solving $M_y v = y_j v + s_j (tv) + c_j (t^2 v)$ recovers $(y_j, s_j, c_j)$ uniquely.

2. **Cremona recovery via conics and Galois-equivariant line matching:**
   - The 7 lines in `vellum` map to 7 conics in `glass`, all passing through the 3 rational base points of $T^{-1}$ in $\mathbb{P}^2(\mathbb{F}_p)$.
   - The real and imaginary parts of any non-rational conic are two $\mathbb{F}_p$-rational conics passing through all 3 base points. Intersecting them via a degenerate conic in their pencil $\det(M_1 + t M_2) = 0$ yields 4 intersection points; filtering to those lying on all 7 conics identifies the exact 3 rational base points.
   - Placing those 3 base points as the columns of $L_0$ leaves a diagonal scaling factor absorbed into $R$ after applying $Q$. Thus, applying $Q \circ L_0^{-1}$ to the `glass` jets yields a chart `B'` related to `vellum` by a single projective transformation $S \in \mathrm{PGL}_3(\mathbb{F}_p)$.
   - Because each chart has 1 rational line and 3 conjugate pairs of lines, there are only $3! \times 2^3 = 48$ Galois-equivariant matchings of 4 lines in general position. Solving for $S$ across these 48 candidates and checking which $S$ is defined over $\mathbb{F}_p$ and maps all 21 points of `vellum` into `B'` recovers $S$ exactly.
   - Applying $S^{-1}$ to the `B'` jets pulls `glass` back into chart A, where all 21 points and slopes match `vellum` identically and the curvature differences yield the encryption key.

#### Solution Walkthrough

1. **Inspect workspace and extract the archive:**

   ```bash
   ls -la; unzip -l /home/gulshan/.gemini/antigravity/brain/9747611f-c885-4215-b69c-faedf4d83fb0/.user_uploaded/media_1798321089607_1aef7da3.zip
   ```

   Output confirmed the three files (`challenge.py`, `jet_spec.py`, `instance.json`), which were extracted to `scratch/firefly/`:

   ```bash
   mkdir -p /home/gulshan/.gemini/antigravity/brain/9747611f-c885-4215-b69c-faedf4d83fb0/scratch/firefly && unzip -o /home/gulshan/.gemini/antigravity/brain/9747611f-c885-4215-b69c-faedf4d83fb0/.user_uploaded/media_1798321089607_1aef7da3.zip -d /home/gulshan/.gemini/antigravity/brain/9747611f-c885-4215-b69c-faedf4d83fb0/scratch/firefly
   ```

2. **Check available Python environment:**

   ```bash
   python3 --version && python3 -c "import numpy; print('numpy', numpy.__version__)" && which sage || true
   ```

   Output:

   ```text
   Python 3.14.10
   numpy 2.4.6
   ```

3. **Extract all 21 2-jets from both `vellum` and `glass` (`extract_jets.py`):**

   We built `extract_jets.py` to unscale the moments, form the $78 \times 91$ Catalecticant matrix $H_{11,12}$, compute $M_x$ and $M_y$, factor the square-free characteristic polynomial of $M_x$ via Cantor-Zassenhaus, and extract $(y_j, s_j, c_j)$ from each 3D generalized eigenspace (asserting exact agreement on $tv$ and $t^2 v$).

   ```bash
   python3 /home/gulshan/.gemini/antigravity/brain/9747611f-c885-4215-b69c-faedf4d83fb0/scratch/firefly/extract_jets.py
   ```

   Output (duration: 30s):

   ```text
   Processing vellum (A)...
     d1=11, d2=12: shape=(78, 91), rank=63
     charpoly degree = 63
     square-free degree = 21
     irreducible degrees = [1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2]
     Successfully extracted and verified all 21 jets!
   Processing glass (B)...
     d1=11, d2=12: shape=(78, 91), rank=63
     charpoly degree = 63
     square-free degree = 21
     irreducible degrees = [1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2]
     Successfully extracted and verified all 21 jets!
   Saved jets.json
   ```

4. **Recover the Cremona transformation, align charts, and decrypt (`solve_cremona.py`):**

   We built `solve_cremona.py` to:
   - Recover the 7 lines in `vellum` and the 7 conics in `glass`.
   - Intersect the real and imaginary parts of a non-rational conic using the cubic discriminant polynomial $\det(M_1 + t M_2) = 0$ and verify the 3 common rational base points on all 7 conics.
   - Apply $Q \circ L_0^{-1}$ to `glass` to obtain the linearized chart `B'` with 7 lines.
   - Search the 48 Galois-equivariant line matchings to recover $S \in \mathrm{PGL}_3(\mathbb{F}_p)$.
   - Pull `glass` jets back by $S^{-1}$, verify all 21 points and slopes match `vellum`, compute `key_for(records)`, verify the HMAC, and XOR-decrypt the flag.

   ```bash
   python3 /home/gulshan/.gemini/antigravity/brain/9747611f-c885-4215-b69c-faedf4d83fb0/scratch/firefly/solve_cremona.py
   ```

   Output (duration: 18s):

   ```text
   Finding lines in A...
     found 7 lines in A
   Finding conics in B...
     rational points: 3, conjugate pairs: 9
     rational conics found: 1
     total conics found: 7
     rational conics: 1, non-rational: 6
     cubic roots in F_p: 3
     conic intersection points (4): [(1, 0, 2032020621, 0, 1567643502, 0), (1, 0, 1665910151, 0, 1995725407, 0), (1, 0, 921527817, 0, 102000969, 0), (1, 0, 1521305260, 0, 1591444399, 0)]
     verified base points on all 7 conics: 3
   Applying Q o L0^{-1} to jets_b...
     found 7 lines in B' = Q(L0^-1(B))
   Searching over 48 Galois-equivariant line matchings for S in PGL_3(F_p)...
   Found S in PGL_3(F_p)!
   All 21 points and slopes match EXACTLY between archive A and pulled-back archive B!
   MAC match: True
   FLAG: BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}
   ```

#### Solution Script / Proof of Concept

##### `extract_jets.py`

```python
import json
import math
import random
from pathlib import Path
from jet_spec import K, P, DEGREE, POINTS

ZERO = K(0)
ONE = K(1)

def load_moments(entries):
    moments = {}
    for a, b, c in entries:
        scale = (math.comb(DEGREE, a) * math.comb(DEGREE - a, b)) % P
        moments[(a, b)] = (c * pow(scale, -1, P)) % P
    return moments

def monomials_upto(d):
    return [(a, b) for s in range(d + 1) for a in range(s + 1) for b in [s - a]]

def mat_rank_and_pivots_mod_p(mat):
    """Gaussian elimination mod P. Returns (rank, pivot_cols)."""
    nrows = len(mat)
    ncols = len(mat[0])
    A = [row[:] for row in mat]
    pivots = []
    r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if A[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        A[r], A[piv] = A[piv], A[r]
        inv = pow(A[r][c], -1, P)
        row_r = A[r]
        for j in range(c, ncols):
            row_r[j] = (row_r[j] * inv) % P
        for i in range(r + 1, nrows):
            factor = A[i][c]
            if factor != 0:
                row_i = A[i]
                for j in range(c, ncols):
                    row_i[j] = (row_i[j] - factor * row_r[j]) % P
        pivots.append(c)
        r += 1
        if r == nrows:
            break
    return r, pivots

def mat_inv_mod_p(mat):
    n = len(mat)
    A = [mat[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for c in range(n):
        piv = None
        for i in range(c, n):
            if A[i][c] != 0:
                piv = i
                break
        if piv is None:
            raise ValueError("Singular matrix")
        A[c], A[piv] = A[piv], A[c]
        inv = pow(A[c][c], -1, P)
        row_c = A[c]
        for j in range(c, 2 * n):
            row_c[j] = (row_c[j] * inv) % P
        for i in range(n):
            if i != c and A[i][c] != 0:
                factor = A[i][c]
                row_i = A[i]
                for j in range(c, 2 * n):
                    row_i[j] = (row_i[j] - factor * row_c[j]) % P
    return [row[n:] for row in A]

def mat_mul_mod_p(A, B):
    m, k, n = len(A), len(B), len(B[0])
    C = [[0] * n for _ in range(m)]
    for i in range(m):
        Ai = A[i]
        Ci = C[i]
        for t in range(k):
            ait = Ai[t]
            if ait:
                Bt = B[t]
                for j in range(n):
                    Ci[j] = (Ci[j] + ait * Bt[j]) % P
    return C

def get_multiplication_matrices(moments, d1=11, d2=12):
    row_mons = monomials_upto(d1)
    col_mons = monomials_upto(d2)
    H = [[moments[(a1 + a2, b1 + b2)] for a2, b2 in col_mons] for a1, b1 in row_mons]
    rank, piv_cols = mat_rank_and_pivots_mod_p(H)
    print(f"  d1={d1}, d2={d2}: shape=({len(row_mons)}, {len(col_mons)}), rank={rank}")
    assert rank == 3 * POINTS, f"Expected rank {3*POINTS}, got {rank}"

    # Transpose to find pivot rows among row_mons
    Ht = [[H[i][j] for i in range(len(row_mons))] for j in piv_cols]
    rank2, piv_rows = mat_rank_and_pivots_mod_p(Ht)
    assert rank2 == rank

    # Basis monomials for columns and rows
    C = [col_mons[j] for j in piv_cols]
    R = [row_mons[i] for i in piv_rows]
    assert max(a + b for a, b in R) + max(a + b for a, b in C) + 1 <= DEGREE

    H_RC = [[moments[(a1 + a2, b1 + b2)] for a2, b2 in C] for a1, b1 in R]
    H_RC_inv = mat_inv_mod_p(H_RC)

    H_x = [[moments[(a1 + a2 + 1, b1 + b2)] for a2, b2 in C] for a1, b1 in R]
    H_y = [[moments[(a1 + a2, b1 + b2 + 1)] for a2, b2 in C] for a1, b1 in R]

    Mx = mat_mul_mod_p(H_RC_inv, H_x)
    My = mat_mul_mod_p(H_RC_inv, H_y)
    return Mx, My

# Polynomial arithmetic over F_p
def poly_trim(f):
    while f and f[-1] == 0:
        f.pop()
    return f

def poly_add(a, b):
    n = max(len(a), len(b))
    res = [( (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) ) % P for i in range(n)]
    return poly_trim(res)

def poly_sub(a, b):
    n = max(len(a), len(b))
    res = [( (a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0) ) % P for i in range(n)]
    return poly_trim(res)

def poly_mul(a, b):
    if not a or not b:
        return []
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                res[i + j] = (res[i + j] + ai * bj) % P
    return poly_trim(res)

def poly_divmod(a, b):
    a = a[:]
    poly_trim(a)
    b = poly_trim(b[:])
    if len(a) < len(b):
        return [], a
    inv_lead = pow(b[-1], -1, P)
    q = [0] * (len(a) - len(b) + 1)
    for i in range(len(a) - len(b), -1, -1):
        coef = (a[i + len(b) - 1] * inv_lead) % P
        q[i] = coef
        if coef:
            for j, bj in enumerate(b):
                a[i + j] = (a[i + j] - coef * bj) % P
    return poly_trim(q), poly_trim(a)

def poly_gcd(a, b):
    a, b = poly_trim(a[:]), poly_trim(b[:])
    while b:
        _, r = poly_divmod(a, b)
        a, b = b, r
    if a:
        inv = pow(a[-1], -1, P)
        a = [(x * inv) % P for x in a]
    return a

def poly_powmod(base, exp, mod):
    res = [1]
    b = poly_divmod(base, mod)[1]
    while exp > 0:
        if exp & 1:
            res = poly_divmod(poly_mul(res, b), mod)[1]
        b = poly_divmod(poly_mul(b, b), mod)[1]
        exp >>= 1
    return res

def poly_deriv(f):
    return poly_trim([(i * f[i]) % P for i in range(1, len(f))])

def charpoly_mod_p(M):
    """Compute characteristic polynomial via upper Hessenberg reduction mod P."""
    n = len(M)
    H = [row[:] for row in M]
    for k in range(n - 2):
        piv = None
        for i in range(k + 1, n):
            if H[i][k] != 0:
                piv = i
                break
        if piv is None:
            continue
        if piv != k + 1:
            H[k + 1], H[piv] = H[piv], H[k + 1]
            for i in range(n):
                H[i][k + 1], H[i][piv] = H[i][piv], H[i][k + 1]
        inv = pow(H[k + 1][k], -1, P)
        for i in range(k + 2, n):
            f = (H[i][k] * inv) % P
            if f:
                for j in range(k, n):
                    H[i][j] = (H[i][j] - f * H[k + 1][j]) % P
                for j in range(n):
                    H[j][k + 1] = (H[j][k + 1] + f * H[j][i]) % P
    polys = [[1]]
    for k in range(1, n + 1):
        prev = polys[k - 1]
        pk = [0] + prev
        diag = H[k - 1][k - 1]
        for i, c in enumerate(prev):
            pk[i] = (pk[i] - diag * c) % P
        prod = 1
        for i in range(k - 2, -1, -1):
            prod = (prod * H[i + 1][i]) % P
            coeff = (H[i][k - 1] * prod) % P
            if coeff:
                pi = polys[i]
                for j, c in enumerate(pi):
                    pk[j] = (pk[j] - coeff * c) % P
        polys.append(poly_trim(pk))
    return polys[n]

def factor_sf_over_fp(f, rng):
    """Equal-degree / Cantor-Zassenhaus factorization of a square-free poly over F_p into irreducibles."""
    factors = []
    g = f[:]
    d = 1
    while len(g) - 1 >= 2 * d:
        xp = poly_powmod([0, 1], pow(P, d), g)
        h = poly_gcd(poly_sub(xp, [0, 1]), g)
        if len(h) > 1:
            todo = [h]
            while todo:
                u = todo.pop()
                if len(u) - 1 == d:
                    factors.append(u)
                    continue
                while True:
                    a = poly_trim([rng.randrange(P) for _ in range(len(u) - 1)])
                    if not a:
                        continue
                    s = poly_gcd(a, u)
                    if 1 < len(s) < len(u):
                        q, _ = poly_divmod(u, s)
                        todo.extend([s, q])
                        break
                    exp = (pow(P, d) - 1) // 2
                    t = poly_sub(poly_powmod(a, exp, u), [1])
                    s = poly_gcd(t, u)
                    if 1 < len(s) < len(u):
                        q, _ = poly_divmod(u, s)
                        todo.extend([s, q])
                        break
            g, _ = poly_divmod(g, h)
        d += 1
    if len(g) > 1:
        factors.append(g)
    return factors

def roots_in_k(irreds):
    """Given degree 1 and degree 2 irreducible monic polys over F_p, return roots in K = F_p[i]."""
    roots = []
    for f in irreds:
        if len(f) == 2:
            roots.append(K(-f[0], 0))
        elif len(f) == 3:
            c, b = f[0], f[1]
            half_b = (b * pow(2, -1, P)) % P
            disc = (half_b * half_b - c) % P
            neg_disc = (-disc) % P
            sqrt_neg_disc = pow(neg_disc, (P + 1) // 4, P)
            assert (sqrt_neg_disc * sqrt_neg_disc) % P == neg_disc
            roots.append(K(-half_b, sqrt_neg_disc))
            roots.append(K(-half_b, -sqrt_neg_disc))
        else:
            raise ValueError(f"Unexpected irreducible degree {len(f)-1}")
    return roots

def k_mat_mul(A, B):
    m, k, n = len(A), len(B), len(B[0])
    C = [[ZERO] * n for _ in range(m)]
    for i in range(m):
        for t in range(k):
            ait = A[i][t]
            if ait:
                for j in range(n):
                    C[i][j] = C[i][j] + ait * B[t][j]
    return C

def k_mat_vec(A, v):
    return [sum((a * b for a, b in zip(row, v)), ZERO) for row in A]

def k_nullspace(A):
    nrows = len(A)
    ncols = len(A[0])
    M = [row[:] for row in A]
    pivots = []
    r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if M[i][c]:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = M[r][c].inverse()
        M[r] = [x * inv for x in M[r]]
        for i in range(nrows):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [M[i][j] - f * M[r][j] for j in range(ncols)]
        pivots.append(c)
        r += 1
    free = [c for c in range(ncols) if c not in pivots]
    basis = []
    for fc in free:
        vec = [ZERO] * ncols
        vec[fc] = ONE
        for row_idx, pc in enumerate(pivots):
            vec[pc] = -M[row_idx][fc]
        basis.append(vec)
    return basis

def k_solve_3(cols, target):
    """Solve cols[0]*a + cols[1]*b + cols[2]*c = target in K^n."""
    n = len(target)
    M = [[cols[0][i], cols[1][i], cols[2][i], target[i]] for i in range(n)]
    r = 0
    for c in range(3):
        piv = None
        for i in range(r, n):
            if M[i][c]:
                piv = i
                break
        assert piv is not None, "Basis vectors are linearly dependent"
        M[r], M[piv] = M[piv], M[r]
        inv = M[r][c].inverse()
        M[r] = [x * inv for x in M[r]]
        for i in range(n):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [M[i][j] - f * M[r][j] for j in range(4)]
        r += 1
    return M[0][3], M[1][3], M[2][3]

def extract_jets(entries, name):
    print(f"Processing {name}...")
    moments = load_moments(entries)
    Mx, My = get_multiplication_matrices(moments, d1=11, d2=12)
    cp = charpoly_mod_p(Mx)
    print(f"  charpoly degree = {len(cp)-1}")
    g = poly_gcd(cp, poly_deriv(cp))
    sf, _ = poly_divmod(cp, g)
    print(f"  square-free degree = {len(sf)-1}")
    assert len(sf) - 1 == POINTS

    rng = random.Random(42)
    irreds = factor_sf_over_fp(sf, rng)
    degs = sorted(len(f) - 1 for f in irreds)
    print(f"  irreducible degrees = {degs}")
    xs = roots_in_k(irreds)
    assert len(xs) == POINTS

    n = len(Mx)
    Mx_k = [[K(x, 0) for x in row] for row in Mx]
    My_k = [[K(x, 0) for x in row] for row in My]

    jets = []
    for xj in xs:
        T = [[Mx_k[i][j] - (xj if i == j else ZERO) for j in range(n)] for i in range(n)]
        T2 = k_mat_mul(T, T)
        T3 = k_mat_mul(T2, T)
        ns = k_nullspace(T3)
        assert len(ns) == 3, f"Expected 3D generalized eigenspace, got {len(ns)}"
        v = None
        for cand in ns:
            tv = k_mat_vec(T, cand)
            t2v = k_mat_vec(T, tv)
            if any(t2v):
                v = cand
                break
        if v is None:
            while True:
                c0, c1, c2 = K(rng.randrange(P)), K(rng.randrange(P)), K(rng.randrange(P))
                cand = [c0 * ns[0][i] + c1 * ns[1][i] + c2 * ns[2][i] for i in range(n)]
                tv = k_mat_vec(T, cand)
                t2v = k_mat_vec(T, tv)
                if any(t2v):
                    v = cand
                    break
        assert not any(k_mat_vec(T, t2v))
        myv = k_mat_vec(My_k, v)
        yj, sj, cj = k_solve_3([v, tv, t2v], myv)
        assert k_mat_vec(My_k, tv) == [yj * tv[i] + sj * t2v[i] for i in range(n)]
        assert k_mat_vec(My_k, t2v) == [yj * t2v[i] for i in range(n)]
        jets.append((xj, yj, sj, cj))
    print(f"  Successfully extracted and verified all {len(jets)} jets!")
    return jets

def jet_to_json(jet):
    return [[c.a, c.b] for c in jet]

def main():
    here = Path(__file__).parent
    data = json.loads((here / "instance.json").read_text())
    jets_a = extract_jets(data["vellum"], "vellum (A)")
    jets_b = extract_jets(data["glass"], "glass (B)")
    out = {
        "vellum_jets": [jet_to_json(j) for j in jets_a],
        "glass_jets": [jet_to_json(j) for j in jets_b],
        "seal": data["seal"],
    }
    (here / "jets.json").write_text(json.dumps(out))
    print("Saved jets.json")

if __name__ == "__main__":
    main()
```

##### `solve_cremona.py`

```python
import itertools
import hashlib
import hmac
import json
import random
from pathlib import Path
from jet_spec import K, P, key_for
from challenge import cross, normalize, line_through, intersect, transform_jet, transform_quadratic_jet

ZERO, ONE = K(0), K(1)

def json_to_jet(arr):
    return tuple(K(a, b) for a, b in arr)

def inv3(M):
    """Inverse of a 3x3 matrix over K."""
    a, b, c = M[0]
    d, e, f = M[1]
    g, h, i = M[2]
    det = a*(e*i - f*h) - b*(d*i - f*g) + c*(d*h - e*g)
    if not det:
        raise ValueError("Singular 3x3")
    inv_d = det.inverse()
    return [
        [(e*i - f*h)*inv_d, (c*h - b*i)*inv_d, (b*f - c*e)*inv_d],
        [(f*g - d*i)*inv_d, (a*i - c*g)*inv_d, (c*d - a*f)*inv_d],
        [(d*h - e*g)*inv_d, (b*g - a*h)*inv_d, (a*e - b*d)*inv_d],
    ]

def mat3_mul(A, B):
    return [[sum((A[i][k]*B[k][j] for k in range(3)), ZERO) for j in range(3)] for i in range(3)]

def mat3_vec(A, v):
    return tuple(sum((A[i][k]*v[k] for k in range(3)), ZERO) for i in range(3))

def k_nullspace(A):
    nrows = len(A)
    ncols = len(A[0])
    M = [row[:] for row in A]
    pivots = []
    r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if M[i][c]:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = M[r][c].inverse()
        M[r] = [x * inv for x in M[r]]
        for i in range(nrows):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [M[i][j] - f * M[r][j] for j in range(ncols)]
        pivots.append(c)
        r += 1
    free = [c for c in range(ncols) if c not in pivots]
    basis = []
    for fc in free:
        vec = [ZERO] * ncols
        vec[fc] = ONE
        for row_idx, pc in enumerate(pivots):
            vec[pc] = -M[row_idx][fc]
        basis.append(vec)
    return basis

def conic_vec(pt):
    x, y = pt
    return [x*x, x*y, y*y, x, y, ONE]

def eval_conic(c, pt):
    x, y = pt
    return c[0]*x*x + c[1]*x*y + c[2]*y*y + c[3]*x + c[4]*y + c[5]

def conic_mat(c):
    inv2 = K(2).inverse()
    return [
        [c[0], c[1]*inv2, c[3]*inv2],
        [c[1]*inv2, c[2], c[4]*inv2],
        [c[3]*inv2, c[4]*inv2, c[5]],
    ]

def det3(M):
    return sum((M[0][j] * cross(M[1], M[2])[j] for j in range(3)), ZERO)

def find_lines(pts):
    by_line = {}
    for a, b in itertools.combinations(pts, 2):
        l = line_through(a, b)
        by_line.setdefault(l, set()).update((a, b))
    return [l for l, s in by_line.items() if len(s) >= 6]

def find_conics(pts):
    """Find all 7 conics passing through 6 of the 21 points."""
    conics = set()
    rat_pts = [p for p in pts if p[0].b == 0 and p[1].b == 0]
    non_rat = [p for p in pts if p not in rat_pts]
    pairs = []
    seen = set()
    for p in non_rat:
        if p in seen:
            continue
        cp = (p[0].conjugate(), p[1].conjugate())
        pairs.append((p, cp))
        seen.add(p)
        seen.add(cp)
    print(f"  rational points: {len(rat_pts)}, conjugate pairs: {len(pairs)}")

    for comb in itertools.combinations(pairs, 3):
        six = [p for pair in comb for p in pair]
        A = [conic_vec(p) for p in six]
        ns = k_nullspace(A)
        if len(ns) == 1:
            c = normalize(ns[0])
            hits = [p for p in pts if eval_conic(c, p) == ZERO]
            if len(hits) >= 6:
                conics.add(c)
    print(f"  rational conics found: {len(conics)}")

    rng = random.Random(123)
    for rpt in rat_pts:
        for _ in range(10000):
            if len(conics) == 7:
                break
            sample = [rpt] + rng.sample(non_rat, 4)
            A = [conic_vec(p) for p in sample]
            ns = k_nullspace(A)
            if len(ns) == 1:
                c = normalize(ns[0])
                hits = [p for p in pts if eval_conic(c, p) == ZERO]
                if len(hits) >= 6:
                    conics.add(c)
    if len(conics) < 7:
        print(f"  only {len(conics)} found via sampling, running exhaustive...")
        for rpt in rat_pts:
            for comb in itertools.combinations(non_rat, 4):
                if len(conics) == 7:
                    break
                A = [conic_vec(p) for p in (rpt, *comb)]
                ns = k_nullspace(A)
                if len(ns) == 1:
                    c = normalize(ns[0])
                    hits = [p for p in pts if eval_conic(c, p) == ZERO]
                    if len(hits) >= 6:
                        conics.add(c)
    print(f"  total conics found: {len(conics)}")
    return list(conics)

def poly_cubic_roots_fp(coeffs):
    from extract_jets import poly_trim, poly_gcd, poly_sub, poly_powmod, poly_divmod
    f = poly_trim([c.a for c in coeffs])
    if not f:
        return []
    inv = pow(f[-1], -1, P)
    f = [(x * inv) % P for x in f]
    roots = []
    tp = poly_powmod([0, 1], P, f)
    g = poly_gcd(poly_sub(tp, [0, 1]), f)
    rng = random.Random(7)
    todo = [g] if len(g) > 1 else []
    while todo:
        u = todo.pop()
        if len(u) == 2:
            roots.append(K(-u[0], 0))
            continue
        while True:
            a = [rng.randrange(P)]
            t = poly_sub(poly_powmod([a[0], 1], (P - 1) // 2, u), [1])
            s = poly_gcd(t, u)
            if 1 < len(s) < len(u):
                q, _ = poly_divmod(u, s)
                todo.extend([s, q])
                break
    return roots

def find_base_points(c1, c2, pts_b):
    M1 = conic_mat(c1)
    M2 = conic_mat(c2)
    vals = []
    for tv in range(4):
        tk = K(tv)
        Mt = [[M1[i][j] + tk * M2[i][j] for j in range(3)] for i in range(3)]
        vals.append(det3(Mt))
    coeffs = [ZERO] * 4
    for i in range(4):
        denom = ONE
        poly = [ONE]
        for j in range(4):
            if i == j:
                continue
            denom = denom * K(i - j)
            new_p = [ZERO] * (len(poly) + 1)
            for k, c in enumerate(poly):
                new_p[k] = new_p[k] - K(j) * c
                new_p[k + 1] = new_p[k + 1] + c
            poly = new_p
        scale = vals[i] * denom.inverse()
        for k, c in enumerate(poly):
            coeffs[k] = coeffs[k] + scale * c
    roots = poly_cubic_roots_fp(coeffs)
    print(f"  cubic roots in F_p: {len(roots)}")
    assert len(roots) >= 1
    t = roots[0]
    D = [[M1[i][j] + t * M2[i][j] for j in range(3)] for i in range(3)]
    ns = k_nullspace(D)
    assert len(ns) == 1
    s = ns[0]
    rng = random.Random(99)
    while True:
        a = [K(rng.randrange(P)), K(rng.randrange(P)), K(rng.randrange(P))]
        b = [K(rng.randrange(P)), K(rng.randrange(P)), K(rng.randrange(P))]
        c2_q = sum((b[i] * sum((D[i][j] * b[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        c1_q = K(2) * sum((a[i] * sum((D[i][j] * b[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        c0_q = sum((a[i] * sum((D[i][j] * a[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        if not c2_q:
            continue
        disc = c1_q * c1_q - K(4) * c2_q * c0_q
        assert disc.b == 0
        if disc.a == 0:
            continue
        if pow(disc.a, (P - 1) // 2, P) != 1:
            continue
        sd = K(pow(disc.a, (P + 1) // 4, P), 0)
        u1 = (-c1_q + sd) / (K(2) * c2_q)
        u2 = (-c1_q - sd) / (K(2) * c2_q)
        p1 = [a[i] + u1 * b[i] for i in range(3)]
        p2 = [a[i] + u2 * b[i] for i in range(3)]
        l1 = normalize(cross(s, p1))
        l2 = normalize(cross(s, p2))
        if l1 == l2:
            continue
        break
    inter_pts = []
    for l in (l1, l2):
        ns_l = k_nullspace([l])
        assert len(ns_l) == 2
        a, b = ns_l[0], ns_l[1]
        q2 = sum((b[i] * sum((M1[i][j] * b[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        q1 = K(2) * sum((a[i] * sum((M1[i][j] * b[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        q0 = sum((a[i] * sum((M1[i][j] * a[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        if not q2:
            inter_pts.append(normalize(b))
            if q1:
                u = -q0 / q1
                inter_pts.append(normalize([a[i] + u * b[i] for i in range(3)]))
        else:
            disc = q1 * q1 - K(4) * q2 * q0
            assert disc.b == 0
            if pow(disc.a, (P - 1) // 2, P) == 1:
                sd = K(pow(disc.a, (P + 1) // 4, P), 0)
            else:
                sd = K(0, pow((-disc.a) % P, (P + 1) // 4, P))
            for sgn in (ONE, -ONE):
                u = (-q1 + sgn * sd) / (K(2) * q2)
                inter_pts.append(normalize([a[i] + u * b[i] for i in range(3)]))
    uniq = list(dict.fromkeys(inter_pts))
    print(f"  conic intersection points ({len(uniq)}): {[(p[0].a, p[0].b, p[1].a, p[1].b, p[2].a, p[2].b) for p in uniq]}")
    for p in uniq:
        v1 = sum((p[i] * sum((M1[i][j] * p[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        v2 = sum((p[i] * sum((M2[i][j] * p[j] for j in range(3)), ZERO) for i in range(3)), ZERO)
        assert v1 == ZERO and v2 == ZERO
    return uniq

def matrix_mapping_4_lines(src_lines, dst_lines):
    def solve_combo(vecs):
        A = [[vecs[0][i], vecs[1][i], vecs[2][i], vecs[3][i]] for i in range(3)]
        for c in range(3):
            piv = None
            for i in range(c, 3):
                if A[i][c]:
                    piv = i
                    break
            if piv is None:
                return None
            A[c], A[piv] = A[piv], A[c]
            inv = A[c][c].inverse()
            A[c] = [x * inv for x in A[c]]
            for i in range(3):
                if i != c and A[i][c]:
                    f = A[i][c]
                    A[i] = [A[i][j] - f * A[c][j] for j in range(4)]
        return [A[i][3] for i in range(3)]

    a = solve_combo(src_lines)
    b = solve_combo(dst_lines)
    if a is None or b is None or not all(a) or not all(b):
        return None
    S_mat = [[src_lines[j][i] * a[j] for j in range(3)] for i in range(3)]
    D_mat = [[dst_lines[j][i] * b[j] for j in range(3)] for i in range(3)]
    M = mat3_mul(D_mat, inv3(S_mat))
    Mt = [[M[j][i] for j in range(3)] for i in range(3)]
    S = inv3(Mt)
    scale = next(x for row in S for x in row if x).inverse()
    S = [[x * scale for x in row] for row in S]
    return S

def main():
    here = Path(__file__).parent
    data = json.loads((here / "jets.json").read_text())
    jets_a = [json_to_jet(j) for j in data["vellum_jets"]]
    jets_b = [json_to_jet(j) for j in data["glass_jets"]]
    seal = data["seal"]

    pts_a = [j[:2] for j in jets_a]
    pts_b = [j[:2] for j in jets_b]

    print("Finding lines in A...")
    lines_a = find_lines(pts_a)
    print(f"  found {len(lines_a)} lines in A")
    assert len(lines_a) == 7

    print("Finding conics in B...")
    conics_b = find_conics(pts_b)
    assert len(conics_b) == 7

    rat_conics = [c for c in conics_b if all(x.b == 0 for x in c)]
    non_rat_conics = [c for c in conics_b if c not in rat_conics]
    print(f"  rational conics: {len(rat_conics)}, non-rational: {len(non_rat_conics)}")
    c_nr = non_rat_conics[0]
    c_re = tuple(K(x.a, 0) for x in c_nr)
    c_im = tuple(K(x.b, 0) for x in c_nr)
    cands1 = find_base_points(c_re, c_im, pts_b)
    base_pts = []
    for p in cands1:
        if all(sum((p[i] * sum((conic_mat(c)[i][j] * p[j] for j in range(3)), ZERO) for i in range(3)), ZERO) == ZERO for c in conics_b):
            base_pts.append(p)
    print(f"  verified base points on all 7 conics: {len(base_pts)}")
    assert len(base_pts) == 3
    assert all(x.b == 0 for p in base_pts for x in p)

    L0 = [[base_pts[j][i] for j in range(3)] for i in range(3)]
    L0_inv = inv3(L0)
    cremona = [[ZERO, ZERO, ZERO, ZERO, ONE, ZERO],
               [ZERO, ZERO, ZERO, ONE, ZERO, ZERO],
               [ZERO, ONE, ZERO, ZERO, ZERO, ZERO]]

    print("Applying Q o L0^{-1} to jets_b...")
    jets_b_lin = [transform_quadratic_jet(transform_jet(j, L0_inv), cremona) for j in jets_b]
    pts_b_lin = [j[:2] for j in jets_b_lin]
    lines_b = find_lines(pts_b_lin)
    print(f"  found {len(lines_b)} lines in B' = Q(L0^{-1}(B))")
    assert len(lines_b) == 7

    def split_lines(lines):
        rat = [l for l in lines if all(x.b == 0 for x in l)]
        assert len(rat) == 1
        non_rat = [l for l in lines if l != rat[0]]
        pairs = []
        seen = set()
        for l in non_rat:
            if l in seen:
                continue
            cl = tuple(x.conjugate() for x in l)
            pairs.append((l, cl))
            seen.add(l)
            seen.add(cl)
        assert len(pairs) == 3
        return rat[0], pairs

    rat_a, pairs_a = split_lines(lines_a)
    rat_b, pairs_b = split_lines(lines_b)

    src4 = [rat_a, pairs_a[0][0], pairs_a[1][0], pairs_a[2][0]]
    pts_b_lin_set = set(pts_b_lin)

    print("Searching over 48 Galois-equivariant line matchings for S in PGL_3(F_p)...")
    found_S = None
    for perm in itertools.permutations(range(3)):
        for flips in itertools.product((0, 1), repeat=3):
            dst4 = [rat_b, pairs_b[perm[0]][flips[0]], pairs_b[perm[1]][flips[1]], pairs_b[perm[2]][flips[2]]]
            S = matrix_mapping_4_lines(src4, dst4)
            if S is None:
                continue
            if not all(x.b == 0 for row in S for x in row):
                continue
            ok = True
            for pt in pts_a:
                v = mat3_vec(S, (pt[0], pt[1], ONE))
                if not v[2]:
                    ok = False
                    break
                if (v[0] / v[2], v[1] / v[2]) not in pts_b_lin_set:
                    ok = False
                    break
            if ok:
                found_S = S
                break
        if found_S is not None:
            break

    assert found_S is not None, "Failed to find matching projective transformation S!"
    print("Found S in PGL_3(F_p)!")

    S_inv = inv3(found_S)
    b_in_a = [transform_jet(j, S_inv) for j in jets_b_lin]

    a_map = {(j[0], j[1]): j for j in jets_a}
    b_map = {(j[0], j[1]): j for j in b_in_a}
    assert set(a_map.keys()) == set(b_map.keys())

    for pt in a_map:
        assert a_map[pt][2] == b_map[pt][2], f"Slope mismatch at {pt}"
    print("All 21 points and slopes match EXACTLY between archive A and pulled-back archive B!")

    records = [(pt[0], pt[1], b_map[pt][3] - a_map[pt][3]) for pt in a_map]
    key = key_for(records)
    ct = bytes.fromhex(seal["ciphertext"])
    expected_mac = bytes.fromhex(seal["mac"])
    mac = hmac.digest(key, b"jet-switch/v1/mac/" + ct, "sha256")
    print(f"MAC match: {hmac.compare_digest(mac, expected_mac)}")
    pad = hashlib.shake_256(b"jet-switch/v1/pad/" + key).digest(len(ct))
    flag = bytes(a ^ b for a, b in zip(ct, pad))
    print("FLAG:", flag.decode("utf-8", errors="replace"))

if __name__ == "__main__":
    main()
```

#### Result

Both archives yielded exact rank-63 Catalecticant matrices, enabling complete extraction of all 21 2-jets in each chart. After recovering the 3 rational Cremona base points, linearizing `glass`, and finding the matching projective transformation $S \in \mathrm{PGL}_3(\mathbb{F}_p)$, all 21 points and slopes matched identically across both archives. Computing the curvature differences $c_B - c_A$ produced the key, passed the challenge's HMAC check (`MAC match: True`), and decrypted the flag.

**Flag:**

`BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}`

---

## C. Missing Information

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Referenced in the request prompt but not attached to this conversation. Formatting was applied directly from the structure specified in Section 3.
2. **Official Challenge Category:** Not explicitly stated in the original challenge prompt; categorized as **Cryptography** based on the challenge mechanics.
3. **Platform Acceptance Proof:** No screenshot or message confirming flag acceptance on the BYPASS CTF 2026 scoreboard is present in this conversation (only local HMAC verification: `MAC match: True`).
4. **Screenshots:** No GUI screenshots were produced during solving; verification consists of verbatim terminal outputs and scripts.
5. **Workspace Path Availability:** The original working directory (`/home/gulshan/Downloads/ctf/Shifting Transition`) was unavailable after a server restart, so the Markdown export was written to the conversation artifact directory instead.
