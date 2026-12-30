# Firefly Archive

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, GF(2) / Linear Algebra, ELF / Binary RE

## Challenge Description
> 200 Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/firefly%20archive)

## Triage & Core Vulnerability Summary
The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over K = F_p[i], where p = 2^31 - 1 = 2147483647. Both archives share the same underlying 21 intersection points and first-order slopes, but differ in their second-order curvatures (`curve_a` vs. `curve_b`). Before encoding `glass`, a secret F_p-rational quadratic Cremona transformation T = L circ Q circ R is applied to its 2-jets. The objective is to: 1. Recover all 21 2-jets (x, y, textslope, textcurve) from both `vellum` and `glass`. 2.

Inspection of `firefly-archive.zip` and its extracted files revealed: 1. **Field and parameters (`jet_spec.py`):** - Prime p = 2147483647 = 2^31 - 1 ≡ 3 pmod 4, so K = F_p[i] with i^2 = -1 is the quadratic extension field F_p^2. - `DEGREE = 25`, `LINES = 7`, `POINTS = 7 * 6 // 2 = 21`. - Note: The docstring of `key_for` mentions `"all 15 intersections"`, whereas the actual constant in `jet_spec.py` is `POINTS = 21`. 2. **Underlying geometry (`challenge.py:geometry`):** - 7 lines in the plane: 3 complex-conjugate pairs over K and 1 rational line over F_p.

**Core Mechanism:** 1. **Jet recovery via Catalecticant (Hankel) matrices:** Because Lambda vanishes on the ideal I_Z of the length-63 fat-jet scheme Z = bigcup_j=1^21 mathcalJ_j, the Catalecticant matrix H_d_1, d_2[m_1, m_2] = Lambda(m_1 m_2) for d_1 + d_2 ≤ 25 has rank at most 63. Choosing d_1 = 11 (binom132 = 78 rows) and d_2 = 12 (binom142 = 91 columns) gives d_1 + d_2 + 1 = 24 ≤ 25 and yields exact rank 63 for both archives.

## Chronological Investigation & Execution
### Step 1: Inspect workspace and extract the archive
Output confirmed the three files (`challenge.py`, `jet_spec.py`, `instance.json`), which were extracted to `scratch/firefly/`:

*Script (`jet_spec.py`):*
```python
"""Public arithmetic and flag serialization for Palimpsest: The Jet Switch."""

from dataclasses import dataclass
import hashlib
import hmac
import struct

P = 2147483647
DEGREE = 25
LINES = 7
POINTS = LINES*(LINES-1)//2


@dataclass(frozen=True, slots=True)
class K:
    """a + b*i in F_p[i], where i*i = -1."""
    a: int = 0
    b: int = 0

    def __post_init__(self):
        object.__setattr__(self, 'a', self.a % P)
        object.__setattr__(self, 'b', self.b % P)

    @staticmethod
    def coerce(value):
        return value if isinstance(value, K) else K(value)

    def __bool__(self):
        return bool(self.a or self.b)

    def __add__(self, other):
        other = self.coerce(other)
        return K(self.a+other.a, self.b+other.b)

    __radd__ = __add__

    def __neg__(self):
        return K(-self.a, -self.b)

    def __sub__(self, other):
        other = self.coerce(other)
        return K(self.a-other.a, self.b-other.b)

    def __rsub__(self, other):
        return self.coerce(other)-self

    def __mul__(self, other):
        other = self.coerce(other)
        return K(self.a*other.a-self.b*other.b, self.a*other.b+self.b*other.a)

    __rmul__ = __mul__

    def conjugate(self):
        return K(self.a, -self.b)

    def inverse(self):
        norm_inverse = pow((self.a*self.a+self.b*self.b) % P, -1, P)
        return K(self.a*norm_inverse, -self.b*norm_inverse)

    def __truediv__(self, other):
        return self*self.coerce(other).inverse()

    def __rtruediv__(self, other):
        return self.coerce(other)*self.inverse()

    def __pow__(self, power):
        if power < 0:
            return self.inverse()**(-power)
        result = K(1)
        base = self
        while power:
            if power & 1:
                result *= base
            base *= base
            power >>= 1
        return result

    def pair(self):
        return self.a, self.b


def key_for(records):
    """records: (x,y,curvature_B_in_A-curvature_A) for all 15 intersections."""
    ordered = sorted(records, key=lambda row: (row[0].pair(), row[1].pair()))
    raw = b''.join(struct.pack('>II', *value.pair()) for row in ordered for value in row)
    return hashlib.sha256(b'jet-switch/v1/key/' + raw).digest()


def seal(flag, records):
    key = key_for(records)
    pad = hashlib.shake_256(b'jet-switch/v1/pad/' + key).digest(len(flag))
    ciphertext = bytes(a ^ b for a, b in zip(flag, pad))
    mac = hmac.digest(key, b'jet-switch/v1/mac/' + ciphertext, 'sha256')
    return {'ciphertext': ciphertext.hex(), 'mac': mac.hex()}
```

- Screenshot: Archive Inspection (`./evidence/firefly-archive/01-archive-inspection.png`)

### Step 2: Check available Python environment
Output:

```bash
python3 --version && python3 -c "import numpy; print('numpy', numpy.__version__)" && which sage || true
```

*Output (Step Output):*
```text
Python 3.14.10
   numpy 2.4.6
```

- Screenshot: Instance Structure (`./evidence/firefly-archive/02-instance-structure.png`)

### Step 3: Extract all 21 2-jets from both `vellum` and `glass` (`extract_jets.py`)
We built `extract_jets.py` to unscale the moments, form the 78 × 91 Catalecticant matrix H_11,12, compute M_x and M_y, factor the square-free characteristic polynomial of M_x via Cantor-Zassenhaus, and extract (y_j, s_j, c_j) from each 3D generalized eigenspace (asserting exact agreement on tv and t^2 v). Output (duration: 30s):

*Script (`extract_jets.py`):*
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

*Output (Step Output):*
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

- Screenshot: Field Parameters (`./evidence/firefly-archive/03-field-parameters.png`)

### Step 4: Recover the Cremona transformation, align charts, and decrypt (`solve_cremona.py`)
We built `solve_cremona.py` to: - Recover the 7 lines in `vellum` and the 7 conics in `glass`. - Intersect the real and imaginary parts of a non-rational conic using the cubic discriminant polynomial det(M_1 + t M_2) = 0 and verify the 3 common rational base points on all 7 conics.

```bash
python3 firefly/solve_cremona.py
```

*Output (Step Output):*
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

- Screenshot: Challenge Analysis (`./evidence/firefly-archive/04-challenge-analysis.png`)
- Screenshot: Jet Recovery (`./evidence/firefly-archive/05-jet-recovery.png`)
- Screenshot: Jet Verification (`./evidence/firefly-archive/06.1-jet-verification.png`)
- Screenshot: Jet Verification (`./evidence/firefly-archive/06.2-jet-verification.png`)
- Screenshot: Cremona Recovery (`./evidence/firefly-archive/07-cremona-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Firefly Archive.
