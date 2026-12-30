# Firefly Archive

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, GF(2) / Linear Algebra, ELF / Binary RE

## Challenge Description
> Two sealed archives (`vellum` and `glass`) encode 21 second-order curve jets over F_p[i] using 351 moments each, related by a hidden projective chart change and Cremona transformation. Recover the transformation to unlock the sealed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/firefly%20archive)

## Triage & Core Vulnerability Summary
`firefly-archive.zip` contains `challenge.py`, `jet_spec.py`, and `instance.json` (`jet-switch-1`). Both `vellum` (A) and `glass` (B) contain 351 moments encoding 21 second-order jets `(x, y, slope, curvature)` at the pairwise intersections of 7 lines over F_p[i] where `p = 2147483647` (`p ≡ 3 mod 4`).

**Core Mechanism:** Because `vellum` and `glass` are generated from the same 21 intersection points and first-order slopes under a projective/Cremona chart change, extracting the 21 jets via characteristic-polynomial factorization yields 3 rational points and 9 conjugate pairs in each archive. Searching 48 Galois-equivariant line matchings recovers `S ∈ PGL_3(F_p)`, aligning all 21 points and slopes so the MAC-verified seal decrypts.

## Chronological Investigation & Execution
### Step 1: Inspect Archive Contents
Check the size, type, and member list of `firefly-archive.zip` using `ls`, `file`, and `unzip -l`. It contains three files: `challenge.py`, `jet_spec.py`, and `instance.json`.

```bash
ls -lh firefly-archive.zip && file firefly-archive.zip && unzip -l firefly-archive.zip
```

- Screenshot: Archive Inspection (`./evidence/firefly-archive/01-archive-inspection.png`)

### Step 2: Inspect Instance JSON Structure
Confirm the top-level structure of `instance.json`: format `jet-switch-1`, 351 moments in both `vellum` and `glass`, and a `seal` object holding `ciphertext` and `mac`.

```bash
ls -lh *.py instance.json && file instance.json && jq 'keys' instance.json && jq '{format, vellum_moments:(.vellum|length), glass_moments:(.glass|length), seal_fields:(.seal|keys)}' instance.json
```

- Screenshot: Instance Structure (`./evidence/firefly-archive/02-instance-structure.png`)

### Step 3: Check Finite Field & Encoding Parameters
Read the constants from `jet_spec.py` to confirm prime `P = 2147483647` (`p ≡ 3 mod 4`), extension field `F_p[i]` (`i^2 = -1`), degree `25`, `7` lines, `21` pairwise intersections/jets, jet scheme length `63`, and `351` moments.

```bash
grep -nE '^(P|DEGREE|LINES|POINTS) *=' jet_spec.py
```

- Screenshot: Field Parameters (`./evidence/firefly-archive/03-field-parameters.png`)

### Step 4: Analyze Jet Construction in challenge.py
Inspect `make_jets` and transformation functions in `challenge.py`. Both archives share the exact same underlying points and first-order slopes, while using independent random curvatures (`curve_a`, `curve_b`).

```bash
grep -nE '^def (geometry|make_jets|change_chart|encode|transform_jet|transform_quadratic_jet)' challenge.py && sed -n '/^def make_jets(/,/^def /p' challenge.py
```

- Screenshot: Challenge Analysis (`./evidence/firefly-archive/04-challenge-analysis.png`)

### Step 5: Extract All 21 Jets from Both Archives
Run `python3 -u extract_jets.py | tee jet_extraction.log` to construct the rank-63 moment matrix (shape 78×91) for both `vellum` (A) and `glass` (B), factor the degree-21 square-free polynomial, and save all 21 jets to `jets.json`.

```bash
python3 -u extract_jets.py | tee jet_extraction.log
```

- Screenshot: Jet Recovery (`./evidence/firefly-archive/05-jet-recovery.png`)

### Step 6: Verify Galois Structure of Extracted Jets
Verify with `jq` and Python that both `vellum_jets` and `glass_jets` contain exactly 21 4-component jets: 3 rational points and 18 non-rational points organized into 9 conjugate pairs.

```bash
jq '{vellum_jets:(.vellum_jets|length), glass_jets:(.glass_jets|length), components_per_jet:(.vellum_jets[0]|length), first_vellum_jet:.vellum_jets[0], first_glass_jet:.glass_jets[0]}' jets.json
```

- Screenshot: Jet Verification (Sample) (`./evidence/firefly-archive/06.1-jet-verification.png`)
- Screenshot: Jet Verification (Galois Pairs) (`./evidence/firefly-archive/06.2-jet-verification.png`)

### Step 7: Invert Cremona Map & Decrypt Flag
Run `solve_cremona.py` to locate the 7 lines in A and 7 conics in B, pull back `B' = Q(L0^-1(B))`, search the 48 Galois-equivariant line matchings for `S ∈ PGL_3(F_p)`, confirm all 21 points and slopes match, and verify the MAC to decrypt the flag.

*Script (`solve_cremona.py`):*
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

- Screenshot: Cremona Recovery & Flag (`./evidence/firefly-archive/07-cremona-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}
```

## Takeaway
Even after applying a quadratic Cremona change of chart, Galois-conjugate structure (3 rational points and 9 conjugate pairs) collapses the line-matching search space to just 48 candidates.
