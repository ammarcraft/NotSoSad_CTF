# Firefly Archive

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, GF(2) / Linear Algebra, ELF / Binary RE

## Objective
> Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `firefly-archive.zip` containing: - `challenge.py` (6,259 bytes) — archive generation, geometry, 2-jet transformation, and moment encoding logic - `jet_spec.py` (2,568 bytes) — finite field arithmetic $\mathbb{F}_p[i]$, key derivation (`key_for`), and authenticated encryption (`seal`) - `instance.json` (12,384 bytes) — challenge instance (`format: "

## Triage & Recon
Analyzed provided Cryptography artifacts.

## Core Approach
#### Challenge Overview The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \mathbb{F}_p[i]$, where $p = 2^{31} - 1 = 2147483647$. Both archives share the same underlying 21 intersection points and first-order slopes, but differ in their second-order curvatures (`curve_a` vs. `curve_b`). Before encoding `glass`, a secret $\mathbb{F}_p$-rational quadratic Cremona transformation $T = L \circ Q \circ R$ is applied to its 2-jets. The objective is to: 1. Recover all 21 2-jets $(x, y, \text{slope}, \text{curve})$ from both `vellum` and `glass`. 2. Recover the Cremona chart change $T$ (up to chart equivalence) to pu

## Key Steps
1. Challenge Description: > Firefly Archive > 200 > Author: jasuskixd > Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordy
2. Solution: #### Challenge Overview The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over $K = \mathbb{F}
3. Transpose to find pivot rows among row_mons: Ht = [[H[i][j] for i in range(len(row_mons))] for j in piv_cols] rank2, piv_rows = mat_rank_and_pivots_mod_p(Ht) assert rank2 == rank
4. Basis monomials for columns and rows: C = [col_mons[j] for j in piv_cols] R = [row_mons[i] for i in piv_rows] assert max(a + b for a, b in R) + max(a + b for a, b in C) + 1 <= DEGREE H_RC = [[moments[(a1 + a2
5. Polynomial arithmetic over F_p: def poly_trim(f): while f and f[-1] == 0: f.pop() return f def poly_add(a, b): n = max(len(a), len(b)) res = [( (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) 

## Solve Script / Commands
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
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}
```

## Takeaway
1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Referenced in the request prompt but not attached to this conversation. Formatting was applied directly from the structure specified in Section 3. 2. Official Challenge Category: Not explicitly stated in the original challenge prompt; categorized as Cryptography based on the challenge mechanics. 4. Screenshots: No GUI screenshots were produced during solving; verification consists of verbatim terminal outputs and scripts. 5. Workspace Path Availability: The original working directory (`/home/gulshan/Downloads/ctf/Shifting Transition`) was unavailable after a server restart, so the Markdown export was written to the conversation
