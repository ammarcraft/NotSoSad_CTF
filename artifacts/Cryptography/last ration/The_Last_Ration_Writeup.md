# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope Note:** This document recovers only the challenge solved within this conversation session (`ece0c1ac-58b3-48f7-bc18-f5452e892df8`). The referenced PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was not attached to this conversation; formatting follows the structure specified in the recovery request. No competition platform submission or acceptance confirmation exists in this conversation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| The Last Ration | Unavailable in prompt (Cryptography) | Solved — Complete Documentation | Yes (`BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}`) | Extracted challenge files, custom scripts (`align.py`, `build_lattice.py`, `lll_fast.cpp`, `decrypt.py`), `solution.txt`, terminal outputs (`Seal match: True`) |

---

## B. Category-wise Technical Writeups

# Cryptography (Official Category Unavailable)

## 1. The Last Ration

**Points:** 200  
**Author:** `jasuskixd`

### Challenge Description

> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission.
>
> Flag format: BYPASS{...}

**Provided Resources:**
- Archive: `the_last_ration.zip` (uploaded copy: `media_1798356628038_bb22ea96.zip`, 57,667 bytes) containing:
  - `salt_lake.py` (2,621 bytes)
  - `quarantine_receipts.json` (115,567 bytes)

### Solution

#### Challenge Overview

`salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values. Each dispatcher publishes its 72 ticket labels after applying an independent Möbius transformation over $\mathbb{F}_{2^{31}-1}$ and shuffling them, along with 26 truncated linear combinations (receipts) over a distinct 61-bit prime modulus. Aligning the shared tickets via projective cross-ratios and solving a 231-dimensional Kannan embedding lattice with LLL recovers all 64 core byte pairs in dispatcher 0's order, which derives the key to verify and decrypt the final transmission.

#### Tools Used

- Shell utilities: `mkdir`, `unzip`, `ls`, `lscpu`, `ldconfig`
- Compiler: `g++` (Ubuntu 15.2.0-16ubuntu1)
- Python 3 standard library: `json`, `random`, `math`, `hashlib`, `hmac`
- Environment check: confirmed `fpylll`, `gmpy2`, `sympy`, `scipy`, `sage`, `flatter`, `pypy3`, and `gmp.h` were unavailable (`numpy`, `gcc`, `g++`, and `libgmp.so.10` were present), so lattice reduction was implemented directly in C++ using `__int128_t` and `__float128`.

#### Initial Observations

1. Extracting `the_last_ration.zip` yielded `salt_lake.py` and `quarantine_receipts.json`.
2. Inspecting `salt_lake.py` showed the exact generation parameters:
   - `TAG_FIELD = 2147483647` ($2^{31} - 1$)
   - `FIELDS = (2305843009213693951, 2305843009213693921, 2305843009213693907)` (three 61-bit moduli)
   - `SHARED = 64`, `LOCAL = 8`, `RECEIPTS = 26`
   - Each receipt is `[cut, salt, coefficients, reading >> cut]` with `cut` in `[16, 20]`, where:
     $$\text{reading} = \left(\text{salt} + \sum a_j b_j\right) \bmod q$$
   - Key derivation uses dispatcher 0's sorted alias order over the 64 core tickets:
     ```python
     key = hashlib.sha256(b"SALT-LAKE/QUARANTINE\x00" + b"".join(ledger)).digest()
     ```
   - Transmission encryption uses SHAKE-256 keystream XOR and an HMAC-SHA256 seal:
     ```python
     stream = hashlib.shake_256(b"dispatch\x00" + key + nonce).digest(len(flag))
     tag = hmac.digest(key, b"receipt\x00" + encrypted + nonce, "sha256")
     ```
3. Inspecting `quarantine_receipts.json` confirmed the leakage budget per dispatcher:

```text
Keys: ['dispatchers', 'transmission']
Transmission: {'nonce': 'c093168e6af5dfb4a42b96dd6c4a1570', 'dispatch': '7c09a61f2f48b66270dfd28f16aefbde28db8247fef74dca3a0a61a763ce896630f7af6d4c5972cb9c91b4533c90301881a8c6f1ad6d9841eab428914a49e14a5db5ea327ec89def392900', 'seal': '9d044590b511ac9b42c57e7f342e9fc35a6328c182d12939c784eab10bc5a0aa'}
Dispatcher 0: field=2305843009213693951 (bits=61), n_tickets=72, n_receipts=26, cuts=[18, 20, 16, 16, 20, 18, 20, 20, 19, 19, 17, 16, 20, 20, 18, 18, 19, 19, 19, 17, 17, 20, 18, 18, 18, 20], sum(61-cut)=1106
Dispatcher 1: field=2305843009213693921 (bits=61), n_tickets=72, n_receipts=26, cuts=[17, 19, 18, 19, 19, 17, 18, 19, 20, 17, 19, 17, 20, 18, 20, 17, 17, 17, 16, 17, 16, 18, 16, 20, 18, 20], sum(61-cut)=1117
Dispatcher 2: field=2305843009213693907 (bits=61), n_tickets=72, n_receipts=26, cuts=[20, 18, 20, 19, 20, 18, 20, 20, 19, 20, 17, 17, 16, 20, 17, 18, 16, 20, 18, 16, 20, 18, 18, 16, 17, 20], sum(61-cut)=1108
```

#### Technical Analysis

1. **Cross-ratio ticket alignment:**  
   Each dispatcher applies a distinct projective (Möbius) transformation
   $$x \mapsto \frac{ax + b}{cx + d} \bmod p, \quad p = 2^{31} - 1, \quad ad - bc \not\equiv 0 \pmod p.$$
   Möbius transformations are uniquely determined by 3 point images and preserve the cross-ratio of any 4 points:
   $$\mathrm{CR}(x_1, x_2, x_3, x_4) = \frac{(x_1 - x_3)(x_2 - x_4)}{(x_1 - x_4)(x_2 - x_3)} \bmod p.$$
   Sampling 4 points from dispatcher 0's ticket list (64/72 are core, so the probability all 4 are core is $\binom{64}{4}/\binom{72}{4} \approx 0.618$) and iterating ordered triples $(q_1, q_2, q_3)$ in dispatcher $i$ lets us solve $\mathrm{CR}(q_1, q_2, q_3, q_4) = r$ directly for $q_4$ in $O(1)$ arithmetic and test membership in the target ticket set. Recovering $M_{0 \to 1}$ and $M_{0 \to 2}$ matches all 64 core tickets and isolates the 8 local tickets per dispatcher.

2. **Linear byte interpretation across dispatchers:**  
   Each 2-byte core value `word = (x_k, y_k)` is interpreted differently by each dispatcher, yet all three interpretations are linear in the individual bytes $x_k, y_k \in [0, 255]$:
   - Dispatcher 0 (`"little"`): $x_k + 256 y_k$
   - Dispatcher 1 (`"big"`): $256 x_k + y_k$
   - Dispatcher 2: $x_k + 256(255 - y_k) = 65280 + x_k - 256 y_k$

   Splitting each core word into two centered byte variables $x'_k = x_k - 128$, $y'_k = y_k - 128 \in [-128, 127]$ reduces the core unknowns to 128 small 8-bit values. Each local 2-byte value is only observed by one dispatcher, so it is represented as a centered 16-bit variable $l'_{i,j} = l_{i,j} - 32768 \in [-32768, 32767]$ (24 variables total).

3. **Kannan embedding lattice and feasibility:**  
   Writing each receipt's truncation error centered around its midpoint, $e'_m = e_m - 2^{\text{cut}_m - 1} \in [-2^{\text{cut}_m - 1}, 2^{\text{cut}_m - 1}]$, gives 78 modular linear equations:
   $$\sum_{j=0}^{151} A_{m,j} u_j - e'_m \equiv B_m \pmod{q_m}.$$
   With balancing weights:
   - `w_byte = 4096` (RMS of $x'_k \cdot 4096 \approx 302{,}694$)
   - `w_local = 16` (RMS of $l'_{i,j} \cdot 16 \approx 302{,}694$)
   - `w_err[m] = 1 << (20 - cut[m])` (RMS of $e'_m \cdot w_{\text{err},m} \approx 302{,}694$)
   - `w_t = 302694` (embedding coordinate)

   The resulting lattice has dimension $D = 128 + 24 + 78 + 1 = 231$, max basis entry 65 bits (fitting cleanly in `__int128_t`), $\log_2(\det/S^D) = 2106.0$, Gaussian heuristic gap $\approx 7.07$ bits, and implied root Hermite factor $\delta_0 \approx 1.02144$ — within standard LLL range.

   By comparison, dropping all local variables and keeping only 14–18 equations per dispatcher yielded smaller gaps (3.52–5.96 bits) and required smaller $\delta_0$ (1.01436–1.02282), so retaining all 78 equations and 24 local variables was chosen.

#### Solution Walkthrough

##### Step 1: Extract and inspect the challenge files

Extracted `the_last_ration.zip`, reviewed `salt_lake.py`, and inspected the structure and cut bit lengths in `quarantine_receipts.json`.

```bash
mkdir -p "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch/last_ration" && \
unzip -l "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/.user_uploaded/media_1798356628038_bb22ea96.zip" && \
unzip -o "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/.user_uploaded/media_1798356628038_bb22ea96.zip" -d "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch/last_ration"
```

##### Step 2: Recover projective mappings and align tickets

Ran `align.py` to compute cross-ratios over $\mathbb{F}_{2^{31}-1}$ and recover the Möbius transforms mapping dispatcher 0's tickets to dispatchers 1 and 2. Both mappings were found on attempt 0:

```text
Loaded tickets: 72, 72, 72
Found on attempt 0: matches=64, m=(783500840, 85455626, 1331284604, 712215834)
Found on attempt 0: matches=64, m=(1339979995, 1549491066, 139724000, 2079785344)
Found 64 core tickets!
Local counts: 8, 8, 8
```

##### Step 3: Evaluate lattice parameters and build the 231-dim basis

Computed the Gaussian heuristic gap and implied root Hermite factor:

```text
D = 231
log2(det/S^D) = 2106.0
log2(GH/S) = 11.00, log2(||v||/S) = 3.93, gap = 7.07 bits
implied root Hermite factor delta_0 = 1.02144
```

Ran `build_lattice.py` to sort the 64 core tickets by dispatcher 0's alias (matching `original_order` in `salt_lake.py`), center all variables and right-hand sides mod $q_m$, scale with the balancing weights, and export `lattice.txt` and `meta.json`:

```text
Wrote lattice.txt: dim=231, max_entry_bits=65
```

##### Step 4: Reduce the lattice with custom C++ LLL

Three iterations of the C++ solver were attempted:

1. **Initial DeepLLL (`lll.cpp`):** Recomputed full GSO rows on every deep insertion; reached `max_k=66` after 10,000 swaps before being stopped as too slow.
2. **Hardware `long double` LLL (`lll_ld.cpp`):** Tested for speed using 80-bit `long double` GSO with `__float128` fallbacks; lost precision on the 65-bit `Q` rows (`Zero/bad B2 at k=78`, `refreshes=200`, finished in 1,304 swaps with `b0*` stuck at `2305843009213693952.0`).
3. **Fast $O(n)$-swap `__int128` / `__float128` LLL (`lll_fast.cpp`):** Placed the 78 diagonal modulus rows first, maintained `mu`, `r`, and `B2` with $O(n)$ adjacent-swap updates in `__float128` (113-bit mantissa) and exact `__int128_t` basis rows, with `delta = 0.99`.

Compilation and execution:

```bash
cd /home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch && \
g++ -O3 -march=native lll_fast.cpp -o lll_fast && \
./lll_fast lattice.txt reduced.txt solution.txt lll 0 0.99
```

Selected output (duration: `33m24s`, exit code `0`):

```text
Reordered Q rows first.
Starting mode=lll n=231 delta=0.99
Progress max_k=20/231 swaps=75 b0*=2305843009213693952.0
Progress max_k=80/231 swaps=7853 b0*=2305843009213693952.0
LLL swaps=55000 k=31 max_k=85 b0*=1840314769758364160.0
...
LLL swaps=1000000 k=93 max_k=173 b0*=1054207010302.1
...
Progress max_k=220/231 swaps=1477799 b0*=77588520450.6
LLL swaps=1590000 k=134 max_k=228 b0*=51478324470.2
LLL swaps=1615000 k=168 max_k=229 b0*=51478324470.2
EXACT SOLUTION FOUND at row 0 norm=4482421.8!
```

The recovered target vector was written to `solution.txt` (last coordinate `302694`, first 128 coordinates divisible by `4096` with quotients in `[-128, 127]`).

##### Step 5: Derive the key, verify the HMAC seal, and decrypt the flag

Ran `decrypt.py` to reconstruct the 64 two-byte core values in `original_order`, derive the SHA-256 key, verify the HMAC-SHA256 seal, and XOR-decrypt the transmission with SHAKE-256:

```bash
python3 /home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch/decrypt.py
```

Output:

```text
Seal match: True
FLAG: BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}
```

#### Solution Script / Proof of Concept

1. **`align.py` (Cross-ratio Möbius alignment):**

```python
import json
import random

TAG_FIELD = 2147483647  # 2^31 - 1

with open('/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch/last_ration/quarantine_receipts.json') as f:
    data = json.load(f)

t0 = data['dispatchers'][0]['tickets']
t1 = data['dispatchers'][1]['tickets']
t2 = data['dispatchers'][2]['tickets']

def modinv(x, p=TAG_FIELD):
    return pow(x % p, p - 2, p)

def cross_ratio(x1, x2, x3, x4, p=TAG_FIELD):
    num = ((x1 - x3) * (x2 - x4)) % p
    den = ((x1 - x4) * (x2 - x3)) % p
    return (num * modinv(den, p)) % p

def mobius_from_3(xs, ys, p=TAG_FIELD):
    def to_01inf(p1, p2, p3):
        a = (p2 - p3) % p
        b = (-p1 * a) % p
        c = (p2 - p1) % p
        d = (-p3 * c) % p
        return (a, b, c, d)
    def inv_m(m):
        a, b, c, d = m
        return (d, (-b) % p, (-c) % p, a)
    def mul_m(m1, m2):
        a1, b1, c1, d1 = m1
        a2, b2, c2, d2 = m2
        return (
            (a1*a2 + b1*c2) % p,
            (a1*b2 + b1*d2) % p,
            (c1*a2 + d1*c2) % p,
            (c1*b2 + d1*d2) % p,
        )
    return mul_m(inv_m(to_01inf(*ys)), to_01inf(*xs))

def apply_mobius(m, x, p=TAG_FIELD):
    a, b, c, d = m
    den = (c * x + d) % p
    if den == 0:
        return None
    return ((a * x + b) * modinv(den, p)) % p

def find_mobius(src, dst, min_matches=60):
    p = TAG_FIELD
    dst_set = set(dst)
    rng = random.Random(42)
    for attempt in range(30):
        x1, x2, x3, x4 = rng.sample(src, 4)
        r = cross_ratio(x1, x2, x3, x4, p)
        for i, q1 in enumerate(dst):
            for j, q2 in enumerate(dst):
                if i == j:
                    continue
                for k, q3 in enumerate(dst):
                    if k == i or k == j:
                        continue
                    A = (q1 - q3) % p
                    B = (r * (q2 - q3)) % p
                    den = (B - A) % p
                    if den == 0:
                        continue
                    num = (B * q1 - A * q2) % p
                    q4 = (num * pow(den, -1, p)) % p
                    if q4 in dst_set and q4 != q1 and q4 != q2 and q4 != q3:
                        m = mobius_from_3((x1, x2, x3), (q1, q2, q3), p)
                        matches = sum(1 for x in src if apply_mobius(m, x, p) in dst_set)
                        if matches >= min_matches:
                            print(f"Found on attempt {attempt}: matches={matches}, m={m}")
                            return m
    return None

m01 = find_mobius(t0, t1)
m02 = find_mobius(t0, t2)
```

2. **`build_lattice.py` (231-dimensional Kannan embedding lattice construction):**

```python
import json
import random

TAG_FIELD = 2147483647
SCRATCH = "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch"

with open(f"{SCRATCH}/last_ration/quarantine_receipts.json") as f:
    data = json.load(f)

disp = data["dispatchers"]
t0, t1, t2 = disp[0]["tickets"], disp[1]["tickets"], disp[2]["tickets"]

def modinv(x, p=TAG_FIELD):
    return pow(x % p, p - 2, p)

def cross_ratio(x1, x2, x3, x4, p=TAG_FIELD):
    num = ((x1 - x3) * (x2 - x4)) % p
    den = ((x1 - x4) * (x2 - x3)) % p
    return (num * modinv(den, p)) % p

def mobius_from_3(xs, ys, p=TAG_FIELD):
    def to_01inf(p1, p2, p3):
        a = (p2 - p3) % p
        b = (-p1 * a) % p
        c = (p2 - p1) % p
        d = (-p3 * c) % p
        return (a, b, c, d)
    def inv_m(m):
        a, b, c, d = m
        return (d, (-b) % p, (-c) % p, a)
    def mul_m(m1, m2):
        a1, b1, c1, d1 = m1
        a2, b2, c2, d2 = m2
        return (
            (a1*a2 + b1*c2) % p,
            (a1*b2 + b1*d2) % p,
            (c1*a2 + d1*c2) % p,
            (c1*b2 + d1*d2) % p,
        )
    return mul_m(inv_m(to_01inf(*ys)), to_01inf(*xs))

def apply_mobius(m, x, p=TAG_FIELD):
    a, b, c, d = m
    den = (c * x + d) % p
    if den == 0:
        return None
    return ((a * x + b) * modinv(den, p)) % p

def find_mobius(src, dst, min_matches=60):
    p = TAG_FIELD
    dst_set = set(dst)
    rng = random.Random(42)
    for attempt in range(30):
        x1, x2, x3, x4 = rng.sample(src, 4)
        r = cross_ratio(x1, x2, x3, x4, p)
        for i, q1 in enumerate(dst):
            for j, q2 in enumerate(dst):
                if i == j:
                    continue
                for k, q3 in enumerate(dst):
                    if k == i or k == j:
                        continue
                    A = (q1 - q3) % p
                    B = (r * (q2 - q3)) % p
                    den = (B - A) % p
                    if den == 0:
                        continue
                    num = (B * q1 - A * q2) % p
                    q4 = (num * pow(den, -1, p)) % p
                    if q4 in dst_set and q4 != q1 and q4 != q2 and q4 != q3:
                        m = mobius_from_3((x1, x2, x3), (q1, q2, q3), p)
                        matches = sum(1 for x in src if apply_mobius(m, x, p) in dst_set)
                        if matches >= min_matches:
                            return m
    raise RuntimeError("Failed to find Mobius transform")

m01 = find_mobius(t0, t1)
m02 = find_mobius(t0, t2)

idx1 = {v: i for i, v in enumerate(t1)}
idx2 = {v: i for i, v in enumerate(t2)}

core_entries = []
local_indices = [[], [], []]
core_set_1 = set()
core_set_2 = set()
for i0, x0 in enumerate(t0):
    x1 = apply_mobius(m01, x0)
    x2 = apply_mobius(m02, x0)
    if x1 in idx1 and x2 in idx2:
        core_entries.append((x0, i0, idx1[x1], idx2[x2]))
        core_set_1.add(idx1[x1])
        core_set_2.add(idx2[x2])
    else:
        local_indices[0].append(i0)

local_indices[1] = [i for i in range(len(t1)) if i not in core_set_1]
local_indices[2] = [i for i in range(len(t2)) if i not in core_set_2]

core_entries.sort(key=lambda item: item[0])
assert len(core_entries) == 64
assert all(len(li) == 8 for li in local_indices)

N_CORE_BYTES = 128
N_LOCALS = 24
N_VARS = N_CORE_BYTES + N_LOCALS  # 152
N_EQS = 78
DIM = N_VARS + N_EQS + 1  # 231

def center_mod(v, q):
    v %= q
    if v > q // 2:
        v -= q
    return v

A = [[0] * N_VARS for _ in range(N_EQS)]
B = [0] * N_EQS
Q = [0] * N_EQS
cuts = [0] * N_EQS

m = 0
for i in range(3):
    q = disp[i]["field"]
    if i == 0:
        cx, cy, c0 = 1, 256, 128 + 256 * 128
    elif i == 1:
        cx, cy, c0 = 256, 1, 256 * 128 + 128
    else:
        cx, cy, c0 = 1, -256, 65280 + 128 - 256 * 128

    for cut, salt, coeffs, upper in disp[i]["receipts"]:
        Q[m] = q
        cuts[m] = cut
        const_sum = salt
        for k, (_, i0, i1, i2) in enumerate(core_entries):
            idx = (i0, i1, i2)[i]
            c = coeffs[idx]
            A[m][k] = (c * cx) % q
            A[m][64 + k] = (c * cy) % q
            const_sum = (const_sum + c * c0) % q
        for j, idx in enumerate(local_indices[i]):
            c = coeffs[idx]
            A[m][128 + 8 * i + j] = c
            const_sum = (const_sum + c * 32768) % q
        rhs = (upper << cut) + (1 << (cut - 1)) - const_sum
        B[m] = center_mod(rhs, q)
        m += 1

w_err = [1 << (20 - c) for c in cuts]
w_byte = 4096
w_local = 16
w_t = 302694

basis = [[0] * DIM for _ in range(DIM)]
for j in range(N_VARS):
    basis[j][j] = w_byte if j < N_CORE_BYTES else w_local
    for mm in range(N_EQS):
        basis[j][N_VARS + mm] = center_mod(A[mm][j], Q[mm]) * w_err[mm]

for mm in range(N_EQS):
    basis[N_VARS + mm][N_VARS + mm] = Q[mm] * w_err[mm]

for mm in range(N_EQS):
    basis[N_VARS + N_EQS][N_VARS + mm] = -B[mm] * w_err[mm]
basis[N_VARS + N_EQS][DIM - 1] = w_t

with open(f"{SCRATCH}/lattice.txt", "w") as f:
    f.write(f"{DIM}\n")
    for row in basis:
        f.write(" ".join(str(x) for x in row) + "\n")

with open(f"{SCRATCH}/meta.json", "w") as f:
    json.dump({
        "w_byte": w_byte,
        "w_local": w_local,
        "w_err": w_err,
        "w_t": w_t,
        "cuts": cuts,
        "Q": Q,
        "transmission": data["transmission"],
    }, f)
```

3. **`lll_fast.cpp` (Fast $O(n)$-swap `__int128_t` / `__float128` LLL solver — key logic):**

Full file saved at `/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch/lll_fast.cpp` (10,888 bytes). Core algorithm:
- Reorders the 78 diagonal modulus rows (`152..229`) before the 152 variable rows (`0..151`) and embedding row (`230`).
- Computes Gram-Schmidt orthogonalization lazily row-by-row using `__float128` (113-bit mantissa) while storing exact basis vectors in `__int128_t`.
- Performs adjacent Lovász swaps ($\delta = 0.99$) with $O(n)$ updates to `mu`, `r`, and `B2`.
- Whenever row 0 is updated, checks whether `B[0][n-1] == ±302694` and the first 128 coordinates are multiples of `4096` in `[-128, 127]`, writing the sign-normalized vector to `solution.txt`.

4. **`decrypt.py` (Key derivation, HMAC verification, and decryption):**

```python
import hashlib
import hmac
import json

SCRATCH = "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch"

with open(f"{SCRATCH}/meta.json") as f:
    meta = json.load(f)

with open(f"{SCRATCH}/solution.txt") as f:
    vec = [int(x) for x in f.read().strip().split()]

w_byte = meta["w_byte"]
w_local = meta["w_local"]
w_t = meta["w_t"]
assert vec[-1] == w_t, f"Expected last entry {w_t}, got {vec[-1]}"

xs = [vec[k] // w_byte + 128 for k in range(64)]
ys = [vec[64 + k] // w_byte + 128 for k in range(64)]
assert all(0 <= v <= 255 for v in xs + ys), "Byte out of range!"

ledger = [bytes([x, y]) for x, y in zip(xs, ys)]
key = hashlib.sha256(b"SALT-LAKE/QUARANTINE\x00" + b"".join(ledger)).digest()

tr = meta["transmission"]
nonce = bytes.fromhex(tr["nonce"])
encrypted = bytes.fromhex(tr["dispatch"])
seal = bytes.fromhex(tr["seal"])

expected_seal = hmac.digest(key, b"receipt\x00" + encrypted + nonce, "sha256")
print("Seal match:", hmac.compare_digest(seal, expected_seal))

stream = hashlib.shake_256(b"dispatch\x00" + key + nonce).digest(len(encrypted))
flag = bytes(a ^ b for a, b in zip(encrypted, stream))
print("FLAG:", flag.decode(errors="replace"))
```

#### Result

`lll_fast` recovered the exact short embedding vector at row 0 (`norm=4482421.8`) after ~1.615M swaps (`33m24s`). Passing the recovered 64 core byte pairs in `original_order` to `decrypt.py` matched the HMAC-SHA256 seal (`Seal match: True`) and decrypted the flag. Competition platform submission/acceptance was not recorded in this conversation.

**Flag:**

`BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}`

---

## C. Missing Information

The following items were not present in this conversation and should be added manually when consolidating the final team submission:

1. **Reference PDF:** `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation.
2. **Official Challenge Category:** The prompt for *The Last Ration* did not explicitly state the competition category (only title, points `200`, author `jasuskixd`, and description).
3. **Platform Acceptance Evidence:** No screenshot or confirmation message showing that `BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}` was accepted by the competition scoreboard exists in this conversation.
4. **Full `lll_fast.cpp` Listing:** Only a summary of `lll_fast.cpp` is embedded in the Markdown above; the complete source file remains preserved locally at `/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch/lll_fast.cpp`.
5. **Other Challenges:** This conversation covers only *The Last Ration*. A separate `BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace root covering *Overlook Milepost* from a different session; it was left unmodified.
