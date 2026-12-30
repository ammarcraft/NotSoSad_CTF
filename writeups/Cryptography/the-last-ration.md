# The Last Ration

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn

## Challenge Description
> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/last%20ration)

## Triage & Core Vulnerability Summary
`salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values. Each dispatcher publishes its 72 ticket labels after applying an independent Möbius transformation over F_2^31-1 and shuffling them, along with 26 truncated linear combinations (receipts) over a distinct 61-bit prime modulus.

1. Extracting `the_last_ration.zip` yielded `salt_lake.py` and `quarantine_receipts.json`. 2. Inspecting `salt_lake.py` showed the exact generation parameters: - `TAG_FIELD = 2147483647` (2^31 - 1) - `FIELDS = (2305843009213693951, 2305843009213693921, 2305843009213693907)` (three 61-bit moduli) - `SHARED = 64`, `LOCAL = 8`, `RECEIPTS = 26` - Each receipt is `[cut, salt, coefficients, reading >> cut]` with `cut` in `[16, 20]`, where: $textreading = ≤ft(textsalt + sum a_j b_jright) mod q$ - Key derivation uses dispatcher 0's sorted alias order over the 64 core tickets: - Transmission...

**Core Mechanism:** 1. **Cross-ratio ticket alignment:** Each dispatcher applies a distinct projective (Möbius) transformation $x mapsto fracax + bcx + d mod p, quad p = 2^31 - 1, quad ad - bc not≡ 0 pmod p.Möbius transformations are uniquely determined by 3 point images and preserve the cross-ratio of any 4 points:mathrmCR(x_1, x_2, x_3, x_4) = frac(x_1 - x_3)(x_2 - x_4)(x_1 - x_4)(x_2 - x_3) mod p.Sampling 4 points from dispatcher 0's ticket list (64/72 are core, so the probability all 4 are core is\binom{64}{4}/\binom{72}{4} \approx 0.618) and iterating ordered triples(q_1, q_2, q_3)in dispatcherilets us...

## Chronological Investigation & Execution
### Step 1: 1. The Last Ration
**Points:** 200 **Author:** `jasuskixd`

*Script (`decrypt.py`):*
```python
import hashlib
import hmac
import json

SCRATCH = "."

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

- Screenshot: Archive Inspection (`./evidence/the-last-ration/01-archive-inspection.png`)

### Step 2: Challenge Overview
`salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values.

*Script (`salt_lake.py`):*
```python
import hashlib
import hmac
import json
import os
import secrets

TAG_FIELD = 2147483647
FIELDS = (2305843009213693951, 2305843009213693921, 2305843009213693907)
SHARED = 64
LOCAL = 8
RECEIPTS = 26
rng = secrets.SystemRandom()


def token():
    return rng.randrange(TAG_FIELD)


def projective(points):
    while True:
        a, b, c, d = [token() for _ in range(4)]
        if (a * d - b * c) % TAG_FIELD and all(
            (c * x + d) % TAG_FIELD for x in points
        ):
            return {
                x: (a * x + b) * pow((c * x + d) % TAG_FIELD, -1, TAG_FIELD)
                % TAG_FIELD
                for x in points
            }


def interpret(word, index):
    if index == 0:
        return int.from_bytes(word, "little")
    if index == 1:
        return int.from_bytes(word, "big")
    return word[0] + 256 * (255 - word[1])


def digest(ledger):
    return hashlib.sha256(
        b"SALT-LAKE/QUARANTINE\x00" + b"".join(ledger)
    ).digest()


def seal(flag, key):
    nonce = secrets.token_bytes(16)
    stream = hashlib.shake_256(b"dispatch\x00" + key + nonce).digest(len(flag))
    encrypted = bytes(a ^ b for a, b in zip(flag, stream))
    tag = hmac.digest(key, b"receipt\x00" + encrypted + nonce, "sha256")
    return {"nonce": nonce.hex(), "dispatch": encrypted.hex(), "seal": tag.hex()}


def generate(flag):
    labels = rng.sample(range(TAG_FIELD), SHARED + len(FIELDS) * LOCAL)
    core = labels[:SHARED]
    values = {x: secrets.token_bytes(2) for x in labels}
    decoders = []
    for i, q in enumerate(FIELDS):
        tickets = core + labels[SHARED + i * LOCAL:SHARED + (i + 1) * LOCAL]
        aliases = projective(tickets)
        rng.shuffle(tickets)
        balances = [
            interpret(values[x], i)
            for x in tickets
        ]
        receipts = []
        for _ in range(RECEIPTS):
            coefficients = [rng.randrange(q) for _ in tickets]
            salt = rng.randrange(q)
            cut = rng.randrange(16, 21)
            reading = (salt + sum(a * b for a, b in zip(coefficients, balances))) % q
            receipts.append([cut, salt, coefficients, reading >> cut])
        decoders.append({
            "field": q,
            "tickets": [aliases[x] for x in tickets],
            "receipts": receipts,
        })
        if i == 0:
            original_order = sorted(core, key=aliases.__getitem__)
    key = digest([values[x] for x in original_order])
    return {"dispatchers": decoders, "transmission": seal(flag, key)}


if __name__ == "__main__":
    print(json.dumps(generate(os.environ["FLAG"].encode()), separators=(",", ":")))
```

*Output (alignment.log):*
```text
Found on attempt 0: matches=64, m=(783500840, 85455626, 1331284604, 712215834)
Found on attempt 0: matches=64, m=(1339979995, 1549491066, 139724000, 2079785344)
```

- Screenshot: Receipt Analysis (`./evidence/the-last-ration/02.1-receipt-analysis.png`)
- Screenshot: Receipt Analysis (`./evidence/the-last-ration/02.2-receipt-analysis.png`)

### Step 3: Initial Observations
1. Extracting `the_last_ration.zip` yielded `salt_lake.py` and `quarantine_receipts.json`. 2. Inspecting `salt_lake.py` showed the exact generation parameters: - `TAG_FIELD = 2147483647` (2^31 - 1) - `FIELDS = (2305843009213693951, 2305843009213693921,...

*Script (`align.py`):*
```python
import json
import random

TAG_FIELD = 2147483647  # 2^31 - 1

with open('quarantine_receipts.json') as f:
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

- Screenshot: Projective Alignment (`./evidence/the-last-ration/03-projective-alignment.png`)

### Step 4: Technical Analysis
1. **Cross-ratio ticket alignment:** Each dispatcher applies a distinct projective (Möbius) transformation $x mapsto fracax + bcx + d mod p, quad p = 2^31 - 1, quad ad - bc not≡ 0 pmod p.Möbius transformations are uniquely determined by 3 point images and...

*Script (`build_lattice.py`):*
```python
import json
import random

TAG_FIELD = 2147483647
SCRATCH = "."

with open(f"{SCRATCH}/quarantine_receipts.json") as f:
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

- Screenshot: Lattice Construction (`./evidence/the-last-ration/04-lattice-construction.png`)

### Step 5: Solution Walkthrough
Step 1: Extract and inspect the challenge files Extracted `the_last_ration.zip`, reviewed `salt_lake.py`, and inspected the structure and cut bit lengths in `quarantine_receipts.json`.

- Screenshot: Final Flag (`./evidence/the-last-ration/05-final-flag.png`)

### Step 6: Solution Script / Proof of Concept
1. **`align.py` (Cross-ratio Möbius alignment):** 2. **`build_lattice.py` (231-dimensional Kannan embedding lattice construction):** 3.

## Verified Flag
```text
BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered The Last Ration.
