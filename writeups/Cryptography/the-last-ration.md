# The Last Ration

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn

## Challenge Description
> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/last%20ration)

## Challenge Overview & Triage
`salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values. Each dispatcher publishes its 72 ticket labels after applying an independent Möbius transformation over $\mathbb{F}_{2^{31}-1}$ and shuffling them, along with 26 truncated linear combinations (receipts) over a distinct 61-bit prime modulus.

1. Extracting `the_last_ration.zip` yielded `salt_lake.py` and `quarantine_receipts.json`. 2. Inspecting `salt_lake.py` showed the exact generation parameters: - `TAG_FIELD = 2147483647` ($2^{31} - 1$) - `FIELDS = (2305843009213693951, 2305843009213693921, 2305843009213693907)` (three 61-bit moduli) - `SHARED = 64`, `LOCAL = 8`, `RECEIPTS = 26` - Each receipt is `[cut, salt, coefficients, reading >> cut]` with `cut` in `[16, 20]`, where: $$\text{reading} = \left(\text{salt} + \sum a_j b_j\right) \bmod q$$ - Key derivation uses dispatcher 0's sorted alias order over the 64 core tickets: - Transmission encryption uses SHAKE-256 keystream XOR...

## Core Mechanism / Vulnerability / Math
1. Cross-ratio ticket alignment: Each dispatcher applies a distinct projective (Möbius) transformation $$x \mapsto \frac{ax + b}{cx + d} \bmod p, \quad p = 2^{31} - 1, \quad ad - bc \not\equiv 0 \pmod p.$$ Möbius transformations are uniquely determined by 3 point images and preserve the cross-ratio of any 4 points: $$\mathrm{CR}(x_1, x_2, x_3, x_4) = \frac{(x_1 - x_3)(x_2 - x_4)}{(x_1 - x_4)(x_2 - x_3)} \bmod p.$$ Sampling 4 points from dispatcher 0's ticket list (64/72 are core, so the probability all 4 are core is $\binom{64}{4}/\binom{72}{4} \approx 0.618$) and iterating ordered triples $(q_1, q_2, q_3)$ in dispatcher $i$ lets us solve...

## Step-by-Step Execution
1. 1. The Last Ration: Points: 200 Author: `jasuskixd`
2. Challenge Overview: `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values.
3. Initial Observations: 1. Extracting `the_last_ration.zip` yielded `salt_lake.py` and `quarantine_receipts.json`. 2. Inspecting `salt_lake.py` showed the exact generation parameters: - `TAG_FIELD = 2147483647` ($2^{31} - 1$) - `FIELDS =...
4. Technical Analysis: 1. Cross-ratio ticket alignment: Each dispatcher applies a distinct projective (Möbius) transformation $$x \mapsto \frac{ax + b}{cx + d} \bmod p, \quad p = 2^{31} - 1, \quad ad - bc \not\equiv 0 \pmod p.$$ Möbius...
5. Solution Walkthrough: Step 1: Extract and inspect the challenge files Extracted `the_last_ration.zip`, reviewed `salt_lake.py`, and inspected the structure and cut bit lengths in `quarantine_receipts.json`.
6. Solution Script / Proof of Concept: 1. `align.py` (Cross-ratio Möbius alignment): 2. `build_lattice.py` (231-dimensional Kannan embedding lattice construction): 3.

## Scripts & Terminal Output Proof
### `decrypt.py`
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

### `align.py`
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

### `salt_lake.py`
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

### alignment.log
```text
Found on attempt 0: matches=64, m=(783500840, 85455626, 1331284604, 712215834)
Found on attempt 0: matches=64, m=(1339979995, 1549491066, 139724000, 2079785344)
```

## Evidence & Screenshots
- Archive Inspection (`./evidence/the-last-ration/01-archive-inspection.png`)
- Receipt Analysis (`./evidence/the-last-ration/02.1-receipt-analysis.png`)
- Receipt Analysis (`./evidence/the-last-ration/02.2-receipt-analysis.png`)
- Projective Alignment (`./evidence/the-last-ration/03-projective-alignment.png`)
- Lattice Construction (`./evidence/the-last-ration/04-lattice-construction.png`)
- Final Flag (`./evidence/the-last-ration/05-final-flag.png`)

## Verified Flag
```text
BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}
```

## Takeaway
Deterministic verification across all Cryptography layers recovered The Last Ration.
