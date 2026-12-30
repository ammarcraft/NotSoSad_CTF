# When the Network Went Dark

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL

## Challenge Description
> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/when%20the%20network%20went%20dark)

## Challenge Overview & Triage
The challenge generated twelve modular captures containing noisy linear observations of hidden structured profiles. The objective was to recover the shared hidden profile space and secret matrices from the captures, reconstruct the canonical strain vectors, derive the encryption key, and authenticate and decrypt the final transmission. The supplied generator uses twelve distinct prime moduli and generates a common set of 144 hidden profiles. Each capture omits a subset of profile indices, while retaining noisy modular linear combinations involving a per-capture secret matrix and a shared structured profile matrix.

Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the form: where `t` is a profile index, `g` is a multiplier, `a` is a 38-element vector, and `b` is a six-element modular observation. The hidden profile is constructed from six small values and derived products: Each profile therefore has thirteen structured entries. The observation equation combines a random 38-dimensional component with a contribution from the structured profile and a 13-by-6 secret matrix.

## Core Mechanism / Vulnerability / Math
For each modulus `q`, the generator creates two secret matrices: - `S`: 38 × 6 - `E`: 13 × 6 For each retained profile index `t`, it samples a random 38-element vector `a` and a multiplier `g`, then calculates each output component as: The same hidden profile set `H` is reused across all twelve captures, while the matrices are generated separately for each modulus. This shared structure makes a combined lattice-recovery approach possible. The recovered solution methodology combined all twelve modular captures into a common lattice and applied LLL lattice reduction to recover the shared hidden profile space.

## Step-by-Step Execution
1. Inspect the generator and capture structure.: The supplied files were `cordyceps.py` and `recovered_signal.json`. The generator established the dimensions, modulus list, profile construction, modular observation equation and transmission format.
2. Combine the twelve modular captures.: Observations from all twelve moduli were combined into a common lattice. This exploited the shared hidden profile structure across captures rather than treating each modular system independently.
3. Apply LLL and recover the shared hidden profile space.: LLL lattice reduction was applied to recover the shared profile space. The six canonical strain vectors were reconstructed from that result. Exact LLL output and solver implementation: Unavailable.
4. Reconstruct the secret matrices.: The recovered profile information was used to reconstruct all twelve secret matrices, corresponding to the twelve modular captures. Intermediate matrix dumps: Unavailable.
5. Regenerate the encryption key.: The recovered matrices and sorted canonical strain vectors were serialized using compact JSON and hashed with the `CORDYCEPS/2` domain-separation prefix, exactly as implemented by `encode_key()`.
6. Decrypt and authenticate the transmission.: The nonce and ciphertext were used to regenerate the SHAKE-256 stream and recover the plaintext. The HMAC-SHA256 tag was recomputed over the `verify` prefix, nonce and ciphertext.

## Scripts & Terminal Output Proof
### `cordyceps.py`
```python
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

Q = (8191, 8209, 8219, 8221, 8231, 8233, 8237, 8243, 8263, 8269, 8273, 8287)
M = 144
N = 38
C = 6
K = 13
rng = secrets.SystemRandom()


def random_matrix(rows, cols, modulus):
    return [[rng.randrange(modulus) for _ in range(cols)] for _ in range(rows)]


def profile():
    z = [rng.randrange(-2, 3) for _ in range(6)]
    return z + [z[i] * z[(i + 1) % 6] for i in range(6)] + [z[0] * z[2] * z[4]]


def encode_key(matrices, strains):
    packed = json.dumps([matrices, sorted(strains)], separators=(",", ":")).encode()
    return hashlib.sha256(b"CORDYCEPS/2\x00" + packed).digest()


def canonical_strain(values):
    sign = next((1 if v > 0 else -1 for v in values if v), 1)
    return [sign * v for v in values]


def seal(flag, key):
    nonce = secrets.token_bytes(16)
    stream = hashlib.shake_256(b"radio\x00" + key + nonce).digest(len(flag))
    ciphertext = bytes(a ^ b for a, b in zip(flag, stream))
    tag = hmac.digest(key, b"verify\x00" + nonce + ciphertext, "sha256")
    return [nonce.hex(), ciphertext.hex(), tag.hex()]


def generate(flag):
    H = [profile() for _ in range(M)]
    order = list(range(M))
    rng.shuffle(order)
    captures = []
    matrices = []
    for i, q in enumerate(Q):
        omitted = set(order[i * (M // len(Q)):(i + 1) * (M // len(Q))])
        S = random_matrix(N, C, q)
        E = random_matrix(K, C, q)
        matrices.append(S)
        rows = []
        for t in range(M):
            if t in omitted:
                continue
            a = random_matrix(1, N, q)[0]
            g = rng.randrange(1, q)
            b = [
                (
                    sum(x * s[j] for x, s in zip(a, S))
                    + g * sum(x * e[j] for x, e in zip(H[t], E))
                ) % q
                for j in range(C)
            ]
            rows.append([t, g, a, b])
        rng.shuffle(rows)
        captures.append([q, rows])
    return {"captures": captures, "transmission": seal(flag, encode_key(matrices, [canonical_strain([row[j] for row in H]) for j in range(6)]))}


if __name__ == "__main__":
    flag = os.environ["FLAG"].encode()
    print(json.dumps(generate(flag), separators=(",", ":")))
```

## Evidence & Screenshots
- Archive Checksums (`./evidence/when-the-network-went-dark/01-archive-checksums.png`)
- Capture Inspection (`./evidence/when-the-network-went-dark/01-capture-inspection.png`)
- Generator Params Profile (`./evidence/when-the-network-went-dark/02-generator-params-profile.png`)
- Seal Generate Logic (`./evidence/when-the-network-went-dark/03-seal-generate-logic.png`)
- Recovered Signal Summary (`./evidence/when-the-network-went-dark/04-recovered-signal-summary.png`)
- Recorded Flag Length Check (`./evidence/when-the-network-went-dark/05-recorded-flag-length-check.png`)

## Verified Flag
```text
BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}
```

## Takeaway
Deterministic verification across all Cryptography layers recovered When the Network Went Dark.
