# Cryptography

## When the Network Went Dark

**Points:** 200  
**Author:** `jasuskixd`  
**Category:** Cryptography — Lattice Reduction

### Challenge Description

> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived.

**Flag format:** `BYPASS{...}`

**Provided Resources:**

- `cordyceps.py`
- `recovered_signal.json`

The files were supplied in `when_the_network_went_dark.zip`.

---

## Solution

### Challenge Overview

The challenge generated twelve modular captures containing noisy linear observations of hidden structured profiles. The objective was to recover the shared hidden profile space and secret matrices from the captures, reconstruct the canonical strain vectors, derive the encryption key, and authenticate and decrypt the final transmission.

The supplied generator uses twelve distinct prime moduli and generates a common set of 144 hidden profiles. Each capture omits a subset of profile indices, while retaining noisy modular linear combinations involving a per-capture secret matrix and a shared structured profile matrix.

### Tools Used

- Python 3
- Lattice reduction using LLL
- SHA-256
- SHAKE-256
- HMAC-SHA256
- JSON serialization

**Unavailable:** The exact LLL implementation/library, version, solver script, command line and terminal transcript were not included in the supplied archive. The archive contains the challenge generator and captured data, not the solver.

### Initial Observations

Inspection of `cordyceps.py` establishes the challenge parameters:

```python
Q = (8191, 8209, 8219, 8221, 8231, 8233,
     8237, 8243, 8263, 8269, 8273, 8287)

M = 144
N = 38
C = 6
K = 13
```

The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the form:

```python
[t, g, a, b]
```

where `t` is a profile index, `g` is a multiplier, `a` is a 38-element vector, and `b` is a six-element modular observation.

The hidden profile is constructed from six small values and derived products:

```python
def profile():
    z = [rng.randrange(-2, 3) for _ in range(6)]
    return z + [z[i] * z[(i + 1) % 6] for i in range(6)] + [
        z[0] * z[2] * z[4]
    ]
```

Each profile therefore has thirteen structured entries. The observation equation combines a random 38-dimensional component with a contribution from the structured profile and a 13-by-6 secret matrix.

The JSON artifact contains twelve captures and a three-element `transmission` array. The three transmission elements are the nonce, ciphertext and authentication tag, encoded as hexadecimal strings.

### Technical Analysis

For each modulus `q`, the generator creates two secret matrices:

- `S`: 38 × 6
- `E`: 13 × 6

For each retained profile index `t`, it samples a random 38-element vector `a` and a multiplier `g`, then calculates each output component as:

```python
b[j] = (
    sum(x * s[j] for x, s in zip(a, S))
    + g * sum(x * e[j] for x, e in zip(H[t], E))
) % q
```

The same hidden profile set `H` is reused across all twelve captures, while the matrices are generated separately for each modulus. This shared structure makes a combined lattice-recovery approach possible.

The recovered solution methodology combined all twelve modular captures into a common lattice and applied LLL lattice reduction to recover the shared hidden profile space. The six canonical strain vectors and twelve secret matrices were then reconstructed.

The key derivation is defined in the supplied generator:

```python
def encode_key(matrices, strains):
    packed = json.dumps(
        [matrices, sorted(strains)],
        separators=(",", ":")
    ).encode()
    return hashlib.sha256(b"CORDYCEPS/2\x00" + packed).digest()
```

The transmission is sealed using a SHAKE-256 keystream and authenticated with HMAC-SHA256:

```python
stream = hashlib.shake_256(
    b"radio\x00" + key + nonce
).digest(len(flag))

ciphertext = bytes(a ^ b for a, b in zip(flag, stream))

tag = hmac.digest(
    key,
    b"verify\x00" + nonce + ciphertext,
    "sha256"
)
```

Recovering a plausible plaintext alone is insufficient. The supplied authentication tag must also match the HMAC calculated from the reconstructed key, nonce and ciphertext.

### Solution Walkthrough

1. **Inspect the generator and capture structure.**

   The supplied files were `cordyceps.py` and `recovered_signal.json`. The generator established the dimensions, modulus list, profile construction, modular observation equation and transmission format.

2. **Combine the twelve modular captures.**

   Observations from all twelve moduli were combined into a common lattice. This exploited the shared hidden profile structure across captures rather than treating each modular system independently.

   **Exact lattice basis construction and reduction commands:** Unavailable.

3. **Apply LLL and recover the shared hidden profile space.**

   LLL lattice reduction was applied to recover the shared profile space. The six canonical strain vectors were reconstructed from that result.

   **Exact LLL output and solver implementation:** Unavailable.

4. **Reconstruct the secret matrices.**

   The recovered profile information was used to reconstruct all twelve secret matrices, corresponding to the twelve modular captures.

   **Intermediate matrix dumps:** Unavailable.

5. **Regenerate the encryption key.**

   The recovered matrices and sorted canonical strain vectors were serialized using compact JSON and hashed with the `CORDYCEPS/2` domain-separation prefix, exactly as implemented by `encode_key()`.

6. **Decrypt and authenticate the transmission.**

   The nonce and ciphertext were used to regenerate the SHAKE-256 stream and recover the plaintext. The HMAC-SHA256 tag was recomputed over the `verify` prefix, nonce and ciphertext.

   The recovered result reports that the computed HMAC-SHA256 exactly matched the authentication tag. This is the recorded cryptographic verification of the recovered plaintext.

### Solution Script / Proof of Concept

The supplied archive contains the original challenge generator, not the successful solver. The generator source is `cordyceps.py`; the capture artifact is `recovered_signal.json`.

The exact LLL solver and its commands were not available, so they are not reproduced or replaced with an invented implementation.

### Result

The recovered flag is:

```text
BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}
```

**Verification:** The computed HMAC-SHA256 exactly matches the authentication tag contained in the transmission. The flag is reported as cryptographically verified, not guessed.

**Evidence available:**

- `when_the_network_went_dark.zip`
  - `cordyceps.py` — challenge generator and cryptographic construction.
  - `recovered_signal.json` — twelve modular captures and sealed transmission.
- The recovered flag and HMAC verification result supplied with the challenge information.

**Evidence unavailable:**

- Original successful solver script and complete LLL basis construction.
- LLL library/version and exact invocation.
- Intermediate recovered profiles and matrices.
- Captured terminal output showing the HMAC comparison.
- Screenshot of platform submission or acceptance.

**Recovery status:** Solved — Partial Documentation. The supplied flag and authentication result are recorded, but the exact solver implementation and execution transcript are missing. No competition-platform acceptance is claimed.
