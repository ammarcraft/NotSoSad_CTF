# When the Network Went Dark

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL

## Objective
> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived. Flag format: `BYPASS{...}` Provided Resources: - `cordyceps.py` - `recovered_signal.json` The files were supplied in `when_the_network_went_dark.zip`.

## Triage & Recon
Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the form: where `t` is a profile index, `g` is a multiplier, `a` is a 38-element vector, and `b` is a six-element modular observation. The hidden profile is constructed from six small values and derived products: Each profile therefore has thirteen structured entries. The observation equation combines a random 38-dimensional component with a contribution from the structured profile and a 13-by-6 secret matrix. The JSON artifact contains twelve captures and a three-element `transmission` array. The three transmission elements are 

## Core Approach
1. Inspect the generator and capture structure. The supplied files were `cordyceps.py` and `recovered_signal.json`. The generator established the dimensions, modulus list, profile construction, modular observation equation and transmission format. 2. Combine the twelve modular captures. Observations from all twelve moduli were combined into a common lattice. This exploited the shared hidden profile structure across captures rather than treating each modular system independently. Exact lattice basis construction and reduction commands: Unavailable. 3. Apply LLL and recover the shared hidden profile space. LLL lattice reduction was applied to recover the shared profile space. The six canonical

## Key Steps
1. When the Network Went Dark: Points: 200 Author: `jasuskixd` Category: Cryptography — Lattice Reduction
2. Challenge Description: > Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupte
3. Challenge Overview: The challenge generated twelve modular captures containing noisy linear observations of hidden structured profiles. The objective was to recover the shared hidden profile
4. Tools Used: - Python 3 - Lattice reduction using LLL - SHA-256 - SHAKE-256 - HMAC-SHA256 - JSON serialization Unavailable: The exact LLL implementation/library, version, solver scrip
5. Initial Observations: Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the f

## Solve Script / Commands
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

## Verified Flag
```text
BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}
```

## Takeaway
The recovered flag is: Verification: The computed HMAC-SHA256 exactly matches the authentication tag contained in the transmission. The flag is reported as cryptographically verified, not guessed. Evidence available: - `when_the_network_went_dark.zip` - `cordyceps.py` — challenge generator and cryptographic construction. - `recovered_signal.json` — twelve modular captures and sealed transmission. - The recovered flag and HMAC verification result supplied with the challenge information. Evidence unavailable: - Original successful solver script and complete LLL basis construction. - LLL library/version and exact invocation. - Intermediate recovered profiles and matrices. - Captured terminal ou
