# Obsidian Lattice

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/obisidian%20lattice)

## Challenge Overview & Triage
`Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypted using a stream cipher keyed by the domain tag `"OL"`, the big-endian 32-bit sequence number, and the previous entry's plaintext output, then compressed with `zlib`. The challenge proceeds in two major phases: 1.

Extracting `Obsidian_Lattice.zip` produced a single JSON file with the following top-level keys: The `archive.control` specification defined the exact decryption chain:

## Core Mechanism / Vulnerability / Math
1. Modulus recovery with outliers: Computing $\gcd$ across all 18 rows of `ab + c - r` directly returned `1` due to corrupted bench rows. Computing pairwise GCDs revealed `65539` occurring 66 times (matching $\binom{12}{2}$ or subsets of the 15 clean rows). Verifying `65539` confirmed it is prime and matches 15 of 18 rows (corrupted rows: indices `0`, `6`, `12`). 2.

## Step-by-Step Execution
1. Extract and inspect the archive: Unzipped `Obsidian_Lattice.zip` into the scratch working directory and inspected the JSON schema, bench rows, streams, and `archive.control`.
2. Recover the prime modulus $p$: Pairwise GCD of `ab + c - r` over `bench` produced `65539` with frequency `66`: 15 of 18 bench rows satisfied `(ab + c) % 65539 == r` (corrupted rows: `0`, `6`, `12`).
3. Recover affine export and tag calibrations: Tested linear models over subsets of calibration rows modulo `65539`:
4. Interpolate $S(x), R(x)$ with RANSAC and factor into $P(x), Q(x)$: Recovered degree-9 `S(x)` and degree-18 `R(x)` for both streams (each with `37/44` inliers): Computing $W = \sqrt{S^2 - 4R} \pmod{65539}$ and extracting $(S \pm W)/2$ yielded the 57-byte dispatch string and verified its CRC32:
5. Decrypt Folio 1 and iteratively build `solve.py` through Folio 54: Built `solve.py` (6,566 lines total) with one solver per cryptogram record type, verifying each step by decrypting and zlib-inflating the subsequent folio. Progress was cached in `cache.json` after Folio 26 so later runs resumed cleanly.
6. Decrypt final entry (`seq 55`): Running the completed solver produced:

## Scripts & Terminal Output Proof
### Command
```bash
mkdir -p "obsidian" && \
   unzip -o "media_1798378753569_2c312f86.zip" \
     -d "obsidian"
```

### Command
```python
def decrypt_entry(entries, seq_1based, previous_str):
    ct = bytes.fromhex(entries[seq_1based - 1])
    ks = hashlib.shake_256(
        b"OL" + struct.pack(">I", seq_1based) + previous_str.encode("utf-8")
    ).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")
```

### solver-output.txt
```text
=== FINAL (seq 55) ===
BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
```

## Evidence & Screenshots
- Challenge Inspection (`./evidence/obsidian-lattice/01-challenge-inspection.png`)
- Modulus Recovery (`./evidence/obsidian-lattice/02-modulus-recovery.png`)
- Flag Recovery (`./evidence/obsidian-lattice/03-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
```

## Takeaway
Deterministic verification across all Cryptography layers recovered Obsidian Lattice.
