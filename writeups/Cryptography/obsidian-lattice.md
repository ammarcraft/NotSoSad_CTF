# Obsidian Lattice

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/obisidian%20lattice)

## Triage & Core Vulnerability Summary
`Obsidian_Lattice.json` encodes a **55-entry chained encrypted archive** (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypted using a stream cipher keyed by the domain tag `"OL"`, the big-endian 32-bit sequence number, and the previous entry's plaintext output, then compressed with `zlib`. The challenge proceeds in two major phases: 1.

Extracting `Obsidian_Lattice.zip` produced a single JSON file with the following top-level keys: The `archive.control` specification defined the exact decryption chain:

**Core Mechanism:** 1. **Modulus recovery with outliers:** Computing gcd across all 18 rows of `ab + c - r` directly returned `1` due to corrupted bench rows. Computing pairwise GCDs revealed `65539` occurring 66 times (matching binom122 or subsets of the 15 clean rows). Verifying `65539` confirmed it is prime and matches 15 of 18 rows (corrupted rows: indices `0`, `6`, `12`). 2.

## Chronological Investigation & Execution
### Step 1: Extract and inspect the archive
Unzipped `Obsidian_Lattice.zip` into the scratch working directory and inspected the JSON schema, bench rows, streams, and `archive.control`.

```bash
mkdir -p "obsidian" && \
   unzip -o "media_1798378753569_2c312f86.zip" \
     -d "obsidian"
```

- Screenshot: Challenge Inspection (`./evidence/obsidian-lattice/01-challenge-inspection.png`)

### Step 2: Recover the prime modulus p
Pairwise GCD of `a*b + c - r` over `bench` produced `65539` with frequency `66`: 15 of 18 bench rows satisfied `(a*b + c) % 65539 == r` (corrupted rows: `0`, `6`, `12`).

```bash
mkdir -p "obsidian" && \
   unzip -o "media_1798378753569_2c312f86.zip" \
     -d "obsidian"
```

*Output (Step Output):*
```text
max value in bench: 63402
   Pairwise gcds > max_v: [(65539, 66), (262156, 15), (196617, 5), (131078, 4), ...]
   p = 65539, is_prime = True
```

- Screenshot: Modulus Recovery (`./evidence/obsidian-lattice/02-modulus-recovery.png`)

### Step 3: Recover affine export and tag calibrations
Tested linear models over subsets of calibration rows modulo `65539`:

```python
def decrypt_entry(entries, seq_1based, previous_str):
    ct = bytes.fromhex(entries[seq_1based - 1])
    ks = hashlib.shake_256(
        b"OL" + struct.pack(">I", seq_1based) + previous_str.encode("utf-8")
    ).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")
```

*Output (Step Output):*
```text
Stream 0: export = 29412 + 5787*y (11/13);  tag = 15766 + 28084*x (12/13)
   Stream 1: export = 18135 + 57495*y (11/13); tag = 5544  + 11323*x (12/13)
```

- Screenshot: Flag Recovery (`./evidence/obsidian-lattice/03-flag-recovery.png`)

### Step 4: Interpolate S(x), R(x) with RANSAC and factor into P(x), Q(x)
Recovered degree-9 `S(x)` and degree-18 `R(x)` for both streams (each with `37/44` inliers): Computing W = sqrtS^2 - 4R pmod65539 and extracting (S pm W)/2 yielded the 57-byte dispatch string and verified its CRC32:

```bash
python3 obsidian/solve.py
```

*Output (Step Output):*
```text
Stream 0:
     S(x) = [18030, 35466, 38278, 33672, 33913, 28522, 30318, 30332, 35192, 26747]
     R(x) = [41376, 34107, 44339, 52532, 45296, 61381, 20797, 29912, 47508, 42420, 62227, 15355, 64378, 36321, 55772, 25739, 39897, 5662, 63399]
   Stream 1:
     S(x) = [242, 24519, 49615, 53021, 22170, 13739, 52687, 2047, 40799, 3073]
     R(x) = [13721, 444, 59069, 21883, 44588, 57015, 7552, 11333, 26475, 41596, 65325, 48857, 7525, 22456, 27518, 38142, 32571, 18735, 15519]
```

### Step 5: Decrypt Folio 1 and iteratively build `solve.py` through Folio 54
Built `solve.py` (6,566 lines total) with one solver per cryptogram record type, verifying each step by decrypting and zlib-inflating the subsequent folio. Progress was cached in `cache.json` after Folio 26 so later runs resumed cleanly.

*Output (solver-output.txt):*
```text
=== FINAL (seq 55) ===
BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
```

### Step 6: Decrypt final entry (`seq 55`)
Running the completed solver produced:

*Output (Step Output):*
```text
[folio 47] OK (2 cryptograms)
   [folio 48] OK (2 cryptograms)
   [folio 49] OK (2 cryptograms)
   [folio 50] OK (2 cryptograms)
   [folio 51] OK (2 cryptograms)
   [folio 52] OK (2 cryptograms)
   [folio 53] OK (2 cryptograms)
   [folio 54] OK (2 cryptograms)

   === FINAL (seq 55) ===
   BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
```

## Verified Flag
```text
BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Obsidian Lattice.
