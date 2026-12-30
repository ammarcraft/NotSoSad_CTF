# Obsidian Lattice

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Objective
> Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Obsidian_Lattice.zip` (946 KB; uploaded as `media_1798378753569_2c312f86.zip`) - Contains `Obsidian_Lattice.json` (1,704,484 bytes, SHA-256: `97d7b22cb11d69231cd8966a990bca9e0dce7096f7e56183b6fedb6895bc0907`) (No URLs, remote services, or additional files were provided.)

## Triage & Recon
Analyzed provided Cryptography artifacts.

## Core Approach
#### Challenge Overview `Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypted using a stream cipher keyed by the domain tag `"OL"`, the big-endian 32-bit sequence number, and the previous entry's plaintext output, then compressed with `zlib`. The challenge proceeds in two major phases: 1. Bootstrap (`DISPATCH` recovery): Recover an unknown prime modulus $p$, reverse corrupted affine calibration maps on two data streams, interpolate noisy sum and product polynomials $S(x)$ and $R(x)$ over $\mathbb{F}_p$, factor them back into the original polynomials $P(x)$ and $Q(x)$, unpack their coefficients, and 

## Key Steps
1. Challenge Description: > Obsidian Lattice > Points: 200 > Author: jasuskixd > > The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years
2. Solution: #### Challenge Overview `Obsidian_Lattice.json` encodes a 55-entry chained encrypted archive (`archive.entries`, 1-based sequence numbers `1..55`). Each entry is encrypte
3. C. Missing Information: 1. Official challenge category: The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the o

## Solve Script / Commands
```python
Stream 0:
     S(x) = [18030, 35466, 38278, 33672, 33913, 28522, 30318, 30332, 35192, 26747]
     R(x) = [41376, 34107, 44339, 52532, 45296, 61381, 20797, 29912, 47508, 42420, 62227, 15355, 64378, 36321, 55772, 25739, 39897, 5662, 63399]
   Stream 1:
     S(x) = [242, 24519, 49615, 53021, 22170, 13739, 52687, 2047, 40799, 3073]
     R(x) = [13721, 444, 59069, 21883, 44588, 57015, 7552, 11333, 26475, 41596, 65325, 48857, 7525, 22456, 27518, 38142, 32571, 18735, 15519]
```

## Verified Flag
```text
BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}
```

## Takeaway
1. Official challenge category: The challenge prompt listed the title (`Obsidian Lattice`), points (`200`), author (`jasuskixd`), and description, but did not state the official CTF category label. 2. Last year's reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was referenced in the instructions but was not attached to this conversation, so formatting followed Section 3 of the prompt directly. 4. Screenshots: No screenshots were captured or attached during solving; all verification evidence consists of terminal outputs, `Obsidian_Lattice.json`, `cache.json`, and `solve.py`.
