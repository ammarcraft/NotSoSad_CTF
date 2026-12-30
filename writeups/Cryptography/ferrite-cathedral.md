# Ferrite Cathedral

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Ferrite Cathedral (250 pts) Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/ferrite%20cathedral)

## Challenge Overview & Triage
`Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archive. Each archive entry is decrypted by XORing its hex-encoded ciphertext with a `SHAKE256` keystream keyed by the domain string `"FC"`, the 1-based big-endian 32-bit sequence number, and the UTF-8 canonical answer from the previous stage, then inflating the result with `zlib`. Entries 1 through 60 are JSON folios, each containing two independent cryptograms/puzzles (120 total instances across 74 distinct record types). Entry 61 decrypts directly to the UTF-8 flag.

Extracting `Ferrite_Cathedral.zip` yielded `Ferrite_Cathedral.json` with the following top-level structure: - `instrument`: `'FC9'` - `bench_format`: `'a,b,c,(ab+c) mod p'` (`bench`: 18 rows) - `degree`: `9` - `calibration_format`: `'x,tag,y,export'` - `sample_format`: `'tag,export(sum),export(product)'` - `packing`: `'u16be coefficients; u16be length, data, crc32be, padding'` - `streams`: 2 streams, each with 13 `calibration` rows and 44 `samples` rows - `archive`: dictionary with `control` metadata and 61 hex-encoded `entries` The `archive.control` metadata specified the exact chaining protocol:

## Core Mechanism / Vulnerability / Math
1. Stage 0 (Initial Dispatch Recovery): - Computing the global GCD of `ab + c - r` across all 18 `bench` rows returned `1` because 3 of the 18 rows are corrupted. Taking pairwise GCDs immediately revealed the true prime modulus `p = 65539` (53 matching pairs), with rows `0`, `6`, and `12` as mismatches. - Each stream applies an unknown affine map `export = (alpha y + beta) mod p` and an affine relabeling `tag = (m x + b) mod p`, with a small number of corrupted calibration rows: - Stream 0: `alpha = 11, beta = 27789` (11/13 calibration matches), `m = 6219, b = 27104` (12/13 matches) - Stream 1: `alpha = 60153, beta = 41719` (10/13...

## Step-by-Step Execution
1. Extract the archive: Output:
2. Inspect the JSON structure and `archive.control` metadata: Confirmed 18 `bench` rows, `degree: 9`, 2 `streams`, and 61 hex-encoded `archive.entries`.
3. Recover `p` via pairwise GCDs of `bench` rows: - Global GCD gave `1` due to corrupted rows. - Pairwise GCDs identified `p = 65539` with 53 pairs; rows `0`, `6`, and `12` were mismatches and the other 15 rows satisfied `(a*b + c) % 65539 == r`.
4. Recover stream affine parameters and degree-9 polynomials, then unpack the dispatch: - Stream 0: `alpha=11, beta=27789`, `tag=(6219x + 27104) mod 65539`, 40/44 valid quadratic roots, polynomials: - `f0 = [57, 17481, 21328, 16724, 17224, 11570, 13636, 12358, 17464, 14131]` - `g0 = [13378, 17971, 16950, 13360, 14645, 12343, 13360, 13104, 13367,...
5. Incrementally build and execute `solver.py` across Folios 1–60: Each newly encountered record type was inspected, implemented in `solver.py`, verified against built-in SHA-256/CRC32 digests (where present) and by successful decryption of the next folio, and cached in `cache.json`.
6. Decrypt Entry 61 (terminal flag): Output:

## Scripts & Terminal Output Proof
### `recover_flag.py`
```python
import json
import hashlib
import struct
import zlib

data = json.load(open("Ferrite_Cathedral.json"))
cache = json.load(open("cache.json"))

seq = 61
previous = cache["60"]

ct = bytes.fromhex(
    data["archive"]["entries"][seq-1]
)

seed = (
    b"FC"
    + struct.pack(">I",seq)
    + previous.encode("utf-8")
)

ks = hashlib.shake_256(seed).digest(len(ct))
pt = bytes(a^b for a,b in zip(ct,ks))

flag = zlib.decompress(pt).decode("utf-8")

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")

print("[+] Domain: FC")
print("[+] Terminal entry:",seq)
print("[+] SHAKE256 keystream generated")
print("[+] XOR decryption successful")
print("[+] Zlib decompression successful")
print("\nFLAG:",flag)
```

### `recover_modulus.py`
```python
import json
from math import gcd
from functools import reduce
from itertools import combinations
from collections import Counter

data = json.load(open("Ferrite_Cathedral.json"))
bench = data["bench"]

values = [a*b+c-r for a,b,c,r in bench]

print("[+] Bench records:", len(bench))
print("[+] Global GCD:", reduce(gcd, values))

counts = Counter(
    gcd(a, b) for a, b in combinations(values, 2)
)

print("\n[+] Most frequent pairwise GCDs:")
for value, count in counts.most_common(5):
    print(f"    {value}: {count} pairs")

p = counts.most_common(1)[0][0]

bad = [
    i for i, (a,b,c,r) in enumerate(bench)
    if (a*b+c) % p != r
]

print("\n[+] Recovered modulus:", p)
print("[+] Corrupted rows:", bad)
print("[+] Valid rows:", len(bench)-len(bad))

with open("modulus.txt", "w") as f:
    f.write(str(p))
```

### `recover_dispatch.py`
```python
import json
import struct
import zlib
from itertools import permutations

data = json.load(open("Ferrite_Cathedral.json"))
calibration = json.load(open("calibration.json"))
p = int(open("modulus.txt").read())

# Coefficients recovered during the original solve
polynomials = [
    [
        [57,17481,21328,16724,17224,
         11570,13636,12358,17464,14131],

        [13378,17971,16950,13360,14645,
         12343,13360,13104,13367,16952]
    ],
    [
        [57072,24476,2694,574,25408,
         19218,59882,2218,17740,626],

        [13112,17222,14644,14145,16697,
         14386,13111,16707,12358,13050]
    ]
]

def evaluate(coeffs,x):
    return sum(
        c*pow(x,i,p)
        for i,c in enumerate(coeffs)
    ) % p

chunks = []

for i,stream in enumerate(data["streams"]):
    params = calibration[i]

    alpha = params["alpha"]
    beta = params["beta"]
    m = params["m"]
    b = params["b"]

    f,g = polynomials[i]

    valid_roots = 0
    matches = 0

    for tag,es,ep in stream["samples"]:
        x = (tag-b)*pow(m,-1,p) % p

        S = (es-beta)*pow(alpha,-1,p) % p
        Q = (ep-beta)*pow(alpha,-1,p) % p

        disc = (S*S-4*Q) % p
        root = pow(disc,(p+1)//4,p)

        if root*root % p == disc:
            valid_roots += 1

        y1 = evaluate(f,x)
        y2 = evaluate(g,x)

        if (y1+y2)%p == S and y1*y2%p == Q:
            matches += 1

    assert matches == 37

    print(f"[+] Stream {i}")
    print(f"    Valid roots: {valid_roots}/44")
    print(f"    Polynomial matches: {matches}/44")
    print(f"    f = {f}")
    print(f"    g = {g}")

    chunks.extend([
        struct.pack(">10H",*f),
        struct.pack(">10H",*g)
    ])

    print()

valid = []

for order in permutations(range(4)):
    raw = b"".join(chunks[i] for i in order)
    length = int.from_bytes(raw[:2],"big")

    if length > len(raw)-6:
        continue

    dispatch = raw[2:2+length]
    expected = int.from_bytes(
        raw[2+length:6+length],"big"
    )

    actual = zlib.crc32(dispatch)

    if actual == expected and dispatch.startswith(b"DISPATCH-"):
        valid.append((order,dispatch,actual))

assert len(valid) == 1

order,dispatch,crc = valid[0]

print("[+] Valid chunk ordering:",order)
print("[+] Dispatch length:",len(dispatch))
print("[+] CRC32:",crc)
print("[+] CRC32 match: True")
print("[+] Dispatch:",dispatch.decode())

with open("dispatch.txt","w") as f:
    f.write(dispatch.decode())
```

### Terminal Output 1
```text
inflating: Ferrite_Cathedral/Ferrite_Cathedral.json
```

## Evidence & Screenshots
- File Inspection (`./evidence/ferrite-cathedral/01-file-inspection.png`)
- Archive Structure (`./evidence/ferrite-cathedral/02-archive-structure.png`)
- Modulus Recovery (`./evidence/ferrite-cathedral/03-modulus-recovery.png`)
- Affine Calibration (`./evidence/ferrite-cathedral/04-affine-calibration.png`)
- Dispatch Recovery (`./evidence/ferrite-cathedral/05-dispatch-recovery.png`)
- First Folio (`./evidence/ferrite-cathedral/06-first-folio.png`)

## Verified Flag
```text
BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
```

## Takeaway
Deterministic verification across all Cryptography layers recovered Ferrite Cathedral.
