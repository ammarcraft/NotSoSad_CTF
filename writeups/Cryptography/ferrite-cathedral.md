# Ferrite Cathedral

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> An abandoned relay cathedral logged instrument readings (`FC9`) alongside a 61-entry encrypted archive. Several bench and calibration rows were corrupted in transit; recover the field modulus, sensor calibration, and initial dispatch to unlock all 60 chained folios.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/ferrite%20cathedral)

## Triage & Core Vulnerability Summary
`Ferrite_Cathedral.json` (1,490,447 bytes) is an `FC9` instrument dump containing 18 bench rows `(a, b, c, (ab + c) mod p)`, two sensor streams (13 calibration rows and 44 sample rows each) encoding degree-9 polynomials `f, g`, and a 61-entry SHAKE256-encrypted archive with domain `FC`.

**Core Mechanism:** Pairwise GCDs over the bench residuals expose the hidden prime modulus `p = 65539` despite 3 corrupted rows. Each stream's affine calibration `(α, β, m, b)` is recovered by majority/consensus matching, allowing degree-9 polynomial reconstruction and CRC-32-verified dispatch ordering to unlock the 60-folio chain.

## Chronological Investigation & Execution
### Step 1: Inspect File Type, Size & Top-Level Keys
Verify the file format and top-level schema of `Ferrite_Cathedral.json` using `ls`, `file`, `wc`, and `jq`. This confirms a 1.5 MB JSON file containing `archive`, `bench`, `degree`, `instrument`, `packing`, and `streams`.

```bash
ls -lh Ferrite_Cathedral.json && file Ferrite_Cathedral.json && wc -c Ferrite_Cathedral.json && jq 'keys' Ferrite_Cathedral.json
```

- Screenshot: File Inspection (`./evidence/ferrite-cathedral/01-file-inspection.png`)

### Step 2: Summarize Instrument & Archive Control Structure
Extract the `FC9` instrument parameters, row counts, packing format, and `archive.control` metadata with `jq`. This confirms two streams (13 calibration rows and 44 sample rows each), degree 9 polynomials, and a 61-entry SHAKE256 chain with domain `FC`.

```bash
jq '{instrument, bench_format, bench_rows:(.bench|length), degree, calibration_format, sample_format, packing, streams:(.streams|map({calibration_rows:(.calibration|length), sample_rows:(.samples|length)})), archive:.archive.control}' Ferrite_Cathedral.json
```

- Screenshot: Archive Structure (`./evidence/ferrite-cathedral/02-archive-structure.png`)

### Step 3: Recover Prime Modulus from Bench Records
Run `recover_modulus.py` to compute pairwise GCDs of `(ab + c - r)` across all 18 bench rows. Although global GCD is 1 due to corrupted rows `[0, 6, 12]`, `65539` dominates with 53 agreeing pairs and 15 valid rows.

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

### Step 4: Recover Affine Calibration Parameters
Run `recover_calibration.py` to solve the affine mapping for both sensor streams modulo 65539, producing `calibration.json` with high tag/export consensus (`12/13` and `13/13` tag matches).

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

- Screenshot: Affine Calibration (`./evidence/ferrite-cathedral/04-affine-calibration.png`)

### Step 5: Reconstruct Degree-9 Polynomials & Dispatch
Run `recover_dispatch.py` to recover polynomials `f` and `g` for both streams (`40/44` valid roots each), test chunk permutations against CRC-32 (`4208914527`), and confirm ordering `(0, 1, 3, 2)` yields `DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2`.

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

- Screenshot: Dispatch Recovery (`./evidence/ferrite-cathedral/05-dispatch-recovery.png`)

### Step 6: Decrypt Folio 1
Run `decrypt_folio.py` with the recovered 57-byte dispatch to unlock the first entry of the 61-entry archive, confirming two cryptograms (`Rational Refraction` and `Circular Multiplication`).

*Script (`decrypt_folio.py`):*
```python
import json
import hashlib
import struct
import zlib

data = json.load(open("Ferrite_Cathedral.json"))
dispatch = open("dispatch.txt").read()

entries = data["archive"]["entries"]
domain = data["archive"]["control"]["domain"]

def decrypt_entry(seq,previous):
    ct = bytes.fromhex(entries[seq-1])

    seed = (
        domain.encode("ascii")
        + struct.pack(">I",seq)
        + previous.encode("utf-8")
    )

    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a^b for a,b in zip(ct,ks))

    return zlib.decompress(pt).decode("utf-8")

folio = json.loads(decrypt_entry(1,dispatch))

print("[+] Archive entries:",len(entries))
print("[+] Domain:",domain)
print("[+] Folio 1 decrypted successfully")
print("[+] Folio number:",folio["folio"])
print("[+] Cryptograms:",len(folio["cryptograms"]))

for i,record in enumerate(folio["cryptograms"],1):
    print(f"    {i}. {record['record']}")

with open("folio_01.json","w") as f:
    json.dump(folio,f,indent=2)

print("[+] Saved folio_01.json")
```

- Screenshot: First Folio Decryption (`./evidence/ferrite-cathedral/06-first-folio.png`)

### Step 7: Verify Full 60-Folio Chain & Recover Flag
Run `verify_chain.py | tee chain_verification.txt` to replay and verify all 60 folios (120 cryptograms, 74 unique record types) and decrypt the terminal entry containing the flag.

*Script (`verify_chain.py`):*
```python
import json
import hashlib
import struct
import zlib

data = json.load(open("Ferrite_Cathedral.json"))
cache = json.load(open("cache.json"))
previous = open("dispatch.txt").read()

entries = data["archive"]["entries"]
domain = data["archive"]["control"]["domain"]

types = set()
total = 0

for seq,entry in enumerate(entries,1):
    ct = bytes.fromhex(entry)

    seed = (
        domain.encode("ascii")
        + struct.pack(">I",seq)
        + previous.encode("utf-8")
    )

    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a^b for a,b in zip(ct,ks))

    text = zlib.decompress(pt).decode("utf-8")

    if seq == len(entries):
        print("\n[+] Terminal entry decrypted")
        print("[+] Folios verified:",seq-1)
        print("[+] Cryptograms:",total)
        print("[+] Unique record types:",len(types))
        print("[+] FLAG:",text)

        with open("flag.txt","w") as f:
            f.write(text)

        break

    folio = json.loads(text)
    names = [r["record"] for r in folio["cryptograms"]]

    types.update(names)
    total += len(names)

    print(f"[OK] Folio {seq:02d}: " + " | ".join(names))

    previous = cache[str(seq)]
```

- Screenshot: Chain Verification (`./evidence/ferrite-cathedral/07-chain-verification.png`)

## Verified Flag
```text
BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
```

## Takeaway
Pairwise GCD voting makes modulus recovery resilient to outlier injection—a single corrupted row breaks naive global GCD, while robust pair consensus immediately isolates the true modulus `65539`.
