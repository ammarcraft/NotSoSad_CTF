# Ferrite Cathedral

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

*Output (Terminal Output 1):*
```text
inflating: Ferrite_Cathedral/Ferrite_Cathedral.json
```

- Screenshot: Archive Structure (`./evidence/ferrite-cathedral/02-archive-structure.png`)

### Step 3: Recover `p` via pairwise GCDs of `bench` rows
- Global GCD gave `1` due to corrupted rows. - Pairwise GCDs identified `p = 65539` with 53 pairs; rows `0`, `6`, and `12` were mismatches and the other 15 rows satisfied `(a*b + c) % 65539 == r`.

- Screenshot: Modulus Recovery (`./evidence/ferrite-cathedral/03-modulus-recovery.png`)

### Step 4: Recover stream affine parameters and degree-9 polynomials, then unpack the dispatch
- Stream 0: `alpha=11, beta=27789`, `tag=(6219*x + 27104) mod 65539`, 40/44 valid quadratic roots, polynomials: - `f0 = [57, 17481, 21328, 16724, 17224, 11570, 13636, 12358, 17464, 14131]` - `g0 = [13378, 17971, 16950, 13360, 14645, 12343, 13360, 13104, 13367, 16952]` (`37/37` matches) - Stream 1: `alpha=60153, beta=41719`, `tag=(54048*x...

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

- Screenshot: Affine Calibration (`./evidence/ferrite-cathedral/04-affine-calibration.png`)

### Step 5: Incrementally build and execute `solver.py` across Folios 1–60
Each newly encountered record type was inspected, implemented in `solver.py`, verified against built-in SHA-256/CRC32 digests (where present) and by successful decryption of the next folio, and cached in `cache.json`. - Folios 1–37 introduced all 74 unique record types.

- Screenshot: Dispatch Recovery (`./evidence/ferrite-cathedral/05-dispatch-recovery.png`)

### Step 6: Decrypt Entry 61 (terminal flag)
Output:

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
