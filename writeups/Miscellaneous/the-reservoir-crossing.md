# The Reservoir Crossing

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

- Screenshot: Register Notebook Inspection (`./evidence/the-reservoir-crossing/01-register-notebook-inspection.png`)

### Step 2: Challenge Overview
The challenge consists of two stages: 1. **Stage 0 (`register`):** Solve three exact combinatorial optimization problems (*Fuel route*, *Dispatch jobs*, and *Relief assignment*).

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

## Verified Flag
```text
BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}
```

## Takeaway
Deterministic verification across all Miscellaneous stages recovered The Reservoir Crossing.
