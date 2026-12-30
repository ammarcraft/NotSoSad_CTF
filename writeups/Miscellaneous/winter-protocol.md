# Winter Protocol

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/winter%20protocol)

## Challenge Overview & Triage
`Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer budget-constrained graph optimization problem (`budget = 228`). Solving that initial problem produces a `DISPATCH-...` string that unlocks Record 1. Each of Records 1 through 54 is a base85-encoded, zlib-compressed, SHAKE256-XOR-encrypted JSON object containing two independent computational puzzles (`cases` array) spanning 94 distinct record types across cryptography, finite-field algebra, robust regression/geometry, DSP/audio decoding, image/nonogram reconstruction, DNA assembly, constraint...

1. Extracting `Winter_Protocol.zip` yielded a single ASCII text file `Winter_Protocol.txt` with 56 lines (1,552,463 bytes). 2. Line 1 (12,224 bytes) parsed as JSON with top-level keys `['archive-record', 'budget', 'layers', 'glyphs']`: 3. Lines 2–56 follow the format `<decimal_seq>|<base85_ciphertext>`, where `seq` runs from `1` to `55`: - `seq=1`: `110,767` base85 chars - `seq=2`: `8,455` base85 chars - `seq=3`: `75,637` base85 chars - `seq=4`: `1,654` base85 chars - `seq=5`: `10,877` base85 chars - `seq=54`: `93,468` base85 chars - `seq=55`: `85` base85 chars

## Core Mechanism / Vulnerability / Math
Every archive record `seq` (1-based) is encrypted with a deterministic stream cipher chained on the exact canonical solution of the previous batch: 1. Decode the base85 ciphertext: `ct = base64.b85decode(ct_b85)`. 2. Derive the keystream of length `len(ct)`: `ks = SHAKE256(b"WP" || struct.pack(">I", seq) || previous.encode("utf-8"))`. 3. XOR and decompress: `plaintext = zlib.decompress(ct XOR ks).decode("utf-8")`. Because `zlib.decompress` fails immediately with `incorrect header check` if even a single character of `previous` is wrong, the archive itself strictly validates every batch answer before unlocking the next record.

## Step-by-Step Execution
1. Load cached answers and `previous` strings from `state.json`.
2. Decrypt the next batch `seq`.
3. If either case's `record` type was not yet implemented in `SOLVERS`, dump the decrypted batch to `batch_XX.json` and print the case specifications and observation schemas.
4. Once both solvers were implemented, compute the canonical answers, join them with `\n`, persist them to `state.json`, and advance.: In total, 94 unique record types were implemented across Batches 1–47; Batches 48–54 reused already-implemented record types with fresh instances and completed automatically.

## Scripts & Terminal Output Proof
### `solve_dispatch.py`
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

### `replay_all.py`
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

### dispatch-output.txt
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

### solver-output.txt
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

## Evidence & Screenshots
- Artifact Archive Inspection (`./evidence/winter-protocol/01-artifact-archive-inspection.png`)
- Dynamic Programming Dispatch (`./evidence/winter-protocol/02-dynamic-programming-dispatch.png`)
- Complete Archive Final Flag (`./evidence/winter-protocol/03-complete-archive-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}
```

## Takeaway
Deterministic verification across all Miscellaneous layers recovered Winter Protocol.
