# WLF Roll Call

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, Reed-Solomon / ECC, Heap / ROP Pwn, SAT / Z3 Solver

## Challenge Description
> 150 The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. The surviving entries sometimes appear inconsistent when considered alone.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/wlf%20roll%20call)

## Challenge Overview & Triage
WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`). Each solved record's canonical JSON output is hashed with SHA-256 to derive the BLAKE2b stream cipher key that decrypts the next sealed page. Page 36 decrypts to an ASCII token that unlocks an embedded base64 + HMAC-SHA256 + zlib archive containing `WLF Roll Call.csv` (315,421 bytes). 2. Stage 2 (`WLF Roll Call.csv`): An initial 9×9 Sudoku paired with 57 glyph lookup records yields a `DISPATCH-...` string.

Inspecting the uploaded `WLF_Roll_Call.csv` showed 45 rows across five record types: Metadata from `register #0`: Metadata from `archive #0`:

## Core Mechanism / Vulnerability / Math
1. Stage 1 Key Schedule: - `key = SHA256(json.dumps(prev_result, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))` - `stream = BLAKE2b(nonce || u32be(0), key=key, digest_size=32) || BLAKE2b(nonce || u32be(1), key=key, digest_size=32) || ...` - `plaintext = ciphertext XOR stream[:len(ciphertext)]` - Verified against each page's `digest` (SHA-256 hex). 2. Embedded Archive Extraction: - Concatenated the 7 `archive_data` rows in ascending `number` order and base64-decoded. - `key = SHA256(token_ascii)` with fixed nonce `7cb3d697e41ee27af82521b82f991761`.

## Step-by-Step Execution
1. B. Category-wise Technical Writeups: Miscellaneous (Category not explicitly stated in prompt)
2. Challenge Overview: WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`).
3. Initial Observations: Inspecting the uploaded `WLF_Roll_Call.csv` showed 45 rows across five record types: Metadata from `register #0`: Metadata from `archive #0`:
4. Technical Analysis: 1. Stage 1 Key Schedule: - `key = SHA256(json.dumps(prev_result, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))` - `stream = BLAKE2b(nonce || u32be(0), key=key, digest_size=32) || BLAKE2b(nonce || u32be(1),...
5. Solution Walkthrough: Step 1 — Solve Stage 1 (`C01`–`C35`) and Recover Archive Token All 35 sealed records were exported to `sealed_data.py` and solved sequentially using `solve.py` / `solve_all.py`, caching verified canonical results in...
6. Solution Script / Proof of Concept: Core Stage 1 decryption helper (`solve.py` / `solve_all.py`): Core Stage 2 decryption helper (`stage2_init.py` / `stage2_solve.py`): All complete solver scripts and verified intermediate caches are preserved in the...

## Scripts & Terminal Output Proof
### `solve.py`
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

### `inspect_artifact.py`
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

### `replay_all.py`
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

### outer-output.txt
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

### solver-output.txt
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

## Evidence & Screenshots
- Csv Encryption Inspection (`./evidence/wlf-roll-call/01-csv-encryption-inspection.png`)
- Blake2B Archive Restoration (`./evidence/wlf-roll-call/02-blake2b-archive-restoration.png`)
- Sudoku Dispatch Recovery (`./evidence/wlf-roll-call/03-sudoku-dispatch-recovery.png`)
- Shake256 Final Flag (`./evidence/wlf-roll-call/04-shake256-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}
```

## Takeaway
Deterministic verification across all Miscellaneous layers recovered WLF Roll Call.
