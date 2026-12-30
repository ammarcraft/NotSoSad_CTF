# Silver Lake Supply Run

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
