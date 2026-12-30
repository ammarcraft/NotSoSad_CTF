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
