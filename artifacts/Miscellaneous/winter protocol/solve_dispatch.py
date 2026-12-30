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
