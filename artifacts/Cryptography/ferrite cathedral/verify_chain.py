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
