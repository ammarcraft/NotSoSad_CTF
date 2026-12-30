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
