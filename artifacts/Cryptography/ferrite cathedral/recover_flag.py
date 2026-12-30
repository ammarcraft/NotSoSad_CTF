import json
import hashlib
import struct
import zlib

data = json.load(open("Ferrite_Cathedral.json"))
cache = json.load(open("cache.json"))

seq = 61
previous = cache["60"]

ct = bytes.fromhex(
    data["archive"]["entries"][seq-1]
)

seed = (
    b"FC"
    + struct.pack(">I",seq)
    + previous.encode("utf-8")
)

ks = hashlib.shake_256(seed).digest(len(ct))
pt = bytes(a^b for a,b in zip(ct,ks))

flag = zlib.decompress(pt).decode("utf-8")

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")

print("[+] Domain: FC")
print("[+] Terminal entry:",seq)
print("[+] SHAKE256 keystream generated")
print("[+] XOR decryption successful")
print("[+] Zlib decompression successful")
print("\nFLAG:",flag)
