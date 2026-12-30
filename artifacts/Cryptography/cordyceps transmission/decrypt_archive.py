import json
import hashlib
import hmac
import struct
import zlib

header = json.load(open("header.json"))
ciphertext = open("ciphertext.bin", "rb").read()

token = (
    "1e0c6282174bf2487dbecff6bda7a8f1a"
    "667dcb8376a0231f5b236fd5500d26c8d"
    "2115560c9c2b897be02f8a93626c09b52"
    "f02e4d4509a016f0986cb094be7e315b"
    "18e8725264b5c71c5126792f01631e135"
    "48243f7528bef97a705bba559331ee3d"
    "12adf75360868b11f3887f559a7e4093"
    "14e6efd0bb97e70f9ecdb95ea95272"
)

key = hashlib.sha256(token.encode("ascii")).digest()
nonce = bytes.fromhex(header["archive"]["nonce"])

stream = b"".join(
    hmac.digest(
        key,
        nonce + struct.pack(">I", i),
        "sha256"
    )
    for i in range((len(ciphertext) + 31) // 32)
)

compressed = bytes(
    a ^ b for a, b in zip(ciphertext, stream)
)

payload = zlib.decompress(compressed)
digest = hashlib.sha256(payload).hexdigest()
expected = header["archive"]["sha256"]

assert digest == expected
assert len(payload) == header["archive"]["bytes"]

with open("recovered_payload.json", "wb") as f:
    f.write(payload)

print("[+] Recovered token bytes:", len(bytes.fromhex(token)))
print("[+] Archive decrypted successfully")
print("[+] Decompressed bytes:", len(payload))
print("[+] SHA256:", digest)
print("[+] Checksum match:", digest == expected)
print("[+] Saved: recovered_payload.json")
