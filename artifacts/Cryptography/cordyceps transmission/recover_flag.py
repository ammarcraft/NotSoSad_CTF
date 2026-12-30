import json
import base64
import hashlib
import struct
import zlib

data = json.load(open("recovered_payload.json"))

def decrypt_stage(seq, previous):
    ciphertext = base64.b64decode(
        data["archive"][seq - 1]
    )

    domain = data["configuration"]["domain"]

    seed = (
        domain.encode("ascii")
        + struct.pack(">I", seq)
        + previous.encode("utf-8")
    )

    stream = hashlib.shake_256(seed).digest(
        len(ciphertext)
    )

    compressed = bytes(
        a ^ b for a, b in zip(ciphertext, stream)
    )

    return zlib.decompress(compressed).decode("utf-8")


# Recovered dispatch
dispatch = (
    "DISPATCH-A836A0D8EB077447"
    "11BE21F4D29E8EC2E191732CFEA89A7B"
)

# Inspect the first decrypted folio
folio = json.loads(decrypt_stage(1, dispatch))

print("[+] Stage 1 decrypted successfully")
print(json.dumps(folio, indent=2)[:500])

# Canonical answers recovered from Folio 19
answer_0 = (
    "56199,8267,13338,35950,47358,"
    "39667,58460,35393,21132,36892,"
    "25112,24605"
)

answer_1 = "1604938689835"

previous = answer_0 + "\n" + answer_1

flag = decrypt_stage(20, previous)

print()
print("[+] Folio 19 canonical answers:")
print(answer_0)
print(answer_1)
print()
print("[+] Stage 20 decrypted successfully")
print("[+] FLAG:", flag)
