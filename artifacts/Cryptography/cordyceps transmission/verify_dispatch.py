import json
import zlib

data = json.load(open("recovered_payload.json"))

dispatch = (
    b"DISPATCH-A836A0D8EB077447"
    b"11BE21F4D29E8EC2E191732CFEA89A7B"
)

padded = dispatch.ljust(64, b"\x00")

print("[+] Finite field:", data["modulus"])
print("[+] Polynomial degree:", data["degree"])
print("[+] Evaluation blocks:", len(data["blocks"]))
print()

for i, rows in enumerate(data["blocks"]):
    coefficients = padded[i*8:(i+1)*8]

    errors = 0
    erasures = 0

    for x, y in rows:
        if y is None:
            erasures += 1
            continue

        predicted = sum(
            a * pow(x, j, 257)
            for j, a in enumerate(coefficients)
        ) % 257

        if predicted != y:
            errors += 1

    assert errors == 5

    print(f"Block {i+1}: {errors} errors, "
          f"{erasures} erasures - VERIFIED")

crc = zlib.crc32(dispatch)
expected = data["configuration"]["dispatch_crc"]

assert crc == expected

print()
print("[+] Dispatch:", dispatch.decode())
print("[+] Dispatch bytes:", len(dispatch))
print("[+] CRC32:", crc)
print("[+] CRC32 match:", crc == expected)
print("[+] Encrypted stages:", len(data["archive"]))
