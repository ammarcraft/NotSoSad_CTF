# Cordyceps Transmission

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. Enough of the original information survives to recover the report.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Cryptography/cordyceps%20transmission/Cordyceps_Transmission.dat)

## Triage & Core Vulnerability Summary
`Cordyceps_Transmission.dat` (92,750 bytes) is a two-layer container combining error-correcting channel coding with a 20-stage SHAKE256-chained archive. The outer `SPC9` header declares 11 channel-coding records whose decoded bytes form a 129-byte hex token used to derive an HMAC-SHA256 keystream that XOR-decrypts and inflates a 109,567-byte JSON archive (`recovered_payload.json`).

**Core Mechanism:** Each outer record uses a distinct classical or algebraic code (Extended Hamming, BCH-like cyclic, Binary Golay, first-order Reed-Muller, unstructured linear, convolutional, F_257 evaluation, quaternary majority, product parity, canonical prefix, and punctured parity). Inside the decrypted archive, 8 evaluation blocks over F_257 recover a 57-byte dispatch string, which seeds 19 chained folios via SHAKE256('SC' || uint32be(seq) || prev_text) and zlib.

## Chronological Investigation & Execution
### Step 1: Inspect Container Magic & Size
Check the file size, type, and first 128 bytes of `Cordyceps_Transmission.dat`. This reveals a 91 KB binary beginning with the `SPC9` magic bytes, a little-endian header length (`0x2122` = 8,482 bytes), and an embedded JSON header for `Spore laboratory channel tape 9`.

```bash
ls -lh Cordyceps_Transmission.dat && file Cordyceps_Transmission.dat && xxd -l 128 Cordyceps_Transmission.dat
```

- Screenshot: Binary Inspection (`./evidence/cordyceps-transmission/01-binary-inspection.png`)

### Step 2: Inspect Serialization & Archive Metadata
Query the extracted `header.json` metadata with `jq` to confirm the exact key derivation scheme: decode records in order into a lowercase hex ASCII token, compute `SHA256(token)`, generate the keystream using `HMAC-SHA256(key, nonce || uint32be counter)` with nonce `1d0f42fedf34ac3aa2710e469fb4de85`, XOR the ciphertext, and zlib-inflate to 109,567 bytes matching SHA-256 `8ab3dcc5...2270a`.

```bash
jq '{title, format, serialization, archive}' header.json
```

- Screenshot: Container Metadata (`./evidence/cordyceps-transmission/02-container-metadata.png`)

### Step 3: Enumerate the 11 Channel-Coding Records
List the `mode` field for every entry in `.records` to map out all 11 decoders required before assembling the outer key token (indices 0 through 10, spanning Extended Hamming through Punctured parity projection).

```bash
jq -r '.records | to_entries[] | "\(.key): \(.value.mode)"' header.json
```

- Screenshot: Channel Coding Records (`./evidence/cordyceps-transmission/03-channel-coding-records.png`)

### Step 4: Decrypt & Verify Inner Archive
Run `decrypt_archive.py` to derive the HMAC-SHA256 keystream from the recovered 129-byte token, XOR-decrypt the payload, inflate with zlib, and verify the output checksum with `sha256sum`. The digest matches `8ab3dcc5c6620ac22b1a7fd756e170e586fa17bc1f6ab835d7c7678522a2270a` exactly.

*Script (`decrypt_archive.py`):*
```python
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
```

- Screenshot: Archive Decryption (`./evidence/cordyceps-transmission/04-archive-decryption.png`)

### Step 5: Recover & Verify Initial Dispatch over F_257
Execute `verify_dispatch.py` to solve all 8 degree-7 polynomial evaluation blocks over F_257 (each carrying 5 errors and 2 erasures). Reassembling the coefficients yields the 57-byte dispatch `DISPATCH-A836A0D8EB07744711BE21F4D29E8EC2E191732CFEA89A7B` with verified CRC-32 `3267155675` across 20 encrypted stages.

*Script (`verify_dispatch.py`):*
```python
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
```

- Screenshot: Dispatch Verification (`./evidence/cordyceps-transmission/05-dispatch-verification.png`)

### Step 6: Decrypt Stage 1 Through Stage 20 Flag
Execute `recover_flag.py` to unlock Stage 1 using the verified dispatch string, chain canonical folio answers through Folio 19 via SHAKE256, and decrypt Stage 20 to reveal the flag.

*Script (`recover_flag.py`):*
```python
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
```

- Screenshot: Final Flag Recovery (`./evidence/cordyceps-transmission/06-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}
```

## Takeaway
Combining self-contained error-correction specs with strict SHA-256 and CRC-32 checks at every boundary ensures that decoding mistakes fail loudly before propagating down a 20-stage SHAKE256 chain.
