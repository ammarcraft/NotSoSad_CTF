# Cordyceps Transmission

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Cryptography/cordyceps%20transmission/Cordyceps_Transmission.dat)

## Triage & Core Vulnerability Summary
`Cordyceps_Transmission.dat` is a two-layer error-correction and cryptographic-chaining container: 1. **Outer `SPC9` container:** An ASCII/JSON metadata header describing 11 distinct error-correcting / channel-coding records whose concatenated decoded bytes form a hex token. That token derives a key stream (`SHA256` + `HMAC-SHA256` counter mode) used to XOR-decrypt and `zlib`-decompress an embedded 109,567-byte JSON archive. 2. **Inner 20-stage chained archive:** Eight corrupted/erased polynomial evaluation blocks over F_257 yield a 57-byte initial dispatch string.

Running `file` and inspecting the leading bytes of `media_1798292312106_925c7f3f.dat` revealed a custom binary format beginning with the magic bytes `SPC9` followed by a 4-byte little-endian unsigned integer (`8482`) and an 8,482-byte JSON document, with 84,260 bytes of binary ciphertext immediately following: The JSON header declared: - `format`: `"Spore laboratory channel tape 9"` - `title`: `"Cordyceps Transmission"` - `records`: 11 records with self-contained decoding specifications - `serialization`: Decode each record in order, concatenate raw bytes, and encode as lowercase hex ASCII...

**Core Mechanism:** Every layer in the challenge pairs a damaged/corrupted observation set with exact integrity verification (distance bounds, CRC-32, SHA-256, or exact fault counts): - **Outer layer:** Linear block codes (Extended Hamming, BCH-like cyclic, Binary Golay, first-order Reed–Muller, unstructured linear code) are decoded by exact nearest-codeword Hamming distance over their codebooks. The convolutional stream is decoded with Viterbi dynamic programming (zero initial state, two zero tail bits, lexicographic tie-break).

## Chronological Investigation & Execution
### Step 1: Inspect the uploaded binary file
Checked file size, type, and leading bytes to identify the container structure. This revealed the `SPC9` magic header and embedded JSON metadata describing the 11 records and archive decryption scheme.

```bash
ls -la media_1798292312106_925c7f3f.dat && file media_1798292312106_925c7f3f.dat && head -c 2000 media_1798292312106_925c7f3f.dat
```

- Screenshot: Binary Inspection (`./evidence/cordyceps-transmission/01-binary-inspection.png`)

### Step 2: Parse the `SPC9` header and decode all 11 outer records
Implemented decoders for all 11 outer record types, derived the lowercase hex token, decrypted the trailing 84,260-byte ciphertext using `HMAC-SHA256` counter-mode XOR, and inflated the `zlib` payload into `recovered_payload.bin`.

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

- Screenshot: Container Metadata (`./evidence/cordyceps-transmission/02-container-metadata.png`)

### Step 3: Recover the initial dispatch and decrypt Folio 1
Inspected `recovered_payload.bin` (JSON, edition 4, 20 stages, domain `"SC"`). Filtered out `null` erasures from each of the 8 evaluation blocks over F_257, solved each degree-≤ 7 polynomial with 5 errors via Berlekamp–Welch, concatenated the coefficients, and trimmed to `dispatch_bytes = 57`.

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

- Screenshot: Channel Coding Records (`./evidence/cordyceps-transmission/03-channel-coding-records.png`)

### Step 4: Iteratively solve Folios 1 through 19
Built an incremental runner `solve_folios.py` that decrypts each stage using `SHAKE256("SC" || uint32be(seq) || prev_text)` + `zlib`, executes registered solvers for the folio's two cryptograms, joins their canonical answers with `\n`, and stops whenever it encounters an unimplemented record type so its specification can be inspected and...

- Screenshot: Archive Decryption (`./evidence/cordyceps-transmission/04-archive-decryption.png`)

### Step 5: Run the complete solver chain to decrypt Stage 20
Key output lines (Folio 1–19 verified, terminal Stage 20 decrypted):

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

- Screenshot: Dispatch Verification (`./evidence/cordyceps-transmission/05-dispatch-verification.png`)
- Screenshot: Final Flag (`./evidence/cordyceps-transmission/06-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Cordyceps Transmission.
