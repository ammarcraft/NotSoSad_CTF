import sys
import json
import hashlib
import hmac
import struct
import base64
import zlib
from pathlib import Path

root = Path("original_solver")
data = json.loads(Path("The_Reservoir_Crossing.txt").read_text())
original = json.loads((root / "data.json").read_text())
pages = data["notebook"]["pages"]
salt = bytes.fromhex(data["notebook"]["salt"])

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unmask(n, prev):
    body = base64.b64decode(pages[n-1]["body"])
    key = hashlib.sha256(prev.encode() + salt).digest()
    stream = bytearray()

    for c in range((len(body)+31)//32):
        stream.extend(hmac.new(
            key, struct.pack(">HI", n, c),
            hashlib.sha256
        ).digest())

    return bytes(a ^ b for a,b in zip(body,stream))

mode = sys.argv[1]

if mode == "repair":
    token = Path("replay/native_token.txt").read_text().strip()
    compressed = unmask(1,token)
    expected = pages[0]["sha256"]

    print("=== PAGE 1 CORRUPTION ANALYSIS ===")
    print("Zlib header:",compressed[:2].hex())

    try:
        plain = zlib.decompress(compressed)
    except zlib.error as e:
        print("Original inflation: FAILED")
        print("Error:",e)
        matches = []

        for pos in range(845,861):
            for value in range(256):
                if value == compressed[pos]:
                    continue

                candidate = bytearray(compressed)
                candidate[pos] = value

                try:
                    raw = zlib.decompress(candidate)
                except zlib.error:
                    continue

                if sha(raw) == expected:
                    matches.append((pos,value,raw))

        assert len(matches) == 1
        pos,value,plain = matches[0]

        print("Unique SHA256-valid repair found")
        print("Byte offset:",pos)
        print(f"Correction: 0x{compressed[pos]:02x} -> 0x{value:02x}")
    else:
        print("Original inflation: SUCCESS")
        print("No byte repair needed in supplied copy")

    assert sha(plain) == expected

    print("Recovered bytes:",len(plain))
    print("Page 1 SHA256:",sha(plain))
    print("Integrity: VERIFIED")

    Path("replay/page_01.txt").write_bytes(plain)

    print("\n=== PAGE 17 DIGEST ANALYSIS ===")

    raw17 = (root / "page_17.txt").read_bytes()
    json.loads(raw17)
    actual = sha(raw17)

    print("Recovered bytes:",len(raw17))
    print("Computed SHA256:",actual)
    print("Uploaded digest:",pages[16]["sha256"])
    print("Scratch digest:",original["notebook"]["pages"][16]["sha256"])
    print("Uploaded digest matches:",actual == pages[16]["sha256"])
    print("Scratch digest matches:",actual == original["notebook"]["pages"][16]["sha256"])

elif mode == "final":
    print("=== RECOVERED NOTEBOOK VERIFICATION ===")
    print("Mode: saved plaintext integrity checks")

    verified = 0

    for n in range(1,22):
        if n == 1:
            p = Path("replay/page_01.txt")
        else:
            p = root / f"page_{n:02d}.txt"

        raw = p.read_bytes()
        expected = pages[n-1]["sha256"]

        assert sha(raw) == expected, f"Page {n}: digest mismatch"

        if n < 21:
            json.loads(raw)

        verified += 1

        if n in (1,5,10,15,17,20,21):
            print(f"Page {n:02d}: SHA256 VERIFIED")

    print("Verified plaintexts:",verified,"/ 21")

    print("\n=== FINAL PAGE DECRYPTION ===")
    print("Key source: recorded Note 20 answer")

    prev = "32|0,0,0,1,2,2,3,2,4,3,1,4,3,1,4"

    flag = zlib.decompress(unmask(21,prev))

    assert sha(flag) == pages[20]["sha256"]
    assert flag == (root / "page_21.txt").read_bytes()
    assert flag.startswith(b"BYPASS_CTF{")
    assert flag.endswith(b"}")

    print("HMAC-SHA256 stream: SUCCESS")
    print("Zlib inflation: SUCCESS")
    print("Final SHA256:",sha(flag))
    print("Integrity: VERIFIED")

    print("\n=== FINAL FLAG ===")
    print(flag.decode())

else:
    raise ValueError("Unknown mode")
