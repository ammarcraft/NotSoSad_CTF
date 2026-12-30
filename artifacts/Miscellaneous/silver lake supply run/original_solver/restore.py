import base64
import hashlib
import hmac
import sys
import zlib

TOKEN = b"b89fee0bfd51fe1eb0df73eb2ec37871a3fdee450f746a3f677619a3ba21885a"
NONCE = bytes.fromhex("1c0bb37de49280c0df156f9f029c3742")
EXPECTED_SHA256 = "5c6344480ba85359536eec9c0f88eee089daf58d3b20b3dee116b6825d733d56"

def decrypt_archive(b64_data: str) -> bytes:
    ct = base64.b64decode("".join(b64_data.split()))
    key = hashlib.sha256(TOKEN).digest()
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hmac.new(key, NONCE + ctr.to_bytes(4, "big"), hashlib.sha256).digest())
        ctr += 1
    xored = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    pt = zlib.decompress(xored)
    actual = hashlib.sha256(pt).hexdigest()
    print(f"len={len(pt)}, sha256={actual}, match={actual == EXPECTED_SHA256}")
    return pt

if __name__ == "__main__":
    b64_path = sys.argv[1] if len(sys.argv) > 1 else "sealed.b64"
    pt = decrypt_archive(open(b64_path).read())
    out = "Silver Lake Supply Run.txt"
    open(out, "wb").write(pt)
    print(f"Wrote {out}")
