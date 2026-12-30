import base64
import hashlib
import zlib

from notebook_lib import (
    load_artifact, keystream, PT_DIR, ANS_DIR
)

controls, census, notebook, pages, bodies = load_artifact()
salt = bytes.fromhex(notebook["salt"])

assert sorted(pages) == list(range(1,22))

print("=== SEALED NOTEBOOK REPLAY ===")
print("Mode: original canonical answers")
print("Key derivation: SHA256")
print("Keystream: HMAC-SHA256")
print("Compression: zlib")
print("Integrity: SHA256")
print()

verified = 0

for n in sorted(pages):
    if n == 1:
        prev = (ANS_DIR / "native_token.txt").read_text()
    else:
        prev = (ANS_DIR / f"page_{n-1:02d}.txt").read_text()

    body = "".join(
        bodies[n][k] for k in sorted(bodies[n])
    )

    ct = base64.b64decode(body)
    key = hashlib.sha256(prev.encode() + salt).digest()
    ks = keystream(key,n,len(ct))

    pt = zlib.decompress(
        bytes(a ^ b for a,b in zip(ct,ks))
    )

    digest = hashlib.sha256(pt).hexdigest()

    assert digest == pages[n]["sha256"], \
        f"Page {n}: SHA256 mismatch"

    assert pt == (PT_DIR / f"page_{n:02d}.txt").read_bytes()

    verified += 1

    print(f"Page {n:02d}: VERIFIED | {len(pt):5d} bytes")

assert verified == 21

flag = pt.decode()

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")

print("\nALL 21 PAGES VERIFIED:", verified == 21)
print("Final SHA256:",digest)
print("\nFINAL FLAG:",flag)
