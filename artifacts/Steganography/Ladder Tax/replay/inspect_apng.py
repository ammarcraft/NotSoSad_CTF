import struct
import hashlib
from pathlib import Path
from collections import Counter

b = Path("The_Ladder_Tax.png").read_bytes()
assert b[:8] == b"\x89PNG\r\n\x1a\n"

print("=== APNG CONTAINER ===")
print("Size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

p = 8
frames = []
chunks = 0

while p + 12 <= len(b):
    n, tag = struct.unpack_from(">I4s", b, p)
    raw = b[p+8:p+8+n]
    chunks += 1

    if tag == b"IHDR":
        w,h,bd,ct = struct.unpack_from(">IIBB", raw)
        print(f"Dimensions: {w}x{h}, depth={bd}, color type={ct}")

    elif tag == b"acTL":
        count, plays = struct.unpack(">II", raw)
        print("Declared frames:", count)

    elif tag == b"fcTL":
        frames.append(struct.unpack(">IIIIIHHBB", raw))

    p += n + 12
    if tag == b"IEND":
        break

print("PNG chunks:", chunks)
print("Actual frames:", len(frames))
print("Trailing bytes:", len(b)-p)

print("\n=== FRAME GROUPS ===")
print("Baseline frames:", len(frames[:1]))
print("Exposure frames:", len(frames[1:9]))
print("Projection frames:", len(frames[9:]))

labels = Counter(f[5] for f in frames[9:])
print("Unique projection labels:", len(labels))
print("Copies per label:", sorted(set(labels.values())))
print("Missing labels:", sorted(set(range(1,45))-labels.keys()))
