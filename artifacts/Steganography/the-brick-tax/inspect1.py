import struct, zlib, hashlib
from collections import Counter
from PIL import Image
import numpy as np

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
data = open(p, "rb").read()
print("File size:", len(data))
print("SHA256:", hashlib.sha256(data).hexdigest())
print("Magic:", data[:8])

pos = 8
chunks = []
while pos < len(data):
    length = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+length]
    crc = struct.unpack(">I", data[pos+8+length:pos+12+length])[0]
    calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
    ok = (crc == calc_crc)
    chunks.append((ctype, length, ok, pos))
    if ctype != b"IDAT":
        print(f"  [{pos}] {ctype!r} len={length} crc_ok={ok} data={cdata[:300]!r}")
    pos += 12 + length
    if ctype == b"IEND":
        break

print(f"Total chunks up to IEND: {len(chunks)}, IEND end pos: {pos}, trailing bytes: {len(data)-pos}")
if len(data) - pos > 0:
    tail = data[pos:]
    print("Trailing len:", len(tail))
    print("Trailing first 300:", tail[:300])
    print("Trailing last 200:", tail[-200:])

cc = Counter(c[0] for c in chunks)
print("Chunk counts:", dict(cc))
bad = [c for c in chunks if not c[2]]
print("Bad CRCs:", bad)

im = Image.open(p)
print("PIL:", im.format, im.mode, im.size)
print("info keys:", list(im.info.keys()))
for k, v in im.info.items():
    print(f"  {k}: {repr(v)[:300]}")

arr = np.array(im)
print("Array shape:", arr.shape, arr.dtype)
for i in range(arr.shape[2]):
    ch = arr[:, :, i]
    print(f"Channel {i}: min={ch.min()} max={ch.max()} mean={ch.mean():.4f} std={ch.std():.4f} bit0_mean={(ch&1).mean():.5f}")

if arr.shape[2] >= 3:
    r = arr[:, :, 0].astype(np.int16)
    g = arr[:, :, 1].astype(np.int16)
    b = arr[:, :, 2].astype(np.int16)
    for name, d in [("R-G", r-g), ("R-B", r-b), ("G-B", g-b)]:
        print(f"{name}: min={d.min()} max={d.max()} mean={d.mean():.4f} std={d.std():.4f} nonzero={(d!=0).sum()}")
        if (d != 0).sum() > 0:
            vals, cnts = np.unique(d.ravel(), return_counts=True)
            order = np.argsort(-cnts)[:15]
            print("  top vals:", [(int(vals[k]), int(cnts[k])) for k in order])
