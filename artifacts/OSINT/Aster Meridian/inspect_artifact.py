import struct
import hashlib
import zlib
import json
from pathlib import Path
from collections import Counter
from PIL import Image

p = Path("Aster_Meridian.png")
raw = p.read_bytes()

assert raw[:8] == b"\x89PNG\r\n\x1a\n"

im = Image.open(p)

print("=== ASTER MERIDIAN ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Dimensions:",im.width,"x",im.height)
print("Color mode:",im.mode)

counts = Counter()
metadata = {}
archives = {}
i = 8

while i < len(raw):
    n = struct.unpack(">I",raw[i:i+4])[0]
    kind = raw[i+4:i+8]
    payload = raw[i+8:i+8+n]
    crc = struct.unpack(">I",raw[i+8+n:i+12+n])[0]

    assert zlib.crc32(kind+payload)&0xffffffff == crc

    counts[kind.decode("ascii")] += 1

    if kind == b"tEXt":
        k,v = payload.split(b"\x00",1)
        metadata[k.decode()] = v.decode()

    if kind == b"aSTr":
        seq = struct.unpack(">I",payload[:4])[0]
        assert seq not in archives
        archives[seq] = payload[4:]

    i += n+12

    if kind == b"IEND":
        break

assert sorted(archives)==list(range(1,62))

print("\n=== PNG CHUNK DISTRIBUTION ===")

for k,v in counts.items():
    print(f"{k:8s}: {v}")

print("Chunk CRC32 validation: PASSED")

print("\n=== HIDDEN ARCHIVE ===")
print("Encrypted chunks:",len(archives))
print("Sequence range:",min(archives),"-",max(archives))
print("Ciphertext bytes:",sum(map(len,archives.values())))

print("\n=== ARCHIVE METADATA ===")

meta = json.loads(metadata["archive-record"])

for k in ("edition","count","domain","initial","terminal"):
    print(f"{k}: {meta[k]}")

print("Encryption: SHAKE256 XOR")
print("Compression: zlib")
