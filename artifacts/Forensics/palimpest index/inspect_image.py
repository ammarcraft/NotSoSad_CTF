import struct
import zlib
import hashlib
from pathlib import Path
from collections import Counter

p = Path("Palimpsest_Index.img")
raw = p.read_bytes()

assert len(raw) % 512 == 0

print("=== ORIGINAL DISK IMAGE ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())
print("Sector size: 512 bytes")
print("Total sectors:", len(raw)//512)
print("Magic:", raw[:6])
print("Terminal digest:", raw[6:38].hex())

total = Counter()
valid = Counter()

for i in range(0,len(raw),512):
    sec = raw[i:i+512]
    tag = sec[:4]

    if tag == b"PLX4":
        n = 12 + struct.unpack_from(">H",sec,10)[0]
    elif tag in (b"CLK2",b"HIX2",b"PLF2"):
        n = {b"CLK2":13,b"HIX2":82,b"PLF2":25}[tag]
    else:
        continue

    total[tag] += 1

    if n+4 <= 512:
        crc = struct.unpack_from(">I",sec,n)[0]
        if zlib.crc32(sec[:n]) == crc:
            valid[tag] += 1

print("\n=== SECTOR CRC32 VALIDATION ===")
print("Type    Total    Valid    Invalid")

for tag in (b"CLK2",b"HIX2",b"PLF2",b"PLX4"):
    print(f"{tag.decode():5s} {total[tag]:7d} "
          f"{valid[tag]:8d} {total[tag]-valid[tag]:9d}")

print("\nPLV4 descriptor sector:", raw.index(b"PLV4")//512)
