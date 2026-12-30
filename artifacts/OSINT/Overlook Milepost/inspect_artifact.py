import struct
import json
import hashlib
import zlib
from pathlib import Path
from PIL import Image

p = Path("Overlook_Milepost.png")
raw = p.read_bytes()

assert raw[:8] == b"\x89PNG\r\n\x1a\n"

im = Image.open(p)

print("=== OVERLOOK MILEPOST ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Dimensions:",im.width,"x",im.height)
print("Color mode:",im.mode)

i = 8
survey = None
count = 0

print("\n=== PNG CHUNK ANALYSIS ===")

while i < len(raw):
    n = struct.unpack(">I",raw[i:i+4])[0]
    kind = raw[i+4:i+8]
    data = raw[i+8:i+8+n]
    crc = struct.unpack(">I",raw[i+8+n:i+12+n])[0]

    assert zlib.crc32(kind+data)&0xffffffff == crc

    print(f"{kind.decode():5s}: {n:6d} bytes | CRC32 OK")
    count += 1

    if kind == b"tEXt":
        key,value = data.split(b"\x00",1)

        if key == b"Survey":
            survey = json.loads(value)

    i += n+12

    if kind == b"IEND":
        break

assert survey is not None

print("Total chunks:",count)
print("Trailing bytes:",len(raw)-i)

print("\n=== HIDDEN SURVEY METADATA ===")
print("Metadata key: Survey")
print("Charts:",len(survey["charts"]))
print("Chart width:",survey["chart_width"])
print("Terrain colors:",len(survey["legend"]))
print("Landmark colors:",len(survey["landmark_palette"]))

nb = survey["notebook"]

print("\n=== ENCRYPTED NOTEBOOK ===")
print("Pages:",len(nb["pages"]))
print("Salt:",nb["salt"])
print("Keystream: HMAC-SHA256")
print("Compression: zlib")
print("Integrity: SHA256")

out = Path("replay")
out.mkdir(exist_ok=True)

(out/"survey.json").write_text(
    json.dumps(survey,indent=2)
)

print("Survey extraction: SUCCESS")
