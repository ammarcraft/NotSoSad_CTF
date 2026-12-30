import sys
import struct
import zlib
import re
import numpy as np
from pathlib import Path
from PIL import Image

mode = sys.argv[1]
root = Path("replay/handout")

order = ["i", "am", "a", "good", "boy"]
images = []

if mode == "inspect":
    print("=== PNG STRUCTURE AND INTEGRITY ===")

for name in order:
    p = root / f"{name}.png"
    data = p.read_bytes()

    assert data[:8] == b"\x89PNG\r\n\x1a\n"

    pos = 8
    chunks = []
    compressed = bytearray()

    while pos < len(data):
        n = struct.unpack_from(">I",data,pos)[0]
        tag = data[pos+4:pos+8]
        payload = data[pos+8:pos+8+n]
        crc = struct.unpack_from(">I",data,pos+8+n)[0]

        assert zlib.crc32(tag+payload) == crc

        chunks.append(tag.decode())

        if tag == b"IDAT":
            compressed.extend(payload)

        pos += 12+n

        if tag == b"IEND":
            break

    trailing = len(data)-pos

    im = Image.open(p)
    assert im.mode == "RGB"

    w,h = im.size
    dec = zlib.decompressobj()
    raw = dec.decompress(compressed) + dec.flush()

    assert dec.eof
    assert len(raw) == h*(1+w*3)
    assert not dec.unused_data
    assert trailing == 0

    images.append(im.copy())

    if mode == "inspect":
        print(f"{p.name:9} {w:3}x{h} | {len(data):6} bytes")
        print(f"  CRC: OK | Trailing: {trailing} | Zlib: OK")
        print("  Chunks:", ", ".join(dict.fromkeys(chunks)))

assert len({im.height for im in images}) == 1

width = sum(im.width for im in images)
height = images[0].height

if mode == "inspect":
    print("\n=== RECONSTRUCTION PARAMETERS ===")
    print("Common height:",height)
    print("Combined width:",width)
    print("Image order:", " ".join(order))
    sys.exit(0)

stitched = Image.new("RGB",(width,height))

x = 0

for im in images:
    stitched.paste(im,(x,0))
    x += im.width

stitched.save("stitched.png")

if mode == "stitch":
    print("=== IMAGE RECONSTRUCTION ===")
    print("Order: i -> am -> a -> good -> boy")
    print("Combined dimensions:",stitched.size)
    print("Output: stitched.png")
    sys.exit(0)

assert mode == "flag"

arr = np.array(stitched)
bits = (arr & 1).flatten()
stream = np.packbits(bits,bitorder="big").tobytes()

matches = list(re.finditer(
    rb"BYPASS_CTF\{[ -~]+?\}\x00",stream
))

assert len(matches) == 1

m = matches[0]
offset = m.start()
bit_offset = offset*8
pixel_offset = bit_offset//3

row,col = divmod(pixel_offset,width)

end_pixel = (m.end()*8-1)//3
end_row,end_col = divmod(end_pixel,width)

seam = images[0].width

print("=== RGB LSB EXTRACTION ===")
print("Traversal: row-major (xy)")
print("Channels: interleaved RGB")
print("Bit plane: 1 LSB")
print("Bit packing: MSB-first")
print("Stream size:",len(stream),"bytes")
print("Matching flag strings:",len(matches))

print("\n=== PAYLOAD LOCALIZATION ===")
print("Byte offset:",offset)
print("Bit offset:",bit_offset)
print("Pixel offset:",pixel_offset)
print(f"Start: row {row}, column {col}")
print(f"End:   row {end_row}, column {end_col}")
print("First image boundary:",seam)
print("Crosses i/am seam:",col < seam <= end_col)
print("Null terminator: VERIFIED")

print("\n=== FINAL FLAG ===")
print(m.group()[:-1].decode())
