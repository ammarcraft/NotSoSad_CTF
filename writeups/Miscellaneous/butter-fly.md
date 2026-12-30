# Butter+Fly

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, LSB / Stego, ELF / Binary RE, Geolocation / OSINT

## Challenge Description
> The cities went quiet long ago, but the birds never left. Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Miscellaneous/butter%2Bfly)

## Challenge Overview & Triage
The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image by ordering the strips according to the English sentence formed by their filenames (`i am a good boy`) and inspecting the interleaved RGB least-significant-bit (LSB) plane reveals the hidden null-terminated ASCII flag embedded across the boundary between the first two strips.

1. Listing and extracting `butterflyy.zip` revealed five 8-bit RGB non-interlaced PNG strips, all sharing the exact same height of `756` pixels: - `i.png`: `281 × 756` - `am.png`: `246 × 756` - `a.png`: `281 × 756` - `good.png`: `234 × 756` - `boy.png`: `302 × 756` 2. The filenames directly match the hint "each voice owned a single word... Let them speak the way a man speaks when he vouches for himself", forming the ordered sentence: `i` → `am` → `a` → `good` → `boy`. 3. Concatenating the five strips horizontally produces a seamless `1344 × 756` image (`stitched.png`) showing birds sitting on two continuous horizontal wires. 4.

## Core Mechanism / Vulnerability / Math
The hidden flag is stored as a row-major (`xy`), 1-bit interleaved RGB (`b1,rgb`), MSB-first (`big` bit order) LSB payload inside the reconstructed `1344 × 756` image. Crucially, the flag starts at byte offset `151302` (`bit offset = 1,210,416`, `pixel offset = 403,472`), which corresponds to row `300`, column `272` and ends at row `300`, column `338`. Because `i.png` is `281` pixels wide (columns `0`–`280`) and `am.png` covers columns `281`–`526`, the flag string is physically split across the seam between `i.png` and `am.png`: - The first 9 pixels (`cols 272–280`, inside `i.png`) contribute `27` bits (`b'BYP@'` when truncated to 3 bytes).

## Step-by-Step Execution
1. 1. Butter+Flyyy: - Points: 150 - Author: Jack Sparrow - Flag Format: `BYPASS_CTF{...}`
2. Challenge Overview: The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines.
3. Initial Observations: 1. Listing and extracting `butterflyy.zip` revealed five 8-bit RGB non-interlaced PNG strips, all sharing the exact same height of `756` pixels: - `i.png`: `281 × 756` - `am.png`: `246 × 756` - `a.png`: `281 × 756` -...
4. Technical Analysis: The hidden flag is stored as a row-major (`xy`), 1-bit interleaved RGB (`b1,rgb`), MSB-first (`big` bit order) LSB payload inside the reconstructed `1344 × 756` image.
5. Solution Walkthrough: 1. Extract the archive and inspect the image dimensions to verify the handout contents and confirm whether the five PNGs share a common height. Relevant output: 2.
6. Result: Stitching the five PNG strips in the order `i.png`, `am.png`, `a.png`, `good.png`, `boy.png` and reading the row-major interleaved RGB LSB stream (MSB-first) recovers the null-terminated flag starting at byte offset...

## Scripts & Terminal Output Proof
### `solve.py`
```python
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
```

### inspection-output.txt
```text
=== PNG STRUCTURE AND INTEGRITY ===
i.png     281x756 | 282991 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
am.png    246x756 | 238292 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
a.png     281x756 | 268101 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
good.png  234x756 | 231669 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND
boy.png   302x756 | 300766 bytes
  CRC: OK | Trailing: 0 | Zlib: OK
  Chunks: IHDR, IDAT, IEND

=== RECONSTRUCTION PARAMETERS ===
Common height: 756
Combined width: 1344
Image order: i am a good boy
```

### solver-output.txt
```text
=== RGB LSB EXTRACTION ===
Traversal: row-major (xy)
Channels: interleaved RGB
Bit plane: 1 LSB
Bit packing: MSB-first
Stream size: 381024 bytes
Matching flag strings: 1

=== PAYLOAD LOCALIZATION ===
Byte offset: 151302
Bit offset: 1210416
Pixel offset: 403472
Start: row 300, column 272
End:   row 300, column 338
First image boundary: 281
Crosses i/am seam: True
Null terminator: VERIFIED

=== FINAL FLAG ===
BYPASS_CTF{YOu_GOt_FlaG}
```

## Evidence & Screenshots
- Png Integrity Inspection (`./evidence/butter-fly/01-png-integrity-inspection.png`)
- Stitched Image (`./evidence/butter-fly/02-stitched-image.png`)
- Lsb Extraction Final Flag (`./evidence/butter-fly/03-lsb-extraction-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{YOu_GOt_FlaG}
```

## Takeaway
Deterministic verification across all Miscellaneous layers recovered Butter+Fly.
