from PIL import Image
import zlib

d = open("receipt_row.bin", "rb").read()
print("len:", len(d))
print("first 32 hex:", d[:32].hex())
print("last  32 hex:", d[-32:].hex())

# 1. Check common magic headers (plain and bit-reversed)
magics = {
    b"\x89PNG": "PNG",
    b"PK\x03\x04": "ZIP",
    b"\x1f\x8b": "GZIP",
    b"BZh": "BZ2",
    b"\xfd7zXZ": "XZ",
    b"BM": "BMP",
    b"GIF8": "GIF",
    b"%PDF": "PDF",
    b"RIFF": "WEBP/RIFF",
    b"\x78\x9c": "ZLIB_DEFAULT",
    b"\x78\xda": "ZLIB_BEST",
    b"\x78\x01": "ZLIB_FAST",
}
for m, name in magics.items():
    if d.startswith(m):
        print("MATCH START:", name)
    if m in d:
        print("MATCH INSIDE:", name, "at", d.index(m))

# 2. Check bit-by-bit XOR with repeating 2-byte / 4-byte patterns for zlib?
# No, first check if it's a 1-bit bitmap! 560 bytes = 4480 bits.
bits = []
for b in d:
    for shift in range(7, -1, -1):
        bits.append((b >> shift) & 1)

# Try common widths dividing 4480: 32, 40, 56, 64, 70, 80, 112, 128, 140, 160, 224
for w in (32, 40, 56, 64, 70, 80, 112, 128, 140, 160):
    h = len(bits) // w
    if w * h == len(bits):
        im = Image.new("L", (w, h))
        im.putdata([255 * x for x in bits])
        im.save(f"rec_w{w}.png")
print("Saved rec_w*.png bitmaps")
