# BYPASS CTF 2026 (Online Round) — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Butter+Flyyy | Forensics / Steganography *(inferred from challenge content; official category label unavailable)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{YOu_GOt_FlaG}`) | Yes (archive listing, PNG metadata/CRC verification, stitched image, exact LSB scan & extraction outputs) |

> **Note:** Only one challenge (`Butter+Flyyy`) is present in this conversation history. No evidence of platform flag acceptance is present in this conversation.

---

## B. Category-wise Technical Writeups

# Forensics / Steganography

## 1. Butter+Flyyy

- **Points:** 150
- **Author:** Jack Sparrow
- **Flag Format:** `BYPASS_CTF{...}`

### Challenge Description

> The cities went quiet long ago, but the birds never left.
>
> Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood.
>
> But what sat on that wire was never only what the eye can see.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**
- `butterflyy.zip` (uploaded as `media_1798292357499_3074926f.zip`), containing:
  - `handout/i.png` (282,991 bytes)
  - `handout/am.png` (238,292 bytes)
  - `handout/a.png` (268,101 bytes)
  - `handout/good.png` (231,669 bytes)
  - `handout/boy.png` (300,766 bytes)

### Solution

#### Challenge Overview

The challenge provides a ZIP archive containing five vertical PNG image strips of birds perched on two power lines. Reconstructing the full image by ordering the strips according to the English sentence formed by their filenames (`i am a good boy`) and inspecting the interleaved RGB least-significant-bit (LSB) plane reveals the hidden null-terminated ASCII flag embedded across the boundary between the first two strips.

#### Tools Used

- `unzip` — extracting the handout archive
- `file` — verifying image format and dimensions
- `exiftool` — checking image metadata
- `binwalk` — checking for embedded/appended files
- `strings` — inspecting printable byte sequences
- `zsteg` — automated PNG LSB and chunk analysis
- `python3` with `Pillow` (`PIL.Image`), `numpy`, `struct`, `zlib`, `re` — chunk/CRC verification, image stitching, FFT/difference inspection, and LSB stream scanning

#### Initial Observations

1. Listing and extracting `butterflyy.zip` revealed five 8-bit RGB non-interlaced PNG strips, all sharing the exact same height of `756` pixels:
   - `i.png`: `281 × 756`
   - `am.png`: `246 × 756`
   - `a.png`: `281 × 756`
   - `good.png`: `234 × 756`
   - `boy.png`: `302 × 756`
2. The filenames directly match the hint *"each voice owned a single word... Let them speak the way a man speaks when he vouches for himself"*, forming the ordered sentence: `i` → `am` → `a` → `good` → `boy`.
3. Concatenating the five strips horizontally produces a seamless `1344 × 756` image (`stitched.png`) showing birds sitting on two continuous horizontal wires.
4. Standard metadata, chunk, and appended-data checks came back clean:
   - Only standard PNG chunks (`IHDR`, `IDAT`, `IEND`) were present.
   - Zero trailing bytes after `IEND`.
   - All chunk CRCs passed and each `IDAT` zlib stream decompressed to the exact expected raw length (`height × (1 + width × 3)`) with `unused_len=0`.
   - `exiftool` showed no hidden comments or custom tags.
   - `binwalk` found no embedded files.
5. Initial checks on single-channel LSBs, bitplane images, FFT spectra, and channel differences did not reveal any visual pattern or obvious printable prefix at the start of the image, indicating the payload was likely embedded at a non-zero offset inside the stitched image's pixel data.

#### Technical Analysis

The hidden flag is stored as a **row-major (`xy`), 1-bit interleaved RGB (`b1,rgb`), MSB-first (`big` bit order)** LSB payload inside the reconstructed `1344 × 756` image.

Crucially, the flag starts at **byte offset `151302`** (`bit offset = 1,210,416`, `pixel offset = 403,472`), which corresponds to **row `300`, column `272`** and ends at **row `300`, column `338`**. Because `i.png` is `281` pixels wide (columns `0`–`280`) and `am.png` covers columns `281`–`526`, the flag string is physically split across the seam between `i.png` and `am.png`:

- The first 9 pixels (`cols 272–280`, inside `i.png`) contribute `27` bits (`b'BYP@'` when truncated to 3 bytes).
- The remaining pixels (`cols 281–338`, inside `am.png`) complete the null-terminated string `BYPASS_CTF{YOu_GOt_FlaG}\x00`.

This explains why the challenge requires stitching the strips in the correct order before extracting the LSB stream, and why checking individual strips or only the beginning of the LSB stream missed the payload.

#### Solution Walkthrough

1. **Extract the archive and inspect the image dimensions** to verify the handout contents and confirm whether the five PNGs share a common height.

   ```bash
   unzip -l /home/gulshan/.gemini/antigravity/brain/dae7e410-034b-4053-96fd-f27ce79988cc/.user_uploaded/media_1798292357499_3074926f.zip
   mkdir -p extracted && unzip -o /home/gulshan/.gemini/antigravity/brain/dae7e410-034b-4053-96fd-f27ce79988cc/.user_uploaded/media_1798292357499_3074926f.zip -d extracted
   file extracted/handout/*.png
   ```

   Relevant output:

   ```text
   extracted/handout/am.png:   PNG image data, 246 x 756, 8-bit/color RGB, non-interlaced
   extracted/handout/a.png:    PNG image data, 281 x 756, 8-bit/color RGB, non-interlaced
   extracted/handout/boy.png:  PNG image data, 302 x 756, 8-bit/color RGB, non-interlaced
   extracted/handout/good.png: PNG image data, 234 x 756, 8-bit/color RGB, non-interlaced
   extracted/handout/i.png:    PNG image data, 281 x 756, 8-bit/color RGB, non-interlaced
   ```

2. **Verify PNG chunk integrity and stitch the strips in sentence order (`i`, `am`, `a`, `good`, `boy`)** to rule out chunk-level steganography and reconstruct the full image.

   ```text
   i.png: size=282991, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 20742), ('IEND', 0)], trailing=0
   am.png: size=238292, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 41591), ('IEND', 0)], trailing=0
   a.png: size=268101, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 5852), ('IEND', 0)], trailing=0
   good.png: size=231669, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 34968), ('IEND', 0)], trailing=0
   boy.png: size=300766, chunks=[('IHDR', 13), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 65536), ('IDAT', 38517), ('IEND', 0)], trailing=0
   Saved stitched.png: (1344, 756)
   ```

   `exiftool`, `binwalk`, and CRC/zlib decompression checks confirmed no metadata, appended data, or extra zlib bytes existed in any of the five PNGs:

   ```text
   i.png:    raw_len=638064 expected=638064 diff=0 unused_len=0
   am.png:   raw_len=558684 expected=558684 diff=0 unused_len=0
   a.png:    raw_len=638064 expected=638064 diff=0 unused_len=0
   good.png: raw_len=531468 expected=531468 diff=0 unused_len=0
   boy.png:  raw_len=685692 expected=685692 diff=0 unused_len=0
   ```

   `[Evidence placeholder: Existing stitched image stitched.png showing the five strips aligned seamlessly across two horizontal power lines]`

3. **Scan all common LSB orientations, channel orders, and bit orders** across the entire reconstructed image to detect embedded strings or file signatures regardless of offset.

   Relevant output:

   ```text
   HIT [xy,b1,rgb big] b'BYPASS' at 151302: b"'$r[d\x91T\x8aBYPASS_CTF{YOu_GOt_FlaG}\x00\xe968\xe2q$\xe3%l\x07c\x91\xc8\xc7\xceF\xd5r\xd7\x1c\x91\xc9\x1c\x7f\xe0\xc6\x9b\x1d\x9c\xd8\x9e\x15\xff\x80?\xc4\xebG\xd9"
   HIT [xy,b1,rgb big] b'CTF{' at 151309: b'\x8aBYPASS_CTF{YOu_GOt_FlaG}\x00\xe968\xe2q$\xe3%l\x07c\x91\xc8\xc7\xceF\xd5r\xd7\x1c\x91\xc9\x1c\x7f\xe0\xc6\x9b\x1d\x9c\xd8\x9e\x15\xff\x80?\xc4\xebG\xd9\xccm_\xb2\xa4n9'
   HIT [xY,b1,rgb big] b'BYPASS' at 229422: b"'$r[d\x91T\x8aBYPASS_CTF{YOu_GOt_FlaG}\x00\xe968\xe2q$\xe3%l\x07c\x91\xc8\xc7\xceF\xd5r\xd7\x1c\x91\xc9\x1c\x7f\xe0\xc6\x9b\x1d\x9c\xd8\x9e\x15\xff\x80?\xc4\xebG\xd9"
   ```

   *(The `xY` match is the same row 300 read under vertical flip.)*

4. **Verify exact pixel coordinates and confirm no other hidden strings exist** in the `xy,b1,rgb` MSB-first stream.

   ```text
   off=151302, bit_off=1210416, px_off=403472, row=300, col=272 (W=1344, H=756)
   End check: 1210616 px_end: 403538 row_end: 300 col_end: 338
   bit_off % 3: 0
   Decoded: b'BYPASS_CTF{YOu_GOt_FlaG}\x00'
   First 9 pixels (272..280 in i.png) encode: b'BYP@'
   ```

   A regex search for printable ASCII runs (`>= 12` characters) across the full `xy,b1,rgb` MSB-first stream returned only random noise runs alongside the flag:

   ```text
   Found 4 printable strings >= 12 chars in b1,rgb,big:
     b'I+[v7-IUcI[V'
     b'BYPASS_CTF{YOu_GOt_FlaG}'
     b'jIURqUUU%jUUmI'
     b'+[J;Un7#m+\\V'
   ```

#### Solution Script / Proof of Concept

```python
import os
import numpy as np
from PIL import Image

order = ['i.png', 'am.png', 'a.png', 'good.png', 'boy.png']
imgs = [Image.open(os.path.join('extracted/handout', n)) for n in order]

# Stitch left-to-right into a single 1344x756 image
stitched = Image.new('RGB', (sum(im.width for im in imgs), imgs[0].height))
x = 0
for im in imgs:
    stitched.paste(im, (x, 0))
    x += im.width
stitched.save('stitched.png')

# Extract interleaved RGB LSB stream (row-major, MSB-first bit packing)
im = np.array(stitched)
bits = (im & 1).flatten()
data = np.packbits(bits, bitorder='big').tobytes()

off = data.find(b'BYPASS_CTF{')
end = data.find(b'\x00', off)
print(f'Offset: {off}')
print(f'Flag:   {data[off:end].decode()}')
```

#### Result

Stitching the five PNG strips in the order `i.png`, `am.png`, `a.png`, `good.png`, `boy.png` and reading the row-major interleaved RGB LSB stream (MSB-first) recovers the null-terminated flag starting at byte offset `151302` (row `300`, columns `272`–`338`), spanning the seam between `i.png` and `am.png`.

**Flag:**

`BYPASS_CTF{YOu_GOt_FlaG}`

*(Platform acceptance status: not confirmed in this conversation.)*

---

## C. Missing Information

The following items were not available in this conversation and should be verified or added manually before final submission:

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Referenced in the prompt, but not attached in this conversation turn. Formatting followed the required Markdown structure directly.
2. **Official Challenge Category for `Butter+Flyyy`:** The original prompt included the title, point value (`150`), author (`Jack Sparrow`), and description, but not the official scoreboard category label (documented here as `Forensics / Steganography`).
3. **Platform Flag Acceptance Evidence:** No scoreboard screenshot or confirmation message showing `BYPASS_CTF{YOu_GOt_FlaG}` accepted on the platform is present in this conversation.
4. **Other Solved Challenges:** Only `Butter+Flyyy` exists in this conversation history. Any challenges solved in other conversations or tools will need to be consolidated separately.
5. **Visual Assets / Screenshots for Official PDF:** If desired for the final submission, you can embed the existing generated image `stitched.png` (saved in the conversation scratch directory) alongside the walkthrough.
