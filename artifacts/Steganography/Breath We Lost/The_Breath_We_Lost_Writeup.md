# BYPASS CTF 2026 — The Breath we lost

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| The Breath we lost | Unavailable (Steganography / Forensics — not explicitly stated) | Solved — Complete Documentation | Yes (`BYPASS_CTF{endure_and_survive}`) | Terminal outputs, Python commands, and recovered image (`xor_lsb_r.png`) |

> **Note:** Competition platform acceptance of the recovered flag is **not** evidenced in this conversation history.

---

## B. Category-wise Technical Writeups

# Forensics / Steganography *(Official category not explicitly stated in prompt)*

## 1. The Breath we lost

**Points:** 100  
**Author:** 4N5H-007

### Challenge Description

> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission.
>
> The last researcher left behind a note:
>
> "The vocabulary is not on any single plate. Ignore what the eye can see. Even the smallest traces can cancel one another out."
>
> The surviving transmission reads:
>
> `bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid`
>
> Recover the missing vocabulary and decipher the transmission.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**

- `The_Breath_We_Lost.zip` (uploaded file `media_1798307069380_6f485163.zip`), containing:
  - `Patient_01.png` (800,561 bytes)
  - `Patient_02.png` (794,010 bytes)
  - `Patient_03.png` (802,230 bytes)
  - `Patient_04.png` (799,505 bytes)
  - `SHA256SUMS.txt` (405 bytes)

---

### Solution

#### Challenge Overview

This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG images hide a shared binary image across their combined LSB planes when combined via bitwise XOR. That hidden image provides a case-sensitive, 3-letter-token-to-character lexicon used to decode the given transmission into the flag.

#### Tools Used

- `unzip` (CLI archive utility)
- `python3`
  - `Pillow` (`PIL.Image`)
  - `NumPy` (`numpy`)
- Image viewer (`read_file`) to inspect the extracted XOR bit-plane image

#### Initial Observations

- Extracting `The_Breath_We_Lost.zip` produced four PNG files (`Patient_01.png`–`Patient_04.png`) and `SHA256SUMS.txt`.
- All four images share identical dimensions and format: `1024 × 1024`, `RGB`, `uint8`, with identical PNG metadata (`srgb: 0`, `gamma: 0.45455`, `dpi: (95.9866, 95.9866)`).
- Pixel value ranges:
  - `Patient_01.png`: min `8`, max `189`
  - `Patient_02.png`: min `6`, max `193`
  - `Patient_03.png`: min `7`, max `191`
  - `Patient_04.png`: min `6`, max `195`
- Checking channel differences confirmed every image is grayscale-encoded in RGB (`R == G == B` for all pixels across all four images).

#### Technical Analysis

The challenge note directly points to the hiding mechanism:

- *"The vocabulary is not on any single plate."* → The data is distributed across all four images.
- *"Ignore what the eye can see. Even the smallest traces can cancel one another out."* → Bitwise XOR (`^`) on the least significant bit (bit 0) plane cancels out the random/masking LSB data, leaving the hidden binary image intact.

When computing `arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]`:

- Bit planes `1` through `4` show means close to `0.500` (statistically consistent with noise).
- Bit planes `5` through `7` carry structural image remnants of the underlying radiographs (`mean` decreasing from `0.480874` to `0.194749`).
- **Bit plane `0` (LSB)** drops sharply to `mean = 0.034822` (`1,012,063` zeros and `36,513` ones per channel), indicating a sparse monochrome image embedded across the four images' LSBs.

#### Solution Walkthrough

1. **Inspect and extract the archive**

   The zip contents were listed and extracted into `extracted/` to examine the four radiograph files.

   ```bash
   unzip -l /home/gulshan/.gemini/antigravity/brain/37f03277-2f94-4ca1-8cf7-c6b32ebf38a9/.user_uploaded/media_1798307069380_6f485163.zip && mkdir -p extracted && unzip -o /home/gulshan/.gemini/antigravity/brain/37f03277-2f94-4ca1-8cf7-c6b32ebf38a9/.user_uploaded/media_1798307069380_6f485163.zip -d extracted && ls -la extracted
   ```

   Key output:

   ```text
   Archive:  /home/gulshan/.gemini/antigravity/brain/37f03277-2f94-4ca1-8cf7-c6b32ebf38a9/.user_uploaded/media_1798307069380_6f485163.zip
     Length      Date    Time    Name
   ---------  ---------- -----   ----
      800561  2026-12-24 19:13   Patient_01.png
      794010  2026-12-24 19:13   Patient_02.png
      802230  2026-12-24 19:13   Patient_03.png
      799505  2026-12-24 19:13   Patient_04.png
         405  2026-12-24 19:13   SHA256SUMS.txt
   ---------                     -------
     3196711                     5 files
   ```

2. **Inspect PNG metadata, dimensions, and value ranges**

   All four images were loaded with Pillow and converted to NumPy arrays to confirm identical resolution and alignment before pixel-wise operations.

   ```bash
   python3 -c "
   from PIL import Image
   import numpy as np

   imgs = [Image.open(f'extracted/Patient_0{i}.png') for i in range(1, 5)]
   for i, im in enumerate(imgs, 1):
       print(f'Patient_0{i}: mode={im.mode}, size={im.size}, info={im.info}')

   arrs = [np.array(im) for im in imgs]
   for i, a in enumerate(arrs, 1):
       print(f'Patient_0{i} shape={a.shape}, dtype={a.dtype}, min={a.min()}, max={a.max()}')
   "
   ```

   Output:

   ```text
   Patient_01: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_02: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_03: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_04: mode=RGB, size=(1024, 1024), info={'srgb': 0, 'gamma': 0.45455, 'dpi': (95.9866, 95.9866)}
   Patient_01 shape=(1024, 1024, 3), dtype=uint8, min=8, max=189
   Patient_02 shape=(1024, 1024, 3), dtype=uint8, min=6, max=193
   Patient_03 shape=(1024, 1024, 3), dtype=uint8, min=7, max=191
   Patient_04 shape=(1024, 1024, 3), dtype=uint8, min=6, max=195
   ```

3. **Check channel equality and XOR all four images across bit planes**

   To test whether data was hidden per channel or across bit planes, channel differences and the statistical distribution of each bit plane in the 4-way XOR were computed, and the bit-0 plane was exported as images.

   ```bash
   python3 -c "
   from PIL import Image
   import numpy as np

   arrs = [np.array(Image.open(f'extracted/Patient_0{i}.png')) for i in range(1, 5)]
   for i, a in enumerate(arrs, 1):
       rg = np.sum(a[:,:,0] != a[:,:,1])
       rb = np.sum(a[:,:,0] != a[:,:,2])
       gb = np.sum(a[:,:,1] != a[:,:,2])
       print(f'Patient_0{i}: R!=G: {rg}, R!=B: {rb}, G!=B: {gb}')

   xor_all = arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]
   for bit in range(8):
       plane = (xor_all >> bit) & 1
       print(f'XOR bit {bit}: mean={plane.mean():.6f}, unique_per_channel={[np.unique(plane[:,:,c], return_counts=True)[1].tolist() for c in range(3)]}')

   # Save XOR bit 0 image to view
   Image.fromarray(((xor_all & 1) * 255).astype(np.uint8)).save('xor_lsb.png')
   Image.fromarray((((xor_all[:,:,0] & 1) * 255)).astype(np.uint8)).save('xor_lsb_r.png')
   Image.fromarray((((xor_all[:,:,1] & 1) * 255)).astype(np.uint8)).save('xor_lsb_g.png')
   Image.fromarray((((xor_all[:,:,2] & 1) * 255)).astype(np.uint8)).save('xor_lsb_b.png')
   print('Saved xor_lsb images')
   "
   ```

   Output:

   ```text
   Patient_01: R!=G: 0, R!=B: 0, G!=B: 0
   Patient_02: R!=G: 0, R!=B: 0, G!=B: 0
   Patient_03: R!=G: 0, R!=B: 0, G!=B: 0
   Patient_04: R!=G: 0, R!=B: 0, G!=B: 0
   XOR bit 0: mean=0.034822, unique_per_channel=[[1012063, 36513], [1012063, 36513], [1012063, 36513]]
   XOR bit 1: mean=0.500202, unique_per_channel=[[524076, 524500], [524076, 524500], [524076, 524500]]
   XOR bit 2: mean=0.500975, unique_per_channel=[[523266, 525310], [523266, 525310], [523266, 525310]]
   XOR bit 3: mean=0.498723, unique_per_channel=[[525627, 522949], [525627, 522949], [525627, 522949]]
   XOR bit 4: mean=0.501333, unique_per_channel=[[522890, 525686], [522890, 525686], [522890, 525686]]
   XOR bit 5: mean=0.480874, unique_per_channel=[[544343, 504233], [544343, 504233], [544343, 504233]]
   XOR bit 6: mean=0.371066, unique_per_channel=[[659485, 389091], [659485, 389091], [659485, 389091]]
   XOR bit 7: mean=0.194749, unique_per_channel=[[844367, 204209], [844367, 204209], [844367, 204209]]
   Saved xor_lsb images
   ```

4. **Read the recovered lexicon image**

   Inspecting `xor_lsb_r.png` revealed the **Quarantine Field Lexicon** image (`CASE 04 | TOKEN = SYMBOL | CASE SENSITIVE`) containing the complete token-to-character mapping and the instruction: *"READ LEFT TO RIGHT. ONE TOKEN, ONE CHARACTER. PRESERVE LETTER CASE AND PUNCTUATION."*

   `[Evidence placeholder: Existing recovered image xor_lsb_r.png showing the Quarantine Field Lexicon table]`

   Transcribed lexicon from `xor_lsb_r.png`:

   | Token | Char | Token | Char | Token | Char |
   |---|---|---|---|---|---|
   | `ash` | `a` | `net` | `n` | `ape` | `A` |
   | `bog` | `b` | `oak` | `o` | `bat` | `B` |
   | `cap` | `c` | `pod` | `p` | `cup` | `C` |
   | `dew` | `d` | `qat` | `q` | `fin` | `F` |
   | `elm` | `e` | `rag` | `r` | `pin` | `P` |
   | `fog` | `f` | `sap` | `s` | `sun` | `S` |
   | `gap` | `g` | `tar` | `t` | `tin` | `T` |
   | `hex` | `h` | `urn` | `u` | `yak` | `Y` |
   | `ivy` | `i` | `vet` | `v` | `rut` | `_` |
   | `jar` | `j` | `web` | `w` | `den` | `{` |
   | `kit` | `k` | `axe` | `x` | `lid` | `}` |
   | `log` | `l` | `yam` | `y` | | |
   | `mud` | `m` | `zip` | `z` | | |

5. **Decode the transmission**

   Each of the 30 space-separated tokens from the prompt was mapped using the recovered lexicon via Python to avoid manual transcription errors.

   ```bash
   python3 -c "
   lexicon = {
       'ash': 'a', 'bog': 'b', 'cap': 'c', 'dew': 'd', 'elm': 'e',
       'fog': 'f', 'gap': 'g', 'hex': 'h', 'ivy': 'i', 'jar': 'j',
       'kit': 'k', 'log': 'l', 'mud': 'm',
       'net': 'n', 'oak': 'o', 'pod': 'p', 'qat': 'q', 'rag': 'r',
       'sap': 's', 'tar': 't', 'urn': 'u', 'vet': 'v', 'web': 'w',
       'axe': 'x', 'yam': 'y', 'zip': 'z',
       'ape': 'A', 'bat': 'B', 'cup': 'C', 'fin': 'F', 'pin': 'P',
       'sun': 'S', 'tin': 'T', 'yak': 'Y',
       'rut': '_', 'den': '{', 'lid': '}',
   }

   msg = 'bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid'
   tokens = msg.split()
   decoded = ''.join(lexicon[t] for t in tokens)
   print(f'Token count: {len(tokens)}')
   for i, t in enumerate(tokens):
       print(f'{i+1:2d}: {t} -> {lexicon[t]}')
   print('\nFlag:', decoded)
   "
   ```

   Output:

   ```text
   Token count: 30
    1: bat -> B
    2: yak -> Y
    3: pin -> P
    4: ape -> A
    5: sun -> S
    6: sun -> S
    7: rut -> _
    8: cup -> C
    9: tin -> T
   10: fin -> F
   11: den -> {
   12: elm -> e
   13: net -> n
   14: dew -> d
   15: urn -> u
   16: rag -> r
   17: elm -> e
   18: rut -> _
   19: ash -> a
   20: net -> n
   21: dew -> d
   22: rut -> _
   23: sap -> s
   24: urn -> u
   25: rag -> r
   26: vet -> v
   27: ivy -> i
   28: vet -> v
   29: elm -> e
   30: lid -> }

   Flag: BYPASS_CTF{endure_and_survive}
   ```

#### Solution Script / Proof of Concept

The complete extraction and decoding workflow used the three Python commands shown in Steps 2, 3, and 5 above. No separate script file was created during the solve.

#### Result

XORing bit plane `0` across all four radiograph PNGs (`Patient_01.png`–`Patient_04.png`) cleanly recovered the **Quarantine Field Lexicon** image (`xor_lsb_r.png`). Decoding the 30-token transmission left-to-right using this case-sensitive mapping produced a valid flag matching the required `BYPASS_CTF{...}` format.

**Flag:**

`BYPASS_CTF{endure_and_survive}`

---

## C. Missing Information

The following items are unavailable in this conversation history and should be added or verified manually before final team submission:

1. **Official challenge category:** The prompt did not explicitly list the category name for *The Breath we lost* (documented above under `Forensics / Steganography` based on challenge content).
2. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Referenced in the recovery request, but not attached to this conversation. Formatting followed the template specified in the prompt instead.
3. **Platform acceptance confirmation:** No screenshot or message confirming flag submission/acceptance on the BYPASS CTF 2026 platform is present in this conversation.
4. **File integrity verification (`SHA256SUMS.txt`):** Present inside `The_Breath_We_Lost.zip`, but its contents were not read or verified during the solve.

---
