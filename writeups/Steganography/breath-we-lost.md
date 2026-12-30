# Breath We Lost

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission. The last researcher left behind a note: "The vocabulary is not on any single plate. Ignore what the eye can see.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/Breath%20We%20Lost)

## Triage & Core Vulnerability Summary
This challenge combines multi-image LSB (least significant bit) steganography with a substitution cipher. Four seemingly ordinary radiograph PNG images hide a shared binary image across their combined LSB planes when combined via bitwise XOR. That hidden image provides a case-sensitive, 3-letter-token-to-character lexicon used to decode the given transmission into the flag.

- Extracting `The_Breath_We_Lost.zip` produced four PNG files (`Patient_01.png`–`Patient_04.png`) and `SHA256SUMS.txt`. - All four images share identical dimensions and format: `1024 × 1024`, `RGB`, `uint8`, with identical PNG metadata (`srgb: 0`, `gamma: 0.45455`, `dpi: (95.9866, 95.9866)`). - Pixel value ranges: - `Patient_01.png`: min `8`, max `189` - `Patient_02.png`: min `6`, max `193` - `Patient_03.png`: min `7`, max `191` - `Patient_04.png`: min `6`, max `195` - Checking channel differences confirmed every image is grayscale-encoded in RGB (`R == G == B` for all pixels across all four...

**Core Mechanism:** The challenge note directly points to the hiding mechanism: - *"The vocabulary is not on any single plate."* → The data is distributed across all four images. - *"Ignore what the eye can see. Even the smallest traces can cancel one another out."* → Bitwise XOR (`^`) on the least significant bit (bit 0) plane cancels out the random/masking LSB data, leaving the hidden binary image intact. When computing `arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]`: - Bit planes `1` through `4` show means close to `0.500` (statistically consistent with noise).

## Chronological Investigation & Execution
### Step 1: Inspect and extract the archive
The zip contents were listed and extracted into `extracted/` to examine the four radiograph files. Key output:

```bash
unzip -l media_1798307069380_6f485163.zip && mkdir -p extracted && unzip -o media_1798307069380_6f485163.zip -d extracted && ls -la extracted
```

*Output (Step Output):*
```text
Archive:  media_1798307069380_6f485163.zip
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

- Screenshot: Archive And Integrity (`./evidence/breath-we-lost/01-archive-and-integrity.png`)

### Step 2: Inspect PNG metadata, dimensions, and value ranges
All four images were loaded with Pillow and converted to NumPy arrays to confirm identical resolution and alignment before pixel-wise operations. Output:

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

*Output (Step Output):*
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

- Screenshot: Xor Bit Plane Analysis (`./evidence/breath-we-lost/02-xor-bit-plane-analysis.png`)

### Step 3: Check channel equality and XOR all four images across bit planes
To test whether data was hidden per channel or across bit planes, channel differences and the statistical distribution of each bit plane in the 4-way XOR were computed, and the bit-0 plane was exported as images. Output:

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

*Output (Step Output):*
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

- Screenshot: Recovered Quarantine Lexicon (`./evidence/breath-we-lost/03-recovered-quarantine-lexicon.png`)

### Step 4: Read the recovered lexicon image
Inspecting `xor_lsb_r.png` revealed the **Quarantine Field Lexicon** image (`CASE 04 | TOKEN = SYMBOL | CASE SENSITIVE`) containing the complete token-to-character mapping and the instruction: *"READ LEFT TO RIGHT. ONE TOKEN, ONE CHARACTER.

*Script (`decode.py`):*
```python
lexicon = {
    'ash':'a', 'bog':'b', 'cap':'c', 'dew':'d',
    'elm':'e', 'fog':'f', 'gap':'g', 'hex':'h',
    'ivy':'i', 'jar':'j', 'kit':'k', 'log':'l',
    'mud':'m', 'net':'n', 'oak':'o', 'pod':'p',
    'qat':'q', 'rag':'r', 'sap':'s', 'tar':'t',
    'urn':'u', 'vet':'v', 'web':'w', 'axe':'x',
    'yam':'y', 'zip':'z', 'ape':'A', 'bat':'B',
    'cup':'C', 'fin':'F', 'pin':'P', 'sun':'S',
    'tin':'T', 'yak':'Y', 'rut':'_', 'den':'{',
    'lid':'}'
}

msg = "bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid"
tokens = msg.split()

print("=== QUARANTINE TRANSMISSION ===")
print("Lexicon entries:", len(lexicon))
print("Transmission tokens:", len(tokens))

print("\n=== TOKEN SUBSTITUTION ===")
for i in range(0, len(tokens), 5):
    print("  ".join(f"{t} -> {lexicon[t]}" for t in tokens[i:i+5]))

print("\n=== RECOVERED FLAG ===")
print("".join(lexicon[t] for t in tokens))
```

*Output (Terminal Output 1):*
```text
Archive:  media_1798307069380_6f485163.zip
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

- Screenshot: Transmission Decoding And Flag (`./evidence/breath-we-lost/04-transmission-decoding-and-flag.png`)

### Step 5: Decode the transmission
Each of the 30 space-separated tokens from the prompt was mapped using the recovered lexicon via Python to avoid manual transcription errors. Output:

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

*Output (Step Output):*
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
```

## Verified Flag
```text
BYPASS_CTF{endure_and_survive}
```

## Takeaway
Deterministic verification across all Steganography stages recovered Breath We Lost.
