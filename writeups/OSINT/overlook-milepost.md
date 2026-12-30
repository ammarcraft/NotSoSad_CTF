# Overlook Milepost

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, LSB / Stego

## Challenge Description
> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/OSINT/Overlook%20Milepost/Overlook_Milepost.png)

## Triage & Core Vulnerability Summary
`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solving the four charts yields a SHA-256 native token that unlocks the first page of a 20-page encrypted chain (`notebook`). Each decrypted JSON note presents a self-contained combinatorial, geometric, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 20 decrypts to the literal flag.

1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments). Upscaling and RGB difference channels (`G−R`, `B−R`, `G−B`) showed only mottled green/blue/beige pixels with JPEG DCT/subsampling artifacts. 2. Inspecting the unmodified file `Overlook_Milepost.png` revealed four PNG chunks: 3. The `tEXt` chunk key was `Survey` and contained a JSON document with top-level keys:

**Core Mechanism:** - **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37. Each chart lists 6 logical landmark coordinates corresponding in order to the 6 colors in `landmark_palette`. Each chart also has 7 range observations giving 6 squared Euclidean distances to those landmarks, with exactly one erroneous reading per observation.

## Chronological Investigation & Execution
### Step 1: 1. Overlook Milepost
**Points:** 100 **Author:** `jasuskixd`

- Screenshot: Png Survey Metadata (`./evidence/overlook-milepost/01-png-survey-metadata.png`)

### Step 2: Challenge Overview
`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`.

- Screenshot: Affine Trilateration Token (`./evidence/overlook-milepost/02-affine-trilateration-token.png`)

### Step 3: Initial Observations
1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments).

- Screenshot: Notebook Replay Final Flag (`./evidence/overlook-milepost/03-notebook-replay-final-flag.png`)

### Step 4: Technical Analysis
- **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37.

### Step 5: Solution Walkthrough
Step 1: Extract the `Survey` PNG metadata chunk Inspected the PNG chunk layout and dumped the `Survey` `tEXt` payload to `scratch/survey.json`.

### Step 6: Solution Script / Proof of Concept
Reusable notebook decryption helper (`scratch/nb.py`): Complete canonical answer chain recovered in this session: - **Token:** `011ad8c366afd515512cab0d31934918d279db7b5ce3141e04681df91cb25850` - **Answer 1:**...

*Script (`nb.py`):*
```python
import json, hashlib, hmac, struct, base64, zlib
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
SURVEY = json.load(open(SCRATCH / 'survey.json'))
SALT = bytes.fromhex(SURVEY['notebook']['salt'])
PAGES = SURVEY['notebook']['pages']

def decrypt_page(n, prev_answer):
    page = PAGES[n-1]
    assert page['number'] == n
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    body = base64.b64decode(page['body'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(body):
        stream.extend(hmac.new(key, struct.pack('>HI', n, counter), hashlib.sha256).digest())
        counter += 1
    raw = bytes(b ^ s for b, s in zip(body, stream))
    plain = zlib.decompress(raw)
    assert hashlib.sha256(plain).hexdigest() == page['sha256'], f"sha256 mismatch on page {n}"
    txt = plain.decode('utf-8')
    (SCRATCH / f'page{n}.txt').write_text(txt)
    return txt
```

## Verified Flag
```text
BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Overlook Milepost.
