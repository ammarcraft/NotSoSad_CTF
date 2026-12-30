# Overlook Milepost

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, LSB / Stego

## Challenge Description
> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Overlook%20Milepost)

## Triage & Core Vulnerability Summary
`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`. Solving the four charts yields a SHA-256 native token that unlocks the first page of a 20-page encrypted chain (`notebook`). Each decrypted JSON note presents a self-contained combinatorial, geometric, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 20 decrypts to the literal flag.

1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments). Upscaling and RGB difference channels (`G−R`, `B−R`, `G−B`) showed only mottled green/blue/beige pixels with JPEG DCT/subsampling artifacts. 2. Inspecting the unmodified file `Overlook_Milepost.png` revealed four PNG chunks: 3. The `tEXt` chunk key was `Survey` and contained a JSON document with top-level keys:

**Core Mechanism:** - **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37. Each chart lists 6 logical landmark coordinates corresponding in order to the 6 colors in `landmark_palette`. Each chart also has 7 range observations giving 6 squared Euclidean distances to those landmarks, with exactly one erroneous reading per observation.

## Chronological Investigation & Execution
### Step 1: 1. Overlook Milepost
**Points:** 100 **Author:** `jasuskixd`

*Script (`inspect_artifact.py`):*
```python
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
```

- Screenshot: Png Survey Metadata (`./evidence/overlook-milepost/01-png-survey-metadata.png`)

### Step 2: Challenge Overview
`Overlook_Milepost.png` is a 148×37 PNG containing four adjacent 37×37 pixel charts plus a 168,789-byte `tEXt` metadata chunk named `Survey`.

*Script (`solve_map.py`):*
```python
import json
import hashlib
import itertools
from pathlib import Path
from PIL import Image

out = Path("replay")
s = json.loads((out/"survey.json").read_text())
im = Image.open("Overlook_Milepost.png").convert("RGB")

N = s["chart_width"]
palette = list(map(tuple,s["landmark_palette"]))
legend = list(map(tuple,s["legend"]))

def recover_affine(logical,physical):
    for ids in itertools.combinations(range(6),3):
        i,j,k = ids

        x0,y0 = logical[i]
        x1,y1 = logical[j]
        x2,y2 = logical[k]

        dx1,dy1 = x1-x0,y1-y0
        dx2,dy2 = x2-x0,y2-y0

        det = (dx1*dy2-dx2*dy1)%N

        if det == 0:
            continue

        inv = pow(det,-1,N)
        coefficients = []

        for axis in range(2):
            z0 = physical[i][axis]
            dz1 = physical[j][axis]-z0
            dz2 = physical[k][axis]-z0

            a = ((dz1*dy2-dz2*dy1)*inv)%N
            b = ((dx1*dz2-dx2*dz1)*inv)%N
            c = (z0-a*x0-b*y0)%N

            coefficients.append((a,b,c))

        def transform(x,y):
            return tuple(
                (a*x+b*y+c)%N
                for a,b,c in coefficients
            )

        if all(
            transform(*p)==q
            for p,q in zip(logical,physical)
        ):
            return coefficients,transform

    raise ValueError("Affine calibration failed")

rows = []
landmarks_verified = 0

print("=== MODULAR AFFINE CALIBRATION ===")
print("Field: F37")
print("Charts:",len(s["charts"]))

for chart in sorted(s["charts"],key=lambda c:c["chart"]):
    idx = chart["chart"]
    logical = list(map(tuple,chart["landmark_coordinates"]))
    physical = []

    for color in palette:
        matches = [
            (X,Y)
            for Y in range(N)
            for X in range(N)
            if im.getpixel((idx*N+X,Y))==color
        ]

        assert len(matches)==1
        physical.append(matches[0])

    coeff,transform = recover_affine(logical,physical)

    (a,b,c),(d,e,f) = coeff
    assert (a*e-b*d)%N != 0

    landmarks_verified += len(logical)

    print(f"\nChart {idx}:")
    print(f" X = {a}x + {b}y + {c} (mod 37)")
    print(f" Y = {d}x + {e}y + {f} (mod 37)")
    print(" Landmarks verified: 6/6")

    recovered = 0

    for obs in chart["range_observations"]:
        candidates = []

        for y in range(N):
            for x in range(N):
                if (x,y) in logical:
                    continue

                score = sum(
                    (x-lx)**2+(y-ly)**2==distance
                    for (lx,ly),distance in zip(logical,obs)
                )

                if score==5:
                    candidates.append((x,y))

        assert len(candidates)==1

        x,y = candidates[0]
        X,Y = transform(x,y)

        rgb = im.getpixel((idx*N+X,Y))
        terrain = legend.index(rgb)

        rows.append([idx,x,y,terrain])
        recovered += 1

    print(f" Targets recovered: {recovered}/7")

assert len(rows)==28
assert landmarks_verified==24

canonical = json.dumps(
    rows,separators=(",",":"),ensure_ascii=True
)

token = hashlib.sha256(canonical.encode("ascii")).hexdigest()

print("\n=== TRILATERATION SUMMARY ===")
print("Landmarks verified:",landmarks_verified)
print("Targets recovered:",len(rows))
print("Distance consensus: 5/6 per target")
print("Terrain lookup: SUCCESS")
print("Canonical rows:",len(rows))

print("\n=== NATIVE TOKEN ===")
print(token)

(out/"canonical_rows.json").write_text(canonical)
(out/"native_token.txt").write_text(token)
```

*Output (inspection-output.txt):*
```text
=== OVERLOOK MILEPOST ===
File: Overlook_Milepost.png
Size: 171506 bytes
SHA256: a2139f2fd4480cefe6e56b2bb9e4d378b4ef4440abbf35d7455adf39912f2e3e
Dimensions: 148 x 37
Color mode: RGB

=== PNG CHUNK ANALYSIS ===
IHDR :     13 bytes | CRC32 OK
tEXt : 168789 bytes | CRC32 OK
IDAT :   2648 bytes | CRC32 OK
IEND :      0 bytes | CRC32 OK
Total chunks: 4
Trailing bytes: 0

=== HIDDEN SURVEY METADATA ===
Metadata key: Survey
Charts: 4
Chart width: 37
Terrain colors: 5
Landmark colors: 6

=== ENCRYPTED NOTEBOOK ===
Pages: 20
Salt: dff4763ad98603df987fbee14b366fea
Keystream: HMAC-SHA256
Compression: zlib
Integrity: SHA256
Survey extraction: SUCCESS
```

- Screenshot: Affine Trilateration Token (`./evidence/overlook-milepost/02-affine-trilateration-token.png`)

### Step 3: Initial Observations
1. Initial chat uploads were 4,958-byte baseline JPEGs (148×37, 4:2:0 subsampling, `EOI` at byte 4956, zero trailing bytes, no EXIF/APP/COM segments).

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

*Output (map-output.txt):*
```text
=== MODULAR AFFINE CALIBRATION ===
Field: F37
Charts: 4

Chart 0:
 X = 7x + 10y + 31 (mod 37)
 Y = 10x + 36y + 3 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

Chart 1:
 X = 27x + 7y + 32 (mod 37)
 Y = 22x + 19y + 22 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

Chart 2:
 X = 1x + 0y + 25 (mod 37)
 Y = 25x + 9y + 13 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

Chart 3:
 X = 24x + 4y + 5 (mod 37)
 Y = 11x + 32y + 36 (mod 37)
 Landmarks verified: 6/6
 Targets recovered: 7/7

=== TRILATERATION SUMMARY ===
Landmarks verified: 24
Targets recovered: 28
Distance consensus: 5/6 per target
Terrain lookup: SUCCESS
Canonical rows: 28

... (output truncated; see full log in repo)
```

- Screenshot: Notebook Replay Final Flag (`./evidence/overlook-milepost/03-notebook-replay-final-flag.png`)

### Step 4: Technical Analysis
- **Stage 0 (Map & Token):** Each of the 4 adjacent 37×37 charts maps logical coordinates `(x, y)` to physical pixel coordinates `(X, Y)` via an unknown invertible affine transformation modulo 37.

*Output (solver-output.txt):*
```text
=== OVERLOOK MILEPOST NOTEBOOK ===
Mode: recorded-answer cryptographic replay
Native token: independently recovered
Canonical answers: 19
Keystream: HMAC-SHA256
Compression: zlib
Integrity: SHA256

Page 01: SHA256 VERIFIED
Page 02: SHA256 VERIFIED
Page 03: SHA256 VERIFIED
Page 04: SHA256 VERIFIED
Page 05: SHA256 VERIFIED
Page 06: SHA256 VERIFIED
Page 07: SHA256 VERIFIED
Page 08: SHA256 VERIFIED
Page 09: SHA256 VERIFIED
Page 10: SHA256 VERIFIED
Page 11: SHA256 VERIFIED
Page 12: SHA256 VERIFIED
Page 13: SHA256 VERIFIED
Page 14: SHA256 VERIFIED
Page 15: SHA256 VERIFIED
Page 16: SHA256 VERIFIED
Page 17: SHA256 VERIFIED
Page 18: SHA256 VERIFIED
Page 19: SHA256 VERIFIED
Page 20: SHA256 VERIFIED

=== VERIFICATION SUMMARY ===
Intermediate pages: 19/19
Terminal page: VERIFIED
Total pages decrypted: 20/20
Final SHA256: a1f5386b4fdae52edafaa2c8d9ed631ab53939ff4ed047d1585568a91d5b54a1

... (output truncated; see full log in repo)
```

### Step 5: Solution Walkthrough
Step 1: Extract the `Survey` PNG metadata chunk Inspected the PNG chunk layout and dumped the `Survey` `tEXt` payload to `scratch/survey.json`.

### Step 6: Solution Script / Proof of Concept
Reusable notebook decryption helper (`scratch/nb.py`): Complete canonical answer chain recovered in this session: - **Token:** `011ad8c366afd515512cab0d31934918d279db7b5ce3141e04681df91cb25850` - **Answer 1:**...

## Verified Flag
```text
BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Overlook Milepost.
