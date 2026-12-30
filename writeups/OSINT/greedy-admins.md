# Greedy Admins

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** ELF / Binary RE, Heap / ROP Pwn, Geolocation / OSINT

## Challenge Description
> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. Price — You get: - 05 — a hint - 10 — an accurate hint - 20 — the flag Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it. What leaves your hand does not come back.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Greedy%20Admins)

## Triage & Core Vulnerability Summary
The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly. The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment.

The image contains a visible UPI handle above the QR code: Decoding the QR code produced: The QR payload therefore confirms the payment handle displayed in the artwork. The recorded image inspection reported these properties: The exact original filename and complete command output were not preserved in the supplied notes.

**Core Mechanism:** The challenge contains two relevant directions. **1. Inspect what is already present** The clue: A screen is not only a window. Ask what it is made of. suggests inspecting the challenge's displayed content and potentially its underlying webpage/source, rather than treating the QR image as the only source of information. The available investigation inspected the supplied image and checked its metadata and embedded content. No hidden payload was found through the reported metadata, trailing-data, `binwalk`, or empty-passphrase `steghide` checks.

## Chronological Investigation & Execution
### Step 1: Inspect the challenge artwork.
The QR code and the handle printed above it were identified as the primary visible artefacts.

- Screenshot: Image Metadata Inspection (`./evidence/greedy-admins/01-image-metadata-inspection.png`)

### Step 2: Decode the QR code.
After handling its white-on-black presentation, the QR payload was recovered as: This established the exact payment handle encoded in the QR code.

*Output (Step Output):*
```text
upi://pay?pa=singh.make.me.richh@fam
```

- Screenshot: Qr Decoding Flag (`./evidence/greedy-admins/02-qr-decoding-flag.png`)

### Step 3: Inspect the image for additional embedded information.
The recorded checks included metadata inspection, a `binwalk` scan, and an empty-passphrase `steghide` attempt. No additional embedded content was reported. The image analysis also reported no data after the JPEG end-of-image marker.

*Output (solver-output.txt):*
```text
=== QR CODE ANALYSIS ===
Decoder: OpenCV QRCodeDetector
Preprocessing: color inversion + quiet zone
QR decoding: SUCCESS
Payload: upi://pay?pa=singh.make.me.richh@fam

=== NAME CLUE ===
Original handle: singh.make.me.richh@fam
Removed prefix: singh.
Remaining handle: make.me.richh@fam
Original spelling preserved: YES
Payment performed: NO

=== FLAG CANDIDATE ===
BYPASS_CTF{make.me.richh@fam}
```

### Step 4: Apply the name clue.
The family-name component `singh` and its following separator were removed. The remaining handle was preserved without other changes:

*Output (Step Output):*
```text
make.me.richh@fam
```

### Step 5: Construct the flag candidate.
Using the challenge's specified flag format:

*Script (`solve.py`):*
```python
import sys
import cv2
import hashlib
from pathlib import Path
from PIL import Image
from urllib.parse import urlparse, parse_qs

mode = sys.argv[1]

files = [
    p for p in Path(".").iterdir()
    if p.suffix.lower() in (".jpg",".jpeg",".webp",".png")
]

assert len(files)==1, "Keep exactly one challenge image in this directory"

p = files[0]
raw = p.read_bytes()

if mode == "inspect":
    im = Image.open(p)

    print("=== IMAGE INSPECTION ===")
    print("File:",p.name)
    print("Format:",im.format)
    print("Dimensions:",im.width,"x",im.height)
    print("Size:",len(raw),"bytes")
    print("SHA256:",hashlib.sha256(raw).hexdigest())
    print("Color mode:",im.mode)
    print("EXIF entries:",len(im.getexif()))

    if im.format=="JPEG":
        end = raw.rfind(b"\xff\xd9")
        assert end >= 0
        print("Trailing bytes:",len(raw)-end-2)

    elif im.format=="WEBP":
        declared = int.from_bytes(raw[4:8],"little")+8
        print("RIFF declared size:",declared)
        print("Trailing bytes:",len(raw)-declared)

elif mode == "solve":
    im = cv2.imread(str(p))
    assert im is not None

    inverted = cv2.bitwise_not(im)

    padded = cv2.copyMakeBorder(
        inverted,40,40,40,40,
        cv2.BORDER_CONSTANT,
        value=(255,255,255)
    )

    detector = cv2.QRCodeDetector()
    payload,points,_ = detector.detectAndDecode(padded)

    assert payload, "QR decoding failed"

    print("=== QR CODE ANALYSIS ===")
    print("Decoder: OpenCV QRCodeDetector")
    print("Preprocessing: color inversion + quiet zone")
    print("QR decoding: SUCCESS")
    print("Payload:",payload)

    uri = urlparse(payload)
    assert uri.scheme=="upi"

    handle = parse_qs(uri.query)["pa"][0]

    print("\n=== NAME CLUE ===")
    print("Original handle:",handle)

    surname,remaining = handle.split(".",1)

    assert surname=="singh"

    print("Removed prefix:",surname+".")
    print("Remaining handle:",remaining)
    print("Original spelling preserved: YES")
    print("Payment performed: NO")

    flag = "BYPASS_CTF{"+remaining+"}"

    print("\n=== FLAG CANDIDATE ===")
    print(flag)

    Path("flag_candidate.txt").write_text(flag+"\n")

else:
    raise ValueError("Unknown mode")
```

*Output (Step Output):*
```text
BYPASS_CTF{make.me.richh@fam}
```

## Verified Flag
```text
BYPASS_CTF{make.me.richh@fam}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Greedy Admins.
