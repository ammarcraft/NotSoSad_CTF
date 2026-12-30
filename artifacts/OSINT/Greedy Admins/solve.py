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
