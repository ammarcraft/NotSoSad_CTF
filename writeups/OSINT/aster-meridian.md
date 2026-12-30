# Aster Meridian

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, RANSAC

## Objective
- Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey. - Flag format: `BYPASS_CTF{...}` Provided Resources: - `media_1798307204465_5d6894be.png` — 1910×1280 RGB PNG image (754,871 bytes) showing the ASTER MERIDIAN — REGIONAL SURVEY – ATLAS map, six 11×11 plates (`PLATE A`–`PLATE F`), a `SURVEY R2 - 1 BAD` pairwise squared-distance table, and the label `DISPATCH B32 / A-F`. `[Evidence placeholder: Provided PNG image media_1798307204465_5d6894be.png showing the 96x96 colored Base32 atlas grid, Plates A–F, and the SURVEY R2 - 1 BAD distance table]`

## Triage & Recon
Analyzed provided OSINT artifacts.

## Core Approach
#### Challenge Overview Aster Meridian is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`. Stages 1–60 are HTML documents containing two JSON-backed algorithmic/forensic puzzles each (120 puzzle instances across 72 unique archetypes). Stage 61 is the UTF-8

## Key Steps
1. Challenge Description: - Points: 250 - Author: `jasuskixd` - Original Description: > A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her
2. Solution: #### Challenge Overview Aster Meridian is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dis
3. C. Missing Information: 1. Official challenge category label for Aster Meridian (the prompt supplied the title `Aster Meridian`, score `250`, author `jasuskixd`, description, and flag format, wi
4. D. Export: This document has been exported to: - `BYPASS_CTF_2026_Recovered_Writeups.md`

## Solve Script / Commands
```python
import struct, hashlib, zlib, json, re, html as htmllib
from pathlib import Path

PNG_PATH = "/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/.user_uploaded/media_1798307204465_5d6894be.png"
STATE_PATH = Path("/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/scratch/state.json")

INIT_DISPATCH = "DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD"

def load_astr():
    data = open(PNG_PATH, "rb").read()
    astr = {}
    i = 8
    while i < len(data):
        length = struct.unpack(">I", data[i:i+4])[0]
        ctype = data[i+4:i+8]
        payload = data[i+8:i+8+length]
        if ctype == b"aSTr":
            seq = struct.unpack(">I", payload[:4])[0]
            astr[seq] = payload[4:]
        i += 12 + length
        if ctype == b"IEND":
            break
    return astr

ASTR = load_astr()

def decrypt(seq, prev_str):
    ct = ASTR[seq]
    h = hashlib.shake_256(b"AM" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(ct))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, h))).decode("utf-8")

def parse_articles(html_text):
    arts = []
    for m in re.finditer(r'<article><h2>(.*?)</h2><pre>(.*?)</pre><script type="application/json">(.*?)</script></article>', html_text, re.S):
        arts.append((htmllib.unescape(m.group(1)), htmllib.unescape(m.group(2)), json.loads(m.group(3))))
    return arts
```

## Verified Flag
```text
BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}
```

## Takeaway
This document has been exported to: - `BYPASS_CTF_2026_Recovered_Writeups.md`
