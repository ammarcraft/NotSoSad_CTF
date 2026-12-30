# A Photograph of Sarah

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra

## Challenge Description
> **A Photograph for Sarah** Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/A%20Photograph%20of%20Sarah)

## Triage & Core Vulnerability Summary
The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`PHOT4`) holding calibration metadata for 8 paired `19×19` grayscale image panels and a 21-page encrypted notebook (`sealed field notes`). Solving the BMP panels produces the initial 40-byte hex token, which decrypts page 1. Each subsequent page `1..20` is a self-contained algorithmic/forensic puzzle whose exact canonical answer decrypts the next page, culminating in page 21 containing the literal flag.

Inspecting `A_Photograph_for_Sarah.bmp` revealed a major discrepancy between the file size on disk and the BMP header's declared size: - BMP pixel dimensions: `312 × 19` (`24 bpp`), row stride `936` bytes (`312 × 3`, no padding required). - Declared BMP size (`cbSize`): `17,838` bytes (`54`-byte header + `17,784` bytes of pixel data). - Trailing data length: `715,774 - 17,838 = 697,936` bytes.

**Core Mechanism:** 1. **Stage 0 — Paired BMP Panels:** - The `312 × 19` image holds 8 panels left to right, each consisting of a `19×19` reference sub-panel, a 1-column gap, and a `19×19` transformed negative sub-panel (`8 × (19 + 1 + 19) = 312`). - Coordinates are top-left (`y = 0` at top), whereas the BMP has positive height (`19`) and is stored bottom-up (`bmp_y = h - 1 - y`). All RGB channels are equal (`r == g == b`). - For each panel, calibration tuples `[x, y, X, Y]` define unchanged pixels under: - Coordinate transform mod `19`: X ≡ ax + by + c pmod19, Y ≡ dx + ey + f pmod19.

## Chronological Investigation & Execution
### Step 1: Page 1 — Shuffled Plate Pairs (BMP Fiducial Lattices)
- *Evidence:* 4 pairs of exposed/reference BMPs + `plate-card.json` (`fiducial_bgr: [[13,249,51],[241,17,74],[42,69,251]]`, `combined_crc32: 721460532`). - *Method:* Found exact axis-aligned orthogonal integer-pixel basis vectors `(u, v)` per plate with all logical cells `1..15, 1..15` in bounds, tested channel offset `c in {0,1,2}` for...

```bash
ls -la media_1798320745880_c32e8c44.bmp && file media_1798320745880_c32e8c44.bmp
```

- Screenshot: Bmp Hidden Payload (`./evidence/a-photograph-of-sarah/01-bmp-hidden-payload.png`)

### Step 2: Page 2 — Star Plate Similarity Registration
- *Evidence:* `catalog.json` (1,100 stars), `plate.json` (98 detections, 5 unlabeled fiducials, 60 candidate IDs, `genuine_stars: 42`, `scale_bounds: [0.8, 2.4]`, `matching_tolerance: 4.0`).

```python
import json, hashlib, hmac, base64, struct, zlib

with open("phot4.json") as f:
    NB = json.load(f)["notebook"]
SALT = bytes.fromhex(NB["salt"])

def decrypt_and_save(n, prev_answer):
    page = NB["pages"][n-1]
    assert page["number"] == n
    key = hashlib.sha256(prev_answer.encode("utf-8") + SALT).digest()
    ct = base64.b64decode(page["body"])
    ks = bytearray()
    counter = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack(">HI", n, counter), hashlib.sha256).digest())
        counter += 1
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    assert hashlib.sha256(pt).hexdigest() == page["sha256"], f"SHA mismatch on page {n}"
    text = pt.decode("utf-8")
    with open(f"page_{n:02d}.txt", "w") as f:
        f.write(text)
    print(f"=== PAGE {n} (len={len(text)}) ===")
    try:
        obj = json.loads(text)
        print("Description:\n", obj.get("description", ""))
        for k, v in obj.items():
            if k in ("description", "evidence"):
                continue
            print(f"  {k}: {v}")
        if "evidence" in obj:
            print("Evidence:")
            for e in obj["evidence"]:
                extra = ""
                if "base64" in e: extra += f" b64={len(e['base64'])}"
                if "json" in e: extra += f" json_keys={list(e['json'].keys()) if isinstance(e['json'], dict) else type(e['json']).__name__}"
                if "text" in e: extra += f" text_len={len(e['text'])}"
                print(f"  - {e.get('name')} keys={list(e.keys())}{extra}")
    except Exception:
        print(text[:2000])
```

*Output (notebook-output.txt):*
```text
Notebook pages: 21
Recovered canonical answers: 20
Mode: cached-answer replay

Page 01:  526458 bytes | SHA256 VERIFIED
Page 02:   24625 bytes | SHA256 VERIFIED
Page 03:   15028 bytes | SHA256 VERIFIED
Page 04:  117011 bytes | SHA256 VERIFIED
Page 05:    2582 bytes | SHA256 VERIFIED
Page 06:   10313 bytes | SHA256 VERIFIED
Page 07:   11767 bytes | SHA256 VERIFIED
Page 08:    7583 bytes | SHA256 VERIFIED
Page 09:    3232 bytes | SHA256 VERIFIED
Page 10:    4178 bytes | SHA256 VERIFIED
Page 11:    1859 bytes | SHA256 VERIFIED
Page 12:    5029 bytes | SHA256 VERIFIED
Page 13:     989 bytes | SHA256 VERIFIED
Page 14:    6266 bytes | SHA256 VERIFIED
Page 15:   38459 bytes | SHA256 VERIFIED
Page 16:    7325 bytes | SHA256 VERIFIED
Page 17:   63344 bytes | SHA256 VERIFIED
Page 18:    1634 bytes | SHA256 VERIFIED
Page 19:   70087 bytes | SHA256 VERIFIED
Page 20:    3885 bytes | SHA256 VERIFIED
Page 21:      43 bytes | SHA256 VERIFIED

Final SHA256: aedc7cff84167c710e65194061edc26d6794fb38c1f3ca672256e79596cd4c3c
All 21 notebook pages verified.
FLAG: BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}
```

- Screenshot: Native Token Recovery (`./evidence/a-photograph-of-sarah/02-native-token-recovery.png`)

### Step 3: Page 3 — Dual-Instrument Affine Integer Model
- *Evidence:* `calibration.json` (16 feature pairs with 3 faults, 56 gain readings with 5 faults, `gain_options: [2,3,4,5]`, `bias_bounds: [-65,65]`, `quantum: 11`), `instrument-a.json` (48 rows, `bad_count: 25`), `instrument-b.json` (110 rows, `bad_count: 37`).

- Screenshot: Notebook Flag Recovery (`./evidence/a-photograph-of-sarah/03-notebook-flag-recovery.png`)

### Step 4: Page 4 — 7×7 Rotated PPM Mural Jigsaw
- *Evidence:* `mural-card.json` (`size: 7`, `anchor: 'LV93HWJS'`, `threshold: 228`) and 49 `24×24` P6 PPM tiles. - *Method:* Extracted clockwise 22-pixel non-corner edges, classified dark exterior edges (all channels `<= 6`), precomputed right/down edge compatibility (`L1 <= 228` with reversed neighbor edge), and solved via backtracking...

### Step 5: Page 5 — Fault-Tolerant GF(2) Affine Binary Encoder
- *Evidence:* `binary-calibration.json` (`width: 20`, 95 `[input, output]` traces, 47 capture blocks, `max_faults_per_output_bit: 9`). - *Method:* For each output bit `0..19`, randomly sampled `21` traces and solved over GF(2) for the parity mask and constant bit, accepting solutions with `<= 9` mismatches (all recovered bits had only...

### Step 6: Page 6 — 3D Survey Frame Network & Beacon Trilateration
- *Evidence:* `relative-control.json` (frames `F0..F4`, `scales: [1,2,3]`, 78 ties, 10 genuine per pair), `beacon-ranges.json` (35 stations, `genuine_ranges: 17`, `bounds: [-1500,1500]`).

### Step 7: Page 7 — Polynomial Erasure-Coded Shards over GF(257)
- *Evidence:* `rack-card.json` (`field: 257`, `degree: 7`, `value_columns: 20`, `corrupt_per_group: 2`) and 96 binary shards grouped into 8 tags of 12 shards each. - *Method:* Tested all subsets of 8 shards per group, performed Lagrange interpolation mod `257` on column 0 to isolate the 2 corrupt shards, recovered all 20 columns...

## Verified Flag
```text
BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}
```

## Takeaway
Deterministic verification across all Forensics stages recovered A Photograph of Sarah.
