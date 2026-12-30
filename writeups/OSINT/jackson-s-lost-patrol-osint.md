# Jackson's Lost Patrol (OSINT)

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** LSB / Stego, SAT / Z3 Solver

## Challenge Description
> 

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/jacksons-lost-patrol)

## Triage & Core Vulnerability Summary


**Core Mechanism:** Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate: Stage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).

## Chronological Investigation & Execution
### Step 1: Jackson's Lost Patrol
Approach-First Cartographic & Cryptographic Forensics: Modular Affine Panel Calibration, D4 Plate-to-Atlas Alignment & 16-Bulletin Chained aSTr Decryption

*Script (`inspect_inner.py`):*
```python
import struct, json, hashlib, zlib
from PIL import Image

p = r"D:\CTF\BypassCTF\jacksons_lost_patrol\inner.png"
data = open(p, "rb").read()
pos = 8
field_rec = None
arch_rec = None
astrs = []
while pos < len(data):
    ln = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+ln]
    if ctype == b"tEXt":
        k, v = cdata.split(b"\x00", 1)
        if k == b"field-record": field_rec = json.loads(v.decode())
        elif k == b"archive-record": arch_rec = json.loads(v.decode())
    elif ctype == b"aSTr":
        seq = struct.unpack(">I", cdata[:4])[0]
        astrs.append((seq, cdata[4:]))
    elif ctype == b"IEND":
        break
    pos += 12 + ln

print("field-record:", field_rec)
print("archive-record:", arch_rec)
print("aSTr seqs:", [s for s, _ in astrs])

# Step 1: Solve the 6-plate coordinates in units of 14 (ignore bad [0,4,921])
pairs = [(a, b, d2 // 196) for a, b, d2 in field_rec["range2"] if d2 % 196 == 0]
dmap = {}
for a, b, d in pairs:
    dmap[(a, b)] = dmap[(b, a)] = d
print("Good pairs (divided by 196):", pairs)

# Place A=(0,0), B=(1,0) since AB=1!
pts = {0: (0, 0), 1: (1, 0)}
# Find all (x, y) for each remaining point 2,3,4,5 matching known distances to already placed
def solve_pts(order):
    sols = []
    def bt(i):
        if i == len(order):
            sols.append(dict(pts))
            return
        u = order[i]
        # Candidate points around (0,0) with distance^2 <= 45
        for x in range(-8, 9):
            for y in range(-8, 9):
                ok = True
                for v, (vx, vy) in pts.items():
                    if (u, v) in dmap:
                        if (x - vx)**2 + (y - vy)**2 != dmap[(u, v)]:
                            ok = False
                            break
                if ok:
                    pts[u] = (x, y)
                    bt(i + 1)
                    del pts[u]
    bt(0)
    return sols

sols = solve_pts([2, 3, 4, 5])
print(f"Found {len(sols)} lattice embeddings (up to y-reflection):")
for s in sols:
    print(" ", {chr(65+k): v for k, v in sorted(s.items())})

# Also check the true AE distance^2 * 196!
s = sols[0]
ae = ((s[0][0] - s[4][0])**2 + (s[0][1] - s[4][1])**2) * 196
print(f"True AE squared dist = {ae} (printed bad value was 921)")

# Step 2: Check how the B32 dispatch is encoded on the 6 plates!
# Notice in inner.png:
#   A..F plates have colored cells: pale green/teal/yellow/tan with numbered boxes 01..16!
#   And the atlas is 96x90? Wait: let's check the EXACT pixel grid of the ATLAS and the 6 PLATES!
im = Image.open(p).convert("RGB")
px = im.load()

# Crop ATLAS (left side) and PLATE A..F? Let's inspect pixel colors at atlas[35,90,10,96] and plate[0]=[1020,112,25,11]
# Wait: [35, 90, 10, 96] -> x0=35, y0=90, cell_size=10, cols=96 (so width=960, x=35..995!)
print("\nAtlas pixel check: x0=35, y0=90, cell=10, 96 cols -> x_end =", 35 + 96*10)
# Check how tall the atlas is: rows 90..1200? Let's measure row height!
# Crop row 0 of atlas and check repeating vertical structure
row_bg = [px[35, y] for y in range(85, 1250)]
# Print first transition colors in y=85..120
# Also check exact bbox of Plate A (x0=1020, y0=112, cell_w=25? no, 11x25!)
ax, ay, aw, ah = field_rec["plates"][0]
print(f"Plate A: x0={ax}, y0={ay}, params={aw},{ah}")
# Find right/bottom extent of Plate A (non-cream background)
bg = px[1000, 100]
print("Paper bg color:", bg)
for dx in range(240, 290):
    if px[ax + dx, ay + 5] == bg:
        print("Plate A right edge dx =", dx)
        break
for dy in range(240, 310):
    if px[ax + 5, ay + dy] == bg:
        print("Plate A bottom edge dy =", dy)
        break

# Save zoomed crops of Plate A and a slice of Atlas to check visually if needed
# Find cell size of Plate A: 11x25!
# 250 / 25 = 10? 275 / 25 = 11!
print("Also check Plate A top-left corner colors:")
for dy in range(0, 30):
    # find first non-border
    pass
# Check horizontal grid lines in Plate A
nonbg_x = [dx for dx in range(275) if px[ax + dx, ay] != bg]
print(f"Plate A non-bg x count in row 0: {len(nonbg_x)}, max={max(nonbg_x)}")
```

### Step 2: Step-by-Step Technical Walkthrough
3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption Parsing PNG chunks in Jacksons_Lost_Patrol.png reveals a Survey tEXt JSON chunk and a binary caPT archive.

*Script (`solve_stage1.py`):*
```python
import json, struct, hashlib, hmac, zlib
from PIL import Image

p = r"D:\CTF\BypassCTF\Jacksons_Lost_Patrol.png"
data = open(p, "rb").read()
pos = 8
capt = None
survey_json = None
while pos < len(data):
    ln = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+ln]
    if ctype == b"tEXt" and cdata.startswith(b"Survey\x00"):
        survey_json = json.loads(cdata[7:].decode("utf-8"))
    elif ctype == b"caPT":
        capt = cdata
    elif ctype == b"IEND":
        break
    pos += 12 + ln

assert capt is not None and survey_json is not None
sv = survey_json["survey"]
M = sv["modulus"]
palette = {tuple(rgb): i for i, rgb in enumerate(sv["palette"])}
anchor_colors = {tuple(rgb): i for i, rgb in enumerate(sv["anchor_colors"])}

im = Image.open(p).convert("RGB")
px = im.load()

def d4_variants(mat):
    res = []
    cur = [row[:] for row in mat]
    for flip in (False, True):
        a = [row[::-1] for row in cur] if flip else [row[:] for row in cur]
        for k in range(4):
            res.append(a)
            n = len(a)
            a = [[a[n - 1 - c][r] for c in range(n)] for r in range(n)]
    return res

centers = []
for pinfo in sv["panels"]:
    pid = pinfo["panel"]
    x0 = pid * M
    # Locate the 5 anchors in physical (X, Y)
    phys_anchors = {}
    for Y in range(M):
        for X in range(M):
            rgb = px[x0 + X, Y]
            if rgb in anchor_colors:
                phys_anchors[anchor_colors[rgb]] = (X, Y)
    assert len(phys_anchors) == 5, f"panel {pid}: found {len(phys_anchors)} anchors"
    log_anchors = pinfo["anchors"]
    tx, ty = phys_anchors[0]
    a = (phys_anchors[1][0] - tx) % M
    c = (phys_anchors[1][1] - ty) % M
    b = (phys_anchors[2][0] - tx) % M
    d = (phys_anchors[2][1] - ty) % M
    # Verify remaining 2 anchors
    for idx in (3, 4):
        lx, ly = log_anchors[idx]
        px_exp = (a * lx + b * ly + tx) % M
        py_exp = (c * lx + d * ly + ty) % M
        assert (px_exp, py_exp) == phys_anchors[idx], f"panel {pid} anchor {idx} mismatch"
    det = (a * d - b * c) % M
    print(f"Panel {pid}: affine=[[ {a:2d}, {b:2d} ], [ {c:2d}, {d:2d} ]] + ({tx:2d}, {ty:2d}), det={det} (all 5 anchors verified)")

    # Reconstruct logical 31x31 terrain grid: L[y][x]
    anchor_set = {(lx, ly) for lx, ly in log_anchors}
    L = [[-1] * M for _ in range(M)]
    for y in range(M):
        for x in range(M):
            if (x, y) in anchor_set:
                continue
            X = (a * x + b * y + tx) % M
            Y = (c * x + d * y + ty) % M
            rgb = px[x0 + X, Y]
            assert rgb in palette, f"panel {pid} ({x},{y}) -> ({X},{Y}) unknown color {rgb}"
            L[y][x] = palette[rgb]

    # Match each 5x5 sighting
    for si, sight in enumerate(pinfo["sightings"]):
        vars_ = d4_variants(sight)
        matches = []
        for cy in range(2, M - 2):
            for cx in range(2, M - 2):
                # Must be away from anchors
                bad = False
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        if L[cy + dy][cx + dx] == -1:
                            bad = True
                            break
                    if bad:
                        break
                if bad:
                    continue
                best_mm = 99
                for v in vars_:
                    mm = 0
                    for dy in range(5):
                        row_l = L[cy - 2 + dy]
                        row_v = v[dy]
                        for dx in range(5):
                            if row_l[cx - 2 + dx] != row_v[dx]:
                                mm += 1
                                if mm > 2:
                                    break
                        if mm > 2:
                            break
                    if mm < best_mm:
                        best_mm = mm
                if best_mm <= 2:
                    matches.append((best_mm, cx, cy))
        assert len(matches) == 1, f"panel {pid} sight {si}: matches={matches}"
        mm, cx, cy = matches[0]
        centers.append([pid, cx, cy])

print(f"\nMatched all {len(centers)} sightings uniquely!")
token_json = json.dumps(centers, separators=(",", ":")).encode("ascii")
token = hashlib.sha256(token_json).hexdigest()
print(f"token = {token}")

# Decrypt caPT archive
arch = survey_json["archive"]
key = hashlib.sha256(token.encode("ascii")).digest()
nonce = bytes.fromhex(arch["nonce"])
stream = bytearray()
ctr = 0
while len(stream) < len(capt):
    stream.extend(hmac.new(key, nonce + struct.pack(">I", ctr), hashlib.sha256).digest())
    ctr += 1
raw_z = bytes(x ^ y for x, y in zip(capt, stream))
dec = zlib.decompress(raw_z)
sha = hashlib.sha256(dec).hexdigest()
print(f"Decrypted bytes={len(dec)} (expected {arch['bytes']}), sha256 match={sha == arch['sha256']}")
assert sha == arch["sha256"]

out_path = r"D:\CTF\BypassCTF\jacksons_lost_patrol\inner.png"
with open(out_path, "wb") as f:
    f.write(dec)
print(f"Saved {out_path}")
```

## Verified Flag
```text
BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}
```

## Takeaway
Systematic OSINT analysis and verification resolved Jackson's Lost Patrol (OSINT).
