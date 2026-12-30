import json, struct
from PIL import Image
from collections import Counter

p = r"D:\CTF\BypassCTF\jacksons_lost_patrol\inner.png"
data = open(p, "rb").read()
pos = 8
field_rec = None
while pos < len(data):
    ln = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+ln]
    if ctype == b"tEXt" and cdata.startswith(b"field-record\x00"):
        field_rec = json.loads(cdata.split(b"\x00", 1)[1].decode())
        break
    pos += 12 + ln

im = Image.open(p).convert("RGB")
px = im.load()

# Atlas: [35, 90, 10, 96] -> x0=35, y0=90, cell=10, n=96
ax, ay, ac, an = field_rec["atlas"]
A = [[px[ax + c*ac + 1, ay + r*ac + 1] for c in range(an)] for r in range(an)]
terrain_colors = {x for row in A for x in row}
print(f"Atlas terrain colors: {len(terrain_colors)}")

def d4_vars(G):
    res = []
    for flip in (False, True):
        a = [row[::-1] for row in G] if flip else [row[:] for row in G]
        for k in range(4):
            res.append((flip, k, a))
            n = len(a)
            a = [[a[n - 1 - c][r] for c in range(n)] for r in range(n)]
    return res

# Plates: [x0, y0, cell_size=25, grid_size=11]
plate_pos = {}
for pi, (px0, py0, pc, pn) in enumerate(field_rec["plates"]):
    # Sample corner (+2,+2) of each 25x25 cell to get exact terrain color (avoiding center label box!)
    G = [[None]*pn for _ in range(pn)]
    has_label = [[False]*pn for _ in range(pn)]
    for r in range(pn):
        for c in range(pn):
            rgb = px[px0 + c*pc + 2, py0 + r*pc + 2]
            if rgb not in terrain_colors:
                # fallback
                rgb = px[px0 + c*pc + 1, py0 + r*pc + 1]
            G[r][c] = rgb
            # Check if center pixel differs from terrain color (label box present!)
            if px[px0 + c*pc + pc//2, py0 + r*pc + pc//2] != rgb:
                has_label[r][c] = True
    # Match all 8 D4 orientations against 96x96 Atlas (allow mismatches!)
    best = (9999, None)
    hits = []
    for flip, k, V in d4_vars(G):
        for y0 in range(an - pn + 1):
            for x0 in range(an - pn + 1):
                mm = 0
                for dy in range(pn):
                    ra = A[y0 + dy]
                    rv = V[dy]
                    for dx in range(pn):
                        if rv[dx] != ra[x0 + dx]:
                            mm += 1
                            if mm >= best[0] and mm > 30:
                                break
                    if mm >= best[0] and mm > 30:
                        break
                if mm < best[0]:
                    best = (mm, (x0, y0, flip, k))
                    hits = [(x0, y0, flip, k, mm)]
                elif mm == best[0]:
                    hits.append((x0, y0, flip, k, mm))
    print(f"Plate {chr(65+pi)}: best mm={best[0]}/121, hits={hits}, labeled_cells={sum(sum(row) for row in has_label)}")
    if hits:
        plate_pos[pi] = hits[0][:4]

print("\n=== Pairwise squared distances vs field-record ===")
for a, b, exp in field_rec["range2"]:
    dx = plate_pos[a][0] - plate_pos[b][0]
    dy = plate_pos[a][1] - plate_pos[b][1]
    got = dx*dx + dy*dy
    flag = "  <-- BAD (1 allowed fault!)" if got != exp else "  OK"
    print(f"  {chr(65+a)}{chr(65+b)}: got={got:4d}, exp={exp:4d}{flag}")

# Save aligned plate overlays + zoomed crops of the 16 labeled cells per plate so we can read exact numbers 01..16!
# Even better: save a contact sheet of ALL labeled cells for each plate A..F with their Atlas (x, y) coords!
print("\n=== Saving labeled cell crops for plates A-F (to read 01..16 exact order!) ===")
for pi, (px0, py0, pc, pn) in enumerate(field_rec["plates"]):
    x0, y0, flip, k = plate_pos[pi]
    # Build coord map from plate (r, c) -> atlas (ax, ay)
    coords = [[(r, c) for c in range(pn)] for r in range(pn)]
    for f, kk, V in d4_vars(coords):
        if (f, kk) == (flip, k):
            # V[dy][dx] = (orig_r, orig_c) that lands at (x0 + dx, y0 + dy)
            orig_to_atlas = {}
            for dy in range(pn):
                for dx in range(pn):
                    orig_to_atlas[V[dy][dx]] = (x0 + dx, y0 + dy)
            break
    # Find all labeled cells in this plate
    labeled = []
    for r in range(pn):
        for c in range(pn):
            rgb = px[px0 + c*pc + 2, py0 + r*pc + 2]
            if any(px[px0 + c*pc + dx, py0 + r*pc + dy] != rgb for dy in range(6, 19) for dx in range(6, 19)):
                labeled.append((r, c, orig_to_atlas[(r, c)]))
    print(f"Plate {chr(65+pi)}: {len(labeled)} labeled cells (r,c -> atlas x,y): {[(f'({r},{c})', f'({ax},{ay})') for r,c,(ax,ay) in labeled]}")
