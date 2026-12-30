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

# Measure exact atlas cell pitch (96x96 grid)
ax, ay, ac, an = field_rec["atlas"] # [35, 90, 10, 96]
print("Atlas param:", ax, ay, ac, an)
# Find actual color of each cell in Atlas (check corners of each 10x10? Wait, 10x11.25?)
# Let's check vertical transitions at x=ax+1 (inside cell 0) for y=90..150
ys = []
prev = px[ax + 1, ay]
for y in range(ay, ay + 120):
    c = px[ax + 1, y]
    if c != prev:
        ys.append((y, c))
        prev = c
print("First 12 vertical transitions in Atlas:", ys[:12])

# Check pixel height of Atlas (from y=90 down to bottom of colored grid)
bg = px[1000, 100]
for y in range(ay, 1280):
    if all(px[ax + k, y] == bg for k in range(0, 960, 40)):
        print(f"Atlas ends at y={y} (height={y - ay}, /96={(y - ay)/96:.3f})")
        break

# Sample Atlas 96x96 terrain colors (top-left pixel of each cell avoids the black/white letter in center!)
# Wait: check Plate A first to see exact terrain colors (unique palette of the plates!)
plate_colors = Counter()
for pi, (px0, py0, pn, pc) in enumerate(field_rec["plates"]):
    for r in range(pn):
        for c in range(pn):
            # Sample corner of cell (avoiding white label box in center!)
            rgb = px[px0 + c * pc + 1, py0 + r * pc + 1]
            plate_colors[rgb] += 1
print(f"Top 10 Plate corner colors ({len(plate_colors)} total):")
for rgb, cnt in plate_colors.most_common(10):
    print(f"  {rgb}: {cnt}")

# Check Atlas corner colors (using pitch 10 for x, and 12 for y? Let's find exact y pitch!)
# First print the first 3 rows of Atlas y-colors
h_atlas = 0
for y in range(ay, 1280):
    if px[ax + 2, y] == bg and px[ax + 102, y] == bg and px[ax + 202, y] == bg:
        h_atlas = y - ay
        break
print(f"Measured Atlas height: {h_atlas}, row height check: {h_atlas/96:.3f}")
# Check if pitch is 10x10 or 10x12!
for y_step in (10, 11, 12):
    # Check if top-left corner of cell (r, 0) stays in plate_colors for r=0..95
    hits = sum(1 for r in range(96) if px[ax + 1, ay + r * y_step + 1] in plate_colors)
    print(f"  y_step={y_step}: {hits}/96 rows match plate_colors")
    hits_x = sum(1 for c in range(96) if px[ax + c * 10 + 1, ay + 1] in plate_colors)
print(f"  x_step=10: {hits_x}/96 cols match plate_colors")
# Check exact RGB at y=90..115, x=36 (where text isn't)
atlas_c = Counter()
for r in range(96):
    for c in range(96):
        atlas_c[px[ax + c * 10 + 1, ay + r * 12 + 1]] += 1
print("Top 10 Atlas colors (10x12?):", atlas_c.most_common(10))

# Also check 10x10 vs 10x11 vs 10x12 with exact non-label palette match
palette_top = {rgb for rgb, cnt in plate_colors.most_common(12) if cnt > 20}
for y_step in (10, 11, 12):
    ok = sum(1 for r in range(96) for c in range(96) if px[ax + c*10 + 1, ay + r*y_step + 1] in palette_top)
    print(f"  y_step={y_step} full grid match: {ok}/{96*96}")

# Build Atlas 96x96 color grid (find exact dominant color of each cell!)
# Notice we should check y_step=12!
A_grid = [[None]*96 for _ in range(96)]
for r in range(96):
    for c in range(96):
        A_grid[r][c] = px[ax + c*10 + 1, ay + r*10 + 1]

# Wait: also double check by sampling 10x12 pixel rect mode if y_step=12!
# Build each Plate 25x25 color grid (sampling pixel +1,+1 of each 11x11 cell; if border/label color, use mode of outer ring)
def sample_plate(pi):
    px0, py0, pn, pc = field_rec["plates"][pi]
    G = [[None]*pn for _ in range(pn)]
    for r in range(pn):
        for c in range(pn):
            rgb = px[px0 + c*pc + 1, py0 + r*pc + 1]
            if rgb in palette_top:
                G[r][c] = rgb
            else:
                # mode of 4 corners
                cs = [px[px0+c*pc+dx, py0+r*pc+dy] for dx,dy in ((0,0),(pc-1,0),(0,pc-1),(pc-1,pc-1),(2,2))]
                cs = [x for x in cs if x in palette_top]
                G[r][c] = Counter(cs).most_common(1)[0][0] if cs else rgb
    return G

def d4_vars(G):
    res = []
    for flip in (False, True):
        a = [row[::-1] for row in G] if flip else [row[:] for row in G]
        for k in range(4):
            res.append((flip, k, a))
            n = len(a)
            a = [[a[n - 1 - c][r] for c in range(n)] for r in range(n)]
    return res

# Restrict palette_top to the 7 terrain colors (exclude black/white label box colors!)
palette_top = {rgb for rgb, cnt in plate_colors.most_common(7)}
cmap = {rgb: i for i, rgb in enumerate(sorted(palette_top))}
print("\nPalette size:", len(cmap), cmap)
Ai = [[cmap.get(A_grid[r][c], -1) for c in range(96)] for r in range(96)]

# Match each plate A..F against 96x96 Atlas using a fast 3x3 fingerprint first!
plate_pos = {}
for pi in range(6):
    G = sample_plate(pi)
    Gi = [[cmap.get(G[r][c], -1) for c in range(25)] for r in range(25)]
    best = (9999, None)
    for flip, k, V in d4_vars(Gi):
        # Collect up to 10 valid (non -1) test positions
        tests = [(r, c, V[r][c]) for r in range(2, 23, 5) for c in range(2, 23, 5) if V[r][c] != -1][:10]
        for y0 in range(96 - 25 + 1):
            for x0 in range(96 - 25 + 1):
                ok = True
                bad = 0
                for tr, tc, tv in tests:
                    if Ai[y0 + tr][x0 + tc] != tv:
                        bad += 1
                        if bad > 3:
                            ok = False
                            break
                if not ok:
                    continue
                mm = 0
                for dy in range(25):
                    ra = Ai[y0 + dy]
                    rv = V[dy]
                    for dx in range(25):
                        v = rv[dx]
                        if v != -1 and v != ra[x0 + dx]:
                            mm += 1
                if mm < best[0]:
                    best = (mm, (x0, y0, flip, k))
    mm, (x0, y0, flip, k) = best
    plate_pos[pi] = (x0, y0, flip, k)
    print(f"Plate {chr(65+pi)}: atlas=({x0:2d}, {y0:2d}), flip={flip}, k={k}, mismatches={mm}/625")

# Verify pairwise squared distances!
print("\nPairwise squared distances vs field-record:")
for a, b, exp in field_rec["range2"]:
    dx = plate_pos[a][0] - plate_pos[b][0]
    dy = plate_pos[a][1] - plate_pos[b][1]
    got = dx*dx + dy*dy
    flag = "  <-- BAD SURVEY ENTRY" if got != exp else "  OK"
    print(f"  {chr(65+a)}{chr(65+b)}: got={got:4d}, exp={exp:4d}{flag}")
