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
