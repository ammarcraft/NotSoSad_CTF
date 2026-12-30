import json, struct, itertools
from PIL import Image, ImageDraw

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

cands = [
    [(30, 2, False, 2), (30, 16, False, 2), (30, 44, False, 2)],  # A
    [(16, 2, False, 2), (2, 44, False, 2), (44, 72, False, 2)],   # B
    [(58, 16, True, 0), (58, 58, True, 0), (2, 72, True, 0)],     # C
    [(58, 2, False, 1), (2, 30, False, 1), (16, 44, False, 1)],   # D
    [(30, 30, True, 1), (44, 44, True, 1), (72, 44, True, 1)],    # E
    [(72, 2, True, 1), (72, 16, True, 1), (44, 58, True, 1)],     # F
]

# Find unique combination matching >= 14 of 15 distances!
matches = []
for combo in itertools.product(*cands):
    ok = 0
    bad = []
    for a, b, exp in field_rec["range2"]:
        dx = combo[a][0] - combo[b][0]
        dy = combo[a][1] - combo[b][1]
        got = dx*dx + dy*dy
        if got == exp:
            ok += 1
        else:
            bad.append((chr(65+a)+chr(65+b), got, exp))
    if ok >= 14:
        matches.append((ok, combo, bad))

print(f"Found {len(matches)} unique valid plate placement(s):")
for ok, combo, bad in matches:
    print(f"  matches={ok}/15, bad={bad}")
    for i, c in enumerate(combo):
        print(f"    Plate {chr(65+i)}: atlas=({c[0]:2d}, {c[1]:2d}), flip={c[2]}, k={c[3]}")

_, best_combo, _ = matches[0]
im = Image.open(p).convert("RGB")
px = im.load()

def d4_vars(G):
    res = []
    for flip in (False, True):
        a = [row[::-1] for row in G] if flip else [row[:] for row in G]
        for k in range(4):
            res.append((flip, k, a))
            n = len(a)
            a = [[a[n - 1 - c][r] for c in range(n)] for r in range(n)]
    return res

# For each plate, build a zoomed contact sheet of its labeled cells side-by-side with the corresponding 10x10 Atlas character cell!
# Save to D:\CTF\BypassCTF\jacksons_lost_patrol\dispatch_sheet.png
ax, ay, ac, an = field_rec["atlas"]
sheet = Image.new("RGB", (17 * 60, 6 * 60), (245, 240, 220))
draw = ImageDraw.Draw(sheet)

for pi, (px0, py0, pc, pn) in enumerate(field_rec["plates"]):
    x0, y0, flip, k = best_combo[pi]
    coords = [[(r, c) for c in range(pn)] for r in range(pn)]
    for f, kk, V in d4_vars(coords):
        if (f, kk) == (flip, k):
            orig_to_atlas = {V[dy][dx]: (x0 + dx, y0 + dy) for dy in range(pn) for dx in range(pn)}
            break
    labeled = []
    for r in range(pn):
        for c in range(pn):
            rgb = px[px0 + c*pc + 2, py0 + r*pc + 2]
            if any(px[px0 + c*pc + dx, py0 + r*pc + dy] != rgb for dy in range(6, 19) for dx in range(6, 19)):
                labeled.append((r, c, orig_to_atlas[(r, c)]))
    print(f"\nPlate {chr(65+pi)} ({len(labeled)} labeled cells):")
    for idx, (r, c, (atx, aty)) in enumerate(labeled):
        # Crop 25x25 plate cell (shows number 01..16) -> paste at (idx*60, pi*60)
        pcell = im.crop((px0 + c*pc, py0 + r*pc, px0 + (c+1)*pc, py0 + (r+1)*pc))
        # Crop 10x10 atlas cell (3x nearest = 30x30) -> paste below it!
        acell = im.crop((ax + atx*ac, ay + aty*ac, ax + (atx+1)*ac, ay + (aty+1)*ac)).resize((30, 30), Image.NEAREST)
        sheet.paste(pcell, (idx * 60 + 2, pi * 60 + 2))
        sheet.paste(acell, (idx * 60 + 2, pi * 60 + 28))
        print(f"  {chr(65+pi)}[{idx:2d}] plate=({r:2d},{c:2d}) -> atlas=({atx:2d},{aty:2d})")

out_sheet = r"D:\CTF\BypassCTF\jacksons_lost_patrol\dispatch_sheet.png"
sheet.save(out_sheet)
print(f"\nSaved {out_sheet}")
