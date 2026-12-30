import struct, hashlib, zlib, base64

p = r"D:\CTF\BypassCTF\jacksons_lost_patrol\inner.png"
data = open(p, "rb").read()
pos = 8
astrs = {}
while pos < len(data):
    ln = struct.unpack(">I", data[pos:pos+4])[0]
    ctype = data[pos+4:pos+8]
    cdata = data[pos+8:pos+8+ln]
    if ctype == b"aSTr":
        seq = struct.unpack(">I", cdata[:4])[0]
        astrs[seq] = cdata[4:]
    elif ctype == b"IEND":
        break
    pos += 12 + ln

ct1 = astrs[1]
s = "DISPATCH-BAB24261FF450D5P0031B4FD9ED84EE549AB4F0EDC23AD2F"

# Test replacing char 24 (P) with EVERY byte 0..127 and also test `s` as-is with BOTH `DISPATCH-...` and hex-only
for code in range(32, 127):
    cand = s[:24] + chr(code) + s[25:]
    for c in (cand, cand.lower(), base64.b32encode(cand.encode()).decode().rstrip("="), cand[9:], cand[9:].lower()):
        ks = hashlib.shake_256(b"BT" + struct.pack(">I", 1) + c.encode("utf-8")).digest(len(ct1))
        raw = bytes(a ^ b for a, b in zip(ct1, ks))
        if raw[0] == 0x78 and raw[1] in (0x01, 0x5e, 0x9c, 0xda):
            try:
                dec = zlib.decompress(raw)
                print(f"EXACT HIT!! ch={chr(code)!r} init={c!r} len={len(dec)}")
                open(r"D:\CTF\BypassCTF\jacksons_lost_patrol\chunk_01.html", "wb").write(dec)
                print(dec.decode("utf-8")[:500])
                raise SystemExit(0)
            except zlib.error:
                pass

# Also check if my `Plate C #07` is wrong because of the `3` mismatches on Plate C!
# Check the 3 mismatched cells of Plate A..F and print their EXACT Atlas coords + whether any labeled cell was shifted!
from PIL import Image
import json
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
ax, ay, ac, an = field_rec["atlas"]
A_g = [[px[ax + c*ac + 1, ay + r*ac + 1] for c in range(an)] for r in range(an)]
best_combo = [(30,2,False,2),(16,2,False,2),(2,72,True,0),(2,30,False,1),(30,30,True,1),(72,16,True,1)]
def d4_vars(G):
    res = []
    for flip in (False, True):
        a = [row[::-1] for row in G] if flip else [row[:] for row in G]
        for k in range(4):
            res.append((flip, k, a))
            n = len(a)
            a = [[a[n - 1 - c][r] for c in range(n)] for r in range(n)]
    return res

print("Checking 3 mismatched cells per plate vs labeled cells:")
for pi, (px0, py0, pc, pn) in enumerate(field_rec["plates"]):
    x0, y0, flip, k = best_combo[pi]
    G = [[px[px0 + c*pc + 2, py0 + r*pc + 2] for c in range(pn)] for r in range(pn)]
    for f, kk, V in d4_vars(G):
        if (f, kk) == (flip, k):
            mms = [(dx, dy, x0+dx, y0+dy) for dy in range(pn) for dx in range(pn) if V[dy][dx] != A_g[y0+dy][x0+dx]]
            print(f"  Plate {chr(65+pi)}: mms={mms}")
            break
