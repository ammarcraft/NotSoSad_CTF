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
