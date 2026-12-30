import struct, json, zlib, hashlib

IMG_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/.user_uploaded/media_1798356441484_c3e97cc7.img"
OUT_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin"

with open(IMG_PATH, "rb") as f:
    magic = f.read(8)
    hdr_len, rec_count = struct.unpack("<II", f.read(8))
    meta = json.loads(f.read(hdr_len))
    raw = f.read()

cal = dict(meta["calibration"])
mask = cal[0]
bit_map = {i: (cal[1 << i] ^ mask).bit_length() - 1 for i in range(16)}
inv_bit_map = {v: k for k, v in bit_map.items()}

def physical_to_logical(ptag):
    x = ptag ^ mask
    l = 0
    for pbit in range(16):
        if (x >> pbit) & 1:
            l |= (1 << inv_bit_map[pbit])
    return l

records = {}
for i in range(rec_count):
    chunk = raw[i*1040:(i+1)*1040]
    hdr = chunk[:12]
    body = chunk[12:1036]
    stored_crc, = struct.unpack("<I", chunk[1036:1040])
    rmagic, ptag, gen, kind, reserved, bsize = struct.unpack("<4sHHBBH", hdr)
    if rmagic != b"BSEC":
        continue
    if (zlib.crc32(hdr + body) & 0xffffffff) != stored_crc:
        continue
    ltag = physical_to_logical(ptag)
    records.setdefault((ltag, gen), []).append((kind, bsize, body))

def get_json(ltag, gen, expected_sha, expected_kind):
    for kind, bsize, body in records.get((ltag, gen), []):
        if kind == expected_kind and hashlib.sha256(body).hexdigest() == expected_sha:
            return json.loads(body.rstrip(b"\x00").decode("utf-8"))
    raise RuntimeError(f"Missing {ltag} {gen} {expected_kind}")

def get_body(ltag, gen, expected_kind):
    for kind, bsize, body in records.get((ltag, gen), []):
        if kind == expected_kind:
            return body
    return None

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

kind4_refs = []
for ltag, gen, sha in meta["root"]:
    kind4_refs.extend(get_json(ltag, gen, sha, 5))

kind3_refs = []
for ltag, gen, sha in kind4_refs:
    kind3_refs.extend(get_json(ltag, gen, sha, 4))

extents = []
for ltag, gen, sha in kind3_refs:
    extents.extend(get_json(ltag, gen, sha, 3))

extents.sort(key=lambda x: x["extent"])
assert [e["extent"] for e in extents] == list(range(len(extents)))

chunks = []
recovered_count = 0
for ext in extents:
    gen = ext["generation"]
    lanes = [get_body(lt, gen, 1) for lt in ext["lanes"]]
    parity = get_body(ext["parity"], gen, 2)
    missing = [i for i, b in enumerate(lanes) if b is None]
    if len(missing) == 1:
        assert parity is not None, f"Extent {ext['extent']}: missing parity too"
        rec = parity
        for i, b in enumerate(lanes):
            if b is not None:
                rec = xor_bytes(rec, b)
        lanes[missing[0]] = rec
        recovered_count += 1
    elif len(missing) > 1:
        raise RuntimeError(f"Extent {ext['extent']}: {len(missing)} missing lanes")
    data = b"".join(lanes)
    digest = hashlib.sha256(data).hexdigest()
    assert digest == ext["digest"], f"Digest mismatch on extent {ext['extent']}"
    chunks.append(data)

print(f"All {len(extents)} extents verified! ({recovered_count} reconstructed via XOR parity)")

compressed = b"".join(chunks)[:meta["compressed_length"]]
archive = zlib.decompress(compressed)
arch_sha = hashlib.sha256(archive).hexdigest()
print(f"Decompressed size: {len(archive)}, SHA256: {arch_sha}")
assert arch_sha == meta["archive_sha256"], "Archive SHA256 mismatch!"
print("Archive SHA256 MATCHED!")

with open(OUT_PATH, "wb") as f:
    f.write(archive)
