import struct, zlib, hashlib, json
from collections import defaultdict

PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin"
with open(PATH, "rb") as f:
    data = f.read()

# Verify dispatch hash vs BLKT2 root_sha?
dispatch = b"DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180"
print("sha256(dispatch):", hashlib.sha256(dispatch).hexdigest())
print("BLKT2[6:38]:     ", data[6:38].hex())

# Parse PLX4 sectors
parts = defaultdict(dict)  # seq -> part -> (parts_total, bytes)
bad = 0
for i in range(len(data)//512):
    sec = data[i*512:(i+1)*512]
    if sec[:4] != b"PLX4":
        continue
    seq, part, total, sz = struct.unpack(">HHHH", sec[4:12])
    payload = sec[12:12+sz]
    stored_crc, = struct.unpack(">I", sec[12+sz:16+sz])
    calc_crc = zlib.crc32(sec[:12+sz]) & 0xffffffff
    if calc_crc != stored_crc:
        bad += 1
        continue
    parts[seq][part] = (total, payload)

print(f"PLX4 valid sequences: {sorted(parts.keys())}, bad crc: {bad}")
for seq in sorted(parts.keys()):
    totals = set(v[0] for v in parts[seq].values())
    print(f"  seq {seq:2d}: {len(parts[seq]):2d} parts, total={totals}")

def decrypt_seq(seq, prev_str):
    p = parts[seq]
    total = next(iter(p.values()))[0]
    blob = b"".join(p[k][1] for k in range(total))
    key = hashlib.shake_256(b"BA" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(blob))
    xored = bytes(a ^ b for a, b in zip(blob, key))
    return zlib.decompress(xored)

def parse_plr4(raw):
    if raw[:4] == b"PLR4":
        hlen, fcount = struct.unpack(">II", raw[4:12])
        hdr = json.loads(raw[12:12+hlen].decode("utf-8"))
        pos = 12 + hlen
        files = []
        for _ in range(fcount):
            nlen, fsz = struct.unpack(">HI", raw[pos:pos+6])
            pos += 6
            name = raw[pos:pos+nlen].decode("utf-8")
            pos += nlen
            fbytes = raw[pos:pos+fsz]
            pos += fsz
            files.append((name, fbytes))
        return hdr, files
    return None, None

raw1 = decrypt_seq(1, dispatch.decode("utf-8"))
print(f"\nSeq 1 inflated ({len(raw1)} bytes), magic={raw1[:4]!r}")
hdr1, files1 = parse_plr4(raw1)
print("Header 1:", json.dumps(hdr1, indent=2))
print("Files 1:", [(n, len(b)) for n, b in files1])
for n, b in files1:
    print(f"\n--- {n} ---")
    print(b[:1000].decode("utf-8", "replace"))
