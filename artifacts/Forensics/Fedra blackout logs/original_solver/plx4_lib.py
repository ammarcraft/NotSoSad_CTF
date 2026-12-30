import struct, zlib, hashlib, json
from collections import defaultdict

ARCHIVE_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin"
DISPATCH = "DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180"

def load_parts():
    data = open(ARCHIVE_PATH, "rb").read()
    parts = defaultdict(dict)
    for i in range(len(data)//512):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b"PLX4":
            continue
        seq, part, total, sz = struct.unpack(">HHHH", sec[4:12])
        payload = sec[12:12+sz]
        stored_crc, = struct.unpack(">I", sec[12+sz:16+sz])
        if (zlib.crc32(sec[:12+sz]) & 0xffffffff) != stored_crc:
            continue
        parts[seq][part] = (total, payload)
    return parts

PARTS = load_parts()

def decrypt_seq(seq, prev_str):
    p = PARTS[seq]
    total = next(iter(p.values()))[0]
    blob = b"".join(p[k][1] for k in range(total))
    key = hashlib.shake_256(b"BA" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(blob))
    return zlib.decompress(bytes(a ^ b for a, b in zip(blob, key)))

def unpack_plr4(raw):
    if not raw.startswith(b"PLR4"):
        return None
    pos = 4
    records = []
    while pos < len(raw):
        hlen, fcount = struct.unpack(">II", raw[pos:pos+8])
        pos += 8
        hdr = json.loads(raw[pos:pos+hlen].decode("utf-8"))
        pos += hlen
        files = {}
        for _ in range(fcount):
            nlen, fsz = struct.unpack(">HI", raw[pos:pos+6])
            pos += 6
            name = raw[pos:pos+nlen].decode("utf-8")
            pos += nlen
            fbytes = raw[pos:pos+fsz]
            pos += fsz
            files[name] = fbytes
        records.append((hdr, files))
    return records

def show_seq(seq, prev_str):
    raw = decrypt_seq(seq, prev_str)
    recs = unpack_plr4(raw)
    if recs is None:
        print(f"=== SEQ {seq} (RAW, {len(raw)} bytes) ===")
        print(raw.decode("utf-8", "replace"))
        return None
    print(f"=== SEQ {seq} ({len(recs)} records, {len(raw)} bytes) ===")
    for i, (hdr, files) in enumerate(recs):
        print(f"  [rec {i}] {hdr.get('record')}")
        print(f"    spec: {hdr.get('specification')}")
        print(f"    files: {[(k, len(v)) for k, v in files.items()]}")
    return recs

if __name__ == "__main__":
    show_seq(1, DISPATCH)
