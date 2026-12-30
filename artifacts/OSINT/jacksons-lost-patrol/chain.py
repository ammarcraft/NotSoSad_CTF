import struct, hashlib, zlib, re, json, os

BASE = r"D:\CTF\BypassCTF\jacksons_lost_patrol"
INNER = os.path.join(BASE, "inner.png")

def load_astrs():
    data = open(INNER, "rb").read()
    pos = 8
    out = {}
    while pos < len(data):
        ln = struct.unpack(">I", data[pos:pos+4])[0]
        ctype = data[pos+4:pos+8]
        cdata = data[pos+8:pos+8+ln]
        if ctype == b"aSTr":
            seq = struct.unpack(">I", cdata[:4])[0]
            out[seq] = cdata[4:]
        elif ctype == b"IEND":
            break
        pos += 12 + ln
    return out

ASTRS = load_astrs()

def decrypt_chunk(seq, prev):
    ct = ASTRS[seq]
    ks = hashlib.shake_256(b"BT" + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))
    raw = bytes(a ^ b for a, b in zip(ct, ks))
    if seq == 17:
        try:
            dec = zlib.decompress(raw)
        except zlib.error:
            dec = raw
        out_path = os.path.join(BASE, "flag.txt")
        open(out_path, "wb").write(dec)
        print(f"CHUNK 17 (FLAG!!): {dec.decode('utf-8', errors='replace')}")
        return dec
    dec = zlib.decompress(raw)
    out_path = os.path.join(BASE, f"chunk_{seq:02d}.html")
    open(out_path, "wb").write(dec)
    print(f"DECRYPTED chunk_{seq:02d}.html ({len(dec)} bytes)")
    return dec

def parse_chunk(seq):
    html = open(os.path.join(BASE, f"chunk_{seq:02d}.html"), "r", encoding="utf-8").read()
    arts = re.findall(r'<h2>(.*?)</h2><pre>(.*?)</pre><script type="application/json">(.*?)</script>', html, re.S)
    res = []
    for title, pre, js in arts:
        res.append((title, pre.strip(), json.loads(js)))
    return res

if __name__ == "__main__":
    import sys
    seq = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    arts = parse_chunk(seq)
    print(f"=== chunk_{seq:02d}.html ({len(arts)} articles) ===")
    for i, (title, pre, data) in enumerate(arts):
        print(f"\n[{i}] {title}")
        print(pre)
        for item in data:
            j = item.get("json")
            if isinstance(j, dict):
                print(f"  file: {item['name']} keys={list(j.keys())}")
                for k, v in j.items():
                    if isinstance(v, (int, str, float, bool)):
                        print(f"    {k}: {v}")
                    else:
                        print(f"    {k}: {type(v).__name__} len={len(v)}")
            else:
                print(f"  file: {item['name']} type={type(j).__name__} len={len(j) if hasattr(j,'__len__') else '?'}")
