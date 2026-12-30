import hashlib
import json
import os
import re
import struct
import zlib

PNG_PATH = os.path.join(os.path.dirname(__file__), "Sable_Waypoint.png")
CACHE_DIR = os.path.join(os.path.dirname(__file__), "records")
DISPATCH = "DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43"
DOMAIN = b"SW"


def load_astr():
    raw = open(PNG_PATH, "rb").read()
    pos = 8
    chunks = {}
    while pos < len(raw):
        ln = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + ln]
        pos += 12 + ln
        if ctype == b"aSTr":
            seq = struct.unpack(">I", data[:4])[0]
            chunks[seq] = data[4:]
        elif ctype == b"IEND":
            break
    return chunks


def decrypt_record(seq, previous, chunks=None):
    if chunks is None:
        chunks = load_astr()
    ct = chunks[seq]
    key = hashlib.shake_256(DOMAIN + struct.pack(">I", seq) + previous.encode("utf-8")).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, key))
    dec = zlib.decompress(pt)
    os.makedirs(CACHE_DIR, exist_ok=True)
    out_path = os.path.join(CACHE_DIR, f"rec_{seq:03d}.html")
    with open(out_path, "wb") as f:
        f.write(dec)
    return dec.decode("utf-8")


def parse_record(html):
    articles = re.findall(r"<article>(.*?)</article>", html, re.S)
    parsed = []
    for art in articles:
        title_m = re.search(r"<h2>(.*?)</h2>", art, re.S)
        spec_m = re.search(r"<pre>(.*?)</pre>", art, re.S)
        json_m = re.search(r'<script type="application/json">(.*?)</script>', art, re.S)
        parsed.append({
            "title": title_m.group(1).strip() if title_m else "",
            "spec": spec_m.group(1).strip() if spec_m else "",
            "data": json.loads(json_m.group(1)) if json_m else [],
        })
    return parsed


def save_and_open_next(seq, answers, chunks=None):
    """Save answers for `seq` and decrypt `seq+1`."""
    ans_path = os.path.join(CACHE_DIR, f"ans_{seq:03d}.txt")
    prev = "\n".join(answers)
    with open(ans_path, "w", encoding="utf-8") as f:
        f.write(prev)
    if chunks is None:
        chunks = load_astr()
    if seq + 1 in chunks:
        html = decrypt_record(seq + 1, prev, chunks)
        print(f"=== DECRYPTED RECORD {seq + 1} (len={len(html)}) ===")
        if seq + 1 == max(chunks):
            print(html)
        else:
            for i, p in enumerate(parse_record(html)):
                sizes = [len(json.dumps(x.get("json", x))) for x in p["data"]]
                print(f"  [{i}] {p['title']} | data sizes={sizes}")
                print(f"      spec: {p['spec'][:220].replace(chr(10), ' ')}")
        return html
    return None


if __name__ == "__main__":
    import sys
    chunks = load_astr()
    print(f"Loaded {len(chunks)} aSTr chunks (1..{max(chunks)})")
    if len(sys.argv) == 1:
        html = decrypt_record(1, DISPATCH, chunks)
        for i, p in enumerate(parse_record(html)):
            print(f"[{i}] {p['title']}")
