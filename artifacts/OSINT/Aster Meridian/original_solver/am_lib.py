import struct, hashlib, zlib, json, re, html as htmllib
from pathlib import Path

PNG_PATH = "/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/.user_uploaded/media_1798307204465_5d6894be.png"
STATE_PATH = Path("/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/scratch/state.json")

INIT_DISPATCH = "DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD"

def load_astr():
    data = open(PNG_PATH, "rb").read()
    astr = {}
    i = 8
    while i < len(data):
        length = struct.unpack(">I", data[i:i+4])[0]
        ctype = data[i+4:i+8]
        payload = data[i+8:i+8+length]
        if ctype == b"aSTr":
            seq = struct.unpack(">I", payload[:4])[0]
            astr[seq] = payload[4:]
        i += 12 + length
        if ctype == b"IEND":
            break
    return astr

ASTR = load_astr()

def decrypt(seq, prev_str):
    ct = ASTR[seq]
    h = hashlib.shake_256(b"AM" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(ct))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, h))).decode("utf-8")

def parse_articles(html_text):
    arts = []
    for m in re.finditer(r'<article><h2>(.*?)</h2><pre>(.*?)</pre><script type="application/json">(.*?)</script></article>', html_text, re.S):
        arts.append((htmllib.unescape(m.group(1)), htmllib.unescape(m.group(2)), json.loads(m.group(3))))
    return arts

def load_state():
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {"answers": {"0": INIT_DISPATCH}}

def save_state(st):
    STATE_PATH.write_text(json.dumps(st, indent=2))

def get_chunk(seq):
    st = load_state()
    prev = st["answers"][str(seq - 1)]
    return decrypt(seq, prev)

def record_answer(seq, ans):
    # Verify by decrypting seq + 1 if seq < 61
    if seq < 61:
        decrypt(seq + 1, ans)
    st = load_state()
    st["answers"][str(seq)] = ans
    save_state(st)
    print(f"[OK] Verified chunk {seq} -> unlocked chunk {seq+1}")
