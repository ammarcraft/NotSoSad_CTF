import base64
import csv
import hashlib
import hmac
import json
import struct
import zlib
from pathlib import Path

BASE = Path("/run/media/gulshan/Data/GY/Study/MISC/Hackathon/Bypass CTF/Round 1/Writeup/CTF Solutions/Misscellaneous/seraphite headcount/replay")
CSV_PATH = BASE / "Seraphite_Headcount.csv"
PT_DIR = BASE / "plaintexts"
ANS_DIR = BASE / "answers"
PT_DIR.mkdir(exist_ok=True)
ANS_DIR.mkdir(exist_ok=True)

def load_artifact():
    controls = {}
    census = {}
    notebook = None
    pages = {}
    bodies = {}
    with open(CSV_PATH, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            kind, idx, data = row["kind"], row["index"], row["data"]
            if kind == "control":
                controls[int(idx)] = data
            elif kind == "census":
                census[int(idx)] = json.loads(data)
            elif kind == "notebook":
                notebook = json.loads(data)
            elif kind == "page":
                p = json.loads(data)
                pages[p["number"]] = p
            elif kind == "body":
                pnum, chunk = idx.split(":")
                bodies.setdefault(int(pnum), {})[int(chunk)] = data
    return controls, census, notebook, pages, bodies

def keystream(key: bytes, page_num: int, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        msg = struct.pack(">HI", page_num, counter)
        out.extend(hmac.new(key, msg, hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])

def decrypt_and_save(page_num: int, prev_answer: str):
    _, _, notebook, pages, bodies = load_artifact()
    salt = bytes.fromhex(notebook["salt"])
    b64_body = "".join(bodies[page_num][k] for k in sorted(bodies[page_num]))
    key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
    ct = base64.b64decode(b64_body)
    ks = keystream(key, page_num, len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(comp)
    got_sha = hashlib.sha256(pt).hexdigest()
    exp_sha = pages[page_num]["sha256"]
    assert got_sha == exp_sha, f"Page {page_num} SHA256 mismatch: {got_sha} != {exp_sha}"
    out_file = PT_DIR / f"page_{page_num:02d}.txt"
    out_file.write_bytes(pt)
    if page_num > 1:
        (ANS_DIR / f"page_{page_num-1:02d}.txt").write_text(prev_answer, encoding="utf-8")
    else:
        (ANS_DIR / "native_token.txt").write_text(prev_answer, encoding="utf-8")
    return pt.decode("utf-8"), got_sha

if __name__ == "__main__":
    import sys
    if len(sys.argv) == 3:
        pnum = int(sys.argv[1])
        ans = sys.argv[2]
        text, sha = decrypt_and_save(pnum, ans)
        print(f"Page {pnum} OK! sha256={sha} len={len(text)}")
        print(text[:1500])
        if len(text) > 1500:
            print(f"... [{len(text)-1500} more chars saved to plaintexts/page_{pnum:02d}.txt]")
