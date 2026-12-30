import json, hashlib, hmac, struct, base64, zlib
from pathlib import Path

SCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/a8356515-5d0a-4f3c-9a5b-4044de67fb79/scratch')

with open(SCRATCH / 'data.json') as f:
    DATA = json.load(f)

SALT = bytes.fromhex(DATA['notebook']['salt'])

def decrypt_page(n, prev_answer):
    page = DATA['notebook']['pages'][n - 1]
    assert page['number'] == n
    body = bytearray(base64.b64decode(page['body']))
    if n == 1:
        body[854] ^= (0x65 ^ 0x62)
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    stream = bytearray()
    c = 0
    while len(stream) < len(body):
        stream.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())
        c += 1
    full = bytes(a ^ b for a, b in zip(body, stream))
    plain = zlib.decompress(full)
    sha = hashlib.sha256(plain).hexdigest()
    assert sha == page['sha256'], f"Page {n} SHA mismatch: {sha} != {page['sha256']}"
    text = plain.decode('utf-8')
    out_path = SCRATCH / f'page_{n:02d}.txt'
    out_path.write_text(text)
    return text

def show_page(n, prev_answer):
    text = decrypt_page(n, prev_answer)
    print(f"=== PAGE {n} (len={len(text)}) ===")
    try:
        obj = json.loads(text)
        print("NOTE:", obj.get('note'))
        print("DESC:", obj.get('description'))
        for ev in obj.get('evidence', []):
            name = ev.get('name')
            if 'json' in ev:
                j = ev['json']
                if isinstance(j, dict):
                    summary = {k: (f"list[{len(v)}]" if isinstance(v, list) else f"dict[{len(v)}]" if isinstance(v, dict) else v) for k, v in j.items()}
                    print(f"  EV {name} (json dict): {summary}")
                else:
                    print(f"  EV {name} (json {type(j).__name__}): len={len(j)}")
            elif 'text' in ev:
                print(f"  EV {name} (text): len={len(ev['text'])}")
            else:
                print(f"  EV {name}: keys={list(ev.keys())}")
    except json.JSONDecodeError:
        print(text)
