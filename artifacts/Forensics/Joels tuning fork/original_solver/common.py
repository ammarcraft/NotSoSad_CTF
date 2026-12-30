import json, hashlib, hmac, base64, zlib, struct, wave
import numpy as np

WAV_PATH = '/home/gulshan/.gemini/antigravity/brain/b3ec6b38-16e4-4d3d-86e6-da52f4993ba3/.user_uploaded/uploaded_media_1798320723993.wav'
TOKEN = '320f4b276528613953d8a6f4e8dd1b69a866d29fc01c840e24f1b6bacaeefd10cf3a8e4231bdbe262bddca1a0f8779b3'

def load_cfg():
    raw = open(WAV_PATH, 'rb').read()
    return json.loads(raw[26260:26260+371097])

def decrypt_page(cfg, page_num, prev_answer):
    salt = bytes.fromhex(cfg['notebook']['salt'])
    page = cfg['notebook']['pages'][page_num - 1]
    assert page['number'] == page_num
    ct = base64.b64decode(page['body'])
    key = hashlib.sha256(prev_answer.encode('utf-8') + salt).digest()
    ks = bytearray()
    counter = 0
    while len(ks) < len(ct):
        msg = struct.pack('>HI', page_num, counter)
        ks.extend(hmac.new(key, msg, hashlib.sha256).digest())
        counter += 1
    z = bytes(c ^ k for c, k in zip(ct, ks[:len(ct)]))
    pt = zlib.decompress(z)
    hval = hashlib.sha256(pt).hexdigest()
    assert hval == page['sha256'], f'SHA256 mismatch on page {page_num}'
    return pt.decode('utf-8')

if __name__ == '__main__':
    print('common.py ready')
