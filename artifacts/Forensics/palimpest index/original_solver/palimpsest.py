import struct, zlib, hashlib, json
from collections import defaultdict

IMG = '/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/.user_uploaded/media_1798356538286_40c6d9a3.img'
INITIAL = 'DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659'

_files = None

def load_plx4():
    global _files
    if _files is not None:
        return _files
    with open(IMG, 'rb') as f:
        data = f.read()
    n = len(data) // 512
    files = defaultdict(dict)
    for i in range(n):
        sec = data[i*512:(i+1)*512]
        if sec[:4] == b'PLX4':
            fid, idx, tot, length = struct.unpack('>HHHH', sec[4:12])
            if (zlib.crc32(sec[:12+length]) & 0xffffffff) == struct.unpack('>I', sec[12+length:16+length])[0]:
                files[fid][idx] = sec[12:12+length]
    _files = files
    return files

def decrypt_stage(seq, prev):
    files = load_plx4()
    chunks = files[seq]
    ct = b''.join(chunks[j] for j in sorted(chunks))
    seed = b'PI' + struct.pack('>I', seq) + prev.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_plr4(buf):
    assert buf[:4] == b'PLR4', f'bad magic: {buf[:8]!r}'
    off = 4
    records = []
    while off < len(buf):
        hlen, fcnt = struct.unpack('>II', buf[off:off+8])
        off += 8
        hdr = json.loads(buf[off:off+hlen].decode('utf-8'))
        off += hlen
        out = []
        for _ in range(fcnt):
            nlen, flen = struct.unpack('>HI', buf[off:off+6])
            off += 6
            name = buf[off:off+nlen].decode('utf-8')
            off += nlen
            body = buf[off:off+flen]
            off += flen
            out.append((name, body))
        records.append((hdr, out))
    return records

if __name__ == '__main__':
    raw = decrypt_stage(1, INITIAL)
    recs = parse_plr4(raw)
    print(f'Stage 1: {len(recs)} records')
    for idx, (hdr, files) in enumerate(recs):
        print(f'\n=== Record {idx} ===')
        print(json.dumps(hdr, indent=2))
        for name, body in files:
            print(f'  FILE {name} ({len(body)} bytes):')
            try:
                txt = body.decode('utf-8')
                print(txt[:1500])
            except Exception:
                print(body[:128].hex())
