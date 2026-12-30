#!/usr/bin/env python3
import struct, zlib, hashlib, json, sys, os
from collections import defaultdict

IMG_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/.user_uploaded/media_1798320775348_949af318.img'
STATE_PATH = '/home/gulshan/.gemini/antigravity/brain/fcedb636-6126-46dd-b9f8-f2ced5506d7d/scratch/state.json'

_PLX_CACHE = None

def load_plx():
    global _PLX_CACHE
    if _PLX_CACHE is not None:
        return _PLX_CACHE
    data = open(IMG_PATH, 'rb').read()
    n_sec = len(data) // 512
    plx_by_a = defaultdict(dict)
    plx_total_c = {}
    for i in range(n_sec):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b'PLX4':
            continue
        a, b, c, length = struct.unpack('>HHHH', sec[4:12])
        if 12 + length + 4 > 512:
            continue
        crc = struct.unpack('>I', sec[12+length:12+length+4])[0]
        if crc != (zlib.crc32(sec[:12+length]) & 0xffffffff):
            continue
        plx_by_a[a][b] = sec[12:12+length]
        plx_total_c[a] = c
    _PLX_CACHE = {a: b''.join(plx_by_a[a][b] for b in range(plx_total_c[a])) for a in plx_by_a}
    return _PLX_CACHE

def unpack_stage(seq, prev_str):
    plx = load_plx()
    ct = plx[seq]
    ks = hashlib.shake_256(b'AT' + struct.pack('>I', seq) + prev_str.encode('utf-8')).digest(len(ct))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    inf = zlib.decompress(pt)
    if not inf.startswith(b'PLR4'):
        return None, inf
    off = 4
    recs = []
    while off < len(inf):
        hlen, fcnt = struct.unpack('>II', inf[off:off+8])
        off += 8
        hdr = json.loads(inf[off:off+hlen].decode('utf-8'))
        off += hlen
        files = {}
        for _ in range(fcnt):
            nlen, fsz = struct.unpack('>HI', inf[off:off+6])
            off += 6
            name = inf[off:off+nlen].decode('utf-8')
            off += nlen
            body = inf[off:off+fsz]
            off += fsz
            files[name] = body
        recs.append((hdr, files))
    return recs, inf

def load_state():
    if os.path.exists(STATE_PATH):
        return json.load(open(STATE_PATH))
    return {
        "prevs": {
            "1": "DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54",
            "2": "VR6BXLVEF5XUYHQL7SL39XB3ABJSC6DF9WHVFSTZN5XS82TH\nY7CMU7TAR9NNQ99K78KM7KYDH9NBJ3PZAFVT6RGNWWX49UBZ28SB6FGYUZNDMGBYRC45SH6SU9Z6P4F8ECWXJG2N5UXZUUXF6SVNQHYVM8HK553JTUX7Q9KDWP2UL2PCD5GEHQCSVW5L7EC3UPDNDTMRX9CJU9LTNPX5RQ2LBWAN5CKDBFTM3TVA8KXLBL3KYJ8D9Z7A3B7PGYLH6WY9L7NXENBP5BUVDNR76T66AFPJ4W66WHBHFHSETAXYVGW59WMURQB6HYTW4ZAXZWJKYAXYA36DPN3WQNWTXNDF2GC8A94JLEAP6FTX64BYNE6C4J7AKJFERQUSJS3C9BT3K57ZNQZFTUDYRW3G8YPTYLNUFUX2A92C6YKDNDWAFPSUJX2JZBA8KEGJLVSEEP4EHWDV4CGNNPPLPPTJ385WGLFQCG8L6BS64QCDPPNXP2NERCFSAB4QFN5T8XHC9V2AGR7NABAJV7F6W3LEBQ354FTTFJJB7YT8B93673NPVV7U32AEL9RDG6G4LFK36G9QHEFVW4F6UZAPFXKWZZBHMS6N445CJKAEZ2GSX9UL8HCN7BFV3LXT9XTMSE3GEXVWWRRSZPKSQMPM5AFSBGWR6KNXAB9ANANQRG4AVS5JHFJ5KZBSC9PW3NHFCZX9R8CHV238RWMUGFS8UWMR9FWT5BRHJC96Q6MUZXJ3GXKLNPNCQTJMZFBLNG5U746DCLABQRZ79E3JFDYRAMAPJ2AXFAPTQN5JMQPZ545QBGVTEVNBJNQ5MSQKPJE4NYNQUCXLHNRE5ZAGUTR35MV3H86HJRRUDPXH6JXTMZ2MSGX3H4ECF4KXTJE5PSYXU75XX75VGT35RY97QNQS74VSATENYVPYDJFAZX27VRMUWWLZRCLQLCFBQH9GN6MMNPPB3YWT7D6UY79QEXLQURJEBKFFJEXPJDJF9M54U274CB9CQKRQ9E5W9EZFGTN3CLS68K7B53KNRT7NY64AF94VU9GZVGJH"
        }
    }

def save_state(st):
    json.dump(st, open(STATE_PATH, 'w'), indent=2)

def inspect(seq):
    st = load_state()
    prev = st["prevs"][str(seq)]
    recs, inf = unpack_stage(seq, prev)
    if recs is None:
        print(f"=== STAGE {seq} TERMINAL ===")
        print(inf.decode('utf-8', errors='replace'))
        return
    print(f"=== STAGE {seq}: {len(recs)} records ===")
    for i, (hdr, files) in enumerate(recs):
        print(f"\n--- Rec {i+1}: {hdr.get('record')} ---")
        print(hdr.get('specification', ''))
        for name, body in files.items():
            if len(body) <= 2000:
                try:
                    txt = body.decode('utf-8')
                    print(f"  FILE {name} ({len(body)}B):\n{txt}")
                except Exception:
                    print(f"  FILE {name} ({len(body)}B binary): {body[:64].hex()}")
            else:
                print(f"  FILE {name} ({len(body)}B): preview={body[:120]!r}")

if __name__ == '__main__':
    inspect(int(sys.argv[1]))
