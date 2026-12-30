import struct, zlib, hashlib, json
from collections import defaultdict

PCAP = "/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/.user_uploaded/media_1798379124410_a5a473f7.pcap"

with open(PCAP, 'rb') as f:
    f.read(24)
    frags = defaultdict(list)
    unfrags = []
    while True:
        hdr = f.read(16)
        if len(hdr) < 16: break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)
        data = f.read(incl_len)
        ip = data[14:]
        ver_ihl, tos, tot_len, ip_id, flags_frag, ttl, proto, csum = struct.unpack('!BBHHHBBH', ip[:12])
        ihl = (ver_ihl & 0x0f) * 4
        flags = flags_frag >> 13
        frag_off = (flags_frag & 0x1fff) * 8
        payload = ip[ihl:tot_len]
        if flags == 0 and frag_off == 0:
            unfrags.append((ip_id, payload))
        else:
            frags[ip_id].append((frag_off, flags, payload))

datagrams = [(ip_id, p) for ip_id, p in unfrags]
for ip_id, parts in sorted(frags.items()):
    parts.sort(key=lambda x: x[0])
    buf = bytearray()
    for off, fl, p in parts:
        if off > len(buf):
            buf.extend(b'\x00' * (off - len(buf)))
        buf[off:off+len(p)] = p
    datagrams.append((ip_id, bytes(buf)))

ldc3 = None
lda3 = defaultdict(lambda: defaultdict(list))
ldp3 = defaultdict(list)
for ip_id, full in datagrams:
    sp, dp, ulen, ucsum = struct.unpack('!HHHH', full[:8])
    body = full[8:ulen]
    magic = body[:4]
    if magic == b'LDC3':
        ldc3 = json.loads(body[4:].decode())
    elif magic in (b'LDP3', b'LDA3'):
        seq, part, total, length = struct.unpack('!HHHH', body[4:12])
        payload = body[12:12+length]
        trailer = body[12+length:12+length+4]
        crc_ok = len(trailer) == 4 and struct.unpack('!I', trailer)[0] == (zlib.crc32(body[:12+length]) & 0xffffffff)
        if crc_ok:
            if magic == b'LDP3':
                ldp3[part].append((total, payload))
            else:
                lda3[seq][part].append((total, payload))

# Verify LDP3 compressed sha256
import itertools
target = ldc3['anchor_sha256']
dispatch = None
for combo in itertools.product(*(ldp3[i] for i in range(6))):
    blob = b''.join(x[1] for x in combo)
    if hashlib.sha256(blob).hexdigest() == target:
        dispatch = zlib.decompress(blob).decode()
        print("Verified LDP3 anchor:", dispatch)
        break
assert dispatch is not None, "Failed to verify anchor!"

# Verify LDA3
multi = 0
archives = {}
for seq in sorted(lda3):
    total = next(iter(lda3[seq].values()))[0][0]
    parts = []
    for p in range(total):
        items = lda3[seq][p]
        if len(items) > 1:
            multi += 1
        parts.append(items[0][1])
    archives[seq] = b''.join(parts)

print(f"LDA3 archives: {len(archives)} (1..{max(archives)}), multi-valid-crc parts: {multi}")

# Decrypt archive 1
def decrypt_seq(seq, prev_str, ct):
    seed = b"LL" + struct.pack('!I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f"bad magic: {data[:16]!r}"
    pos = 4
    recs = []
    while pos < len(data):
        (n,) = struct.unpack_from('<I', data, pos)
        pos += 4
        rec = json.loads(data[pos:pos+n].decode('utf-8'))
        pos += n
        recs.append(rec)
    return recs

# Save raw archives
import pickle
with open("/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/scratch/archives.pkl", "wb") as f:
    pickle.dump((dispatch, archives), f)

pt1 = decrypt_seq(1, dispatch, archives[1])
recs1 = parse_lnp3(pt1)
print(f"\nArchive 1: {len(recs1)} records")
for r in recs1:
    print(json.dumps(r, indent=2))
