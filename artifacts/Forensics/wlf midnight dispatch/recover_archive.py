import struct
import hashlib
import zlib
import json
from pathlib import Path
from collections import defaultdict
from itertools import zip_longest
from pcap_utils import reassemble

_,packets = reassemble("WLF_Midnight_Dispatch.pcap")

ctrl = next(d for *_,d in packets if d.startswith(b"SRCTRL9"))
cfg = json.loads(ctrl[8:])

flows = {f["stream"]:f for f in cfg["flows"]}
masks = {}
parts = defaultdict(dict)

for sid,f in flows.items():
    candidates = {
        bytes(x^y for x,y in zip(bytes.fromhex(a),bytes.fromhex(b)))
        for a,b in f["calibration"]
    }

    assert len(candidates)==1
    masks[sid] = candidates.pop()

bad_crc = bad_epoch = bad_tuple = 0

for src,dst,sport,dport,d in packets:
    if not d.startswith(b"SR9"):
        continue

    sid,seq,epoch,n = struct.unpack_from(">BHBH",d,3)

    assert len(d)==9+n+4

    if zlib.crc32(d[:-4]) != struct.unpack(">I",d[-4:])[0]:
        bad_crc += 1
        continue

    f = flows[sid]

    if (src,dst,sport,dport) != (
        f["src"],f["dst"],f["sport"],f["dport"]
    ):
        bad_tuple += 1
        continue

    if epoch != f["epoch"]:
        bad_epoch += 1
        continue

    idx = (seq-f["first_seq"])%65536
    mask = masks[sid]

    decoded = bytes(
        b^mask[(idx+i)%8]
        for i,b in enumerate(d[9:9+n])
    )

    assert idx not in parts[sid] or parts[sid][idx]==decoded
    parts[sid][idx] = decoded

print("=== SR9 FRAME FILTERING ===")
print("Invalid CRC32:",bad_crc)
print("Invalid epoch:",bad_epoch)
print("Invalid flow tuple:",bad_tuple)

print("\n=== STREAM RECONSTRUCTION ===")

streams = []

for sid,f in sorted(flows.items()):
    chunks = parts[sid]

    assert sorted(chunks)==list(range(len(chunks)))

    data = b"".join(chunks[i] for i in sorted(chunks))

    assert len(data)==f["length"]
    assert hashlib.sha256(data).hexdigest()==f["sha256"]

    streams.append(data)

    print(f"Stream {sid}: mask={masks[sid].hex()} chunks={len(chunks)} SHA256=OK")

compressed = bytes(
    b for row in zip_longest(*streams)
    for b in row if b is not None
)

assert len(compressed)==cfg["compressed_bytes"]

inner = zlib.decompress(compressed)
digest = hashlib.sha256(inner).hexdigest()

assert digest==cfg["archive_sha256"]

Path("replay/archive.bin").write_bytes(inner)

print("\n=== INNER PCAP RECOVERY ===")
print("Compressed bytes:",len(compressed))
print("Inflated bytes:",len(inner))
print("SHA256:",digest)
print("Archive integrity: VERIFIED")
