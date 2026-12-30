import struct
import json
import hashlib
import zlib
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from pcap_utils import reassemble

count, packets = reassemble("replay/archive.bin")

counts = Counter(d[:4] for *_,d in packets)

print("=== INNER PCAP REASSEMBLY ===")
print("IPv4 packets:",count)
print("Complete UDP datagrams:",len(packets))

for tag in (b"LDC3",b"LDP3",b"LDA3",b"FILL"):
    print(f"{tag.decode()}: {counts[tag]}")

ctrl = next(
    json.loads(d[4:])
    for *_,d in packets if d.startswith(b"LDC3")
)

parts = defaultdict(list)
archives = defaultdict(dict)
totals = {}
bad_crc = 0

for *_,d in packets:
    if d[:4] not in (b"LDP3",b"LDA3"):
        continue

    seq,part,total,n = struct.unpack_from(">HHHH",d,4)
    payload = d[12:12+n]
    crc = struct.unpack_from(">I",d,12+n)[0]

    if zlib.crc32(d[:12+n]) != crc:
        bad_crc += 1
        continue

    if d[:4] == b"LDP3":
        if payload not in parts[part]:
            parts[part].append(payload)
    else:
        assert part not in archives[seq] or archives[seq][part] == payload
        archives[seq][part] = payload
        totals[seq] = total

print("\n=== CRC32 AND ANCHOR VALIDATION ===")
print("Rejected CRC32 frames:",bad_crc)
print("Anchor parts:",len(parts))
print("Duplicate candidates:",
      {i:len(v) for i,v in sorted(parts.items()) if len(v)>1})

matches = []

for combo in product(*(parts[i] for i in sorted(parts))):
    candidate = b"".join(combo)

    if hashlib.sha256(candidate).hexdigest() == ctrl["anchor_sha256"]:
        matches.append(candidate)

assert len(matches)==1
anchor = zlib.decompress(matches[0])

assert sorted(archives)==list(range(1,19))

for seq,chunks in archives.items():
    assert sorted(chunks)==list(range(totals[seq]))

print("Anchor SHA256: VERIFIED")
print("Complete encrypted archives:",len(archives))

print("\n=== RECOVERED DISPATCH ===")
print(anchor.decode())

Path("replay/dispatch.txt").write_bytes(anchor)
