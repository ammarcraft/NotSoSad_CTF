import struct
import zlib
import hashlib
from pathlib import Path
from collections import Counter, defaultdict
from itertools import product

raw = Path("Palimpsest_Index.img").read_bytes()

clocks = defaultdict(list)
fragments = []
headers = []

for i in range(0,len(raw),512):
    s = raw[i:i+512]
    tag = s[:4]
    n = {b"CLK2":13,b"HIX2":82,b"PLF2":25}.get(tag)

    if n is None:
        continue

    if zlib.crc32(s[:n]) != struct.unpack_from(">I",s,n)[0]:
        continue

    if tag == b"CLK2":
        m,ref,local = struct.unpack_from(">BII",s,4)
        clocks[m].append(local-ref)

    elif tag == b"PLF2":
        m,t = struct.unpack_from(">BI",s,4)
        fragments.append((m,t,s[9:25]))

    else:
        headers.append(s)

offsets = {}

print("=== CLOCK CALIBRATION ===")

for m,values in sorted(clocks.items()):
    offset,count = Counter(values).most_common(1)[0]
    offsets[m] = offset
    print(f"Medium {m}: offset={offset}, consensus={count}/{len(values)}")

groups = defaultdict(list)

for m,t,f in fragments:
    seq = round((t-offsets[m]-190000)/1200)
    groups[seq,m].append(f)

verified = {}

for s in headers:
    seq,tick = struct.unpack_from(">HI",s,4)
    prev = s[18:50]
    digest = s[50:82]

    for a,b in product(groups[seq,0],groups[seq,1]):
        payload = bytes(x^y for x,y in zip(a+b,prev))

        if hashlib.sha256(s[4:50]+payload).digest() == digest:
            verified[digest] = (seq,prev,payload)
            break

print("\n=== SHA256 CHAIN VALIDATION ===")
print("Matched HIX2 records:",len(verified))

digest = raw[6:38]
chain = []

while digest != bytes(32):
    seq,prev,payload = verified[digest]
    chain.append((seq,payload))
    digest = prev

chain.reverse()

assert [s for s,p in chain] == list(range(24))

chunks = {}

for seq,p in chain:
    if p[:1] == b"D":
        chunks[p[1]] = p[3:3+p[2]]

compressed = b"".join(chunks[k] for k in sorted(chunks))
dispatch = zlib.decompress(compressed).decode()

print("Verified chain length:",len(chain))
print("Data chunks:",len(chunks))
print("Compressed stream:",len(compressed),"bytes")

print("\n=== RECOVERED DISPATCH ===")
print(dispatch)

Path("replay/dispatch.txt").write_text(dispatch)
