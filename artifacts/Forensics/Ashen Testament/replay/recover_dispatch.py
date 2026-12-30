import struct, zlib, hashlib
from pathlib import Path
from collections import defaultdict, Counter

b = Path("../Ashen_Testament.img").read_bytes()
sectors = [b[i:i+512] for i in range(0,len(b),512)]

clocks = defaultdict(list)
fragments = defaultdict(list)
headers = []

for s in sectors:
    if s[:4] == b"CLK2":
        if zlib.crc32(s[:13]) == int.from_bytes(s[13:17],"big"):
            m, ref, local = struct.unpack(">BII",s[4:13])
            clocks[m].append(local-ref)

offsets = {
    m: Counter(v).most_common(1)[0][0]
    for m,v in clocks.items()
}

for s in sectors:
    if s[:4] == b"PLF2":
        if zlib.crc32(s[:25]) == int.from_bytes(s[25:29],"big"):
            m,t = struct.unpack(">BI",s[4:9])
            q = round((t-offsets[m]-190000)/1200)
            fragments[m,q].append(s[9:25])

    if s[:4] == b"HIX2":
        if zlib.crc32(s[:82]) == int.from_bytes(s[82:86],"big"):
            headers.append(s)

records = {}

for s in headers:
    q,t = struct.unpack(">HI",s[4:10])
    prev = s[18:50]
    digest = s[50:82]

    for a in fragments[0,q]:
        for c in fragments[1,q]:
            payload = bytes(x^y for x,y in zip(a+c,prev))

            if hashlib.sha256(s[4:50]+payload).digest() == digest:
                records[digest] = (q,prev,payload)

terminal = b[6:38]
current = terminal
chain = []

while current in records:
    q,current,payload = records[current]
    chain.append((q,payload))

chain.reverse()

assert len(chain) == 24
assert [q for q,p in chain] == list(range(24))

chunks = sorted(
    (p[1],p[3:3+p[2]])
    for q,p in chain if p[:1] == b"D"
)

compressed = b"".join(p for i,p in chunks)
dispatch = zlib.decompress(compressed).decode()

Path("dispatch.txt").write_text(dispatch)
Path("chain_payload.bin").write_bytes(compressed)

print("=== HASH-CHAIN RECONSTRUCTION ===")
print("Recovered clock offsets:", offsets)
print("SHA256-verified records:", len(records))
print("Trusted chain length:", len(chain))
print("Terminal digest:", terminal.hex())
print("Data sequences:", [q for q,p in chain if p[:1] == b"D"])
print("Data chunks:", len(chunks))
print("Zlib decompression: PASSED")
print("\nRecovered dispatch:", dispatch)
