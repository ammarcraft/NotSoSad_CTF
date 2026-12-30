# Palimpsest Index

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Challenge Description
> Recover the hidden dispatch and verify the final flag for Palimpsest Index.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Forensics/palimpest%20index/Palimpsest_Index.img)

## Triage & Core Vulnerability Summary
Recover the hidden dispatch and verify the final flag for Palimpsest Index.

**Core Mechanism:** === CLOCK CALIBRATION === Medium 0: offset=7876, consensus=12/15 Medium 1: offset=3379, consensus=12/15 === SHA256 CHAIN VALIDATION === Matched HIX2 records: 120 Verified chain length: 24 Data chunks: 3 Compressed stream: 62 bytes === RECOVERED DISPATCH === DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659 === PLX4 ARCHIVE REASSEMBLY === Recovered archives: 61 Unique parts: 2732 Encrypted bytes: 1295972 Mode: cached-answer replay === SEQUENTIAL DECRYPTION === Stages 1-01: DECRYPTED |...

## Chronological Investigation & Execution
### Step 1: Inspect Disk Image & CRC Validation
Run `inspect_image.py` on `Palimpsest_Index.img` (2.35 MB) to parse the embedded disk layout, sector headers, and CRC checksums.

*Script (`inspect_image.py`):*
```python
import struct
import zlib
import hashlib
from pathlib import Path
from collections import Counter

p = Path("Palimpsest_Index.img")
raw = p.read_bytes()

assert len(raw) % 512 == 0

print("=== ORIGINAL DISK IMAGE ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())
print("Sector size: 512 bytes")
print("Total sectors:", len(raw)//512)
print("Magic:", raw[:6])
print("Terminal digest:", raw[6:38].hex())

total = Counter()
valid = Counter()

for i in range(0,len(raw),512):
    sec = raw[i:i+512]
    tag = sec[:4]

    if tag == b"PLX4":
        n = 12 + struct.unpack_from(">H",sec,10)[0]
    elif tag in (b"CLK2",b"HIX2",b"PLF2"):
        n = {b"CLK2":13,b"HIX2":82,b"PLF2":25}[tag]
    else:
        continue

    total[tag] += 1

    if n+4 <= 512:
        crc = struct.unpack_from(">I",sec,n)[0]
        if zlib.crc32(sec[:n]) == crc:
            valid[tag] += 1

print("\n=== SECTOR CRC32 VALIDATION ===")
print("Type    Total    Valid    Invalid")

for tag in (b"CLK2",b"HIX2",b"PLF2",b"PLX4"):
    print(f"{tag.decode():5s} {total[tag]:7d} "
          f"{valid[tag]:8d} {total[tag]-valid[tag]:9d}")

print("\nPLV4 descriptor sector:", raw.index(b"PLV4")//512)
```

- Screenshot: Disk CRC Validation (`./evidence/palimpsest-index/01-disk-crc-validation.png`)

### Step 2: Recover Clock-Chain Dispatch
Execute `recover_dispatch.py` to reconstruct the chained clock entries across the disk sectors and recover the initial dispatch seed.

*Script (`recover_dispatch.py`):*
```python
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
```

- Screenshot: Clock Chain Dispatch (`./evidence/palimpsest-index/02-clock-chain-dispatch.png`)

### Step 3: Replay Archive & Recover Flag
Replay the verified state chain to decrypt the final sealed archive entry and confirm the flag.

- Screenshot: Archive Flag Recovery (`./evidence/palimpsest-index/03-archive-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of Palimpsest Index.
