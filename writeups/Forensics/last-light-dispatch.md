# Last Light Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station a

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Forensics/last light dispatch/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/last%20light%20dispatch)
- **Key Artifacts:** `Last_Light_Dispatch.pcap`, `extraction-output.txt`, `inspect_pcap.py`, `solver-output.txt`

## Challenge Overview & Key Insight
Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Last_Light_Dispatch.pcap` (1.6 MB, Ethernet / microsecond little-endian PCAP v2.4, snaplen 65535)

**Recon & Observations:** Analyzed provided Forensics artifacts.

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`).

1. Challenge Description: > Last Light Dispatch — 200 > > Author: `jasuskixd` > > The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither
2. Solution: #### Challenge Overview The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled
3. C. Missing Information: 1. Official challenge category: The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category

## Key Commands / Script
```python
import struct, zlib, hashlib, json, itertools, pickle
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
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}
```

## Takeaway
1. Official challenge category: The challenge prompt did not specify the category label (e.g., `Forensics`, `Misc`, or `Network Forensics`). Confirm the official category name before final submission.
