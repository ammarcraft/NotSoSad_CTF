# FEDRA Blackout Logs

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other s

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Forensics/Fedra blackout logs/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Fedra%20blackout%20logs)
- **Key Artifacts:** `FEDRA_Blackout_Logs.img`, `dispatch-output.txt`, `inspect_image.py`, `reconstruction-output.txt`, `solver-output.txt`

## Challenge Overview & Key Insight
When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve.

**Recon & Observations:** Analyzed provided Forensics artifacts.

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview `FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. `BLKCAP7` outer disk image: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image. 2.

1. 1. FEDRA Blackout Logs: Points: 150 Author: `jasuskixd`
2. Challenge Description: > When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, whi
3. Solution: #### Challenge Overview `FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. `BLKCAP7` outer disk image: 1,383 CRC32-protected `BSEC` records with bit-permut
4. C. Missing Information: - Official challenge category: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content.

## Key Commands / Script
```python
import struct, zlib, hashlib, json
from collections import defaultdict

ARCHIVE_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin"
DISPATCH = "DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180"

def load_parts():
    data = open(ARCHIVE_PATH, "rb").read()
    parts = defaultdict(dict)
    for i in range(len(data)//512):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b"PLX4":
            continue
        seq, part, total, sz = struct.unpack(">HHHH", sec[4:12])
        payload = sec[12:12+sz]
        stored_crc, = struct.unpack(">I", sec[12+sz:16+sz])
        if (zlib.crc32(sec[:12+sz]) & 0xffffffff) != stored_crc:
            continue
        parts[seq][part] = (total, payload)
    return parts

PARTS = load_parts()

def decrypt_seq(seq, prev_str):
    p = PARTS[seq]
    total = next(iter(p.values()))[0]
    blob = b"".join(p[k][1] for k in range(total))
    key = hashlib.shake_256(b"BA" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(blob))
    return zlib.decompress(bytes(a ^ b for a, b in zip(blob, key)))

def unpack_plr4(raw):
    if not raw.startswith(b"PLR4"):
        return None
    pos = 4
    records = []
    while pos < len(raw):
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

## Takeaway
- Official challenge category: Not included in the original prompt text; categorized here as Forensics / Misc (Algorithmic) based on content.
