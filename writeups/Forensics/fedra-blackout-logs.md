# FEDRA Blackout Logs

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Forensics/Fedra%20blackout%20logs/FEDRA_Blackout_Logs.img)

## Triage & Core Vulnerability Summary
`FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image. 2.

1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root pointer, extent parity scheme, and expected archive digest. 2. Verifying sizes confirmed zero padding between records: - `1997 + 1383 * 1040 = 1440317` bytes (exact match to file size). 3.

**Core Mechanism:** - **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`. Logical-to-physical tag mapping is a fixed 16-bit permutation followed by XOR with `mask = cal[0] = 0x20e4`. Inverting this mapping across all 57 calibration pairs recovers logical tags. Traversing `kind 5` (`[7095, 19]`) → `kind 4` → 41 `kind 3` records yields 205 extents (`0..204`).

## Chronological Investigation & Execution
### Step 1: 1. FEDRA Blackout Logs
**Points:** 150 **Author:** `jasuskixd`

- Screenshot: Disk Image Inspection (`./evidence/fedra-blackout-logs/01-disk-image-inspection.png`)

### Step 2: Challenge Overview
`FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205...

- Screenshot: Parity Archive Reconstruction (`./evidence/fedra-blackout-logs/02-parity-archive-reconstruction.png`)

### Step 3: Initial Observations
1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root...

- Screenshot: Clock Chain Dispatch (`./evidence/fedra-blackout-logs/03-clock-chain-dispatch.png`)

### Step 4: Technical Analysis
- **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`.

- Screenshot: Archive Flag Recovery (`./evidence/fedra-blackout-logs/04-archive-flag-recovery.png`)

### Step 5: Solution Walkthrough
Step 1: Inspect the `BLKCAP7` header Parsed header summary: - `Magic: b'BLKCAP7\x00'` - `Header len: 1981`, `Record count: 1383` - `root: [[7095, 19, "eb2ee2ddc1531d388ac4b11a8ac2af28a252abecefd937086bbac0395d839331"]]` - `compressed_length: 1045182` -...

### Step 6: Solution Script / Proof of Concept
Core helper library (`plx4_lib.py`) used to unlock all 17 `PLX4` sequences: All complete layer and sequence scripts are preserved in ``: - `reconstruct.py` (Layer 1: `BLKCAP7` → `archive.bin`) - `solve_blkt2_v2.py` (Layer 2: `BLKT2` → `DISPATCH-...`) -...

*Script (`inspect_image.py`):*
```python
import struct
import json
import hashlib
from pathlib import Path

p = Path("FEDRA_Blackout_Logs.img")
b = p.read_bytes()

magic = b[:8]
hlen, count = struct.unpack_from("<II", b, 8)
header = json.loads(b[16:16+hlen])

print("=== ORIGINAL DISK IMAGE ===")
print("Filename:", p.name)
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())

print("\n=== BLKCAP7 HEADER ===")
print("Magic:", magic)
print("Manifest length:", hlen)
print("Record count:", count)
print("Record size: 1040 bytes")
print("Calibration pairs:", len(header["calibration"]))
print("Root pointer:", header["root"][0][:2])
print("Compressed length:", header["compressed_length"])

expected = 16 + hlen + count*1040
assert expected == len(b)

print("Container size verification: PASSED")
print("\n=== ARCHIVE RECOVERY TARGET ===")
print("Expected archive SHA256:")
print(header["archive_sha256"])
print("Extent scheme: Five data lanes + XOR parity")
```

## Verified Flag
```text
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

## Takeaway
Deterministic verification across all Forensics stages recovered FEDRA Blackout Logs.
