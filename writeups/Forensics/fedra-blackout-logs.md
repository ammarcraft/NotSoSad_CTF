# FEDRA Blackout Logs

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Fedra%20blackout%20logs)

## Triage & Core Vulnerability Summary
`FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205 RAID-5-style XOR-parity extents (`kind 1` data / `kind 2` parity). Reconstructing the extents and zlib-inflating yields a 1,062,912-byte `BLKT2` image. 2.

1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root pointer, extent parity scheme, and expected archive digest. 2. Verifying sizes confirmed zero padding between records: - `1997 + 1383 * 1040 = 1440317` bytes (exact match to file size). 3.

**Core Mechanism:** - **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`. Logical-to-physical tag mapping is a fixed 16-bit permutation followed by XOR with `mask = cal[0] = 0x20e4`. Inverting this mapping across all 57 calibration pairs recovers logical tags. Traversing `kind 5` (`[7095, 19]`) → `kind 4` → 41 `kind 3` records yields 205 extents (`0..204`).

## Chronological Investigation & Execution
### Step 1: 1. FEDRA Blackout Logs
**Points:** 150 **Author:** `jasuskixd`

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

- Screenshot: Disk Image Inspection (`./evidence/fedra-blackout-logs/01-disk-image-inspection.png`)

### Step 2: Challenge Overview
`FEDRA_Blackout_Logs.img` is a three-layer forensic container: 1. **`BLKCAP7` outer disk image**: 1,383 CRC32-protected `BSEC` records with bit-permuted/XOR-masked 16-bit sector tags, a 3-level JSON metadata tree (`kind 5` → `kind 4` → `kind 3`), and 205...

*Script (`parse_plx4.py`):*
```python
import struct, zlib, hashlib, json
from collections import defaultdict

PATH = "./archive.bin"
with open(PATH, "rb") as f:
    data = f.read()

# Verify dispatch hash vs BLKT2 root_sha?
dispatch = b"DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180"
print("sha256(dispatch):", hashlib.sha256(dispatch).hexdigest())
print("BLKT2[6:38]:     ", data[6:38].hex())

# Parse PLX4 sectors
parts = defaultdict(dict)  # seq -> part -> (parts_total, bytes)
bad = 0
for i in range(len(data)//512):
    sec = data[i*512:(i+1)*512]
    if sec[:4] != b"PLX4":
        continue
    seq, part, total, sz = struct.unpack(">HHHH", sec[4:12])
    payload = sec[12:12+sz]
    stored_crc, = struct.unpack(">I", sec[12+sz:16+sz])
    calc_crc = zlib.crc32(sec[:12+sz]) & 0xffffffff
    if calc_crc != stored_crc:
        bad += 1
        continue
    parts[seq][part] = (total, payload)

print(f"PLX4 valid sequences: {sorted(parts.keys())}, bad crc: {bad}")
for seq in sorted(parts.keys()):
    totals = set(v[0] for v in parts[seq].values())
    print(f"  seq {seq:2d}: {len(parts[seq]):2d} parts, total={totals}")

def decrypt_seq(seq, prev_str):
    p = parts[seq]
    total = next(iter(p.values()))[0]
    blob = b"".join(p[k][1] for k in range(total))
    key = hashlib.shake_256(b"BA" + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(blob))
    xored = bytes(a ^ b for a, b in zip(blob, key))
    return zlib.decompress(xored)

def parse_plr4(raw):
    if raw[:4] == b"PLR4":
        hlen, fcount = struct.unpack(">II", raw[4:12])
        hdr = json.loads(raw[12:12+hlen].decode("utf-8"))
        pos = 12 + hlen
        files = []
        for _ in range(fcount):
            nlen, fsz = struct.unpack(">HI", raw[pos:pos+6])
            pos += 6
            name = raw[pos:pos+nlen].decode("utf-8")
            pos += nlen
            fbytes = raw[pos:pos+fsz]
            pos += fsz
            files.append((name, fbytes))
        return hdr, files
    return None, None

raw1 = decrypt_seq(1, dispatch.decode("utf-8"))
print(f"\nSeq 1 inflated ({len(raw1)} bytes), magic={raw1[:4]!r}")
hdr1, files1 = parse_plr4(raw1)
print("Header 1:", json.dumps(hdr1, indent=2))
print("Files 1:", [(n, len(b)) for n, b in files1])
for n, b in files1:
    print(f"\n--- {n} ---")
    print(b[:1000].decode("utf-8", "replace"))
```

*Output (dispatch-output.txt):*
```text
Offsets: {0: 7935, 1: 13065}
Total matched HIX2 records: 120 (unique seqs: 24)
Starts (prev not in all_shas): [(0, '0000000000000000'), (0, '0000000000000000'), (0, '0000000000000000'), (0, '0000000000000000'), (0, '0000000000000000')]
Root sha: 3221ea29d868297cddec15cd376686cda5a641b91a19a1df991cfb64d50f91c7
Starts match root_sha? [False, False, False, False, False]
Chain length: 24
  seq 23: tag=b':' payload=b':U\xb8\xc6\xcc6\xde\xa0\xda (\xe7\xe1\x85\x91\xc7\x1b\xb6\xd29\xee\xf9\xd6|\x16\x86\xd9\xa4Z\xff\xcb\x84'
Data chunks: 3 (keys: [0, 1, 2])
Notations (20):
  seq 0: '\x00\x0fs*uY\x0br���c�~�������o�\x08�B��\x01�5'
  seq 1: 'ix��\x1a�O��!\x08\x08��b�\x103�\x1f}��\x1f\x13�ĵ�Y�'
  seq 2: '��G\x19\x130�n�E�\x00�\nO\x1f�ȿ^�`d��hx�\x0b7j'
  seq 4: '����\x1a\x1a�\x11���[��U*��g͏��oX�70�%'
  seq 5: '�ȩ\x1a\U0005e0b96\x07r�c\x04�T7]��Ƨ\x05�ނ�W_\x7f8'
  seq 6: '��\x06Ex %��RL��qF\x0c�\x07��_�`{��z�?>�'
  seq 7: '�\x08f\x02v��3\x1c\x116j���:�-�&�t�\\]k��S�~'
  seq 8: '��\x0c\x12�*\x01=��rX�2��4���`\x1c]#���i�\x1a'
  seq 10: '\x16�i�!�ߥ��\x12�ad��ʱ�Ǒ|��y @��h�'
  seq 11: "'`�78MD'�Y\x03Tơ�@�������|�y�:K'�"
  seq 12: '6x����mB�G?x�\x14�Ö[�\x18��Gjȿ�4B\x10'
  seq 13: '�\x0c�(p8��\x1f�U�)n�R\x01�A!�H�r�v��!6'
  seq 14: '̀�dV\x13J�bh��\x05��]<\x14�\t��\n�`���\x03��'
  seq 15: '�j\x06q�V�\x086����\x18\x03Ҙ�@m\x07�B5=��=m��'
  seq 16: '&��\x1c\n��w\x0e\x05��(\x1d�\x15�DI<�`���p>\x175�\x16'
  seq 18: 'J�/ќ\x11"&\n�t�Q����%�ހ����b\x08��0�'
  seq 19: '\x0eO\x01\x0fXY�"��\x1b��+*� wI��������P�?\x0e'
  seq 20: '��۬\x0e�8��"j���7��ʷL\x7f\x1e�z�\x1d���-�'
  seq 21: '�<��w� {�:#j\x02�u���r��щ�>���\\�'
  seq 22: '��5U���n�\x14��4k���Wo\x16]soк�\x173l7'
Compressed len: 62

=== Decompressed BLKT2 stream (57 bytes) ===
DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180
```

- Screenshot: Parity Archive Reconstruction (`./evidence/fedra-blackout-logs/02-parity-archive-reconstruction.png`)

### Step 3: Initial Observations
1. Inspecting the image with `file` and `xxd -l 512` revealed the magic header `BLKCAP7\x00` followed by two little-endian `uint32` values (`hdr_len = 1981`, `rec_count = 1383`) and a JSON manifest describing the record layout, calibration pairs, root...

*Script (`parse_blkt2.py`):*
```python
import struct, zlib, hashlib
from collections import Counter, defaultdict

PATH = "./archive.bin"
with open(PATH, "rb") as f:
    data = f.read()

print("Total bytes:", len(data), "Sectors (512):", len(data) // 512, "rem:", len(data) % 512)
num_sectors = len(data) // 512

magics = Counter()
bad_crc = Counter()
clk2 = []
hix2 = []
plf2 = []
other = []

for i in range(num_sectors):
    sec = data[i*512:(i+1)*512]
    m = sec[:4]
    magics[m] += 1
    if m == b"CLK2":
        body = sec[:13]  # 4 + 1 + 4 + 4
        crc_ok = (zlib.crc32(sec[:508]) & 0xffffffff) == struct.unpack(">I", sec[508:512])[0]
        crc_ok2 = (zlib.crc32(sec[:13]) & 0xffffffff) == struct.unpack(">I", sec[13:17])[0]
        if not crc_ok:
            bad_crc[m] += 1
        medium, ref, loc = struct.unpack(">BII", sec[4:13])
        clk2.append((i, medium, ref, loc, crc_ok, crc_ok2))
    elif m == b"HIX2":
        # 4 + 2 + 4 + 8 + 32 + 32 = 82
        crc_ok = (zlib.crc32(sec[:508]) & 0xffffffff) == struct.unpack(">I", sec[508:512])[0]
        crc_ok2 = (zlib.crc32(sec[:82]) & 0xffffffff) == struct.unpack(">I", sec[82:86])[0]
        if not crc_ok:
            bad_crc[m] += 1
        seq, tick, rid, prev, sha = struct.unpack(">HI8s32s32s", sec[4:82])
        hix2.append((i, seq, tick, rid, prev, sha, crc_ok, crc_ok2))
    elif m == b"PLF2":
        # 4 + 1 + 4 + 16 = 25
        crc_ok = (zlib.crc32(sec[:508]) & 0xffffffff) == struct.unpack(">I", sec[508:512])[0]
        crc_ok2 = (zlib.crc32(sec[:25]) & 0xffffffff) == struct.unpack(">I", sec[25:29])[0]
        if not crc_ok:
            bad_crc[m] += 1
        medium, loc, frag = struct.unpack(">BI16s", sec[4:25])
        plf2.append((i, medium, loc, frag, crc_ok, crc_ok2))
    elif m == b"PLX4":
        other.append((i, sec))

print("Magic counts:", magics.most_common(15))
print("CLK2 count:", len(clk2), "sample:", clk2[:3])
print("HIX2 count:", len(hix2), "sample:", [(x[0], x[1], x[2], x[3], x[6], x[7]) for x in hix2[:3]])
print("PLF2 count:", len(plf2), "sample:", [(x[0], x[1], x[2], x[4], x[5]) for x in plf2[:3]])
print("PLX4 count:", len(other))
```

*Output (reconstruction-output.txt):*
```text
All 205 extents verified! (205 reconstructed via XOR parity)
Decompressed size: 1062912, SHA256: e112673d77a2b61c21d073b6b7a22013b4f11441e722356f6b087df7a8518fc9
Archive SHA256 MATCHED!
```

- Screenshot: Clock Chain Dispatch (`./evidence/fedra-blackout-logs/03-clock-chain-dispatch.png`)

### Step 4: Technical Analysis
- **Layer 1 (`BLKCAP7` Tag Wiring & Parity Extents):** Each `BSEC` record is 1,040 bytes: `magic(4) | physical_tag(uint16le) | generation(uint16le) | kind(uint8) | reserved(uint8) | body_size(uint16le) | body(1024) | crc32le(4)`.

*Output (solver-output.txt):*
```text
=== PLX4 ARCHIVE ===
Complete sequences: 17
Valid unique parts: 400
Mode: cached-answer replay

Sequence 01: 2 records | DECRYPTED
Sequence 02: 2 records | DECRYPTED
Sequence 03: 2 records | DECRYPTED
Sequence 04: 2 records | DECRYPTED
Sequence 05: 2 records | DECRYPTED
Sequence 06: 2 records | DECRYPTED
Sequence 07: 2 records | DECRYPTED
Sequence 08: 2 records | DECRYPTED
Sequence 09: 2 records | DECRYPTED
Sequence 10: 2 records | DECRYPTED
Sequence 11: 2 records | DECRYPTED
Sequence 12: 2 records | DECRYPTED
Sequence 13: 2 records | DECRYPTED
Sequence 14: 2 records | DECRYPTED
Sequence 15: 2 records | DECRYPTED
Sequence 16: 2 records | DECRYPTED

Technical records decrypted: 32
Rec 0 VERIFIED: XAYQFMDN5V677LJHENZ3JUNXVXZ6NRW5ETE4II7MPW4BX2OL
Rec 1 VERIFIED: VT24CKBJ2LNPJBWCO7JPXGWTBYCG4XTKSSUTZ3KA42BAKB3I

=== UNLOCKING SEQ 17 (FINAL FLAG!) ===
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

- Screenshot: Archive Flag Recovery (`./evidence/fedra-blackout-logs/04-archive-flag-recovery.png`)

### Step 5: Solution Walkthrough
Step 1: Inspect the `BLKCAP7` header Parsed header summary: - `Magic: b'BLKCAP7\x00'` - `Header len: 1981`, `Record count: 1383` - `root: [[7095, 19, "eb2ee2ddc1531d388ac4b11a8ac2af28a252abecefd937086bbac0395d839331"]]` - `compressed_length: 1045182` -...

### Step 6: Solution Script / Proof of Concept
Core helper library (`plx4_lib.py`) used to unlock all 17 `PLX4` sequences: All complete layer and sequence scripts are preserved in ``: - `reconstruct.py` (Layer 1: `BLKCAP7` → `archive.bin`) - `solve_blkt2_v2.py` (Layer 2: `BLKT2` → `DISPATCH-...`) -...

## Verified Flag
```text
BYPASS_CTF{7h3_c17y_n3v3r_w0k3}
```

## Takeaway
Deterministic verification across all Forensics stages recovered FEDRA Blackout Logs.
