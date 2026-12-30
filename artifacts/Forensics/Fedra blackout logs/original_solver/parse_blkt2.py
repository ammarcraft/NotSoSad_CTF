import struct, zlib, hashlib
from collections import Counter, defaultdict

PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/4b939c26-164a-4afe-875f-45e7d89d202d/scratch/archive.bin"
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
