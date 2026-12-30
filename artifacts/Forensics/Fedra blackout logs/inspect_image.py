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
