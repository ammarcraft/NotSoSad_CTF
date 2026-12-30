import hashlib
import struct
import json
from pathlib import Path

b = Path("Jackson_Gatekeeper.bin").read_bytes()
assert b[:7] == b"JGATE4\x00"

n = struct.unpack_from("<I", b, 7)[0]
doc = json.loads(b[11:11+n])
code = b[11+n:]

print("=== JACKSON GATEKEEPER ===")
print("Magic:", b[:7])
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())
print("Manifest:", n, "bytes")
print("Bytecode:", len(code), "bytes")
print("VM modules:", len(doc["modules"]))
print("Notebook pages:", len(doc["notebook"]["pages"]))
print("Container parsed successfully.")
