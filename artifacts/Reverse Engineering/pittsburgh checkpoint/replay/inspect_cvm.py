import hashlib
import struct
import json
from pathlib import Path

b = Path("Pittsburgh_Checkpoint.cvm").read_bytes()
assert b[:4] == b"CVM9"

n = struct.unpack_from("<I", b, 4)[0]
doc = json.loads(b[8:8+n])

print("=== PITTSBURGH CHECKPOINT ===")
print("Magic:", b[:4])
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())
print("JSON header:", n, "bytes")
print("VM modules:", len(doc["modules"]))
print("Programs:", sum(len(m["programs"]) for m in doc["modules"]))
print("Bytecode:", doc["bytecode_length"], "bytes")
print("Container parsed successfully.")
