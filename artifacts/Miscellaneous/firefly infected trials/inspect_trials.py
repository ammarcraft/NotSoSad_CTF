import json
import hashlib
from pathlib import Path

p = Path("Firefly_Infected_Trials.json")
raw = p.read_bytes()
d = json.loads(raw)

first = d["first_experiment"]
bench = first["data"]
pages = d["sealed_experiments"]

print("=== CHALLENGE ARTIFACT ===")
print("Title:", d["title"])
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

print("\n=== INITIAL LOGIC GATE BENCH ===")
print("Record:", first["id"])
print("Type:", first["record"])
print("Primary inputs:", bench["input_count"])
print("Unknown gates:", len(bench["wires"]))
print("Recorded trace rows:", len(bench["trace"]))
print("Candidate gates: AND OR XOR NAND NOR XNOR")

print("\n=== CHAINED RECORD STRUCTURE ===")
print("Unsealed experiments: 1")
print("Sealed experiments:", len(pages))
print("Total outer records:", len(pages)+1)
print("Key derivation: SHA256(canonical JSON)")
print("Stream generation: SHA3-256")
print("Integrity verification: SHA256")
print("Sealed archive: PRESENT")
