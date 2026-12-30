import csv
import json
import hashlib
from collections import Counter
from pathlib import Path

csv.field_size_limit(10000000)

p = Path("WLF_Roll_Call.csv")
raw = p.read_bytes()

with p.open(newline="") as f:
    rows = list(csv.DictReader(f))

counts = Counter(r["type"] for r in rows)

register = next(
    json.loads(r["data"])
    for r in rows if r["type"] == "register"
)

first = next(
    json.loads(r["data"])
    for r in rows if r["type"] == "district"
)

archive = next(
    json.loads(r["data"])
    for r in rows if r["type"] == "archive"
)

print("=== CHALLENGE ARTIFACT ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("CSV rows:",len(rows))

print("\n=== RECORD DISTRIBUTION ===")
for name,count in counts.items():
    print(f"{name:15s}: {count}")

print("\n=== STAGE 1 ===")
print("First puzzle:",first["district"])
print("Logic puzzles:",counts["sealed"])
print("Key: SHA256(canonical JSON)")
print("Stream: keyed BLAKE2b")
print("Integrity: SHA256")

print("\n=== EMBEDDED ARCHIVE ===")
print("Filename:",archive["filename"])
print("Expected bytes:",archive["bytes"])
print("Stream: HMAC-SHA256")
print("Compression: zlib")
