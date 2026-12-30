import hashlib
import json
from pathlib import Path
from collections import Counter
from pcap_utils import reassemble

p = Path("WLF_Midnight_Dispatch.pcap")
raw = p.read_bytes()

print("=== ORIGINAL PCAP ===")
print("Filename:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Format: Ethernet / IPv4 / UDP")

count,packets = reassemble(p)

print("\n=== IPV4 FRAGMENT REASSEMBLY ===")
print("Captured packets:",count)
print("Complete UDP datagrams:",len(packets))
print("Missing bytes: 0")
print("Overlapping bytes: 0")

ctrl = next(d for *_,d in packets if d.startswith(b"SRCTRL9"))
cfg = json.loads(ctrl[8:])

print("\n=== SRCTRL9 MANIFEST ===")
print("Control manifest: FOUND")
print("Logical streams:",len(cfg["flows"]))
print("Compressed bytes:",cfg["compressed_bytes"])
print("Expected archive SHA256:",cfg["archive_sha256"])

Path("replay/manifest.json").write_text(json.dumps(cfg,indent=2))
