import wave
import struct
import json
import hashlib
from pathlib import Path

p = Path("Mercys_Last_Resonance.wav")
raw = p.read_bytes()

print("=== ORIGINAL AUDIO ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate(), "Hz")
    print("Bit depth:", w.getsampwidth()*8)
    print("Total frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate(), "seconds")

print("\n=== RIFF CHUNKS ===")

pos = 12
cfg = None

while pos+8 <= len(raw):
    tag, size = struct.unpack_from("<4sI", raw, pos)
    print(f"{tag.decode(errors='replace'):5s} | Offset {pos} | {size} bytes")

    if tag == b"MRCY":
        payload = raw[pos+8:pos+8+size]
        cfg = json.loads(payload)
        Path("replay/MRCY.json").write_bytes(payload)

    pos += 8+size+(size%2)

assert cfg is not None

print("\n=== HIDDEN MRCY REGISTER ===")
print("Station:", cfg.get("station"))
reg = cfg["register"]

for k in ("symbol_frames", "symbols_per_page",
          "page_count", "field", "compressed_bytes"):
    print(f"{k}: {reg.get(k)}")

print("Capture offset:", cfg.get("capture_offset_frames"))
print("Metadata extraction: PASSED")
