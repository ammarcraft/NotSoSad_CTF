import wave
import struct
import json
import hashlib
from pathlib import Path

p = Path("Seattle_Subway_Echo.wav")
raw = p.read_bytes()

print("=== ORIGINAL WAV ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate())
    print("Bit depth:", w.getsampwidth()*8)
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate())

print("\n=== RIFF CHUNKS ===")

pos = 12
while pos+8 <= len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)
    print(f"{tag.decode():5s} Offset={pos:6d} Size={n}")

    if tag == b"bCFG":
        cfg = json.loads(raw[pos+8:pos+8+n])
        Path("replay/bCFG.json").write_text(json.dumps(cfg,indent=2))

    pos += 8+n+(n%2)

print("\n=== HIDDEN CAPTURE CONFIGURATION ===")
print("Segments:",len(cfg["capture"]["segments"]))
print("Frames per segment:",cfg["capture"]["segments"][0]["frames"])
print("Archive chunk:",cfg["archive_chunk"])
print("Expected inner WAV size:",cfg["archive"]["bytes"])
print("Metadata extraction: PASSED")
