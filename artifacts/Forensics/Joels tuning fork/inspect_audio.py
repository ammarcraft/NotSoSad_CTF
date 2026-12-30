import wave, struct, json, hashlib
from pathlib import Path

p = Path("Joels_Tuning_Fork.wav")
raw = p.read_bytes()

print("=== ORIGINAL AUDIO ===")
print("Filename:", p.name)
print("File size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())

with wave.open(str(p), "rb") as w:
    print("Channels:", w.getnchannels())
    print("Sample rate:", w.getframerate(), "Hz")
    print("Bit depth:", w.getsampwidth()*8)
    print("Frames:", w.getnframes())
    print("Duration:", w.getnframes()/w.getframerate(), "seconds")

print("\n=== RIFF CHUNK ANALYSIS ===")
pos = 12

while pos+8 <= len(raw):
    tag, size = struct.unpack_from("<4sI", raw, pos)
    print(f"Offset {pos:6d}: {tag.decode()} | {size} bytes")

    if tag == b"qCFG":
        payload = raw[pos+8:pos+8+size]
        cfg = json.loads(payload)
        Path("replay/qCFG.json").write_bytes(payload)

    pos += 8+size+(size%2)

print("\n=== HIDDEN METADATA ===")
print("JSON keys:", list(cfg))
print("Modulated bursts:", len(cfg["bursts"]))
print("Sealed notebook pages:", len(cfg["notebook"]["pages"]))
print("Extracted: replay/qCFG.json")
