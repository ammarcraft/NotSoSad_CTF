import wave
import base64
import zlib
import struct
import numpy as np
from pathlib import Path

p = Path("replay/Seattle_Subway_Echo_recovered.wav")

with wave.open(str(p),"rb") as w:
    y = np.frombuffer(w.readframes(w.getnframes()),dtype="<i2")

assert len(y)%384==0

pairs = []

for block in y.reshape(-1,384):
    spec = np.abs(np.fft.rfft(block))
    low = int(np.argmax(spec[12:20]))+12
    high = int(np.argmax(spec[32:40]))+32
    pairs.append((low,high))

alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
mapping = dict(zip(pairs[:32],alphabet))

assert len(mapping)==32

encoded = "".join(mapping[p] for p in pairs[32:])
dispatch = base64.b32decode(encoded+"="*((-len(encoded))%8))

crc = zlib.crc32(dispatch)

assert crc==2144538797

print("=== DUAL-TONE FSK DEMODULATION ===")
print("Audio samples:",len(y))
print("Symbol blocks:",len(pairs))
print("Unique pilot mappings:",len(mapping))
print("Base32 symbols:",len(encoded))
print("Dispatch CRC32:",crc)
print("CRC32 verification: PASSED")

raw = p.read_bytes()
pos = 12

while pos+8<=len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)

    if tag==b"ecAR":
        archive = raw[pos+8:pos+8+n]

    pos += 8+n+(n%2)

lengths = []
pos = 0

while pos<len(archive):
    n = struct.unpack_from(">I",archive,pos)[0]
    lengths.append(n)
    pos += 4+n

assert pos==len(archive)
assert len(lengths)==19

print("\n=== ENCRYPTED ARCHIVE ===")
print("Encrypted layers:",len(lengths))
print("Encrypted payload bytes:",sum(lengths))

print("\n=== RECOVERED DISPATCH ===")
print(dispatch.decode())

Path("replay/dispatch.txt").write_bytes(dispatch)
