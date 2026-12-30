import struct
import json
import hashlib
import hmac
import zlib
import numpy as np
from pathlib import Path

raw = Path("Seattle_Subway_Echo.wav").read_bytes()

chunks = {}
pos = 12

while pos+8 <= len(raw):
    tag,n = struct.unpack_from("<4sI",raw,pos)
    chunks[tag] = raw[pos+8:pos+8+n]
    pos += 8+n+(n%2)

cfg = json.loads(chunks[b"bCFG"])
audio = np.frombuffer(chunks[b"data"],dtype="<i2")
audio = audio.astype(np.int64).reshape(-1,2)

token = bytearray()

print("=== INTEGER MIMO DECONVOLUTION ===")

for q in cfg["capture"]["segments"]:
    start = q["start_frame"]
    y = audio[start:start+q["frames"]]

    H = np.zeros((14,2,2),dtype=np.int64)

    assert np.all(y[:14]%100==0)
    assert np.all(y[20:34]%100==0)

    H[:,:,0] = y[:14]//100
    H[:,:,1] = y[20:34]//100

    a,b = H[0,0]
    c,d = H[0,1]

    det = int(a*d-b*c)
    adj = np.array([[d,-b],[-c,a]],dtype=np.int64)

    assert det != 0

    x = np.zeros_like(y)

    for t in range(len(y)):
        r = y[t].copy()

        for delay in range(1,min(t,13)+1):
            r -= H[delay] @ x[t-delay]

        v = adj @ r
        assert np.all(v%det==0)
        x[t] = v//det

    recovered = bytearray()

    for i in range(q["symbol_pairs"]):
        t = q["readout_start"]+i*q["symbol_stride"]
        assert np.all(x[t]%70==0)

        hi,lo = x[t]//70+8

        assert 0<=hi<16 and 0<=lo<16
        recovered.append(int(hi*16+lo))

    token.extend(recovered)

    max_d = max(i for i in range(14) if H[i].any())

    print(f'Seg {q["segment"]:02d}: delay={max_d:2d} det={det:2d} bytes={recovered.hex()}')

token_ascii = token.hex().encode()
key = hashlib.sha256(token_ascii).digest()
nonce = bytes.fromhex(cfg["archive"]["nonce"])
ct = chunks[b"bDAT"]

stream = b"".join(
    hmac.digest(key,nonce+struct.pack(">I",i),"sha256")
    for i in range((len(ct)+31)//32)
)

inner = zlib.decompress(bytes(a^b for a,b in zip(ct,stream)))
digest = hashlib.sha256(inner).hexdigest()

assert len(inner)==cfg["archive"]["bytes"]
assert digest==cfg["archive"]["sha256"]

Path("replay/native_token.txt").write_bytes(token_ascii)
Path("replay/Seattle_Subway_Echo_recovered.wav").write_bytes(inner)

print("\n=== INNER WAV RECOVERY ===")
print("Token length:",len(token_ascii))
print("Decompressed bytes:",len(inner))
print("SHA256:",digest)
print("Archive integrity: VERIFIED")
