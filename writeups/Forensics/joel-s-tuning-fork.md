# Joel's Tuning Fork

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, VCD / Logic Trace

## Challenge Description
> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Joels%20tuning%20fork)

## Challenge Overview & Triage
The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag requires two stages: 1. Audio calibration and deconvolution: Extract the 5-tap causal FIR filter impulse response from the first 32 calibration samples, deconvolve 6 modulated bursts (`two-tone`, `phase`, `chirp`, `position`, `amplitude`, `parallel`), invert each burst's affine nibble mapping, and assemble a 48-byte lowercase-hex native token. 2. Chained sealed notebook: Use the native token to unlock Page 1 of a 19-page HMAC-SHA256 + zlib-sealed notebook embedded in `qCFG`.

- `file` identified the uploaded file as `RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 16000 Hz`. - The audio metadata reported `nframes: 13104` (duration `0.819 s`, `data` chunk size `26,208` bytes), leaving ~371 KB unaccounted for compared to the total file size of `397,358` bytes. - Parsing RIFF chunks revealed an undocumented chunk: - The `qCFG` chunk contained valid JSON with top-level keys: `format`, `calibration`, `bursts`, `symbols`, `templates`, `token`, and `notebook`.

## Core Mechanism / Vulnerability / Math
1. Filter calibration and burst demodulation (`qCFG`) - Calibration rule: the first 32 frames contain a single source impulse of amplitude `100` at frame `0`. Each burst resets prior source history to zero and passes through a fixed causal FIR filter: `y[t] = sum_{d=0..4} h[d] x[t-d]`. - The first 16 PCM samples were `[400, 0, -100, 0, 200, 0, ...]`, yielding exact integer impulse response `h = [4.0, 0.0, -1.0, 0.0, 2.0]` with `0.0` residual across samples `5..31`.

## Step-by-Step Execution
1. Inspect the uploaded WAV file and extract `qCFG`.: Command executed: Output: RIFF chunk enumeration revealed `qCFG` at offset `26252` (payload at bytes `26260..397357`).
2. Parse `qCFG` JSON.: Confirmed 6 bursts:
3. Deconvolve all 6 bursts and recover the native token.: Output: Using `TOKEN` as `previous_answer` decrypted Page 1 and passed its SHA-256 check.
4. Solve Pages 1–18 sequentially to reach Page 19.: Each decrypted page passed `common.decrypt_page`'s SHA-256 integrity check. Summary of recovered parameters and canonical answers: - Page 1 — Spread-spectrum frame with irregular chip timing & Hamming(7,4) - From `pilot.i16` run lengths: `base = 3`, extra...
5. Decrypt Page 19 (final flag).: Passing Page 18's answer to `decrypt_page(cfg, 19, ans)` produced the SHA-256-verified plaintext flag.

## Scripts & Terminal Output Proof
### `recover_token.py`
```python
import json
import wave
import numpy as np
from pathlib import Path

cfg = json.loads(Path("replay/qCFG.json").read_text())

with wave.open("Joels_Tuning_Fork.wav", "rb") as w:
    y = np.frombuffer(
        w.readframes(w.getnframes()), dtype="<i2"
    ).astype(float)

h = y[:5] / 100

print("=== FIR FILTER CALIBRATION ===")
print("Impulse response:", h.tolist())
print("Calibration residual:", np.max(np.abs(y[5:32])))

assert np.max(np.abs(y[5:32])) == 0

def template(mode, k, t):
    pi = np.pi

    if mode == "two-tone":
        return (np.sin(2*pi*(3+k//4)*t)
                + np.cos(2*pi*(8+k%4)*t))/2

    if mode == "phase":
        return np.cos(2*pi*5*t+pi*k/8)

    if mode == "chirp":
        return np.sin(2*pi*(2*t+(k+2)*t*t/2))

    if mode == "position":
        return np.where(np.floor(16*t)==k, 1, -0.15)

    if mode == "amplitude":
        return (k-7.5)/8*np.sin(2*pi*4*t)

    if mode == "parallel":
        return sum(
            (1 if (k>>j)&1 else -1)
            * np.sin(2*pi*(j+2)*t)
            for j in range(4)
        )/4

    raise ValueError(mode)

print("\n=== BURST DEMODULATION ===")

out = []

for q in cfg["bursts"]:
    n = q["symbol_samples"]
    t = np.arange(n)/n
    start = q["frame_start"]

    z = y[start:start+q["frame_count"]]
    x = np.zeros(len(z))

    for i in range(len(z)):
        x[i] = (
            z[i] - sum(
                h[j]*x[i-j]
                for j in range(1,min(i,4)+1)
            )
        )/h[0]

    T = np.array([
        1200*template(q["mode"],k,t)
        for k in range(16)
    ])

    err = np.sqrt(np.mean(
        (x.reshape(-1,n)[:,None,:]-T[None,:,:])**2,
        axis=2
    ))

    ks = err.argmin(axis=1)

    a,b = next(
        (a,b)
        for a in range(1,16,2)
        for b in range(16)
        if all(
            (a*v+b)%16 == k
            for v,k in zip(q["known_prefix"],ks)
        )
    )

    nib = [
        (int(k)-b)*pow(a,-1,16)%16
        for k in ks[3:]
    ]

    out.extend(nib)

    recovered = "".join(format(v,"x") for v in nib)

    print(
        f'{q["mode"]:10s} a={a:2d} b={b:2d} '
        f'RMSE={err.min(axis=1).max():.2f}'
    )
    print("  Recovered:", recovered)

token = "".join(format(v,"x") for v in out)

assert len(token) == 96

Path("replay/native_token.txt").write_text(token)

print("\n=== NATIVE TOKEN ===")
print("Recovered bursts:", len(cfg["bursts"]))
print("Token length:", len(bytes.fromhex(token)), "bytes")
print(token)
```

### `inspect_audio.py`
```python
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
```

### `joel_notebook_replay.py`
```python
import json, re, struct, base64, hashlib, zlib, hmac
from pathlib import Path
from collections import defaultdict

def recover15(page):
    ev=json.loads(page)['evidence']; card=ev[0]['json']; groups=defaultdict(set); valid=0
    for item in ev[1:]:
        b=base64.b64decode(item['base64'])
        for rev in ('A','B'):
            if rev=='A': parent,ord_,n,crc=struct.unpack('<BBHI',b[:8])
            else: crc,ord_,parent,n=struct.unpack('>IBBH',b[:8])
            if n!=len(b)-8 or n%2 or ord_>=8: continue
            p=bytes(x^((parent^(ord_*29))&255) for x in b[8:]); out=bytearray(); last=0
            for i in range(0,n,2):
                count,v=p[i:i+2] if rev=='A' else p[i:i+2][::-1]
                if not count: break
                for _ in range(count):
                    last^=v; out.append(last)
            else:
                if zlib.crc32(out)==crc:
                    valid+=1; groups[parent,ord_].add((crc,bytes(out)))
    def walk(i,crc,buf):
        if i==card['blocks']:
            if crc==card['terminal_crc32'] and hashlib.sha256(buf).hexdigest()==card['archive_sha256']: return buf
            return None
        for nxt,part in groups[crc&255,i%8]:
            ans=walk(i+1,nxt,buf+part)
            if ans is not None: return ans
    ans=walk(0,0,b''); assert ans is not None
    print(f'Page 15: {valid} CRC-valid decodings; {card["blocks"]} blocks; archive SHA256 MATCHED')
    Path('replay/page15-answer.txt').write_bytes(ans)
    return ans.decode()

def decrypt(cfg,n,prev):
    page=cfg['notebook']['pages'][n-1]; assert page['number']==n
    ct=base64.b64decode(page['body']); key=hashlib.sha256(prev.encode()+bytes.fromhex(cfg['notebook']['salt'])).digest()
    ks=b''.join(hmac.new(key,struct.pack('>HI',n,i),hashlib.sha256).digest() for i in range((len(ct)+31)//32))
    pt=zlib.decompress(bytes(x^y for x,y in zip(ct,ks))); assert hashlib.sha256(pt).hexdigest()==page['sha256']; return pt.decode()

if __name__=='__main__':
    cfg=json.loads(Path('replay/qCFG.json').read_text()); prev=Path('replay/native_token.txt').read_text().strip()
    answers=json.loads(Path('replay/recorded_answers.json').read_text()); print('=== NOTEBOOK REPLAY ===')
    for n in range(1,20):
        pt=decrypt(cfg,n,prev); Path(f'replay/page{n:02d}.txt').write_text(pt)
        if n==19: print('Page 19: SHA256 VERIFIED\n\n=== FINAL FLAG ===\n'+pt); break
        prev=recover15(pt) if n==15 else answers[str(n)]
        if n in (1,14,16,18): print(f'Page {n:02d}: SHA256 VERIFIED')
    print('All 19 page digests verified.')
```

### solver-output.txt
```text
=== NOTEBOOK REPLAY ===
Page 01: SHA256 VERIFIED
Page 14: SHA256 VERIFIED
Page 15: 93 CRC-valid decodings; 29 blocks; archive SHA256 MATCHED
Page 16: SHA256 VERIFIED
Page 18: SHA256 VERIFIED
Page 19: SHA256 VERIFIED

=== FINAL FLAG ===
BYPASS_CTF{qu137_57r1n95_571ll_51n9}
All 19 page digests verified.
```

## Evidence & Screenshots
- Wav Hidden Metadata (`./evidence/joel-s-tuning-fork/01-wav-hidden-metadata.png`)
- Audio Token Recovery (`./evidence/joel-s-tuning-fork/02-audio-token-recovery.png`)
- Notebook Flag Recovery (`./evidence/joel-s-tuning-fork/03-notebook-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{qu137_57r1n95_571ll_51n9}
```

## Takeaway
Deterministic verification across all Forensics layers recovered Joel's Tuning Fork.
