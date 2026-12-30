# Joel's Tuning Fork

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Reed-Solomon / ECC, RANSAC, VCD / Logic Trace

## Challenge Description
> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Forensics/Joels%20tuning%20fork/Joels_Tuning_Fork.wav)

## Triage & Core Vulnerability Summary
The challenge provides a mono 16-bit PCM WAV file whose `RIFF` container hides a custom `qCFG` metadata chunk (371,097 bytes). Recovering the flag requires two stages: 1. **Audio calibration and deconvolution:** Extract the 5-tap causal FIR filter impulse response from the first 32 calibration samples, deconvolve 6 modulated bursts (`two-tone`, `phase`, `chirp`, `position`, `amplitude`, `parallel`), invert each burst's affine nibble mapping, and assemble a 48-byte lowercase-hex native token. 2.

- `file` identified the uploaded file as `RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 16000 Hz`. - The audio metadata reported `nframes: 13104` (duration `0.819 s`, `data` chunk size `26,208` bytes), leaving ~371 KB unaccounted for compared to the total file size of `397,358` bytes. - Parsing RIFF chunks revealed an undocumented chunk: - The `qCFG` chunk contained valid JSON with top-level keys: `format`, `calibration`, `bursts`, `symbols`, `templates`, `token`, and `notebook`.

**Core Mechanism:** 1. **Filter calibration and burst demodulation (`qCFG`)** - Calibration rule: the first 32 frames contain a single source impulse of amplitude `100` at frame `0`. Each burst resets prior source history to zero and passes through a fixed causal FIR filter: `y[t] = sum_{d=0..4} h[d] * x[t-d]`. - The first 16 PCM samples were `[400, 0, -100, 0, 200, 0, ...]`, yielding exact integer impulse response `h = [4.0, 0.0, -1.0, 0.0, 2.0]` with `0.0` residual across samples `5..31`.

## Chronological Investigation & Execution
### Step 1: Inspect the uploaded WAV file and extract `qCFG`.
Command executed: Output: RIFF chunk enumeration revealed `qCFG` at offset `26252` (payload at bytes `26260..397357`).

```bash
ls -la .user_uploaded && file *
```

- Screenshot: Wav Hidden Metadata (`./evidence/joel-s-tuning-fork/01-wav-hidden-metadata.png`)

### Step 2: Parse `qCFG` JSON.
Confirmed 6 bursts:

- Screenshot: Audio Token Recovery (`./evidence/joel-s-tuning-fork/02-audio-token-recovery.png`)

### Step 3: Deconvolve all 6 bursts and recover the native token.
Output: Using `TOKEN` as `previous_answer` decrypted Page 1 and passed its SHA-256 check.

- Screenshot: Notebook Flag Recovery (`./evidence/joel-s-tuning-fork/03-notebook-flag-recovery.png`)

### Step 4: Solve Pages 1–18 sequentially to reach Page 19.
Each decrypted page passed `common.decrypt_page`'s SHA-256 integrity check. Summary of recovered parameters and canonical answers: - **Page 1 — Spread-spectrum frame with irregular chip timing & Hamming(7,4)** - From `pilot.i16` run lengths: `base = 3`, extra sample period `p = 19`.

### Step 5: Decrypt Page 19 (final flag).
Passing Page 18's answer to `decrypt_page(cfg, 19, ans)` produced the SHA-256-verified plaintext flag.

*Script (`recover_token.py`):*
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

## Verified Flag
```text
BYPASS_CTF{qu137_57r1n95_571ll_51n9}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Joel's Tuning Fork.
