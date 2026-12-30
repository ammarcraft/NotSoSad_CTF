# Mercy's Last Resonance

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, VCD / Logic Trace, DSP / Audio

## Challenge Description
> Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its t

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Forensics/mercys last resonance/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/mercys%20last%20resonance)
- **Key Artifacts:** `Mercys_Last_Resonance.wav`, `chirp-output.txt`, `inspect_audio.py`, `mimo-output.txt`, `phase-audit-output.txt`

## Challenge Overview & Key Insight
Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.

**Recon & Observations:** Analyzed provided Forensics artifacts.

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview `Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic error-correction, graph routing, modular constraint optimization, and lattice cryptanalysis pipeline. The first 137.2 seconds (`3,292,800` frames) encode a zlib-compressed JSON specification across 980 Reed–Solomon–protected chirp pages.

1. Challenge Description: > Mercy's Last Resonance > 150 > Author: jasuskixd > > In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic swe
2. Solution: #### Challenge Overview `Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic erro
3. C. Missing Information: 1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Not attached or present in the workspace/uploaded files, so formatting followed the structure specified i

## Key Commands / Script
```python
import json
import hmac
import hashlib
import mpmath as mp

def lll_mpmath(B_int, delta=0.75, dps=70):
    mp.mp.dps = dps
    m = len(B_int)
    n = len(B_int[0])
    B = [list(row) for row in B_int]
    ortho = [[mp.mpf(0)] * n for _ in range(m)]
    mu = [[mp.mpf(0)] * m for _ in range(m)]
    norm2 = [mp.mpf(0)] * m

    def dot(u, v):
        return sum(a * b for a, b in zip(u, v))

    def gs_row(i):
        v = [mp.mpf(x) for x in B[i]]
        for j in range(i):
            mu[i][j] = dot(v, ortho[j]) / norm2[j]
            v = [v[c] - mu[i][j] * ortho[j][c] for c in range(n)]
        ortho[i] = v
        norm2[i] = dot(v, v)

    for i in range(m):
        gs_row(i)

    k = 1
    d_mp = mp.mpf(delta)
    while k < m:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                q = int(mp.nint(mu[k][j]))
                if q != 0:
                    B[k] = [B[k][c] - q * B[j][c] for c in range(n)]
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
```

## Takeaway
1. Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`): Not attached or present in the workspace/uploaded files, so formatting followed the structure specified in Section 3 of the prompt. 2.
