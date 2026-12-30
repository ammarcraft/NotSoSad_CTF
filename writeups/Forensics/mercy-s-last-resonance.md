# Mercy's Last Resonance

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, VCD / Logic Trace, DSP / Audio

## Challenge Description
> **150** In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/mercys%20last%20resonance)

## Triage & Core Vulnerability Summary
`Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic error-correction, graph routing, modular constraint optimization, and lattice cryptanalysis pipeline. The first 137.2 seconds (`3,292,800` frames) encode a zlib-compressed JSON specification across 980 Reed–Solomon–protected chirp pages.

1. Extracting `Mercys_Last_Resonance.wav.tar.gz` produced `Mercys_Last_Resonance.wav` (`21,206,522` bytes). 2. Inspecting the WAV header revealed: - **Channels:** 2 (stereo) - **Sample width:** 2 bytes (signed PCM16, little-endian) - **Sample rate:** `24000` Hz - **Total frames:** `5,301,360` (`220.89` seconds) - **Custom RIFF chunk:** `MRCY` (size `1,029` bytes at offset `44`), containing a JSON object (`"station": "MERCY / SLC / diagnostic sweep archive"`) with a `"register"` specification and `"capture_offset_frames": 3292800`. 3.

**Core Mechanism:** The challenge consists of five sequential layers, each verified cryptographically or algebraically before proceeding to the next: 1. **Chirp-Modulated Register & Reed–Solomon (F_257):** Each of the 980 pages contains 35 symbols of 96 frames (`3,360` frames/page). Symbols `0..256` are encoded as linear frequency chirps z[n] = A exp(iphi[n]) with phi[n+1]-phi[n] = frac2pi24000(700 + 320a + 250b· n/96) where textsymbol = 17a + b.

## Chronological Investigation & Execution
### Step 1: Extract the archive and inspect the WAV structure and `MRCY` RIFF chunk.
Inspecting the RIFF chunks with Python revealed the `MRCY` chunk containing the register parameters (`sample_rate: 24000`, `symbol_frames: 96`, `symbols_per_page: 35`, `page_count: 980`, `field: 257`, `compressed_bytes: 23514`, `capture_offset_frames: 3292800`).

```bash
mkdir -p mercy && tar -tzvf media_1798298015932_a388ea42.gz && tar -xzvf media_1798298015932_a388ea42.gz -C mercy && ls -la mercy
```

- Screenshot: Wav Register Inspection (`./evidence/mercy-s-last-resonance/01-wav-register-inspection.png`)

### Step 2: Demodulate the 980 pages and decode the zlib-compressed archive metadata.
Running `python3 mercy/decode_pages.py` correlated all 980 pages against the 257 chirp templates, repaired up to 4 errors per page via Berlekamp–Welch over F_257, and decompressed `mercy/decoded_payload.bin`:

*Output (Step Output):*
```text
Decoded 980 pages! total_errs=2472, max_errs=4
   Decompressed 39314 bytes!
```

- Screenshot: Chirp Reed Solomon Decoding (`./evidence/mercy-s-last-resonance/02-chirp-reed-solomon-decoding.png`)

### Step 3: Synchronize, calibrate, and deconvolve all 240 MIMO passes.
Running `python3 mercy/solve_mimo.py` recovered the wiring, lag, `(bank, receiver)` address, and 3-tap channel matrices for all 240 passes, then solved for the 8 integer-IQ source signals per bank (`mercy/sources.npy`):

*Output (Step Output):*
```text
All 240 passes (24 banks x 10 receivers) synced and calibrated!
     Bank 5 done, max_resid so far = 0.000000e+00
     Bank 11 done, max_resid so far = 0.000000e+00
     Bank 17 done, max_resid so far = 0.000000e+00
     Bank 23 done, max_resid so far = 0.000000e+00
   All 24 banks deconvolved! Overall max_resid = 0.000000e+00
```

- Screenshot: Mimo Signal Deconvolution (`./evidence/mercy-s-last-resonance/03-mimo-signal-deconvolution.png`)

### Step 4: Recover polynomial numerators, verify intersection pairs, and decrypt `sealed_audit`.
`python3 mercy/recover_polys.py` verified that every bank's lattice-quantized polynomials matched `max_dev <= 0.010` and produced exactly 4 valid intersection pairs. Running `python3 mercy/solve_route.py` found the unique route from `start = 2` to `finish = 1` and decrypted `sealed_audit` (`mercy/audit.json`):

*Output (Step Output):*
```text
Found 1 valid route(s)!
   Solution 0: sha256=f169778fc446cb6a0afe4dca416fe79f2cbda036ba044d6dc52847eaec2d8007 (match=True)
```

- Screenshot: Polynomial Route Phase Audit (`./evidence/mercy-s-last-resonance/04-polynomial-route-phase-audit.png`)

### Step 5: Solve the cross-bank phase audit DP and decrypt `sealed_polarity_ledger`.
Running `python3 mercy/solve_audit.py` found the optimal equation index per bank with weighted disagreement `48` and decrypted `sealed_polarity_ledger`:

*Output (Step Output):*
```text
max bank span in audit rows: 2
   Best weighted disagreement: 48 (expected 48)
   Best sequence: (6, 7, 1, 5, 4, 5, 2, 4, 7, 6, 3, 6, 7, 0, 7, 3, 4, 0, 1, 0, 1, 1, 0, 7)
   Ledger sha256=4991766f21839767dc3f7f592b8e8843f1768a59778440513f51e7fd5d0aee59 (match=True)
```

- Screenshot: Lll Flag Recovery (`./evidence/mercy-s-last-resonance/05-lll-flag-recovery.png`)

### Step 6: Solve the 56-item subset-sum via LLL and decrypt `final_envelope`.
After exporting the 56 edge records and weights to `mercy/subset.json`, running `python3 mercy/solve_final.py` (`mpmath` LLL with `delta=0.75, dps=70, N_scale=1024`) recovered the polarity bits and decrypted the flag:

*Script (`inspect_audio.py`):*
```python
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
```

*Output (Step Output):*
```text
Bits: 11010110001111100011010011001010111010000010001010001011
   Final sha256=6f59be620a25ce6648410557097a06d1c402785a7826034feb74a1e996e432e5 (match=True)
   FLAG: BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
```

## Verified Flag
```text
BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Mercy's Last Resonance.
