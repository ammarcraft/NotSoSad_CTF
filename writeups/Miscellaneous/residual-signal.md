# Residual Signal

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, DSP / Audio, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> Hidden directly on the Bypass CTF event homepage behind a custom 18px scrollbar (`#rail`), a 32×8192 RGBA strip (`/art/streak.png`) conceals a multi-stage steganographic and DSP archive. Separate the hidden asset from atmospheric UI decoys, decode its 2-LSB ledger and boustrophedon pixel stream, and reconstruct the underlying signal to recover the flag.

File: Event-homepage web asset (no standalone download)

## Triage & Core Vulnerability Summary
Residual Signal spans Web triage, image steganography, and DSP forensics starting directly on the event homepage (no standalone challenge download). While theme assets (`/event-2612/forest.png`, `bypass-menu.mp3`, `scene*.webp`) and interactive routes (`/confirm?low=init`) act as decoys, `event-2612_rail.js` updates `--fill` on `#rail` as the page scrolls while `art_rail.css` paints `url(/art/streak.png)` across a narrow 18 px strip—hiding a 32×8192 RGBA matrix in plain sight.

**Core Mechanism:** The decode pipeline progresses through three core layers: (1) Stage 1 reads the PNG `tEXt` Description hint and extracts rows `y=0..127` Blue-channel 2-LSB dibits into a 1,024-byte ledger; (2) Stage 1B traverses rows `y=128..8191` in a boustrophedon walk (`start_x = sum(alpha[x, y]) % 32`, east on even rows, west on odd rows) cycling continuously `R -> G -> B` 2-LSB + delta-decoding into a 64,512-byte `CLEAR` payload; and (3) 16-track tape reassembly followed by a 256-point Hann STFT reveals the flag.

## Chronological Investigation & Execution
### Step 1: Web Triage & Decoy Elimination
Inspect the homepage DOM and stylesheets to separate standard CTFd/theme assets (`/event-2612/*`, `/confirm?low=init`) from the custom `#rail` scrollbar controlled by `event-2612_rail.js` and `art_rail.css`, isolating `/art/streak.png` (32×8192 RGBA).

### Step 2: Stage 1 — PNG tEXt Hint & Blue 2-LSB Ledger
Inspect the PNG `tEXt` Description chunk pointing to the upper 128-row ledger (`y = 0..127`). Extract the two least-significant bits of the Blue channel (`px[x, y][2] & 3`) in row-major order, packing 4 dibits per byte to recover the 1,024-byte decoding specification.

### Step 3: Stage 1B — Boustrophedon Walk & Delta-Decode
Traverse rows `y = 128..8191` (258,048 pixels = 64,512 bytes) starting at `start_x = sum(alpha[x, y] for x in 0..31) % 32`, walking east (`+1 mod 32`) on even rows and west (`-1 mod 32`) on odd rows while cycling 2-LSB channels continuously `R -> G -> B` (packing weights 64, 16, 4, 1) to recover the `WIRE` stream and delta-decode to `CLEAR`.

### Step 4: 16-Track Tape Reassembly & 256-Point Hann STFT
Reassemble the 16-track tape payload from the decoded stream and compute a 256-point Hann short-time Fourier transform (STFT) to surface the hidden signal and confirm the flag.

## Verified Flag
```text
BYPASS_CTF{DUSK_F4LLS_TW1CE}
```

## Takeaway
Unusual CSS UI strips like custom scrollbars can hide full high-resolution RGBA steganographic carriers in plain sight—always inspect every non-standard asset referenced by page stylesheets and JS.
