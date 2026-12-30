# The Drawer Ledger

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver

## Challenge Description
> Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Steganography/the-drawer-ledger/The_Drawer_Ledger%20%281%29.png)

## Triage & Core Vulnerability Summary
Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

**Core Mechanism:** Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

## Chronological Investigation & Execution
### Step 1: The Drawer Ledger
Palette-Alias Steganography, Permutation Recovery, DRWR SAT Solving & RM(4,10) Reed-Muller Majority-Logic Decoding

### Step 2: Executive Summary & Threat/Puzzle Model
The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEND.

### Step 3: Step-by-Step Technical Walkthrough
4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout Because each of the 64 RGB colors appears 4 times in PLTE, every pixel's palette index maps deterministically to one of 4 global ink classes (0..3) of 64 indices each without altering the rendered RGB image.

## Verified Flag
```text
BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}
```

## Takeaway
Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution. Canonical Re-encoding: Re-encode untrusted PNGs into fresh RGB/RGBA buffers to eliminate palette-index side channels.
