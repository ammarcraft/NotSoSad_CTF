# The Drawer Ledger

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver

## Objective
The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEND. The covert channel exploits palette aliasing: all 256 PLTE entries collapse to just 64 unique RGB colors, each duplicated 4 times. By partitioning the 256 palette indices into 4 global ink classes of 64 indices, the image renders identical visual pixels while encoding 2 bits per pixel (base-4) across structured sub-regions. Decoding requires reading an 8×8-cell (288×288) instruction grid, inverting row/column permutations anchored by a 16×16 SHA-256 block, unshuffling a 192×192 base-4 rail into inner_raw.bin (DRWR), solving a combinatorial grid-cost SAT instance (minimum_cost = 467324), and decoding three affine-indexed 1024-bit Reed-Muller RM(4,10) views.

## Triage & Recon
Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis reveals the exact 64×4 alias structure:

## Core Approach
4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout
Because each of the 64 RGB colors appears 4 times in PLTE, every pixel's palette index maps deterministically to one of 4 global ink classes (0..3) of 64 indices each without altering the rendered RGB image. Examining the 2304×2304 canvas as an 8×8-cell grid (288×288 cells) reveals embedded bitmap readout instructions specifying the coordinate geometry and extraction order.
4.2 208×208 Block at (78, 40), SHA-256 Anchor & 192×192 Base-4 Rail Unshuffling

## Key Steps
1. Executive Summary & Threat/Puzzle Model: The Drawer Ledger conceals a multi-layer cryptographic archive inside an apparently normal 2304×2304 paletted PNG (color_type = 3, bit_depth = 8) with zero trailing bytes after IEN
2. Artifact Triage & Container/Filesystem Forensics: Direct inspection of D:\CTF\BypassCTF\drawer\The_Drawer_Ledger (1).png confirms an unmodified PNG container with standard chunk ordering and zero post-IEND data. Palette analysis r
3. Step-by-Step Technical Walkthrough: 4.1 Palette Aliasing & 8×8-Cell Grid (288×288) Readout
4. Visual Evidence & Screenshot Integration: Figure 4.1 — Original Carrier Image (The_Drawer_Ledger (1).png, 2304×2304, 64 unique RGB colors × 4 aliases).
5. Remediation & Defensive Takeaways: Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution.

## Verified Flag
```text
BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}
```

## Takeaway
Palette Deduplication: Canonicalize indexed PNG palettes by deduplicating identical RGB entries and remapping pixel indices before distribution.
Canonical Re-encoding: Re-encode untrusted PNGs into fresh RGB/RGBA buffers to eliminate palette-index side channels.
