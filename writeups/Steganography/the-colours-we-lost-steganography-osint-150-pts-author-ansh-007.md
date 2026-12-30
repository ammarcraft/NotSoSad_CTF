# The Colours We Lost (Steganography + OSINT, 150 pts, Author: ANSH-007)

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** LSB / Stego, Heap / ROP Pwn, Geolocation / OSINT, SAT / Z3 Solver

## Objective
The Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common operational pitfall: chat-attached JPEG copies undergo lossy re-encoding (4:2:0 chroma subsampling, stripped EXIF/APP markers), which destroys bit-plane 0 payloads. Inspecting the untouched lossless original D:\Downloads\The_Colours_We_Lost.png (1,296,425 bytes, 1920×1080 RGB PNG) in read-only mode reveals three words hidden in bit plane 0 across the R, G, and B channels (///ironic.parties.soggy), which geocode to 18.606929, 73.8751 and round to 3 decimal places for the verified flag BYPASS_CTF{18.607,73.875}.

## Triage & Recon
Inspecting D:\Downloads\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/iTXt metadata chunks—pointing directly to spatial bit-plane steganography.
3. Channel & Bit-Plane Extraction (RGB Order)
Extracting bit plane 0 (val & 1) independently for each color channel across the target region (y = 410..660, x = 110..920) cleanly isolates one uppercase word per channel in standard R -> G -> B order:
4. Geocoding, Coordinate Rounding & Operational Notes

## Core Approach
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding.
Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Key Steps
1. Executive Summary: The Colours We Lost combines classic RGB least-significant-bit (LSB) spatial steganography with what3words OSINT geocoding. A critical first-principles triage step catches a common
2. Triage & Upload-Reencoding Guardrail: Inspecting D:\Downloads\The_Colours_We_Lost.png in read-only mode confirms an intact 1,296,425-byte 1920×1080 8-bit RGB PNG with zero trailing bytes after IEND and zero tEXt/zTXt/i
3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Lossless PNG Triage, RGB Bit-Plane 0 Extraction & what3words Geocoding.
4. Lessons Learned: Lossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives.

## Verified Flag
```text
BYPASS_CTF{18.607,73.875}
```

## Takeaway
Lossless Artifact Discipline: Lossless disk inspection is mandatory for spatial LSB steganography; never analyze chat-compressed or platform-reencoded JPEG derivatives.
Per-Channel Bit-Plane Separation: Always check individual R, G, and B bit planes separately—hiding one word per channel in RGB order is a common multi-channel steganography pattern.
Precision & Formatting: Verify exact coordinate precision requirements (3 decimal places: 18.607, 73.875) before formatting the final flag.
