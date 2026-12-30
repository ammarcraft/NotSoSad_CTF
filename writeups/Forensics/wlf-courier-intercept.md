# WLF Courier Intercept

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** PCAP / Network, DSP / Audio, LSB / Stego, Heap / ROP Pwn

## Objective
Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams.
Container & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.
Metadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.

## Triage & Recon
Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams.
Container & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.
Metadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.
Channel & Stream Isolation: Compare every channel independently (e.g., L vs. R vs. L−R in audio; R, G, B, Alpha, and LSB planes in imagery; or unused stream IDs in captures). As indicated by the flag theme ("the empty channel remains"), covert data frequently resides in a channel that appears silent, constant, or zeroed under standard playback/rendering.

## Core Approach
The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.

## Key Steps
1. Initial Triage: Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field,
2. Technical Walkthrough: 3.1 Phase 1 — Artifact & Stream Enumeration
3. Reusable Solver Snippets: The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.
4. Remediation & Defensive Guidance: Canonicalize & Strip Media: Strip unused channels (e.g., constant/unneeded Alpha planes, silent stereo tracks, and non-standard RIFF/PNG ancillary chunks) before distributing publi
5. Final Flag Verification: Figure — Verified Flag Output (BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5})

## Verified Flag
```text
BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}
```

## Takeaway
Figure — Verified Flag Output (BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5})
