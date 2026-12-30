# WLF Courier Intercept

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** PCAP / Network, DSP / Audio, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Forensics/wlf-courier-intercept/WLF_Courier_Intercept.pcap)

## Triage & Core Vulnerability Summary
Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams. Container & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths. Metadata & Chunk Enumeration: Enumerate all ancillary chunks, EXIF/XMP/ID3 tags, or non-standard RIFF/PNG chunks.

**Core Mechanism:** Forensic intercept challenges require systematic, non-destructive triage before attempting decoding or carving. The objective is to inventory every container layer, metadata field, and signal/pixel channel without overlooking seemingly silent or empty streams. Container & Magic Verification: Verify file magic bytes, container structure, and trailing/appended data beyond stated header lengths.

## Chronological Investigation & Execution
### Step 1: Technical Walkthrough
3.1 Phase 1 — Artifact & Stream Enumeration Inspect the intercepted artifact's binary structure and enumerate all embedded tracks, channels, or sub-streams.

### Step 2: Reusable Solver Snippets
The following Python snippets implement non-destructive channel-isolation checks for both stereo/multi-channel WAV intercepts and RGBA image carriers.

### Step 3: Remediation & Defensive Guidance
Canonicalize & Strip Media: Strip unused channels (e.g., constant/unneeded Alpha planes, silent stereo tracks, and non-standard RIFF/PNG ancillary chunks) before distributing public or operational artifacts.

## Verified Flag
```text
BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}
```

## Takeaway
Systematic Forensics analysis and verification resolved WLF Courier Intercept.
