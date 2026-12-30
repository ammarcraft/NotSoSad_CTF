# The Last Exposure

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> AVI Frame Forensics: DVR Recovery Headers, CAP-ID Exposure Grouping, ±4 Intensity Bitmap Extraction & SHA-256 Chain Traversal

## Artifact / Resource Link
- **Status:** `Remote / Reference Only (No local binary)`

## Challenge Overview & Key Insight
The Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8). While casual playback shows routine surveillance footage with a camera HUD timestamp/capture ID, an audit trailer and recovery headers embedded in the opening and closing frames reveal a cryptographic archive split across matching exposure pairs.

**Recon & Observations:** Inspecting D:\CTF\Downloads\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes). Parsing the RIFF AVI main header (avih) confirms 960 frames at 480×270 resolution (8-bit paletted grayscale pal8, ~129,600 bytes/frame × 960 ≈ 124.4 MB).

## Step-by-Step Approach / Exploit / Math
4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959) Frames 0–71 contain the DVR recovery specification, and frames 912–959 contain the closing audit trailer. Together they define the exact chain parameters and pairing rule: START TAG: 9f07be62

1. Executive Summary & Threat/Puzzle Model: The Last Exposure presents a 960-frame uncompressed grayscale DVR capture (footage.avi, 480×270 pal8).
2. Artifact Triage & Container/Filesystem Forensics: Inspecting D:\CTF\Downloads\The_Last_Exposure.zip locally confirms a single uncompressed/stored-frame AVI container (footage.avi, 124,440,296 bytes).
3. Step-by-Step Technical Walkthrough: 4.1 DVR Recovery Headers (Frames 0–71) & Audit Trailer (Frames 912–959)
4. Visual Evidence & Screenshot Integration: Figure 3.1 — DVR Recovery Header (frame_0.png) specifying START TAG: 9f07be62, ARCHIVE BLOCK COUNT: 05, and SHA-256 TAG formula.
5. Remediation & Defensive Takeaways: Lossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization...

## Verified Flag
```text
BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}
```

## Takeaway
Lossless Frame Sanitization: Re-encode raw/uncompressed surveillance exports with lossy quantization or frame-level normalization when covert-channel sanitization is required.
