# The Forgotten Supply Cache

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Heap / ROP Pwn, Geolocation / OSINT

## Challenge Description
> 

File: Artifact required

## Challenge Overview & Triage
Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.

## Core Mechanism / Vulnerability / Math
Read-only binary triage confirms the JPEG has been thoroughly scrubbed prior to release: no APP1 (EXIF/XMP), no APP13 (IPTC), no COM comments, and no post-EOI (0xFFD9) appended payload.

## Step-by-Step Execution
1. The Forgotten Supply Cache: OSINT Geolocation: Clean-JPEG Triage, Car-Roof Reflection Inversion & NYC Park Place Multi-Source Triangulation
2. Executive Summary & Threat/Puzzle Model: The Forgotten Supply Cache challenges the analyst to geolocate a stripped 1920×543 street-level JPEG photograph containing zero EXIF, XMP, APP, or COM metadata and zero trailing bytes.
3. Step-by-Step Technical Walkthrough: 4.1 Car-Roof Reflection Inversion Inspecting specular reflections across the roof of a parked vehicle in the foreground reveals mirrored storefront lettering and building numbers.

## Verified Flag
```text
BYPASS_CTF{7_eleven}
```

## Takeaway
Reflective Surface OPSEC: Scrubbing EXIF metadata is insufficient for OPSEC; glossy surfaces (car roofs, windows, sunglasses) frequently preserve readable reflections of opposite-side signage. Visual Sanitization: Crop or blur background architectural markers, street numbers, and transit entrances before publishing sensitive imagery.
