# The Vaccine Courier

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Reed-Solomon / ECC, RANSAC

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Cryptography/the-vaccine-courier/The_Vaccine_Courier.dat)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.

**Core Mechanism:** 3.1 Container Triage & Integrity Verification Inspecting the raw binary container in read-only mode confirms the 4-byte magic VAC4 followed by a 4-byte little-endian payload length (139,180 bytes), totaling exactly 139,188 bytes with SHA-256 digest f7026dae470ed5785b440784f5006bba509e5efbbd1a07eff692bc85f49420c6. Parsing the JSON payload exposes two top-level structures: records[0..4] and notebook.pages[1..22].

## Chronological Investigation & Execution
### Step 1: The Vaccine Courier
Approach-First Cryptographic & Error-Correction Analysis: VAC4 Container Triage, Multi-ECC Record Recovery, F_257 RANSAC/RS & 22-Page Chained Notebook Decryption

### Step 2: Executive Summary
The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_1798571959905_ba13bcc4.dat).

### Step 3: Lessons Learned & Hardening
Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary payloads.

## Verified Flag
```text
BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}
```

## Takeaway
Systematic Cryptography analysis and verification resolved The Vaccine Courier.
