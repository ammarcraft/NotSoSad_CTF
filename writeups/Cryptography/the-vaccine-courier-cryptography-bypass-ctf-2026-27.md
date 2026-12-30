# The Vaccine Courier (Cryptography, Bypass CTF 2026–27)

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Reed-Solomon / ECC, RANSAC

## Objective
The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_1798571959905_ba13bcc4.dat). An approach-first workflow begins with non-destructive container triage: verifying the VAC4 magic header, uint32le payload length (139,180 bytes), SHA-256 digest, and embedded JSON structure (records[0..4] and notebook.pages[1..22]). Decoding all five noisy/encoded records (Hamming(8,4), Affine Boolean, Linear basis, Viterbi convolutional, and F_257 RANSAC) yields the 49-byte token (d8bfe0cff6...5263419e) that seeds a 22-page HMAC-SHA256 + zlib-compressed notebook chain, culminating in intermediate token M2HKUW7ZK3YT3KW7JUUZGHLZ9Y42THJBU6RS9A9V7XBB6DQJ and Page 22 recovery of BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}.

## Triage & Recon
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.

## Core Approach
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.

## Key Steps
1. Executive Summary: The Vaccine Courier packages a multi-layer error-correcting and cryptographic transport problem inside a 139,188-byte binary container (The_Vaccine_Courier.dat / media_179857195990
2. Record Recovery & Chained Decryption Pipeline: 3.1 Container Triage & Integrity Verification
3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): VAC4 Container Triage, 5 ECC Solvers & 22-Page Notebook Chain.
4. Lessons Learned & Hardening: Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary

## Verified Flag
```text
BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}
```

## Takeaway
Container Integrity Checks: Always validate container magic bytes, explicit length prefixes (uint32le), and SHA-256 digests in read-only mode before parsing embedded JSON or binary payloads.
Multi-Stage ECC Validation: Verify each ECC/polynomial decoder (Hamming(8,4), Viterbi, F_257 RANSAC/RS) independently against known syndromes or consensus thresholds before concatenating the 49-byte token.
Authenticated Chaining Guardrails: Authenticate every intermediate link in chained HMAC-SHA256 + zlib pipelines so corrupted shares or padding errors are caught immediately at the failing page.
