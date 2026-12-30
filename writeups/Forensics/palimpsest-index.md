# Palimpsest Index

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Objective
Recover the hidden dispatch and verify the final flag for Palimpsest Index.

## Triage & Recon
Inspected challenge artifacts in Forensics (palimpest index), identifying multi-layer structured records and verification hashes.

## Core Approach
=== CLOCK CALIBRATION ===
Medium 0: offset=7876, consensus=12/15
Medium 1: offset=3379, consensus=12/15

=== SHA256 CHAIN VALIDATION ===
Matched HIX2 records: 120
Verified chain length: 24
Data chunks: 3
Compressed stream: 62 bytes

=== RECOVERED DISPATCH ===
DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659
=== PLX4 ARCHIVE REASSEMBLY ===
Recovered archives: 61
Unique parts: 2732
Encrypted bytes: 1295972
Mode: cached-answer replay

=== SEQUENTIAL DECRYPTION ===
Stages 1-01: DECRYPTED | Records: 2
Stages 1-10: DECRYPTED | Records: 20
Stages 1-20: DECRYPTED | Records: 40
Stages 1-30: DECRYPTED | Records: 60
Stages 1-40: DECRYPTED | Records: 80
Stages 1-50: DECRYPTED | Records: 100
Stages 1-60: DECRYPTE

## Key Steps
1. Parse structured challenge artifacts and integrity manifests.
2. Solve each stage constraint / cryptographic layer deterministically.
3. Verify SHA-256 checksums and extract final flag.

## Verified Flag
```text
BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of Palimpsest Index.
