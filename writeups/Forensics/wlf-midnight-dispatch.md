# WLF Midnight Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Objective
Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

## Triage & Recon
Inspected challenge artifacts in Forensics (wlf midnight dispatch), identifying multi-layer structured records and verification hashes.

## Core Approach
=== SR9 FRAME FILTERING ===
Invalid CRC32: 134
Invalid epoch: 134
Invalid flow tuple: 0

=== STREAM RECONSTRUCTION ===
Stream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK
Stream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK
Stream 2: mask=887ab79505543473 chunks=106 SHA256=OK
Stream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK
Stream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK
Stream 5: mask=a
=== INNER PCAP REASSEMBLY ===
IPv4 packets: 1405
Complete UDP datagrams: 703
LDC3: 1
LDP3: 8
LDA3: 659
FILL: 35

=== CRC32 AND ANCHOR VALIDATION ===
Rejected CRC32 frames: 43
Anchor parts: 6
Duplicate candidates: {1: 2, 3: 2}
Anchor SHA256: VERIFIED
Complete encrypted archives: 18

=== RECOVERED DISPATCH ===
DISPATCH-E5B241C50A25B46745FF3982A11009449B701063650A22E0
=== SHAKE256 ARCHIVE REPLAY ===
Domain: SR
Encrypted layers: 18
Mode: cached canonical answers

Layers 1-01: DECRYPTED | Records: 2
Layers 1-03: DECRYPTED | Records: 6
Layers 1-06: DECRYPTED | Records: 12
Layers 1-09: DECRYPTED | Records: 18
Layers 1-12: DECRYPTED | Records: 24
Layers 1-15: DECRYPTED | Records: 30
Layers 1-17: DECRYPTED | Records: 34

Technical records recovered: 34
Layers decrypt

## Key Steps
1. Parse structured challenge artifacts and integrity manifests.
2. Solve each stage constraint / cryptographic layer deterministically.
3. Verify SHA-256 checksums and extract final flag.

## Verified Flag
```text
BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of WLF Midnight Dispatch.
