# The Last Witness (Hardware, 250 pts)

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** GF(2) / Linear Algebra, RANSAC, VCD / Logic Trace, Heap / ROP Pwn

## Objective
The Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, scope-2.vcd, SHA256SUMS.txt, and submission.txt). Recovering the flag requires four disciplined hardware-reversing stages: (1) unscrambling a swizzled 27C256 EPROM dump (reader.bin) via continuity/netlist pin mapping to obtain rom_clean.bin; (2) disassembling the 8051 firmware (dis8051.py) to uncover its diagnostic dump protocol (I2C U6/U7 matrix scan and 9-bit UART Mode 2 linear frames); (3) diagnosing and eliminating 7 conflicting duplicate (hdr, idx) frames per VCD capture (plus 14 spurious 0x31 frames) that caused an initial ~50% GF(2) contradiction; and (4) solving the remaining 6 bytes (a0..a5) against the 0xD2 summary and CRC-8 to reconstruct 32 BBSRAM samples (384 B) whose SHA-256 digest is the flag.
2. 27C256 EPROM Pinout & 8051 Firmware Architecture
Using board.net, continuity.csv, and code-probe.csv, the scrambled 27C256 EPROM dump (reader.bin) is unswizzled into rom_clean.bin by inverting the physical data-bus and address-bus permutations:

## Triage & Recon
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.
Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Core Approach
Solving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd, 0x0e], validating 35/35 BBSRAM records. Inverting the slot permutation ((serial_lo * 0x1D) + 0x13) & 0x3F and byte permutation (0x16A0) extracts 4 complete 8-sample groups (32 samples total).

## Key Steps
1. Executive Summary: The Last Witness is a multi-artifact embedded hardware forensics challenge packaged in The_Last_Witness.zip (board.net, reader.bin, continuity.csv, code-probe.csv, scope-1.vcd, sco
2. VCD Decoding & Duplicate-Frame Contradiction Root Cause: Decoding scope-1.vcd and scope-2.vcd recovers 17/17 I2C transactions (M1, M2) and drift-compensated 9-bit UART Mode 2 frames. However, feeding all raw UART frames directly into the
3. BBSRAM Solving & SHA-256 Packing Breakdown: Solving the remaining 6 bytes against the 0xD2 summary constraints (@ 0x0C00) and per-record CRC-8 (poly 0x07, init 0xA5) uniquely determines a0..a5 = [0x23, 0xd5, 0xbd, 0x20, 0xcd
4. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.

## Verified Flag
```text
BYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}
```

## Takeaway
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): EPROM Unscramble, 8051 RE, VCD Duplicate Filtering & BBSRAM GF(2) Solve.
Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.
