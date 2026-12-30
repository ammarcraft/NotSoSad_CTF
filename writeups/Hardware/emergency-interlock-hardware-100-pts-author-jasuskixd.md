# Emergency Interlock (Hardware, 100 pts, Author: jasuskixd)

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** GF(2) / Linear Algebra, RANSAC, VCD / Logic Trace, DSP / Audio

## Objective
Emergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd). An approach-first workflow separates physical-layer VCD bus recovery from the chained cryptographic notebook: (1) Stage 0 (CONTROL4 VCD Decoding) parses clk/valid/reset/cal/module/line waveforms across modules 0..9, calibrates per-module (bit_order, toggle_on) against known calibration bytes [150, 59, 208] with even parity, and assembles the 90-byte native token; (2) NOTES4 Chained Decryption uses salt bfcc0e709d001a029210717338ca660e and derives per-page keys SHA256(prev_answer || salt) with HMAC-SHA256(key, uint16be(n) || uint32be(counter)) CTR + zlib + SHA-256 across Pages 1–21; and (3) solving Pages 1–20 (culminating in Page 20 answer 34039) unlocks Page 21 and recovers BYPASS_CTF{0n3_m0r3_h34r78347}.
2. Stage 0 — CONTROL4 VCD & Module Decoding
The VCD header embeds a CONTROL4 specification describing 10 independent hardware modules (0..9) sharing clk, valid, reset, cal, module, and line signals across 2,401 timestamp blocks (16,821 lines). Each module may transmit MSB-first or LSB-first and sample on rising or falling clock edges. Testing (bit_order, toggle_on) against the three calibration bytes [150, 59, 208] while enforcing even parity uniquely locks each module's framing and yields the 90-byte native token.

## Triage & Recon
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain.
Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

## Core Approach
Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.
Per-Page Digest Gates: Enforce SHA-256 verification on every zlib-inflated NOTES4 page so solver formatting mismatches are caught at the exact failing page.
Non-Mutating Capture Analysis: Maintain read-only access to raw VCD captures (Emergency_Interlock.vcd) while iterating on downstream solvers.

## Key Steps
1. Executive Summary: Emergency Interlock is a hardware logic-analyzer challenge delivered as Emergency_Interlock.vcd (16,821 lines, 2,401 timestamp blocks; uploaded as media_1798569883651_eb1e4c17.vcd)
2. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Stage 0 CONTROL4 VCD Calibration & 21-Page NOTES4 Chain.
3. Lessons Learned: Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before

## Verified Flag
```text
BYPASS_CTF{0n3_m0r3_h34r78347}
```

## Takeaway
Per-Module Physical Calibration: Use known calibration bytes ([150, 59, 208]) and parity checks (even parity) to disambiguate per-module bit-ordering and clock-edge polarity before decoding payloads.
Per-Page Digest Gates: Enforce SHA-256 verification on every zlib-inflated NOTES4 page so solver formatting mismatches are caught at the exact failing page.
Non-Mutating Capture Analysis: Maintain read-only access to raw VCD captures (Emergency_Interlock.vcd) while iterating on downstream solvers.
