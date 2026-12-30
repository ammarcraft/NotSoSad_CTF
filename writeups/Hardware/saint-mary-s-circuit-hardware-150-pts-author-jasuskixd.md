# Saint Mary's Circuit (Hardware, 150 pts, Author: jasuskixd)

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** GF(2) / Linear Algebra, Reed-Solomon / ECC, VCD / Logic Trace, Heap / ROP Pwn

## Objective
Saint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_Marys_Circuit.vcd). An approach-first workflow peels back three nested transport layers while reusing 12 existing FWR3 solvers from Ferrite_Cathedral/solver.py alongside 8 custom solvers: (1) Layer 1 (CONFIG9 / SEALED9) recovers per-module 12-bit masks and wiring maps across 16 modules, applies Gray-code reordering and Hamming(12,8) ECC (126 single-bit fixes), unwraps a 384-hex token, and decrypts SEALED9 (HMAC-SHA256 CTR + zlib) into stage2.vcd (2,621,185 bytes); (2) Layer 2 (CONTROL in stage2.vcd) calibrates an 8-bit scrambled bus via MODE 0 (80 samples, 11 mismatches), verifies MODE 1 dispatch DISPATCH-23C8802C1B0D8781FA036B3E47C39487102BAC16EC44EFC9 (CRC32 387032387), and extracts 21 length-prefixed FWR3 records from MODE 2 (283,735 bytes); and (3) Layer 3 chains SHAKE256('QC' || uint32_be(seq) || prev) + zlib across Records 1–21 to recover BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}.

## Triage & Recon
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.
Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

## Core Approach
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.
Figure 5.2 — User-Provided Verification Screenshot showing the recovered flag.

## Key Steps
1. Executive Summary: Saint Mary's Circuit is a three-layer hardware logic-analyzer challenge packaged as an IEEE 1364 VCD capture (Saint_Marys_Circuit.vcd, 662 KB; handout path Round 1/ctf/misc/Saint_M
2. Step-by-Step Technical Walkthrough: 3.1 Layer 1 — CONFIG9 Calibration, Hamming(12,8) & SEALED9 Decryption
3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Layer 1 CONFIG9/SEALED9, Layer 2 stage2.vcd & Layer 3 FWR3 Chain.
4. Lessons Learned: Solver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py.

## Verified Flag
```text
BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}
```

## Takeaway
Solver Reusability: Modularize FWR3/VCD solvers across challenges—12 of the sub-puzzles in Saint Mary's Circuit were solved immediately by reusing Ferrite_Cathedral/solver.py.
Clock Skew & Pre-ECC Ordering: Always check for clock-skew factors (e.g., 0.975 on Spectrum Card) and Gray-code ordering before applying ECC decoders like Hamming(12,8).
Layer-by-Layer Integrity Gates: Validate intermediate layer artifacts (stage2.vcd SHA-256 and MODE 1 CRC32) before debugging downstream chains.
