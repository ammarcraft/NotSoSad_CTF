# The Broken Compass (Cryptography, Bypass CTF 2026–27)

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** VCD / Logic Trace, ELF / Binary RE, SAT / Z3 Solver

## Objective
The Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflicting compass dials (WREN vs. MOTH), and three intercepted 20×20 character grids (EMBER, QUARRY, CACHE). An approach-first solve exploits two structural invariants: (1) edge press marks and the REED copper rivet at (0,0) uniquely determine the 7-piece 20×20 jigsaw assembly via backtracking; and (2) the Fleissner 4-orbit invariant (each 4-rotation orbit contains exactly one aperture 'O') uniquely repairs all 25 single-orbit rust scars ('?'). Testing Dial I (WREN) on Burst I confirms CHECK/EMBER-27/ and chains exact rotation/scan parameters through Burst II (ACK/QUARRY-41/) and Burst III (CACHE/9/) to recover BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}.

## Triage & Recon
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.
Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Core Approach
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.
Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Key Steps
1. Executive Summary: The Broken Compass is a self-contained offline HTML cryptanalysis workbench (The_Broken_Compass.html, 44,815 bytes) modeling a shattered 20×20 Fleissner turning grille, two conflic
2. Grille Assembly & 4-Orbit Invariant Recovery: The journal rules specify that the copper rivet on REED sits at upper-left (0,0), dark 'F' marks belong exclusively on the outer 20×20 frame boundary, and adjacent interior piece e
3. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): 20×20 Fleissner Grille Assembly, 4-Orbit Scar Repair & 3-Burst Dial Decoding.
4. Lessons Learned & Hardening: Exploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions o

## Verified Flag
```text
BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}
```

## Takeaway
Exploit Classical Invariants: Classical turning grilles enforce an exact 1-per-4-orbit aperture invariant that turns missing/damaged cells into deterministic algebraic deductions once geometry is fixed.
Constraint-Satisfaction Pruning: Ordering backtracking variables by minimum domain size (REED=1 -> ASH/WREN/SILT=4) and pruning orbit violations early collapses a 7-piece 20×20 jigsaw to a single unique solution in milliseconds.
Handshake & Integrity Checks: Always validate known-plaintext handshake headers (CHECK/EMBER-27/, ACK/QUARRY-41/, CACHE/9/) before accepting decoded outputs, eliminating false dials and decoy tokens.
