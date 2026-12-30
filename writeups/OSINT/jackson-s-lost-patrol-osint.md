# Jackson's Lost Patrol (OSINT)

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** LSB / Stego, SAT / Z3 Solver

## Objective
Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate:
Stage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).
Stage 2 (Atlas Alignment & Dispatch Key): Parse the field-record tEXt chunk in inner.png, align six 11×11 plates (A–F) onto the 96×96 Atlas under D4 satisfying 14/15 range2 distance constraints (AE altered), and Base32-decode the dispatch key.

## Triage & Recon
3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption
Parsing PNG chunks in Jacksons_Lost_Patrol.png reveals a Survey tEXt JSON chunk and a binary caPT archive. The Survey header defines modulus M = 31, a terrain palette, 5 anchor_colors, and 6 panels (each 31×31). In solve_stage1.py, locating the 5 physical anchor pixels in each panel directly yields the translation (tx, ty) = anchor[0] and the 2×2 affine matrix [[a, b], [c, d]] mod 31 from anchors 1 and 2, verified against anchors 3 and 4.
Inverting (X, Y) = (a*x + b*y + tx, c*x + d*y + ty) mod 31 reconstructs each logical 31×31 terrain grid. Matching all 54 5×5 sighting templates across the 6 panels under all 8 D4 orientations (allowing <= 2 mismatches away from anchor cells) uniquely recovers all 54 [panel, cx, cy] centers. Hashing the compact JSON of centers produces token = SHA256(token_json), which derives key = SHA256(token) to decrypt caPT via HMAC-SHA256 (nonce || u32be(ctr)) + zlib.decompress into inner.png (1910×1280, 310,595 bytes).

## Core Approach
Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-first methodology treats each stage as a mathematically verifiable recovery gate:
Stage 1 (Affine Panels & caPT): Extract the Survey tEXt JSON and caPT ciphertext chunk; invert six 31×31 affine-scrambled panels (mod 31) via anchor colors, match 54 sightings under D4, and decrypt inner.png (1910×1280).
Stage 2 (Atlas Alignment & Dispatch Key): Parse the field-record tEXt chunk in inner.png, align six 11×11 plates (A–F) onto the 96×96 Atlas under D4 satisfying 14/15 range2 distance constraints (AE altered), and Base32-decode the dispatch key.
Stage 3 (16-Bulletin aSTr Chain): Walk 16 chained aSTr chunks (32 puzzles via chain.py and solvers.py) using SHAKE256('BT' || seq_u32be || prev_answers) XOR + zlib to unlock terminal chunk aSTr[17] (flag.txt).

## Key Steps
1. Approach-First Methodology & Architecture: Jackson's Lost Patrol embeds a three-stage cartographic puzzle inside an outer PNG container (Jacksons_Lost_Patrol.png). Rather than manually inspecting pixel tiles, an approach-fi
2. Step-by-Step Technical Walkthrough: 3.1 Stage 1 — Survey tEXt Chunk, Affine Panels (mod 31) & caPT Decryption
3. Visual Evidence & 3-Stage Pipeline Diagram: Figure 5.1 — Reconstructed 3-Stage Pipeline (Not a Live Capture): Affine Panels, Atlas Alignment & aSTr Chain.

## Verified Flag
```text
BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}
```

## Takeaway
Figure 5.1 — Reconstructed 3-Stage Pipeline (Not a Live Capture): Affine Panels, Atlas Alignment & aSTr Chain.
Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.
