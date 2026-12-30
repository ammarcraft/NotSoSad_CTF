# Boston Ash Archive (Forensics, 150 pts, Author: jesuskixd)

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, Reed-Solomon / ECC, SQLite Forensics, SQLi / Web

## Objective
Boston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_Archive.sqlite (675,840 bytes). An approach-first forensic workflow preserves the original SQLite artifact in read-only mode while peeling back four encapsulation layers: (1) three nested SQLite volumes recovered sequentially via GF(256) Reed-Solomon error correction, XOR-delta journal reconstruction, and 32 linked RBL7 objects; (2) an HMAC-SHA256 + zlib decryption of sealed_evidence into final.sqlite; (3) a SHA-256-linked journal chain yielding the initial dispatch; and (4) 19 chained PLR4 record pairs (38 forensics/reconstruction sub-challenges) keyed by SHAKE256('BI' || seq || previous_answer) + zlib that unlock Sequence 20 and the final flag.

## Triage & Recon
3.1 Read-Only Triage & Three Nested SQLite Volumes
Forensic hygiene begins by opening Boston_Ash_Archive.sqlite strictly in read-only mode (or working on verified copies) so original timestamps, WAL/journal artifacts, and carved fragments remain untouched. Enumerating all tables, hidden metadata entries, and embedded binary blobs reveals three nested SQLite volumes that must be reconstructed in order:
Volume 1 (GF(256) Reed-Solomon): Damaged archive sectors are repaired using GF(256) Reed-Solomon decoding, restoring a valid SQLite header and page structure for Volume 2.
Volume 2 (XOR-Delta Journal): Volume 2 stores fragmented page updates as XOR-delta journal records alongside decoy/competing revisions. Applying the consistent XOR-delta chain reconstructs Volume 3.

## Core Approach
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain.
Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Key Steps
1. Executive Summary: Boston Ash Archive models a burned FEDRA administrative wing archive containing damaged sector fragments, competing revisions, and references to missing records inside Boston_Ash_A
2. Step-by-Step Reconstruction Workflow: 3.1 Read-Only Triage & Three Nested SQLite Volumes
3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Nested SQLite Volumes, sealed_evidence & 20-Stage PLR4 Chain.
4. Remediation & Lessons Learned: Read-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal de

## Verified Flag
```text
BYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}
```

## Takeaway
Read-Only Evidence Handling: Always inspect archives and SQLite databases in read-only mode (or hash-verified working copies) so carved fragments, unallocated pages, and journal deltas are never overwritten.
Competing-Revision Pruning: When burned/damaged archives contain competing revisions, validate every candidate branch against cryptographic chain invariants (SHA-256 parent links, RS syndromes, or downstream zlib/magic headers) before committing.
Recovery Guardrails: In multi-stage sequential chains (SHAKE256('BI' || seq || prev)), canonical formatting (exact delimiters, newlines, and UTF-8 encoding) is as critical as solving the underlying sub-puzzles.
