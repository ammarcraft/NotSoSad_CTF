# Quarantine Ward Six (Forensics, Bypass CTF 2026–27)

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** SQLite Forensics, Heap / ROP Pwn, SQLi / Web

## Objective
Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table. An approach-first forensic workflow begins with read-only format and SHA-256 verification before reconstructing 31 committed patient chains to derive the native token (7e4d6f02...1fbf). That token unlocks Page 1 of the HMAC-SHA256 + zlib-compressed sealed_notes chain, which progresses sequentially through Page 21 (including a Page 7 job-shop branch-and-bound optimization step and intermediate token DK3XLAXMZBBGHGV9QC9VMBM79N25D3DXNKXZGQ3FM2NHL2TN) to decrypt and SHA-256-verify Page 22, recovering BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}.

## Triage & Recon
Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:

## Core Approach
3.1 Artifact Triage & Integrity Verification
Initial triage confirms chal is a valid SQLite 3 database of 282,624 bytes with SHA-256 digest 791f09c620fab477a036c83924e83167295ed824c31643f58db01a708ee61314. All queries are executed in read-only mode without mutating the source file.
3.2 Patient Chain Reconstruction & Native Token Derivation

## Key Steps
1. Executive Summary: Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table. An approach-first forens
2. Artifact & Hash Ledger: Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:
3. Chained Decryption Pipeline & Step-by-Step Walkthrough: 3.1 Artifact Triage & Integrity Verification
4. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption.
5. Lessons Learned & Hardening: Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.

## Verified Flag
```text
BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}
```

## Takeaway
Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.
Chained-Key Verification: Validate each intermediate HMAC-SHA256 + zlib step against expected token formats and SHA-256 digests so errors never propagate silently.
Forensic Guardrails: Keep solver scripts separate from raw evidence files to guarantee zero mutation of source artifacts.
