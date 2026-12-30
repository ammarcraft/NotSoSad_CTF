# GreyHaven: The Last Evacuation (Forensics, 150 pts, Author: 4NSH-007)

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RANSAC, PCAP / Network, SQLite Forensics, SQLi / Web

## Objective
GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register). Every stage contains plausible decoys—denied badges, pre-login or aborted workstation runs, rejected/draft emails, interrupted HTTP 206 downloads, PREVIEW scans, NACK/RETRY packets, rolled-back transactions, unverified or post-blackout snapshots, and withdrawn closure reviews.
Rather than manually inspecting 558 files, an approach-first strategy treats the case as a strict relational pipeline:
1. Integrity Baseline: Verify archive integrity against SHA256SUMS.txt before trusting any artifact.

## Triage & Recon
Extracting Greyhaven_The_Last_Evacuation.zip into D:\CTF\greyhaven_evidence\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closure_Attestations), README.md, and SHA256SUMS.txt. Checking all 558 files against SHA256SUMS.txt confirms 557 exact matches; only README.md mismatches (expected documentation/manifest update), establishing that all forensic evidence files are intact.

## Core Approach
GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register). Every stage contains plausible decoys—denied badges, pre-login or aborted workstation runs, rejected/draft emails, interrupted HTTP 206 downloads, PREVIEW scans, NACK/RETRY packets, rolled-back transactions, unverified or post-blackout snapshots, and withdrawn closure reviews.
Rather than manually inspecting 558 files, an approach-first strategy treats the case as a strict relational pipeline:
1. Integrity Baseline: Verify archive integrity against SHA256SUMS.txt before trusting any artifact.
2. Invariant Filtering: Enforce every state, role, seal, hash, and timestamp invariant at each hop (01 -> 13).

## Key Steps
1. Approach-First Methodology & Threat Model: GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG 
2. Archive Triage & SHA256SUMS Verification: Extracting Greyhaven_The_Last_Evacuation.zip into D:\CTF\greyhaven_evidence\ produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closur
3. Step-by-Step 13-Stage Chain-of-Custody Walkthrough: 4.1 Stages 01–03: Dispatch, Access Control & Clock-Calibrated Run
4. Reproducible Solver Verification: Running solve_greyhaven.py executes the full 13-stage relational pipeline and outputs the verified 4-part flag:
5. Visual Evidence & Chain-of-Custody Diagram: Figure 6.1 — Reconstructed 13-Stage Chain-of-Custody Diagram (Not a Live Capture).

## Verified Flag
```text
BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}
```

## Takeaway
Figure 6.1 — Reconstructed 13-Stage Chain-of-Custody Diagram (Not a Live Capture).
Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.
