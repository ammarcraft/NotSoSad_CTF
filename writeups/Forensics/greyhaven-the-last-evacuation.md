# GreyHaven: The Last Evacuation

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RANSAC, PCAP / Network, SQLite Forensics, SQLi / Web

## Challenge Description
> GreyHaven: The Last Evacuation Approach-First Multi-Source Digital Forensics: SHA-256 Manifest Triage, Cross-Log Correlation, FAT12 & PCAP Extraction, and 13-Stage Chain-of-Custody Verification

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Forensics/greyhaven-the-last-evacuation/Greyhaven_The_Last_Evacuation.zip)

## Triage & Core Vulnerability Summary
GreyHaven: The Last Evacuation Approach-First Multi-Source Digital Forensics: SHA-256 Manifest Triage, Cross-Log Correlation, FAT12 & PCAP Extraction, and 13-Stage Chain-of-Custody Verification

Extracting Greyhaven_The_Last_Evacuation.zip into produces 13 numbered evidence directories (Evidence_01_Incident_and_Dispatch through Evidence_13_Closure_Attestations), README.md, and SHA256SUMS.txt. Checking all 558 files against SHA256SUMS.txt confirms 557 exact matches; only README.md mismatches (expected documentation/manifest update), establishing that all forensic evidence files are intact.

**Core Mechanism:** GreyHaven: The Last Evacuation simulates an emergency evacuation audit spread across 13 heterogeneous forensic collections (CSVs, JSONL logs, RFC-822 emails, SQLite databases, PNG tEXt metadata, a UDP PCAP, a raw FAT12 disk image, binary recovery fragments, and a sealed ZIP register).

## Chronological Investigation & Execution
### Step 1: Step-by-Step 13-Stage Chain-of-Custody Walkthrough
4.1 Stages 01–03: Dispatch, Access Control & Clock-Calibrated Run Stage 01 (dispatch_register.csv) filters for gate == 'WEST', packet_class == 'EVACUATION', seal ending in '7C2F', state == 'ISSUED', and issued_utc within 2034-09-17T19:28:55Z..19:29:20Z, yielding 3 candidate...

### Step 2: Reproducible Solver Verification
Running solve_greyhaven.py executes the full 13-stage relational pipeline and outputs the verified 4-part flag:

## Verified Flag
```text
BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}
```

## Takeaway
Systematic Forensics analysis and verification resolved GreyHaven: The Last Evacuation.
