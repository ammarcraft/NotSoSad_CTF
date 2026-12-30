# Crosstalk

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RANSAC, PCAP / Network, Heap / ROP Pwn

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption. Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/crosstalk)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption. Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

**Core Mechanism:** Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption. Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

## Chronological Investigation & Execution
### Step 1: Crosstalk
Approach-First Network & Crypto Forensics: DNS Transaction ID Covert Channel, Wire-Level Variance Audit & SHA-256 Counter-Mode Keystream Recovery

### Step 2: Executive Summary
Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump.bin).

### Step 3: Artifact & Hash Ledger
Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation: 3. PCAP Wire Audit & Covert Key Extraction (capture.pcap) A full wire audit of capture.pcap confirms 16 identical-length 112-byte UDP/DNS A-query packets (total...

### Step 4: Lessons Learned & Hardening
DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query names carry explicit decoys.

## Verified Flag
```text
BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}
```

## Takeaway
Systematic Forensics analysis and verification resolved Crosstalk.
