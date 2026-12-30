# Crosstalk (Forensics, Bypass CTF 2026–27, 200 pts, Author: devjr, 274 solves)

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RANSAC, PCAP / Network, Heap / ROP Pwn

## Objective
Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump.bin). Applying an approach-first workflow—starting with a byte-exact wire audit across all 16 frames—exposes a hex-encoded decoy DNS query name (not_the_real_channel.example.com) and isolates only five varying packet offsets. Splitting the 16-bit DNS Transaction IDs (TXID) separates the ASCII instruction "USE_THE_LOW_IDS!" in the high bytes from the 16-byte covert key K (3285e642a1affbbb46ffa9749cebe34a) in the low bytes. Because dump.bin embeds the flag inside random padding without any container signature or standard cipher framing, standard block ciphers and KDFs return negative results; applying the challenge's exact SHA-256 counter-mode keystream (SHA-256(K || b"CTR" || uint32_be(i)) for i = 0..15) cleanly recovers the flag at plaintext byte offsets 288..347: BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}.

## Triage & Recon
Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation:
3. PCAP Wire Audit & Covert Key Extraction (capture.pcap)
A full wire audit of capture.pcap confirms 16 identical-length 112-byte UDP/DNS A-query packets (total 24 B global header + 16 × (16 B packet header + 112 B frame) = 2,072 B, 0 trailing bytes). Ethernet MACs (02:00:00:00:00:55 -> 02:00:00:00:00:aa), IPv4 endpoints (10.0.0.5 -> 10.0.0.53), UDP destination port (53), DNS flags (0x0100, QD=1, AN=NS=AR=0), and EDNS/trailing bytes (empty) are 100% invariant across all 16 packets. Every query carries the hex decoy label 6e6f745f7468655f7265616c5f6368616e6e656c.example.com, which decodes to not_the_real_channel.example.com.
Diffing all 112 frame bytes across the 16 packets isolates exactly five varying byte offsets (alongside linear 1.001 s PCAP timestamp increments):

## Core Approach
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption.
Figure 5.2 — User-Provided Verification Screenshot displaying the recovered flag.

## Key Steps
1. Executive Summary: Crosstalk pairs two unmodified forensic artifacts: a 2,072-byte network packet capture (capture.pcap) containing 16 outbound DNS queries and a 512-byte encrypted payload blob (dump
2. Artifact & Hash Ledger: Both source files were inspected in read-only mode on disk and re-hashed after decryption to guarantee zero mutation:
3. Visual Evidence & Reconstructed Pipeline: Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): PCAP Wire Audit, TXID Key Extraction, and SHA-256 CTR Decryption.
4. Lessons Learned & Hardening: DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query nam

## Verified Flag
```text
BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}
```

## Takeaway
DNS TXID Covert-Channel Detection: Diffing every byte across uniform network frames quickly isolates covert protocol-header channels such as DNS Transaction IDs even when query names carry explicit decoys.
Verify Framing Before Cipher Assumptions: Avoid assuming standard block-cipher modes or RFC KDFs without verifying the exact stream/key-derivation specification, especially when custom hash-based counter constructions are in play.
Cross-Artifact & Signatureless Payload Scanning: Uniform ciphertext entropy and random plaintext padding around an ASCII flag defeat naive entropy/magic filters; always scan decrypted outputs with explicit flag-format patterns.
