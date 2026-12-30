# WLF Midnight Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Challenge Description
> Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Forensics/wlf%20midnight%20dispatch/WLF_Midnight_Dispatch.pcap)

## Triage & Core Vulnerability Summary
Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

**Core Mechanism:** === SR9 FRAME FILTERING === Invalid CRC32: 134 Invalid epoch: 134 Invalid flow tuple: 0 === STREAM RECONSTRUCTION === Stream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK Stream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK Stream 2: mask=887ab79505543473 chunks=106 SHA256=OK Stream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK Stream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK Stream 5: mask=a === INNER PCAP REASSEMBLY === IPv4 packets: 1405 Complete UDP datagrams: 703 LDC3: 1 LDP3: 8...

## Chronological Investigation & Execution
### Step 1: Execution
Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

## Verified Flag
```text
BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of WLF Midnight Dispatch.
