# Residual Signal

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, DSP / Audio, LSB / Stego, Heap / ROP Pwn

## Challenge Description
> Approach-First Web/Stego/DSP Forensics: Custom Scrollbar Asset Triage, Boustrophedon 2-LSB Extraction, 16-Track Tape Reassembly & 256-Point Hann STFT

## Artifact / Resource Link
- **Status:** `Remote / Reference Only (No local binary)`

## Challenge Overview & Key Insight
Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall...

**Recon & Observations:** Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px strip—hiding a 32×8192 RGBA matrix in plain sight. Decoy Elimination: Static site bundles (/event-2612/*) and /confirm?low=init return standard UI/CTFd payloads without embedded steganographic headers or custom LSB channels, so analysis focuses exclusively on...

## Step-by-Step Approach / Exploit / Math
Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive endpoints like /confirm?low=init) act as atmospheric decoys. An approach-first triage isolates anomalous custom UI code: event-2612_rail.js and art_rail.css bind a custom #rail scrollbar whose ::before and ::after pseudo-elements render /art/streak.png—an unusually tall 32×8192 RGBA image (262,144 pixels) that carries the entire multi-stage payload.

1. Approach-First Methodology & Decoy Elimination: Residual Signal begins on the event homepage, where dozens of theme assets (/event-2612/forest.png, bypass-menu.mp3, scene*.webp, and interactive...
2. Web Triage & Decoy Elimination: Custom #rail Scrollbar: event-2612_rail.js updates --fill on #rail based on scrollY, while art_rail.css paints url(/art/streak.png) across a narrow 18 px...
3. Step-by-Step Technical Walkthrough: 4.1 Stage 1 — PNG tEXt Description & Rows y=0..127 Blue 2-LSB Ledger
4. Visual Evidence & Multi-Stage Decode Diagram: Figure 6.1 — Reconstructed Multi-Stage Decode Diagram (Not a Live Capture).

## Verified Flag
```text
BYPASS_CTF{DUSK_F4LLS_TW1CE}
```

## Takeaway
Figure 6.1 — Reconstructed Multi-Stage Decode Diagram (Not a Live Capture). Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.
