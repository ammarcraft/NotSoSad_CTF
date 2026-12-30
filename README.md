# Team NotSoSad — Bypass CTF 2026–27

[![Live Showcase](https://img.shields.io/badge/Live%20Showcase-notsosadctf.vercel.app-5a3921?style=for-the-badge)](https://notsosadctf.vercel.app)
[![Solved](https://img.shields.io/badge/Solved-73%20Challenges-2d5c58?style=for-the-badge)](#category-index)
[![Score](https://img.shields.io/badge/Score-12%2C080%20pts%20(-20%20hint)-a87e34?style=for-the-badge)](#summary)
[![Rank](https://img.shields.io/badge/Final%20Rank-%2372-7f2920?style=for-the-badge)](#summary)

Official unified technical writeup archive and ancient-cartography interactive showcase for **Team NotSoSad** at **Bypass CTF 2026–27**.

---

## Summary

- **Live Showcase:** [https://notsosadctf.vercel.app](https://notsosadctf.vercel.app)
- **Unique Challenges Solved:** **73**
- **Total Score:** **12,080 pts** *(12,100 gross − 20 hint deduction)*
- **Final Rank:** **#72**
- **Unified Writeup Archive:** [`NOTSOSAD_COMPLETE_WRITEUP.md`](NOTSOSAD_COMPLETE_WRITEUP.md)

---

## Team NotSoSad

| Member | Handle | Education | Projects |
|---|---|---|---|
| **Ammar** | [`{ammarcraft}`](https://github.com/ammarcraft) | B.Tech IT (Minor in Cybersecurity), 3rd Year · GHRCEM Pune | [S.A.D.](https://github.com/ammarcraft/S.A.D.) · [BurnAudit](https://github.com/ammarcraft/burnaudit) · [NightDaemon](https://github.com/ammarcraft/night-daemon) · [SeaQ](https://github.com/ammarcraft/SEAQ) |
| **Gulshan** | [`{walker07}`](https://github.com/gulshankyy2007) | B.Tech IT (Minor in Cybersecurity), 3rd Year · GHRCEM Pune | [AFM#2](https://afm2.infinityfreeapp.com/?i=1) · [AfterClick](https://share.google/OFtpr7OUM6J39XU2U) · [TalentIQ](https://talentiq-api-ljen.onrender.com/) |

---

## Repository Structure

```text
NotSoSad_CTF/
├── README.md
├── NOTSOSAD_COMPLETE_WRITEUP.md   # Unified Markdown archive of all 73 solved challenges
├── writeups/                      # Clean per-challenge Markdown writeups by category (73)
│   ├── Cryptography/
│   ├── Forensics/
│   ├── Hardware/
│   ├── Miscellaneous/
│   ├── OSINT/
│   ├── PWN/
│   ├── Reverse Engineering/
│   ├── Steganography/
│   └── Web/
├── artifacts/                     # Challenge artifacts (PCAPs, VCDs, DATs, scripts) — repo only
├── scripts/                       # Automated Git stage/commit/push watcher & hook installer
└── web/                           # Ancient-cartography React + TypeScript + Vite showcase
```

---

## Category Index

| Category | Solved | Points | Writeup Directory |
|---|---:|---:|---|
| Cryptography | 16 | 2,700 | [`writeups/Cryptography/`](writeups/Cryptography/) |
| Forensics | 16 | 2,450 | [`writeups/Forensics/`](writeups/Forensics/) |
| Hardware | 4 | 750 | [`writeups/Hardware/`](writeups/Hardware/) |
| Miscellaneous | 9 | 1,550 | [`writeups/Miscellaneous/`](writeups/Miscellaneous/) |
| OSINT | 6 | 1,000 | [`writeups/OSINT/`](writeups/OSINT/) |
| PWN | 2 | 300 | [`writeups/PWN/`](writeups/PWN/) |
| Reverse Engineering | 8 | 1,400 | [`writeups/Reverse Engineering/`](writeups/Reverse%20Engineering/) |
| Steganography | 8 | 1,300 | [`writeups/Steganography/`](writeups/Steganography/) |
| Web | 4 | 650 | [`writeups/Web/`](writeups/Web/) |
| **Total** | **73** | **12,080** *(after −20 hint)* | **Rank #72** |

---

## Web Showcase & Features (`web/`)

- **Ancient Cartography UI:** Aged parchment palette, interactive brown-shadow sailing ship & ripple wave header (`HeaderOcean`), compass-rose favicon, fixed bottom-left cursor-tracking compass, themed scrollbars, and sticky challenge reader header.
- **Navigation & Search:** Minimal title + points challenge cards, fixed curvy parchment search bar with magnifying-glass icon, horizontal category pill popover with per-pill hover challenge dropdowns, and tactile `TEAM NOTSOSAD` scroll modal with clickable project links and parchment rustle SFX.
- **Chronological Evidence & Scripts:** Step-by-step writeups with collapsible script cards (eye toggle, Copy, file-backed Download), wrapped commands/flags with zero horizontal scroll, and full-width screenshots with click-to-zoom lightbox.
- **Ancient Parchment PDF Exports:** Individual `.pdf`/`.md` clippings and a Master Complete Writeup PDF featuring aged parchment framing, vector compass-rose watermark, `by{NotSoSad}` top-right running header, embedded screenshots, clickable `File:` links, Cover Page + Category TOC, and **no difficulty tags inside exported PDFs** (difficulty remains visible on the website UI).
- **Ambient Audio:** Uses `web/public/audio/pirates-theme.mp3` (smooth fade-in/out, strictly user-triggered) with an automatic procedural Web Audio D-minor/Dorian maritime synth fallback if the MP3 is unavailable.

### Local Development & Vercel Deployment

- **Vercel Settings:** Root Directory: `web` · Build Command: `npm run build` · Output Directory: `dist`
- **Local Preview:**
  ```powershell
  cd D:\NotSoSad_CTF\web
  npm install
  npm run dev        # development server
  npm run build      # TypeScript + Vite production build
  npm run preview    # preview built bundle locally
  ```

---

## Automated Git Sync

```powershell
# One-shot stage, commit, and push to origin main
powershell -ExecutionPolicy Bypass -File D:\NotSoSad_CTF\scripts\auto_sync.ps1 -Once

# Continuous watcher (auto-syncs every 10s)
powershell -ExecutionPolicy Bypass -File D:\NotSoSad_CTF\scripts\auto_sync.ps1
```
