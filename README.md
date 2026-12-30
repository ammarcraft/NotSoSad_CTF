# Team NotSoSad — Bypass CTF 2026–27

Official unified technical writeup archive and ancient-cartography interactive showcase for **Team NotSoSad** at **Bypass CTF 2026–27**.

- **Unique Challenges Solved:** 73
- **Total Score:** 12,080 pts *(12,100 gross − 20 hint deduction)*
- **Final Rank:** #72
- **Live Showcase:** Build & deploy `web/` to GitHub Pages, Vercel, or Netlify (`https://ammarcraft.github.io/NotSoSad_CTF/`)

---

## Repository Structure

```text
NotSoSad_CTF/
├── README.md
├── NOTSOSAD_COMPLETE_WRITEUP.md   # Unified Markdown archive of all 73 solved challenges
├── writeups/                      # Clean per-challenge Markdown writeups by category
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
└── web/                           # Ancient-cartography interactive React/TypeScript showcase
```

---

## Category Index

| Category | Solved | Writeup Directory |
|---|---:|---|
| Cryptography | 15 | [`writeups/Cryptography/`](writeups/Cryptography/) |
| Forensics | 16 | [`writeups/Forensics/`](writeups/Forensics/) |
| Hardware | 6 | [`writeups/Hardware/`](writeups/Hardware/) |
| Miscellaneous | 9 | [`writeups/Miscellaneous/`](writeups/Miscellaneous/) |
| OSINT | 6 | [`writeups/OSINT/`](writeups/OSINT/) |
| PWN | 2 | [`writeups/PWN/`](writeups/PWN/) |
| Reverse Engineering | 6 | [`writeups/Reverse Engineering/`](writeups/Reverse%20Engineering/) |
| Steganography | 9 | [`writeups/Steganography/`](writeups/Steganography/) |
| Web | 4 | [`writeups/Web/`](writeups/Web/) |
| **Total** | **73** | **12,080 pts (after −20 hint adjustment)** |

---

## Web Showcase (`web/`)

Built with React, TypeScript, Vite, and jsPDF using an antique nautical cartography theme:
- Real-time search by challenge name, category, flag, or technique + category filter pills
- Parchment-to-mahogany difficulty cards with WCAG-compliant contrast
- Interactive SVG cartographic exploit/forensics route diagram per challenge
- Per-challenge `.pdf` and `.md` clipping exports + fixed bottom-right master **Download Complete Writeup (PDF)** button
- Fixed bottom-left interactive mariner's compass & top-right **About Team** drawer

### Local Preview & Build

```powershell
cd D:\NotSoSad_CTF\web
npm install
npm run dev
npm run build
```

---

## Automated Git Commit & Push Workflow

1. **Confirm GitHub credentials & remote access** (SSH key or GitHub CLI `gh auth login` / credential manager):
   ```powershell
   cd D:\NotSoSad_CTF
   git remote -v
   ```
2. **One-shot sync** (stage, commit, and push to `origin main`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File D:\NotSoSad_CTF\scripts\auto_sync.ps1 -Once
   ```
   *(Use `-DryRun` first to preview the commit message without pushing.)*
3. **Continuous background watcher** (auto-stages, commits, and pushes local edits every 10s):
   ```powershell
   powershell -ExecutionPolicy Bypass -File D:\NotSoSad_CTF\scripts\auto_sync.ps1
   ```
4. **Optional post-commit hook**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File D:\NotSoSad_CTF\scripts\install_git_hooks.ps1
   $env:NOTSOSAD_AUTOPUSH = "1"
   ```
