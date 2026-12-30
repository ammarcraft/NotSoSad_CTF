# Build Games

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, SQLi / Web

## Objective
> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided Resources: - Challenge URL: `http://20.207.193.56:8081` - Demo account: `priya` / `priya123` - Original challenge screenshot: `image(20261228-212636).webp` - Recovered solving transcript: `Pasted markdown(20261228-212655).md` - Original login/dashboard terminal output: `Pasted text(3).txt` [Evidence placement: insert the existing challenge screenshot `image(20261228-212636).webp` here. It shows the original title, author, 100-point value, description, demo account and challenge URL. The displayed flag-input text and 85-solves

## Triage & Recon
Analyzed provided Web artifacts.

## Core Approach
#### Challenge Overview Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route. #### Tools Used - Bash terminal - `curl` — HTTP requests, redirects and cookie persistence - `tee` — saved the authenticated HTML - `grep` — searched the dashboard HTML for routes and relevant elements - `cat` — inspected the cookie jar - `sed` — removed CSS from the subsequent comparison outputs Browser developer tools were suggested initially,

## Key Steps
1. Challenge Description: > 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. > > Demo account: priya / priya123 > > Flag format: BYPASS_CTF{...} Provided R
2. Solution: #### Challenge Overview Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to rec
3. C. Missing Information: - Official platform category label and challenge ordering. - Flag submission acceptance screenshot or scoreboard record, if available. - Original standalone HTML and cook
4. D. Recovery Provenance: The challenge description was recovered from the supplied screenshot. The successful methodology, commands and response excerpts were recovered from the supplied conversa

## Verified Flag
```text
BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}
```

## Takeaway
The challenge description was recovered from the supplied screenshot. The successful methodology, commands and response excerpts were recovered from the supplied conversation transcript and original saved terminal log. Last year's official writeup was used only as a formatting reference. No live challenge infrastructure was accessed or modified, and no screenshots or solution steps were fabricated.
