# Build Games

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, SQLi / Web

## Challenge Description
> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. Demo account: priya / priya123

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Web/Build%20Games)

## Challenge Overview & Triage
Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route.

The initial request to the homepage returned HTML containing a sign-in form with method `POST` and action `/login`, fields named `username` and `password`, and a registration link at `/register`. The `/robots.txt` request returned `404 Not Found`. The responses were consistent with an Express-style application, although the server framework and source code were not independently verified. After authentication, the dashboard showed user `priya` and exposed a link to `/player/8`. The leaderboard displayed ordinary player profile hyperlinks, whereas the staff account was marked private and had no hyperlink.

## Core Mechanism / Vulnerability / Math
The profile route used a numeric player ID supplied directly in the URL. Hiding the staff player's hyperlink in the leaderboard did not prevent a client from requesting its profile directly. An authenticated demo session could retrieve the staff player object and its private vault by changing the requested object ID. The observed response demonstrates ineffective server-side object authorization on this route; the exact backend implementation is unknown.

## Step-by-Step Execution
1. Challenge Overview: Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account.
2. Initial Observations: The initial request to the homepage returned HTML containing a sign-in form with method `POST` and action `/login`, fields named `username` and `password`, and a registration link at `/register`.
3. Technical Analysis: The profile route used a numeric player ID supplied directly in the URL. Hiding the staff player's hyperlink in the leaderboard did not prevent a client from requesting its profile directly.
4. Solution Walkthrough: 1. Inspect the public application The following initial requests were actually recorded: ~~~bash BASE="http://20.207.193.56:8081" curl -i "$BASE/" curl -i "$BASE/robots.txt" ~~~ Relevant response excerpts (omitting...
5. Solution Script / Proof of Concept: The actual login and direct-profile `curl` commands are included in Steps 2 and 4. No standalone script was used; a separate replacement exploit is unnecessary.
6. Result: Using the provided demo-session cookie, the staff profile was retrieved by changing the requested player ID to 1. The server returned HTTP 200 and the flag in the private vault, confirming the IDOR.

## Evidence & Screenshots
- Evidence Inventory (`./evidence/build-games/01-evidence-inventory.png`)
- Initial Recon Login Form (`./evidence/build-games/02-initial-recon-login-form.png`)
- Demo Login Redirect (`./evidence/build-games/03-demo-login-redirect.png`)
- Leaderboard Staff Clue (`./evidence/build-games/04-leaderboard-staff-clue.png`)
- Idor Player1 Final Flag (`./evidence/build-games/05-idor-player1-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}
```

## Takeaway
Deterministic verification across all Web layers recovered Build Games.
