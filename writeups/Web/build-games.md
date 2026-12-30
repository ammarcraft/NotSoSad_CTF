# Build Games

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, SQLi / Web

## Challenge Description
> 🎮 Build Games is our brand-new browser arcade — sign in, climb the leaderboard, and play. Demo account: priya / priya123 (Instance URL: http://20.207.193.56:8081)

File: Artifact required

## Triage & Core Vulnerability Summary
Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route.

**Core Mechanism:** The profile route used a numeric player ID supplied directly in the URL. Hiding the staff player's hyperlink in the leaderboard did not prevent a client from requesting its profile directly. An authenticated demo session could retrieve the staff player object and its private vault by changing the requested object ID. The observed response demonstrates ineffective server-side object authorization on this route; the exact backend implementation is unknown.

## Chronological Investigation & Execution
### Step 1: Execution
Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route.

## Verified Flag
```text
BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}
```

## Takeaway
Deterministic verification across all Web stages recovered Build Games.
