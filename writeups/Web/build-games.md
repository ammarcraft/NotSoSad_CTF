# Build Games

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, SQLi / Web

## Challenge Description
> Build Games is a browser arcade web application where players sign in, submit scores, and climb the leaderboard. A demo account (`priya` / `priya123`) is provided to investigate how player profiles and private vaults are retrieved. (Instance URL: http://20.207.193.56:8081)

File: [Download / View Artifact](http://20.207.193.56:8081)

## Triage & Core Vulnerability Summary
Target instance: http://20.207.193.56:8081 (Build Games authenticated browser arcade). Logging in with the demo credentials (`priya` / `priya123`) gives access to a leaderboard, score submission endpoint, and individual player profile cards. The leaderboard hides the hyperlink to the private staff profile, but the backend profile endpoint remains directly addressable by numeric ID.

**Core Mechanism:** Broken object-level authorization (IDOR): the player profile route accepts a numeric ID directly in the URL without verifying that the authenticated session owns the requested profile or holds staff privileges. Changing the requested player ID from the demo account to the staff ID returns the staff player object and private vault flag.

## Chronological Investigation & Execution
### Step 1: Execution
Build Games was an authenticated browser arcade with a player leaderboard, score submission and individual profile cards. The objective was to recover the flag from the private staff account. The vulnerability was Insecure Direct Object Reference (IDOR), a form of broken object-level access control in the player-profile route.

## Verified Flag
```text
BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}
```

## Takeaway
Deterministic verification across all Web stages recovered Build Games.
