# Paper Trail (Vantage Markets) — Web, 250 pts, Author: devjr

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** SQLi / Web

## Objective
Paper Trail (Vantage Markets) is an Express-based paper-trading web application using connect.sid session cookies. An approach-first reconnaissance of the client-side HTML/JS routes reveals a two-part exploit chain: (1) POST /api/register is vulnerable to mass assignment on the role field, allowing creation of an admin account that remains gated behind account activation (403 'account not active'); and (2) POST /api/activation-probe (polled every 20 seconds by the client with {'username':'<user>','probe':'1=1'}) is vulnerable to MySQL time-based blind SQL injection. Binary-searching the 32-character hex activation_token via conditional SLEEP enables account activation via POST /api/activate, an authenticated admin connect.sid login, and flag retrieval from GET /api/admin/flag.

## Triage & Recon
Enumerating the client-side bundles and HTML pages (/tmp/index.html, /tmp/settings.html) maps the complete API surface of the paper-trading application:

## Core Approach
Before isolating the working chain, five alternative hypotheses were tested and ruled out:

## Key Steps
1. Executive Summary: Paper Trail (Vantage Markets) is an Express-based paper-trading web application using connect.sid session cookies. An approach-first reconnaissance of the client-side HTML/JS route
2. Reconnaissance & Endpoint Surface: Enumerating the client-side bundles and HTML pages (/tmp/index.html, /tmp/settings.html) maps the complete API surface of the paper-trading application:
3. Failed Hypotheses & Dead-End Ledger: Before isolating the working chain, five alternative hypotheses were tested and ruled out:
4. Step-by-Step Technical Walkthrough: 4.1 Mass-Assignment Privilege Escalation (POST /api/register)
5. Visual Evidence & Reconstructed Pipeline: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): Mass Assignment, Blind SQLi on /api/activation-probe & Admin Flag Retrieval.

## Verified Flag
```text
bypass{f5b39799929fb13f268d5c13}
```

## Takeaway
Strict Registration Allowlisting: Explicitly allowlist user-supplied fields on POST /api/register (username, email, password) and hardcode role='user' server-side so callers can never inject privileged roles.
Parameterized Queries: Eliminate dynamic SQL string interpolation in /api/activation-probe; use parameterized prepared statements or server-side boolean checks without client-supplied SQL fragments.
Server-Side RBAC & Activation Controls: Enforce server-side RBAC, rate-limit activation endpoints, and avoid exposing internal activation probes that reflect database state.
