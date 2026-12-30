# Paper Trail (Vantage Markets)

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** SQLi / Web

## Challenge Description
> Paper Trail (Vantage Markets) is an Express-based paper-trading web application using `connect.sid` session cookies. Enumerate the API surface, escalate privileges via mass assignment, and exploit time-based blind SQL injection to recover the flag. (Instance URL: https://16.178.198.97:8446/)

File: [Download / View Artifact](https://16.178.198.97:8446/)

## Triage & Core Vulnerability Summary
Target instance: https://16.178.198.97:8446/ (Vantage Markets paper-trading portal, Express + MySQL, `connect.sid` session cookies). Reconnaissance of the client-side HTML and JS routes exposes both `POST /api/register` and the polling endpoint `POST /api/activation-probe`.

**Core Mechanism:** Two vulnerabilities chain together: (1) `POST /api/register` accepts arbitrary JSON body fields without allow-listing, permitting mass assignment of `role: "admin"` during account registration; and (2) `POST /api/activation-probe` interpolates the user-supplied `probe` parameter into a MySQL query, enabling conditional time-based blind SQL injection via `SLEEP(...)`.

## Chronological Investigation & Execution
### Step 1: Enumerate Express API Surface
Inspect the frontend HTML and JavaScript served from https://16.178.198.97:8446/ to catalog registration, authentication, and background polling routes, notably `POST /api/register` and `POST /api/activation-probe` (polled every 20 seconds).

### Step 2: Escalate Role via Mass Assignment on Registration
Submit a registration request to `POST /api/register` including an extra `"role": "admin"` property alongside `username`, `email`, and `password`. The backend persists the privileged role directly into the user record without filtering allowed fields.

### Step 3: Confirm & Exploit Time-Based Blind SQL Injection
Test conditional MySQL `SLEEP(...)` payloads inside the `probe` parameter of `POST /api/activation-probe`. Measuring response timing confirms blind SQL injection, allowing extraction of protected data and the flag.

## Verified Flag
```text
bypass{f5b39799929fb13f268d5c13}
```

## Takeaway
Always allow-list writable user fields on registration endpoints to prevent mass assignment, and use parameterized queries everywhere to eliminate both classic and blind SQL injection.
