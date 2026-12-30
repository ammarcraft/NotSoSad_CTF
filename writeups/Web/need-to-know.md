# Need To Know

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** ELF / Binary RE, SQLi / Web

## Challenge Description
> NorthfallOps is a Next.js App Router operations portal where administrative controls are hidden from standard users on /dashboard. Inspect the exposed client-side chunks and server action bindings to bypass authorization and recover the flag. (Instance URL: https://16.178.198.97:8445/)

File: [Download / View Artifact](https://16.178.198.97:8445/)

## Triage & Core Vulnerability Summary
Target instance: https://16.178.198.97:8445/ (NorthfallOps, Next.js App Router). Browsing as a standard authenticated user grants access to /dashboard with no admin buttons rendered in the DOM. However, Next.js compiles Server Action references into the shipped client-side JavaScript bundles, exposing the 40-hex-character action ID for `rotateMasterKey` even when the UI hides the trigger.

**Core Mechanism:** Authorization was enforced only in client-side rendering (`role === "admin"`). On the server, the `rotateMasterKey` Server Action did not re-validate the caller's role. Sending an authenticated `POST /dashboard` request with the `Next-Action` header set to the leaked action hash invokes the privileged action directly and returns the flag.

## Chronological Investigation & Execution
### Step 1: Enumerate Client-Side Next.js Chunks
Authenticate to https://16.178.198.97:8445/ as a standard user and inspect the static JS chunks loaded by `/dashboard`. Although admin controls are hidden behind a client-side role check, the bundled manifest reveals the 40-hex Server Action ID `607f7769e56d192f55e330682d03024a29b94c9d` bound to `rotateMasterKey`.

### Step 2: Invoke Unprotected Server Action Directly
Replay an authenticated `POST /dashboard` request carrying the `Next-Action: 607f7769e56d192f55e330682d03024a29b94c9d` header and an empty React-Flight argument array (`[]`). Because the backend lacks server-side role verification, `rotateMasterKey` executes and leaks the flag.

```bash
curl -sk -X POST 'https://16.178.198.97:8445/dashboard' \
  -H 'Next-Action: 607f7769e56d192f55e330682d03024a29b94c9d' \
  -H 'Content-Type: text/plain;charset=UTF-8' \
  -H 'Cookie: <session_cookie>' \
  --data '[]'
```

## Verified Flag
```text
bypass{f1c7d2bb1aa2a930fc7bf031}
```

## Takeaway
Hiding UI controls behind a client-side role check provides zero security in Next.js App Router: every Server Action ID is public in client bundles and must enforce strict authorization on the server.
