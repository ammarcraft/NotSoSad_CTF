# Need To Know

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** ELF / Binary RE, SQLi / Web

## Challenge Description
> Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle: Evidence Retention Note: The live NorthfallOps web...

File: Artifact required

## Triage & Core Vulnerability Summary
Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle:

Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omitted rather than fabricated. Figure 6.1 — Reconstructed Pipeline (Not a Live Capture)

**Core Mechanism:** Browsing NorthfallOps as a standard authenticated user grants access to /dashboard, where no admin controls are visible in the DOM. Inspecting loaded Next.js static chunks identifies the dashboard bundle: Evidence Retention Note: The live NorthfallOps web instance is offline and browser DevTools captures were not retained on disk, so live UI/network screenshots are intentionally omitted rather than fabricated. Figure 6.1 — Reconstructed Pipeline (Not a Live Capture)

## Chronological Investigation & Execution
### Step 1: Need To Know
Next.js Server Action Authorization Bypass: Client-Side Chunk Enumeration & Unprotected rotateMasterKey Invocation

### Step 2: Executive Summary & Threat/Puzzle Model
Need To Know targets a Next.js App Router web application (NorthfallOps) where administrative functionality is enforced only in the client-side UI.

### Step 3: Step-by-Step Technical Walkthrough
4.1 Client-Side Role Gating vs. Exposed Server Action ID In Next.js App Router, Server Actions are invoked by sending a POST request to the route with a Next-Action HTTP header carrying the 40-hex-character action hash.

## Verified Flag
```text
bypass{f1c7d2bb1aa2a930fc7bf031}
```

## Takeaway
Enforce Server-Side AuthZ: Every Next.js Server Action is a public HTTP POST endpoint; always validate the authenticated session and user role inside the Server Action function itself before executing privileged logic. Zero Trust in Client Gating: Never rely on UI conditional rendering (role === 'admin') or unguessable action hashes as an access control boundary.
