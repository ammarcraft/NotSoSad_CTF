# InternalOps

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Web

## Challenge Description
> A small internal tool some ops teams use to trigger automated jobs from a web form, instead of SSHing in by hand. Find out what it trusts that it really shouldn't. (Instance URL: http://52.64.166.37:20177/)

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Web/InternalOps/InternalOps%20PS.webp)

## Triage & Core Vulnerability Summary


**Core Mechanism:** The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.

## Chronological Investigation & Execution
### Step 1: Approach
The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.

- Screenshot: Challenge Evidence (`./evidence/internalops/01-challenge-evidence.png`)

### Step 2: 1. Authentication weakness
The application reportedly used a predictable fallback JWT signing secret when a deployment-specific secret was not configured. This undermined the authenticity of the token claims.

- Screenshot: Authentication Evidence (`./evidence/internalops/02-authentication-evidence.png`)

### Step 3: 2. Unsafe repository processing
The repository management feature reportedly incorporated configuration fields into shell-based Git operations without a safe argument boundary.

- Screenshot: Flag Recovery (`./evidence/internalops/03-flag-recovery.png`)

### Step 4: 3. Result
The supplied solution records that command results were visible in the application's repository output and that the challenge flag was recovered. **Flag:** `BYPASS{315ab86e7c2e336503739613bb7adda1}`

### Step 5: Security lessons
- Require a strong, unique signing secret and reject missing or insecure production configuration. - Validate administrative authorization using server-side identity and permission checks.

### Step 6: Conclusion
The challenge illustrates that a failure in authentication can amplify a second failure in downstream command handling. Both boundaries need independent safeguards so that compromising one does not automatically compromise the other.

## Verified Flag
```text
BYPASS{315ab86e7c2e336503739613bb7adda1}
```

## Takeaway
The challenge illustrates that a failure in authentication can amplify a second failure in downstream command handling. Both boundaries need independent safeguards so that compromising one does not automatically compromise the other.
