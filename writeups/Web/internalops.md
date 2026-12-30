# InternalOps

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Web

## Challenge Description
> 

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Web/InternalOps)

## Challenge Overview & Triage


## Core Mechanism / Vulnerability / Math
The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.

## Step-by-Step Execution
1. Approach: The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.
2. 1. Authentication weakness: The application reportedly used a predictable fallback JWT signing secret when a deployment-specific secret was not configured. This undermined the authenticity of the token claims.
3. 2. Unsafe repository processing: The repository management feature reportedly incorporated configuration fields into shell-based Git operations without a safe argument boundary.
4. 3. Result: The supplied solution records that command results were visible in the application's repository output and that the challenge flag was recovered. Flag: `BYPASS{315ab86e7c2e336503739613bb7adda1}`
5. Security lessons: - Require a strong, unique signing secret and reject missing or insecure production configuration. - Validate administrative authorization using server-side identity and permission checks.
6. Conclusion: The challenge illustrates that a failure in authentication can amplify a second failure in downstream command handling.

## Evidence & Screenshots
- Challenge Evidence (`./evidence/internalops/01-challenge-evidence.png`)
- Authentication Evidence (`./evidence/internalops/02-authentication-evidence.png`)
- Flag Recovery (`./evidence/internalops/03-flag-recovery.png`)

## Verified Flag
```text
BYPASS{315ab86e7c2e336503739613bb7adda1}
```

## Takeaway
The challenge illustrates that a failure in authentication can amplify a second failure in downstream command handling. Both boundaries need independent safeguards so that compromising one does not automatically compromise the other.
