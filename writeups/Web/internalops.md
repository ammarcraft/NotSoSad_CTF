# InternalOps

- **Team:** NotSoSad
- **Category:** Web
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Web

## Challenge Description
> A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it shoul

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Web/InternalOps/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Web/InternalOps)
- **Key Artifacts:** `InternalOps PS.webp`

## Challenge Overview & Key Insight
A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it should not trust.

**Recon & Observations:** A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted that it should not trust.

## Step-by-Step Approach / Exploit / Math
The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository settings.

1. Challenge description: A small internal tool allowed operations teams to initiate automated jobs through a web form rather than through SSH. The challenge asked what the application trusted tha
2. Approach: The reported solution identified two related trust-boundary failures in the application: an insecure authentication configuration and unsafe processing of repository sett
3. 1. Authentication weakness: The application reportedly used a predictable fallback JWT signing secret when a deployment-specific secret was not configured. This undermined the authenticity of the to
4. 2. Unsafe repository processing: The repository management feature reportedly incorporated configuration fields into shell-based Git operations without a safe argument boundary.
5. 3. Result: The supplied solution records that command results were visible in the application's repository output and that the challenge flag was recovered. Flag: `BYPASS{315ab86e7c

## Verified Flag
```text
BYPASS{315ab86e7c2e336503739613bb7adda1}
```

## Takeaway
- Require a strong, unique signing secret and reject missing or insecure production configuration. - Validate administrative authorization using server-side identity and permission checks.
