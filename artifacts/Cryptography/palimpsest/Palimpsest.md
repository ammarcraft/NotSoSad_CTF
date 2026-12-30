# BYPASS CTF 2026 (Online) — Recovered Writeups

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
| --- | --- | --- | --- | --- |
| PALIMPSEST | Cryptography | Solved — Partial Documentation | Yes | Recorded final parameters, stepping rules and reported authentication result |

This recovery covers the identifiable solved challenge in the PALIMPSEST conversation. Other conversations are separate recovery batches and are not represented as solved here without attributable evidence. The category is inferred from the challenge's cryptographic mechanism; the original platform category label and official challenge ordering are unavailable. Numbering is local to this document.

The previous year's official writeup was consulted for its presentation structure only. The challenge description and results below come from the December 27, 2026 PALIMPSEST conversation and the supplied recovery record, not from last year's challenges.

## B. Category-wise Technical Writeups

# Cryptography

## 1. PALIMPSEST

**Points:** 150  
**Author:** devjr

### Challenge Description

> An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that described how the wheels advance between keypresses is gone. Reconstruct the missing mechanism from the surviving traffic, decrypt the final message, and recover the key.
>
> Everything you need is in the attached files: the complete public machine, the calibration traces, the sample messages, the target, and the encrypted flag.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:** `palimpsest.zip`

The challenge description identifies the following contents: public cipher machine and wiring, calibration traces, sample messages, target message, and encrypted flag. The archive itself and exact internal filenames were not available during documentation recovery. No challenge URL was recorded.

### Solution

#### Challenge Overview

PALIMPSEST is a stateful wheel-cipher reconstruction challenge. The machine's public wiring was supplied, but its wheel-stepping algorithm was missing. The objective was to recover the stepping mechanism from known traffic, decrypt the target message, and recover the AES-256 key needed to decrypt the flag.

The recovered mechanism uses ten wheels, persistent movement directions, a selector that carries state between keypresses, and conditional propagation between related wheels.

#### Tools Used

The recorded solution establishes use of the public cipher-machine model, calibration and sample comparisons, and AES-256-GCM authenticated decryption. The original executable, programming language, cryptographic library, terminal commands, and tool versions are not available in the recovered record; they cannot be attributed accurately.

#### Initial Observations

- The public machine and wiring were supplied; the missing component was the rule for advancing wheels.
- Calibration records and sample traffic provided constraints for reconstructing and checking the missing state transitions.
- The recovered rule depended not only on wheel positions but also on persistent movement directions and the last wheel moved.
- Successful decryption of the target alone was not the final validation: the encrypted flag also required AES-GCM authentication.

#### Technical Analysis

The challenge exposes a partially specified deterministic cipher. Known traffic constrains the missing state-update rule. In the recovered implementation, movement is stateful: each wheel retains a direction, and the previous keypress influences the starting wheel of the next press.

The initial direction of every wheel is `+1`, and the initial selector is wheel `7`. For a plaintext character represented by `plaintext_value`, the recorded starting-wheel expression is:

```text
(plaintext_value + windows[selector]) % 10
```

Each visited wheel advances in its stored direction. If the previous wheel's updated position exceeds the current wheel's updated position, the current wheel's direction is reversed.

Propagation depends on the current wheel's engagement and direction:

- An engaged wheel propagates to its parent.
- A disengaged wheel selects its first or last child according to its direction.
- Propagation terminates when a wheel already visited during that press is encountered, or when no next wheel exists.
- The last wheel moved becomes the selector for the following keypress.

This means the starting position of subsequent presses cannot be determined from the plaintext character alone. Correctly retaining the direction and selector state is essential to reproducing the observed traffic. Matching both ciphertext and end-of-word wheel states constrains the transition rule more strongly than ciphertext matching alone.

The exact position-update arithmetic, plaintext-value encoding, initial window positions, engagement definition, and sign-to-child ordering are not present in the recovered summary. Those details would need to be taken from the original machine and successful solver rather than inferred.

#### Solution Walkthrough

The following sequence organizes the documented successful methodology. It is not a recreation of the original terminal session.

**1. Identify the missing state-transition mechanism**

The public wiring and calibration traffic formed the basis of the reconstruction. The unknown task was to determine how wheels moved between keypresses, rather than reconstruct the complete public cipher.

The available record identifies 14 calibration records and seven sample ciphertexts as validation material. Individual records and original inspection commands are unavailable.

**2. Reconstruct the stateful stepping rules**

The successful recovered mechanism was:

1. Initialize all wheel directions to `+1`.
2. Initialize the selector to wheel `7`.
3. Choose the starting wheel using `(plaintext_value + windows[selector]) % 10`.
4. Advance each visited wheel in its stored direction.
5. Reverse the current wheel's direction if the previous wheel's updated position exceeds the current wheel's updated position.
6. If engaged, propagate to the parent; otherwise choose the first or last child according to the current direction.
7. Stop on an already visited wheel or when no next wheel exists.
8. Store the last moved wheel as the selector for the next press.

These are the recorded recovered rules, not newly invented solver code.

**3. Validate the reconstructed mechanism against known traffic**

The original completion report recorded the following checks:

| Validation | Recorded result |
| --- | --- |
| Calibration records | All 14 matched |
| Sample ciphertexts | All 7 reproduced |
| Word-end window states | All matched |

The matching calibration records, sample ciphertexts and end states provided evidence that the state-transition mechanism reproduced the supplied traffic.

The source records, per-sample terminal outputs, and original test commands were unavailable for this recovery.

**4. Decrypt the target message**

Using the reconstructed mechanism, the original solution recovered the following final plaintext:

```text
WBRBCZARZGIIEJVULRSXDDFPSNKEJYGXLKRGODGNBVJFIZPH
```

The corresponding final wheel windows were recorded as:

```text
10,14,17,14,6,25,9,15,4,17
```

The state consists of ten recorded wheel positions. The plaintext is 48 characters long, as checked during documentation recovery.

The target ciphertext, precise inversion procedure and executable code were not available; the values above are preserved from the original result summary.

**5. Recover the AES-256 key**

The recorded key was:

```text
cf5a01829d3798f5aa400ffe779433dd11a128ddff99298025cd948fa9ddac7d
```

The hexadecimal value contains 64 characters (32 bytes), consistent with a 256-bit AES key. This length check was performed during documentation recovery; it is not a substitute for the original key derivation.

The exact key-derivation formula and input serialization were not recovered. No hash function, concatenation rule, or KDF is attributed without evidence.

**6. Decrypt and authenticate the encrypted flag**

The original completion report states that AES-256-GCM decryption was performed with the recovered key and the authentication tag was verified. This is stronger evidence than simply obtaining a plausible flag-shaped plaintext, since tag verification checks the authenticity of the decrypted message under the supplied key and encryption parameters.

The encrypted flag bytes, nonce, tag, any associated data, exact decryption call, and raw authentication output were unavailable during recovery. The reported verification was not independently rerun in this documentation pass.

#### Solution Script / Proof of Concept

The original successful executable script and terminal commands could not be retrieved. The stepping rules and recorded starting-wheel expression are retained above as the available technical proof of the recovered mechanism.

No replacement script, guessed key derivation, or fabricated command output is included.

#### Result

The challenge was solved by reconstructing the missing wheel-stepping mechanism, matching the known traffic and wheel states, recovering the final plaintext and AES-256 key, and decrypting the encrypted flag with reported GCM authentication-tag verification.

**Flag:**

`BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}`

**Evidence available:** The original assistant completion report dated December 27, 2026, and the supplied recovery summary record the flag, stepping rules, target plaintext, final windows, AES key, and successful validation results. These are narrative records, not raw terminal transcripts.

**Platform acceptance:** Unavailable. No scoreboard or flag-submission acceptance evidence was recovered.

---

## C. Missing Information

| Missing item | What to recover manually |
| --- | --- |
| Original archive | `palimpsest.zip` and its exact member names and contents |
| Official platform metadata | Category label and challenge listing, if required |
| Solver | Original successful script, commands and actual tools/libraries used |
| Machine specification | Initial windows, wheel wiring, engagement rules, position arithmetic, plaintext mapping, sign-to-child order |
| Calibration and sample evidence | The 14 records, seven ciphertext comparisons, and word-end state checks |
| Target | Original target ciphertext and exact decryption/inversion method |
| Key derivation | Exact derivation algorithm, input ordering and serialization |
| AES-GCM inputs | Encrypted flag bytes, nonce, tag and associated data (if applicable), actual verification output |
| Screenshots | No existing screenshot was identified; add only genuine evidence if located |
| Platform submission | Flag acceptance or scoreboard evidence, if available |

The historical conversation and supplied result were preserved without accessing or modifying live challenge infrastructure, re-solving the challenge, or inventing missing evidence.

## D. Documentation Status

**Solved — Partial Documentation.** The flag and successful mechanism are documented, but complete executable reproducibility requires the original files, script, and authentication parameters. The writeup is suitable for consolidation as a recovered draft, with the missing artifacts to be added if available.
