# Miscellaneous

## Greedy Admins?

**Points:** 150  
**Author:** Jack Sparrow  
**Category:** Miscellaneous  
**Recovery status:** Requires Manual Verification

### Challenge Description

> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till.
>
> Price — You get:
>
> - 05 — a hint
> - 10 — an accurate hint
> - 20 — the flag
>
> Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it.
>
> What leaves your hand does not come back. What you give is yours to choose, and if you give, sign it with the name of your people.
>
> Have you missed anything?
>
> Every trader gives a discount to the ones who look at what already sits in front of them. A screen is not only a window. Ask what it is made of.
>
> Mind the name. A name that is spoken aloud is never the same as a name that is carried away. The username must not be ignored, yet the owner of this one would rather you forgot the part of him that was handed down from his family, and the road that starts where the name ends belongs to what you carry out as much as the name itself does. Add nothing, change nothing, take away only what he asks to be forgotten.
>
> Note — Money is non-refundable...

**Flag format:** `BYPASS_CTF{...}`

**Provided Resources:**

- QR-code image embedded in the challenge.
- No separate downloadable challenge file or challenge URL was recorded in the supplied investigation notes.

### Solution

#### Challenge Overview

The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly.

The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment.

#### Tools Used

The supplied investigation notes report the following tools or operations:

- QR-code decoding, after accounting for the QR code's white-on-black presentation. The exact decoder and command were not recorded.
- `exiftool` for image metadata inspection.
- `binwalk` for checking for appended or embedded data.
- `steghide` with an empty passphrase.

Image enhancement was also used to inspect the top banner and dark QR area. The exact enhancement command or application was not recorded.

#### Initial Observations

The image contains a visible UPI handle above the QR code:

```text
singh.make.me.richh@fam
```

Decoding the QR code produced:

```text
upi://pay?pa=singh.make.me.richh@fam
```

The QR payload therefore confirms the payment handle displayed in the artwork.

The recorded image inspection reported these properties:

| Property | Recorded result |
|---|---|
| Dimensions | 884 × 998 |
| Format | JPEG |
| File size | 82,392 bytes |
| Colour profile | Standard sRGB ICC profile |
| EXIF comments | None found |
| GPS metadata | None found |
| Trailing data after JPEG EOI | 0 bytes |
| `binwalk` | No embedded content reported |
| `steghide` with empty passphrase | No data recovered |

The exact original filename and complete command output were not preserved in the supplied notes.

#### Technical Analysis

The challenge contains two relevant directions.

**1. Inspect what is already present**

The clue:

> A screen is not only a window. Ask what it is made of.

suggests inspecting the challenge's displayed content and potentially its underlying webpage/source, rather than treating the QR image as the only source of information.

The available investigation inspected the supplied image and checked its metadata and embedded content. No hidden payload was found through the reported metadata, trailing-data, `binwalk`, or empty-passphrase `steghide` checks.

The challenge webpage's HTML source, DOM, network responses, and original server-hosted image were not included in the recovered evidence. Therefore, the webpage/source-inspection clue remains a possible additional avenue, not a completed finding.

**2. Remove the family name without changing the remaining handle**

The name clue refers to the username in the decoded payment handle:

```text
singh.make.me.richh@fam
```

The interpretation used during the investigation is that `singh` is the family name to be forgotten. The separator immediately following it is removed as part of that prefix.

The remaining characters must be preserved exactly:

```text
make.me.richh@fam
```

In particular:

- The double `h` in `richh` is retained.
- The `@fam` suffix is retained.
- No characters are added or substituted.
- The result is not normalized or otherwise modified.

This interpretation follows the clue's instruction to remove only the part of the name that should be forgotten.

#### Solution Walkthrough

1. **Inspect the challenge artwork.**

   The QR code and the handle printed above it were identified as the primary visible artefacts.

2. **Decode the QR code.**

   After handling its white-on-black presentation, the QR payload was recovered as:

   ```text
   upi://pay?pa=singh.make.me.richh@fam
   ```

   This established the exact payment handle encoded in the QR code.

3. **Inspect the image for additional embedded information.**

   The recorded checks included metadata inspection, a `binwalk` scan, and an empty-passphrase `steghide` attempt. No additional embedded content was reported. The image analysis also reported no data after the JPEG end-of-image marker.

4. **Apply the name clue.**

   The family-name component `singh` and its following separator were removed. The remaining handle was preserved without other changes:

   ```text
   make.me.richh@fam
   ```

5. **Construct the flag candidate.**

   Using the challenge's specified flag format:

   ```text
   BYPASS_CTF{make.me.richh@fam}
   ```

#### Solution Script / Proof of Concept

No standalone script was used or recovered. The QR code was decoded using a QR-decoding operation, but the exact utility and command were not recorded.

The relevant recovered QR payload and string transformation are shown below:

```text
Decoded payload:
upi://pay?pa=singh.make.me.richh@fam

Remove the family-name prefix:
singh.make.me.richh@fam
^^^^^^
       └─ remove prefix and separator

Remaining handle:
make.me.richh@fam
```

#### Result

The QR code yielded the UPI handle `singh.make.me.richh@fam`. Applying the name-removal clue produced `make.me.richh@fam`.

**Candidate flag:**

```text
BYPASS_CTF{make.me.richh@fam}
```

**Verification status:** The candidate was derived from the QR payload and the riddle interpretation. No challenge-platform submission result or acceptance evidence was included in the supplied material. It must therefore remain an unverified candidate rather than being described as an accepted flag.

### Evidence and Screenshot Placement

- **[Evidence 1: Original challenge image]** Place the supplied challenge artwork here. It shows the QR code and the visible UPI handle `singh.make.me.richh@fam`.
- **[Evidence 2: Decoded QR output]** A terminal or decoder screenshot was not supplied. If recovered, place it here to document the decoded URI `upi://pay?pa=singh.make.me.richh@fam`.
- **[Evidence 3: Image inspection results]** Original terminal screenshots or command outputs for `exiftool`, `binwalk`, and `steghide` were not supplied. The reported results are documented above, but no artificial screenshots are included.
- **[Evidence 4: Flag submission result]** No screenshot or response confirming platform acceptance was supplied.

### Missing Information

The following items would make this writeup fully reproducible:

1. The exact QR-decoding utility and command used.
2. The original image filename and unmodified downloaded image, if different from the supplied image.
3. The exact commands and complete outputs for the metadata and embedded-content checks.
4. The challenge-page URL and any HTML/source or network evidence relevant to the “screen” clue.
5. The challenge-platform response confirming whether `BYPASS_CTF{make.me.richh@fam}` was accepted.

---
