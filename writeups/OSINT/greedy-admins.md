# Greedy Admins

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** ELF / Binary RE, Heap / ROP Pwn, Geolocation / OSINT

## Objective
> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accurate hint > - 20 — the flag > > Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it. > > What leaves your hand does not come back. What you give is yours to choose, and if you give, sign it with the name of your people. > > Have you missed anything? > > Every trader gives a discount to the ones who look at what already sits in front of them. A screen is not only a window. Ask what it is made of. > > Mind the name. A name that is spoken aloud is never the same

## Triage & Recon
Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification

## Core Approach
#### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly. The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment. #### Tools Used The supplied investigation notes report the following tools or operations: - QR-code decoding, after accounting for the QR code's white-on-black presentation. The exact decoder and command were not recorded. - `exifto

## Key Steps
1. Greedy Admins?: Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification
2. Challenge Description: > Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accur
3. Solution: #### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The Q
4. Missing Information: The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloade

## Solve Script / Commands
```python
Decoded payload:
upi://pay?pa=singh.make.me.richh@fam

Remove the family-name prefix:
singh.make.me.richh@fam
^^^^^^
       └─ remove prefix and separator

Remaining handle:
make.me.richh@fam
```

## Verified Flag
```text
BYPASS_CTF{make.me.richh@fam}
```

## Takeaway
The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloaded image, if different from the supplied image. 3. The exact commands and complete outputs for the metadata and embedded-content checks. 4. The challenge-page URL and any HTML/source or network evidence relevant to the “screen” clue. 5. The challenge-platform response confirming whether `BYPASS_CTF{make.me.richh@fam}` was accepted.
