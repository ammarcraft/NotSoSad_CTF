# Greedy Admins

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** ELF / Binary RE, Heap / ROP Pwn, Geolocation / OSINT

## Challenge Description
> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accurate hint >

## Artifact / Resource Link
- **Repository Folder:** [artifacts/OSINT/Greedy Admins/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Greedy%20Admins)
- **Key Artifacts:** `flag_candidate.txt`, `send_money_get_flag.jpeg`, `solve.py`, `solver-output.txt`

## Challenge Overview & Key Insight
Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accurate hint > - 20 — the flag > > Maybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it. > > What leaves your hand does not come back.

**Recon & Observations:** Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The QR code contains a UPI payment URI. The name-removal clue indicates that the family name should be removed from the username while preserving the rest of the handle exactly. The challenge explicitly warns that money is non-refundable. The investigation did not require or involve making a payment.

1. Greedy Admins?: Points: 150 Author: Jack Sparrow Category: Miscellaneous Recovery status: Requires Manual Verification
2. Challenge Description: > Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till. > > Price — You get: > > - 05 — a hint > - 10 — an accur
3. Solution: #### Challenge Overview The challenge presents a payment QR code and a set of clues directing attention to the information already visible in the challenge artwork. The Q
4. Missing Information: The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloade

## Key Commands / Script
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
The following items would make this writeup fully reproducible: 1. The exact QR-decoding utility and command used. 2. The original image filename and unmodified downloaded image, if different from the supplied image. 3.
