# The Last Ration

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Heap / ROP Pwn

## Objective
> Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discrepancies lies the last surviving transmission. > > Flag format: BYPASS{...} Provided Resources: - Archive: `the_last_ration.zip` (uploaded copy: `media_1798356628038_bb22ea96.zip`, 57,667 bytes) containing: - `salt_lake.py` (2,621 bytes) - `quarantine_receipts.json` (115,567 bytes)

## Triage & Recon
Analyzed provided Cryptography artifacts.

## Core Approach
#### Challenge Overview `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-byte core values and each holds 8 independent 2-byte local values. Each dispatcher publishes its 72 ticket labels after applying an independent Möbius transformation over $\mathbb{F}_{2^{31}-1}$ and shuffling them, along with 26 truncated linear combinations (receipts) over a distinct 61-bit prime modulus. Aligning the shared tickets via projective cross-ratios and solving a 231-dimensional Kannan embedding lattice with LLL recovers all 64 core byte pairs in dispatcher 0's order, which derives the key to verify and decrypt t

## Key Steps
1. 1. The Last Ration: Points: 200 Author: `jasuskixd`
2. Challenge Description: > Salt Lake's quarantine zone has fallen silent. Three dispatchers left behind conflicting ration records, and the final shipment never arrived. Hidden among their discre
3. Solution: #### Challenge Overview `salt_lake.py` implements a multi-party hidden number problem (HNP) combined with projective ticket aliasing. Three dispatchers share 64 secret 2-
4. C. Missing Information: 1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation. 2. Official Challenge Category: The prompt for The Last Ration did n

## Solve Script / Commands
```python
import json
import random

TAG_FIELD = 2147483647
SCRATCH = "/home/gulshan-yadav/.gemini/antigravity/brain/ece0c1ac-58b3-48f7-bc18-f5452e892df8/scratch"

with open(f"{SCRATCH}/last_ration/quarantine_receipts.json") as f:
    data = json.load(f)

disp = data["dispatchers"]
t0, t1, t2 = disp[0]["tickets"], disp[1]["tickets"], disp[2]["tickets"]

def modinv(x, p=TAG_FIELD):
    return pow(x % p, p - 2, p)

def cross_ratio(x1, x2, x3, x4, p=TAG_FIELD):
    num = ((x1 - x3) * (x2 - x4)) % p
    den = ((x1 - x4) * (x2 - x3)) % p
    return (num * modinv(den, p)) % p

def mobius_from_3(xs, ys, p=TAG_FIELD):
    def to_01inf(p1, p2, p3):
        a = (p2 - p3) % p
        b = (-p1 * a) % p
        c = (p2 - p1) % p
        d = (-p3 * c) % p
        return (a, b, c, d)
    def inv_m(m):
        a, b, c, d = m
        return (d, (-b) % p, (-c) % p, a)
    def mul_m(m1, m2):
        a1, b1, c1, d1 = m1
        a2, b2, c2, d2 = m2
        return (
            (a1*a2 + b1*c2) % p,
            (a1*b2 + b1*d2) % p,
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS{the_last_ration_off_western_avenue_8d168f7023313690cb5ae2066e48d87c}
```

## Takeaway
1. Reference PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this conversation. 2. Official Challenge Category: The prompt for The Last Ration did not explicitly state the competition category (only title, points `200`, author `jasuskixd`, and description). 5. Other Challenges: This conversation covers only The Last Ration. A separate `BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace root covering Overlook Milepost from a different session; it was left unmodified.
