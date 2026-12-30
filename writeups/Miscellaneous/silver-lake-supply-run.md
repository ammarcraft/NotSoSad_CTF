# Silver Lake Supply Run

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, RANSAC, Heap / ROP Pwn

## Objective
Points: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning. Their final destination remains unknown, although the register may reveal where they intended to go. Provided Resources: - Uploaded JSON route register (originally uploaded as `Silver_Lake_Supply_Run.txt`, stored in conversation artifacts at `media_1798366033409_ae8fde05.txt`, 204,080 bytes) containin

## Triage & Recon
Analyzed provided Miscellaneous artifacts.

## Core Approach
#### Challenge Overview Silver Lake Supply Run is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so its canonical answer derives the stream-cipher key that decrypts the next stage: 1. Stage 1 (`W01`–`W43` → `W44`): 43 chained JSON algorithmic records decrypting via a `BLAKE2s` counter-mode stream cipher keyed by `SHA-256(compact_canonical_json(previous_result))`, culminating in an ASCII archive token (`W44`). 2. Sealed Archive Restoration: The `W44` token derives an `HMAC-SHA256` stream-cipher key that XOR-decrypts and zlib-inflates `sealed_archive.data` into `Silver Lake Supply Run.txt` (129,686 bytes). 3. Stage 2 (`WS` D

## Key Steps
1. BYPASS CTF 2026 — Recovered Technical Writeup (Silver Lake Supply Run): > Scope note: This document covers the single challenge solved in conversation `b3a459b9-827e-4dd5-b86b-a37b7a28683c` (Silver Lake Supply Run). It was saved separately as
2. Challenge Description: Points: 150 Author: `jasuskixd` Flag Format: `BYPASS_CTF{...}` > A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving rout
3. Solution: #### Challenge Overview Silver Lake Supply Run is a two-stage, hash-chained algorithmic and cryptographic puzzle relay. Each unlocked record must be solved accurately so 
4. C. Missing Information: - Official challenge category: Not included in the original challenge prompt text. (Categorized descriptively as Misc / Algorithmic / Cryptography based on challenge cont
5. D. Export: This writeup has been exported to: `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups_Silver_Lake_Supply_Run.md`

## Solve Script / Commands
```python
import base64
import hashlib
import hmac
import sys
import zlib

TOKEN = b"b89fee0bfd51fe1eb0df73eb2ec37871a3fdee450f746a3f677619a3ba21885a"
NONCE = bytes.fromhex("1c0bb37de49280c0df156f9f029c3742")
EXPECTED_SHA256 = "5c6344480ba85359536eec9c0f88eee089daf58d3b20b3dee116b6825d733d56"

def decrypt_archive(b64_data: str) -> bytes:
    ct = base64.b64decode("".join(b64_data.split()))
    key = hashlib.sha256(TOKEN).digest()
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hmac.new(key, NONCE + ctr.to_bytes(4, "big"), hashlib.sha256).digest())
        ctr += 1
    xored = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    pt = zlib.decompress(xored)
    actual = hashlib.sha256(pt).hexdigest()
    print(f"len={len(pt)}, sha256={actual}, match={actual == EXPECTED_SHA256}")
    return pt

if __name__ == "__main__":
    b64_path = sys.argv[1] if len(sys.argv) > 1 else "sealed.b64"
    pt = decrypt_archive(open(b64_path).read())
    out = "Silver Lake Supply Run.txt"
    open(out, "wb").write(pt)
    print(f"Wrote {out}")
```

## Verified Flag
```text
BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}
```

## Takeaway
This writeup has been exported to: `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups_Silver_Lake_Supply_Run.md`
