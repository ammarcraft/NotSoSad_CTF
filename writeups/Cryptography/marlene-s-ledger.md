# Marlene's Ledger

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, PCAP / Network

## Challenge Description
> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/marlene%27s%20ledger)

## Triage & Core Vulnerability Summary
The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing the flag. Every page is encrypted with a keystream derived from the exact canonical answer of the preceding record. Because each decrypted page is validated against its declared SHA-256 digest before advancing, any error immediately halts the chain and every solved step is cryptographically verified.

- Each page `n` (1-based) is decrypted via: 1. `key = SHA256(UTF-8(previous_answer) || bytes.fromhex("346bd15ff5bc0cbaf0a497a99a4772e8"))` 2. Keystream blocks: `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` starting at `counter = 0` 3. XOR the keystream against the base64-decoded `body` 4. `zlib.decompress(...)` and verify the output SHA-256 against `page["sha256"]` - For page 1, `previous_answer` is the SHA-256 hex digest of the compact ASCII JSON array of the four calibration answers.

**Core Mechanism:** Every puzzle in the chain is a classic algebraic, coding-theoretic, or symmetric-cryptanalysis problem with small-to-moderate parameters: - **Faulty linear systems over F_p, F_2, F_2^8, and Z**: Solved cleanly with randomized consensus (RANSAC) using minimal full-rank subsets, followed by verification against exact fault counts. - **Faulty polynomials over F_p**: Solved directly with Berlekamp–Welch decoding (finding N(x) and monic error locator E(x) with N(x_i) = y_i E(x_i) and dividing Q = N / E).

## Chronological Investigation & Execution
### Step 1: Serialized the compact ASCII JSON array and computed its SHA-256 digest
Step 2: Recover and Verify Page 1 Base64 Framing

*Script (`repair_ledger.py`):*
```python
import json
import base64
from pathlib import Path

path = Path("original_solver/ledger.json")
data = json.loads(path.read_text())
page = data["notebook"]["pages"][0]
body = page["body"]

print("[+] Original Base64 length:", len(body))
print("[+] Original length modulo 4:", len(body) % 4)

if len(body) == 2335:
    body = body[:461] + "0" + body[461:]
    print("[+] Restored missing character: 0")
    print("[+] Character position: 461")
elif len(body) == 2336:
    print("[+] Body already repaired")
else:
    raise SystemExit("Unexpected body length")

decoded = base64.b64decode(body, validate=True)

page["body"] = body
path.write_text(json.dumps(data, indent=2))

print("[+] Corrected Base64 length:", len(body))
print("[+] Corrected length modulo 4:", len(body) % 4)
print("[+] Decoded ciphertext bytes:", len(decoded))
print("[+] Base64 decoding: PASS")
print("[+] Repaired ledger.json saved")
```

*Output (Step Output):*
```text
Compact: [[[97,131,32,256,22,196],[122,197,201,254,231,184],[20,11,114,253,60,250],[134,251,138,8,246,208]],[[56577,2498,16265,103,62389,62203,61280],[4,6,8,12,13]],12888184656,[0,1,2,3,10,11]]
   Token:   f7ddea4dabbab952353ab272d44057c3f9c67275041c56f4ec23fd01524f3cc2
```

- Screenshot: Challenge Inspection (`./evidence/marlene-s-ledger/01-challenge-inspection.png`)

### Step 2: Running `solve_cal.py` initially raised `binascii.Error: Incorrect padding` on Page 1.
*Output (Terminal Output 1):*
```text
[[97, 131, 32, 256, 22, 196], [122, 197, 201, 254, 231, 184], [20, 11, 114, 253, 60, 250], [134, 251, 138, 8, 246, 208]]
```

- Screenshot: Calibration Recovery (`./evidence/marlene-s-ledger/02-calibration-recovery.png`)

### Step 3: Checking lengths of all 24 pages showed only Page 1 had length not divisible by 4 (`2335`, ending in `LpdBY/`).
*Output (Terminal Output 2):*
```text
[[56577, 2498, 16265, 103, 62389, 62203, 61280], [4, 6, 8, 12, 13]]
```

- Screenshot: First Note Recovery (`./evidence/marlene-s-ledger/03-first-note-recovery.png`)

### Step 4: Padding Page 1 with `=` yielded a valid zlib prefix (`78da75586b73d436`) but failed at compressed byte `348` (`~b64 index 464`), after partially inflating
`{"note":1,"description":"A fictional six-channel encoder works over the field on the calibration card...`

*Output (Terminal Output 5):*
```text
Compact: [[[97,131,32,256,22,196],[122,197,201,254,231,184],[20,11,114,253,60,250],[134,251,138,8,246,208]],[[56577,2498,16265,103,62389,62203,61280],[4,6,8,12,13]],12888184656,[0,1,2,3,10,11]]
   Token:   f7ddea4dabbab952353ab272d44057c3f9c67275041c56f4ec23fd01524f3cc2
```

- Screenshot: Final Flag (`./evidence/marlene-s-ledger/04-final-flag.png`)

### Step 5: Brute-forcing single base64 character insertion across indices `340..469` found an exact SHA-256 match at `k=461, ch=0`.
### Step 6: This patch was integrated into `ledger_util.py`, enabling seamless sequential decryption of Notes 1–24.
Step 3: Solve Notes 1 through 23 Sequentially Each note below was decrypted using the preceding answer, solved with a dedicated script (`solve_n1.py`–`solve_n23.py`), verified against its internal checksum/SHA-256 (when provided), and confirmed by successfully decrypting and SHA-256-verifying the subsequent page.

*Output (Step Output):*
```text
Bad probes: 17/100
ANSWER 23: KRKP5X477YEB2SWGB23BYDUQUNY4TSU5RATZ6J5AZKXCDW4M

=== FLAG (PAGE 24) ===
BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}
```

## Verified Flag
```text
BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Marlene's Ledger.
