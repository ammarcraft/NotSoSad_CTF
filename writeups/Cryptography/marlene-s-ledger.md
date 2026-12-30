# Marlene's Ledger

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, PCAP / Network

## Challenge Description
> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Cryptography/marlene's ledger/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/marlene%27s%20ledger)
- **Key Artifacts:** `Marlenes_Ledger.json`, `repair_ledger.py`

## Challenge Overview & Key Insight
A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned.

**Recon & Observations:** Analyzed provided Cryptography artifacts.

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing the flag. Every page is encrypted with a keystream derived from the exact canonical answer of the preceding record. Because each decrypted page is validated against its declared SHA-256 digest before advancing, any error immediately halts the chain and every solved step is cryptographically verified.

1. BYPASS CTF 2026 (Online Round) — Recovered Technical Writeups: > Documentation Scope: Recovered strictly from the available conversation history, solver scripts, and recorded terminal outputs.
2. 1. Marlene's Ledger: - Author: `jasuskixd` - Points: `100` - Category: Cryptography (not explicitly labeled in the prompt; inferred from challenge content)
3. Challenge Description: > A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others se
4. Solution: #### Challenge Overview The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing th
5. ... sequentially through ...: ``` #### Result Flag: `BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}`

## Key Commands / Script
```python
import json, hashlib, hmac, base64, zlib, struct

def decrypt_page(n, prev_answer, data, salt_bytes):
    page = data['notebook']['pages'][n - 1]
    assert page['number'] == n
    key = hashlib.sha256(prev_answer.encode('utf-8') + salt_bytes).digest()
    ct = base64.b64decode(page['body'])
    ks = bytearray()
    c = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())
        c += 1
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(pt_comp)
    assert hashlib.sha256(pt).hexdigest() == page['sha256']
    return pt.decode('utf-8')
```

## Verified Flag
```text
BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}
```

## Takeaway
The following items are not available in the recovered conversation/environment and should be verified or supplied manually if needed for the final team submission: 1.
