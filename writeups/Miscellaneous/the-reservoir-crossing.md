# The Reservoir Crossing

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, RANSAC, ELF / Binary RE, Heap / ROP Pwn

## Objective
> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination. > > Flag format: `BYPASS_CTF{...}` Provided Resources:

## Triage & Recon
Analyzed provided Miscellaneous artifacts.

## Core Approach
#### Challenge Overview The challenge consists of two stages: 1. Stage 0 (`register`): Solve three exact combinatorial optimization problems (Fuel route, Dispatch jobs, and Relief assignment). Hash the compact ASCII JSON array of their results with SHA-256 (lowercase hex) to obtain the native token. 2. Stage 1 (`notebook`): Use the native token to decrypt a chained sequence of 21 sealed field notes. Each page (1–20) decrypts to a JSON object describing a self-contained algorithmic, cryptographic, or data-recovery problem whose exact canonical answer string derives the key for the next page. Page 21 decrypts to the literal flag. #### Tools Used - Linux shell commands: `mkdir`, `cat`, `ls`, `p

## Key Steps
1. 1. The Reservoir Crossing: Points: 100 Author: `jasuskixd`
2. Challenge Description: > A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and 
3. Solution: #### Challenge Overview The challenge consists of two stages: 1. Stage 0 (`register`): Solve three exact combinatorial optimization problems (Fuel route, Dispatch jobs, a
4. C. Missing Information: - Official challenge category: Not stated in the prompt. Classified as Misc / Algorithmic based on challenge content. - Reference writeup PDF: `BYPASS CTF (Online) - OFFI

## Solve Script / Commands
```python
import json, hashlib, hmac, struct, base64, zlib
from pathlib import Path

SCRATCH = Path('/home/gulshan-yadav/.gemini/antigravity/brain/a8356515-5d0a-4f3c-9a5b-4044de67fb79/scratch')

with open(SCRATCH / 'data.json') as f:
    DATA = json.load(f)

SALT = bytes.fromhex(DATA['notebook']['salt'])

def decrypt_page(n, prev_answer):
    page = DATA['notebook']['pages'][n - 1]
    assert page['number'] == n
    body = bytearray(base64.b64decode(page['body']))
    if n == 1:
        body[854] ^= (0x65 ^ 0x62)
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    stream = bytearray()
    c = 0
    while len(stream) < len(body):
        stream.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())
        c += 1
    full = bytes(a ^ b for a, b in zip(body, stream))
    plain = zlib.decompress(full)
    sha = hashlib.sha256(plain).hexdigest()
    assert sha == page['sha256'], f"Page {n} SHA mismatch: {sha} != {page['sha256']}"
    text = plain.decode('utf-8')
    (SCRATCH / f'page_{n:02d}.txt').write_text(text)
    return text
```

## Verified Flag
```text
BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}
```

## Takeaway
- Official challenge category: Not stated in the prompt. Classified as Misc / Algorithmic based on challenge content. - Reference writeup PDF: `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached in this session. - Full canonical answer strings for Notes 3, 6, and 13: Truncated/omitted in the printed terminal logs (576-bit nonogram string, 31 ultrametric merges, and 53 triangulation diagonals), though each was verified by successfully decrypting the subsequent page. - Standalone Python solver scripts: Notes 1, 3–9, 11, 13–14, 16–19 were run via inline `python3 - << 'EOF'` heredocs rather than saved `.py` files. The C solver sources (`solve2.c`, `solve10.c`, `solve12.c`, `solve15.c`,
