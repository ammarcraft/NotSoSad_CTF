# VANTAGE

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** AES-GCM, GF(2) / Linear Algebra, ELF / Binary RE

## Challenge Description
> Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Cryptography/vantage/output.txt)

## Triage & Core Vulnerability Summary
Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): GF(2) Linearity Breakdown, KPA Key Cancellation & Gauss-Jordan Key Recovery. Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Chronological Investigation & Execution
### Step 1: VANTAGE
Approach-First Algebraic Cryptanalysis: GF(2)-Linear S-Box Reduction, Known-Plaintext CTR Key Cancellation & Full 128-Bit Key Recovery via Gauss-Jordan Elimination

*Script (`cipher.py`):*
```python
#!/usr/bin/env python3
"""
VANTAGE block cipher  (v1) -- 128-bit block, 128-bit key, 10 rounds.
A modern SPN: an 8-bit substitution box for confusion, a GF(2^8) MDS
diffusion layer, and a key schedule mixing the master key each round.
This module is the public specification; it is what encrypted the data in
output.txt (the key used that day was random and is not stored here).
"""

# ---- GF(2^8), AES polynomial 0x11b ----
def xtime(a):
    a <<= 1
    if a & 0x100: a ^= 0x11b
    return a & 0xff

def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1: r ^= a
        a = xtime(a); b >>= 1
    return r & 0xff

def _rotl8(x, r): return ((x << r) | (x >> (8 - r))) & 0xff

# ---- 8-bit substitution box (confusion layer) ----
# built once; a byte permutation applied to every state byte each round.
SBOX = [ _rotl8(gmul(x, 0x03), 1) for x in range(256) ]
assert sorted(SBOX) == list(range(256))          # it is a bijection

# ---- MDS diffusion layer over GF(2^8) (AES MixColumns matrix) ----
MDS = (2,3,1,1, 1,2,3,1, 1,1,2,3, 3,1,1,2)
def mix(col):                                      # 4 bytes -> 4 bytes
    o = [0,0,0,0]
    for i in range(4):
        v = 0
        for j in range(4): v ^= gmul(MDS[i*4+j], col[j])
        o[i] = v
    return o

def diffuse(state):                                # 16 bytes, column-major 4x4
    out = [0]*16
    for c in range(4):
        col = [state[c*4+r] for r in range(4)]
        m = mix(col)
        for r in range(4): out[c*4+r] = m[r]
    return out

NR = 10
RC = [ (0x6a ^ (i*0x1b)) & 0xff for i in range(NR+1) ]   # round constants

def round_key(master, r):
    # derive round key r from the 16-byte master key: byte rotation + round constant
    rk = [ master[(i + r) % 16] ^ RC[r] ^ (r*7 & 0xff) for i in range(16) ]
    return rk

def encrypt_block(master, block):
    s = list(block)
    s = [ s[i] ^ round_key(master, 0)[i] for i in range(16) ]   # whitening
    for r in range(1, NR+1):
        s = [ SBOX[b] for b in s ]      # confusion
        s = diffuse(s)                  # diffusion
        rk = round_key(master, r)
        s = [ s[i] ^ rk[i] for i in range(16) ]   # key mix
    return bytes(s)

def keystream_block(master, nonce, ctr):
    blk = bytes(nonce[:12]) + ctr.to_bytes(4, "big")
    return encrypt_block(master, blk)

def encrypt(master, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = keystream_block(master, nonce, i // 16)
        chunk = data[i:i+16]
        out += bytes(chunk[j] ^ ks[j] for j in range(len(chunk)))
    return bytes(out)
```

### Step 2: Executive Summary
VANTAGE implements a custom 128-bit, 10-round SPN block cipher in CTR mode (cipher.py) and provides a captured nonce plus a 76-byte (4.75-block) ciphertext in output.txt.

### Step 3: Known-Plaintext Keystream & Key Recovery Workflow
4.1 Step 1 — Keystream Recovery via Known Header (0 Key Queries) The first 16 bytes of plaintext are known to be P0 = b'vantage-markets:'. XORing P0 with the first 16-byte ciphertext block C0 directly yields the block-0 keystream KS0 = C0 ^ P0 = E_K(X0), where X0 = (nonce || 0).

### Step 4: Remediation Notes
Enforce Nonlinear Confusion: Replace GF(2)-linear byte transforms (_rotl8(gmul(x, c), k)) with a genuinely nonlinear S-box (such as finite-field inversion x^(-1) in GF(2^8) followed by an affine transform, as in AES) so rounds cannot collapse into A*X ^ B*K ^ C.

## Verified Flag
```text
BYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}
```

## Takeaway
Systematic Cryptography analysis and verification resolved VANTAGE.
