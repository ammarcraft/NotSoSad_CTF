# Salt Lake Cipher

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra

## Challenge Description
> 150 In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/salt%20lake%20cipher)

## Triage & Core Vulnerability Summary
`Salt Lake Cipher` is a three-stage chained cryptanalytic puzzle: 1. **Stage 1 — Outer Laboratory Notebook (`A01`–`A44` → Page 45):** 44 sequential mathematical/cryptanalytic puzzles encrypted under an HMAC-SHA256 counter-mode stream cipher. Each page's key is `SHA256(canonical_json(prev_result))`. Page 45 reveals an ASCII archive token used to decrypt and zlib-inflate `sealed_archive` into `Salt Lake Cipher.json` (106,681 bytes). 2.

Inspecting `media_1798292281281_f29710e7.json` revealed: - Top-level keys: `['title', 'register', 'first_experiment', 'sealed_experiments', 'sealed_archive']` - `first_experiment`: `A01` (`Common conjugator`) - `sealed_experiments`: 44 encrypted pages (numbers `2` through `45`), each with `number`, `nonce` (hex), `ciphertext` (hex), and `digest` (SHA-256 hex of plaintext) - Key derivation specification: - `key`: `SHA256(canonical JSON of previous solved record result)` using compact separators `(',', ':')`, `ensure_ascii=true`, no trailing newline - `stream_block`: `HMAC-SHA256(key, nonce ||...

**Core Mechanism:** Every stage uses self-verifying integrity checks (per-page SHA-256 digests in Stage 1, CRC32 and archive SHA-256 in Stage 2, and per-record `answer_sha256` or CRC32 plus zlib decompression in Stage 3), guaranteeing that every intermediate recovered answer is exact before advancing. The mathematical primitives required across all three stages fall into several recurring patterns: - **Finite-field linear algebra & matrix equations:** RREF, nullspace, inversion, Sylvester equations (AX - XB = C / AX + XB = C), conjugators (BS = SA), rank-one updates (det(M + X) = det(M) +...

## Chronological Investigation & Execution
### Step 1: Solve `A01` and decrypt Page 2
*Output (Step Output):*
```text
A01 result: [1, 241, 173, 170, 190, 15, 158, 128, 150]
```

- Screenshot: Challenge Inspection (`./evidence/salt-lake-cipher/01-challenge-inspection.png`)

### Step 2: Recover Page 45 token and restore `Salt Lake Cipher.json`
Both byte length (`106681`) and SHA-256 (`2c8cbca4cab5f540c05d92cd1369e8055dec0e80f2334189f180895989cfa0db`) matched `sealed_archive.descriptor`. Stage 2 — FC9 Instrument Dispatch Recovery

*Output (Step Output):*
```text
[+] Solved 44 A44 (Rank-one residual fingerprint)

   [!!!] PAGE 45 TOKEN: '168da72a4b6efa03db08f3aa2f702b6edb52bb6542a130f52df0eb9a2c4a1c61'
   [!!!] Wrote archive to Salt Lake Cipher.json (106681 bytes)
```

- Screenshot: Outer Archive Restoration (`./evidence/salt-lake-cipher/02-outer-archive-restoration.png`)

### Step 3: Calibrate `export(y)` and `tag(x)` for both streams via RANSAC mod `65539`
- Stream 0: `export = 37961*y + 6369` (12/13 inliers), `tag = 45001*x + 41849` (11/13 inliers) - Stream 1: `export = 21037*y + 41746` (11/13 inliers), `tag = 44587*x + 60727` (12/13 inliers)

*Output (inner-solver-output.txt):*
```text
[!!!] FOLIO 19 (TERMINAL FLAG):
BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}
```

- Screenshot: Fc9 Dispatch Verification (`./evidence/salt-lake-cipher/03-fc9-dispatch-verification.png`)

### Step 4: Recover S(x) and M(x) via Berlekamp–Welch (`e=7` errors each)
- Stream 0: `S(x)` degree 9 (7 errors), `M(x)` degree 18 (7 errors) - Stream 1: `S(x)` degree 9 (7 errors), `M(x)` degree 18 (7 errors)

*Output (outer-solver-output.txt):*
```text
[!!!] PAGE 45 TOKEN: '168da72a4b6efa03db08f3aa2f702b6edb52bb6542a130f52df0eb9a2c4a1c61'
[!!!] Wrote archive to Salt Lake Cipher.json (106681 bytes)
```

- Screenshot: Flag Recovery (`./evidence/salt-lake-cipher/04-flag-recovery.png`)

### Step 5: Unpack concatenated `s0Q + s0P + s1P + s1Q` and verify CRC32
Stage 3 — Inner Sealed Archive (Folios 1–19) Implemented `solve_ac.py` using `SHAKE256(b'AC' + struct.pack('>I', seq) + prev_str.encode('utf-8'))` XOR + `zlib.decompress`, caching each folio's answers in `ac_solved.json`.

*Script (`lib.py`):*
```python
import base64
import hashlib
import hmac
import json
import struct
import zlib
from itertools import combinations

DATA_PATH = 'Salt_Lake_Cipher.json'

with open(DATA_PATH) as f:
    DATA = json.load(f)

SEALED = {item['number']: item for item in DATA['sealed_experiments']}

def canonical_json(obj) -> str:
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True)

def stream_xor(key: bytes, nonce_hex: str, ct_bytes: bytes) -> bytes:
    nonce = bytes.fromhex(nonce_hex)
    out = bytearray()
    counter = 0
    while len(out) < len(ct_bytes):
        block = hmac.new(key, nonce + struct.pack('>I', counter), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(ct_bytes, out[:len(ct_bytes)]))

def decrypt_page(number: int, prev_result) -> bytes:
    key = hashlib.sha256(canonical_json(prev_result).encode('ascii')).digest()
    item = SEALED[number]
    ct = bytes.fromhex(item['ciphertext'])
    pt = stream_xor(key, item['nonce'], ct)
    dig = hashlib.sha256(pt).hexdigest()
    assert dig == item['digest'], f"Page {number} digest mismatch: {dig} != {item['digest']}"
    return pt

def decrypt_json_page(number: int, prev_result):
    pt = decrypt_page(number, prev_result)
    return json.loads(pt.decode('utf-8'))

def decrypt_archive(token: str) -> bytes:
    arch = DATA['sealed_archive']
    desc = arch['descriptor']
    key = hashlib.sha256(token.encode('ascii')).digest()
    ct = base64.b64decode(arch['data'])
    compressed = stream_xor(key, desc['nonce'], ct)
    raw = zlib.decompress(compressed)
    assert len(raw) == desc['bytes'], f"len mismatch {len(raw)} != {desc['bytes']}"
    dig = hashlib.sha256(raw).hexdigest()
    assert dig == desc['sha256'], f"sha256 mismatch {dig} != {desc['sha256']}"
    return raw

# GF(p) helpers
def mod_rref(A, p):
    """Return (rref_matrix, pivot_cols) over F_p."""
    M = [[x % p for x in row] for row in A]
    m = len(M)
    n = len(M[0]) if m else 0
    pivots = []
    r = 0
    for c in range(n):
        piv = None
        for i in range(r, m):
            if M[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], -1, p)
        M[r] = [(x * inv) % p for x in M[r]]
        for i in range(m):
            if i != r and M[i][c] != 0:
                fac = M[i][c]
                M[i] = [(M[i][j] - fac * M[r][j]) % p for j in range(n)]
        pivots.append(c)
        r += 1
        if r == m:
            break
    return M, pivots

def mod_nullspace(A, p):
    n = len(A[0])
    M, pivots = mod_rref(A, p)
    piv_set = set(pivots)
    free = [c for c in range(n) if c not in piv_set]
    basis = []
    for fcol in free:
        vec = [0] * n
        vec[fcol] = 1
        for r, pcol in enumerate(pivots):
            vec[pcol] = (-M[r][fcol]) % p
        basis.append(vec)
    return basis

def mod_solve(A, b, p):
    aug = [row[:] + [bi % p] for row, bi in zip(A, b)]
    n = len(A[0])
    M, pivots = mod_rref(aug, p)
    for r in range(len(M)):
        if all(M[r][c] == 0 for c in range(n)) and M[r][n] != 0:
            return None
    if len(pivots) < n:
        return None
    x = [0] * n
    for r, pcol in enumerate(pivots):
        x[pcol] = M[r][n]
    return x

def mod_det(M, p):
    n = len(M)
    A = [[x % p for x in row] for row in M]
    det = 1
    for i in range(n):
        piv = None
        for r in range(i, n):
            if A[r][i] != 0:
                piv = r
                break
        if piv is None:
            return 0
        if piv != i:
            A[i], A[piv] = A[piv], A[i]
            det = (-det) % p
        det = (det * A[i][i]) % p
        inv = pow(A[i][i], -1, p)
        for r in range(i + 1, n):
            if A[r][i] != 0:
                fac = (A[r][i] * inv) % p
                for c in range(i, n):
                    A[r][c] = (A[r][c] - fac * A[i][c]) % p
    return det

def mod_matmul(A, B, p):
    m, k, n = len(A), len(B), len(B[0])
    return [[sum(A[i][t] * B[t][j] for t in range(k)) % p for j in range(n)] for i in range(m)]

def solve_A01(obs):
    p = obs['p']
    pairs = obs['pairs']
    # Equation: B*S - S*A = 0 (mod p), S is 3x3 with S[0][0] = 1
    # Unknowns: S[0][0..2], S[1][0..2], S[2][0..2] -> 9 vars (index 3*r + c)
    def eqs_for_pair(A, B):
        rows = []
        for i in range(3):
            for j in range(3):
                row = [0] * 9
                # (B*S)[i][j] = sum_k B[i][k] * S[k][j]
                for k in range(3):
                    row[3 * k + j] = (row[3 * k + j] + B[i][k]) % p
                # -(S*A)[i][j] = -sum_k S[i][k] * A[k][j]
                for k in range(3):
                    row[3 * i + k] = (row[3 * i + k] - A[k][j]) % p
                rows.append(row)
        return rows

    all_eqs = [eqs_for_pair(A, B) for A, B in pairs]
    for comb in combinations(range(len(pairs)), 5):
        eqs = []
        for idx in comb:
            eqs.extend(all_eqs[idx])
        ns = mod_nullspace(eqs, p)
        if len(ns) == 1:
            v = ns[0]
            if v[0] == 0:
                continue
            inv0 = pow(v[0], -1, p)
            v = [(x * inv0) % p for x in v]
            S = [v[0:3], v[3:6], v[6:9]]
            if mod_det(S, p) != 0:
                # verify count
                matches = 0
                for A, B in pairs:
                    if mod_matmul(B, S, p) == mod_matmul(S, A, p):
                        matches += 1
                if matches == 5:
                    return v
    raise ValueError("A01 not solved")
```

*Output (Step Output):*
```text
s0Q+s0P+s1P+s1Q: len=57, crc_ok=True, pay=b'DISPATCH-7273EA76C863A0149C0EB719A07BD38D95FB37F7FB16FD30'
   next 4 bytes crc? b802fd72 expected: b802fd72
```

## Verified Flag
```text
BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Salt Lake Cipher.
