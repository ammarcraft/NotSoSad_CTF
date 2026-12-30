import base64
import hashlib
import hmac
import json
import struct
import zlib
from itertools import combinations

DATA_PATH = '/home/gulshan/.gemini/antigravity/brain/09df99c8-8c47-4bb4-981d-f208e4389878/.user_uploaded/media_1798292281281_f29710e7.json'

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
