import json, hashlib, hmac, base64, zlib, struct, os

SCRATCH = '.'
LEDGER_PATH = os.path.join(SCRATCH, 'ledger.json')

with open(LEDGER_PATH) as f:
    DATA = json.load(f)

# Fix missing '0' in page 1 body (verified by exact SHA256 match)
p1_body = DATA['notebook']['pages'][0]['body']
if len(p1_body) % 4 != 0:
    DATA['notebook']['pages'][0]['body'] = p1_body[:461] + '0' + p1_body[461:]

SALT = bytes.fromhex(DATA['notebook']['salt'])
TOKEN = 'f7ddea4dabbab952353ab272d44057c3f9c67275041c56f4ec23fd01524f3cc2'

def decrypt_page(n, prev_answer):
    page = DATA['notebook']['pages'][n - 1]
    assert page['number'] == n
    key = hashlib.sha256(prev_answer.encode('utf-8') + SALT).digest()
    ct = base64.b64decode(page['body'])
    ks = bytearray()
    c = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())
        c += 1
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(pt_comp)
    h = hashlib.sha256(pt).hexdigest()
    assert h == page['sha256'], f"SHA256 mismatch on page {n}: {h} != {page['sha256']}"
    return json.loads(pt.decode('utf-8'))

def save_note(n, obj):
    path = os.path.join(SCRATCH, f'note_{n}.json')
    with open(path, 'w') as f:
        json.dump(obj, f, indent=2)
    return path

def solve_linear_mod(A, b, p):
    m = len(A)
    n = len(A[0])
    mat = [row[:] + [b[i] % p] for i, row in enumerate(A)]
    r = 0
    pivots = []
    for c in range(n):
        piv = None
        for i in range(r, m):
            if mat[i][c] % p != 0:
                piv = i
                break
        if piv is None:
            continue
        mat[r], mat[piv] = mat[piv], mat[r]
        inv = pow(mat[r][c], -1, p)
        mat[r] = [(x * inv) % p for x in mat[r]]
        for i in range(m):
            if i != r and mat[i][c] != 0:
                f = mat[i][c]
                mat[i] = [(mat[i][j] - f * mat[r][j]) % p for j in range(n + 1)]
        pivots.append(c)
        r += 1
    if len(pivots) != n:
        return None
    for i in range(r, m):
        if mat[i][n] % p != 0:
            return None
    return [mat[i][n] % p for i in range(n)]

def inv_matrix_mod(M, p):
    n = len(M)
    mat = [M[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for c in range(n):
        piv = None
        for i in range(c, n):
            if mat[i][c] % p != 0:
                piv = i
                break
        if piv is None:
            return None
        mat[c], mat[piv] = mat[piv], mat[c]
        inv = pow(mat[c][c], -1, p)
        mat[c] = [(x * inv) % p for x in mat[c]]
        for i in range(n):
            if i != c and mat[i][c] != 0:
                f = mat[i][c]
                mat[i] = [(mat[i][j] - f * mat[c][j]) % p for j in range(2 * n)]
    return [row[n:] for row in mat]
