import json, hashlib, hmac, struct, random
import numpy as np

inner = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/inner.json'))
path = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/path.json'))

p = (1 << 61) - 1
q_obs = inner['observed']
assert len(q_obs) == 36

# Compute t[i][j] for i=1..36, j=0..5
T = []
for i in range(1, 37):
    cell = path[i]
    row = []
    for j in range(6):
        msg = json.dumps([i, cell, j], separators=(',', ':')).encode('ascii')
        h = hashlib.sha256(msg).digest()[:8]
        t_ij = 1 + (int.from_bytes(h, 'big') % (p - 1))
        row.append(t_ij)
    T.append(row)

# Fast exact-basis LLL using Python float64 Gram-Schmidt (with re-ortho and exact int updates)
def lll_int(basis, delta=0.99):
    n = len(basis)
    m = len(basis[0])
    B = [list(map(int, row)) for row in basis]

    def gso(start=0):
        nonlocal Bstar, mu, Bnorm
        for i in range(start, n):
            v = [float(x) for x in B[i]]
            for j in range(i):
                denom = Bnorm[j]
                if denom == 0.0:
                    mu[i][j] = 0.0
                    continue
                dot = sum(v[c] * Bstar[j][c] for c in range(m))
                mu_ij = dot / denom
                mu[i][j] = mu_ij
                for c in range(m):
                    v[c] -= mu_ij * Bstar[j][c]
            Bstar[i] = v
            Bnorm[i] = sum(x * x for x in v)

    Bstar = [[0.0] * m for _ in range(n)]
    mu = [[0.0] * n for _ in range(n)]
    Bnorm = [0.0] * n
    gso(0)

    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                r = int(round(mu[k][j]))
                Bk = B[k]; Bj = B[j]
                for c in range(m):
                    Bk[c] -= r * Bj[c]
                muk = mu[k]; muj = mu[j]
                muk[j] -= r
                for l in range(j):
                    muk[l] -= r * muj[l]
        if Bnorm[k] >= (delta - mu[k][k - 1] ** 2) * Bnorm[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            gso(k - 1)
            k = max(k - 1, 1)
    return B

# Wait: since B entries are up to ~2^86, float64 GS can lose precision if vectors are nearly collinear.
# Instead use exact integer basis with a slightly smaller scale S_u = 1 and W_z = 2^-25?
# No, we want to keep all numbers integer AND small! Use decimal? No, simple trick:
# Notice 2^61 / 2^37 = 2^24. Set S_u = 1, W_z = 1? No, z_j ~ 2^61 vs u_i ~ 2^36.
# With S_u = 2^25, ratio is 1. Let's use `decimal` or just check if float64 works with m=20 first!
# Actually, let's check using pure-Python arbitrary-precision float via shifting down? No, just try float64 with m=20 AND exact re-gso!

def verify_z(z):
    if any(not (0 <= x < p) for x in z):
        return -1
    good = 0
    for i in range(36):
        val = sum(T[i][j] * z[j] for j in range(6)) % p
        if (val >> 37) == q_obs[i]:
            good += 1
    return good

rng = random.Random(42)
indices = list(range(36))
S_u = 1 << 20   # balances u_i * 2^20 ~ 2^56 against z_j ~ 2^61
K = 1 << 56     # embedding weight
# Wait: target entries are S_u*u_i (<= 2^56), z_j (<= 2^61), K (2^56).
# Wait: better balance at 2^37 by scaling z columns by 2^-24? Can't do fractional, so scale u by 2^25 and K by 2^61.
S_u = 1 << 25
K = 1 << 61

for trial in range(1, 50):
    sub = sorted(rng.sample(indices, 20))
    m = len(sub)
    dim = m + 7
    # Columns: 0..m-1 (S_u * residue), m..m+5 (z_j), m+6 (embedding K)
    basis = []
    for ii, idx in enumerate(sub):
        row = [0] * dim
        row[ii] = p * S_u
        basis.append(row)
    for j in range(6):
        row = [0] * dim
        for ii, idx in enumerate(sub):
            row[ii] = T[idx][j] * S_u
        row[m + j] = 1
        basis.append(row)
    emb = [0] * dim
    for ii, idx in enumerate(sub):
        emb[ii] = -((q_obs[idx] << 37) + (1 << 36)) * S_u
    emb[m + 6] = K
    basis.append(emb)

    # Run LLL!
    red = lll_int(basis, delta=0.99)
    for row in red:
        if abs(row[m + 6]) == K:
            sgn = 1 if row[m + 6] > 0 else -1
            z_cand = [(sgn * row[m + j]) % p for j in range(6)]
            good = verify_z(z_cand)
            if good >= 30:
                print(f'Trial {trial}: FOUND z={z_cand}, good={good}/36!')
                outliers = [i+1 for i in range(36) if ((sum(T[i][j]*z_cand[j] for j in range(6))%p)>>37) != q_obs[i]]
                print(f'Outlier indices (1-based): {outliers}')
                # Decrypt inner sealed envelope!
                mat = json.dumps(z_cand, separators=(',', ':')).encode('ascii')
                key = hashlib.sha256(mat).digest()
                ct = bytes.fromhex(inner['sealed']['ciphertext'])
                stream = b''.join(hmac.new(key, struct.pack('>I', c), hashlib.sha256).digest() for c in range((len(ct)+31)//32))
                pt = bytes(a ^ b for a, b in zip(ct, stream))
                h = hashlib.sha256(pt).hexdigest()
                print(f'SHA256 match: {h == inner["sealed"]["sha256"]} ({h})')
                print(f'FLAG: {pt.decode("utf-8", errors="replace")}')
                raise SystemExit(0)
    print(f'Trial {trial}: no hit yet (sub={sub[:5]}...)')
