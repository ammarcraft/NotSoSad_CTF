import json
import hmac
import hashlib
import mpmath as mp

def lll_mpmath(B_int, delta=0.75, dps=70):
    mp.mp.dps = dps
    m = len(B_int)
    n = len(B_int[0])
    B = [list(row) for row in B_int]
    ortho = [[mp.mpf(0)] * n for _ in range(m)]
    mu = [[mp.mpf(0)] * m for _ in range(m)]
    norm2 = [mp.mpf(0)] * m

    def dot(u, v):
        return sum(a * b for a, b in zip(u, v))

    def gs_row(i):
        v = [mp.mpf(x) for x in B[i]]
        for j in range(i):
            mu[i][j] = dot(v, ortho[j]) / norm2[j]
            v = [v[c] - mu[i][j] * ortho[j][c] for c in range(n)]
        ortho[i] = v
        norm2[i] = dot(v, v)

    for i in range(m):
        gs_row(i)

    k = 1
    d_mp = mp.mpf(delta)
    while k < m:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                q = int(mp.nint(mu[k][j]))
                if q != 0:
                    B[k] = [B[k][c] - q * B[j][c] for c in range(n)]
                    gs_row(k)
        if norm2[k] >= (d_mp - mu[k][k-1]**2) * norm2[k-1]:
            k += 1
        else:
            B[k], B[k-1] = B[k-1], B[k]
            gs_row(k - 1)
            gs_row(k)
            k = max(k - 1, 1)
        if k < m:
            gs_row(k)
    return B

def main():
    with open('mercy/subset.json') as f:
        d = json.load(f)
    weights = d['weights']
    target = d['target']
    entries = d['entries']
    n = len(weights)

    N_scale = 1024
    rows_m = []
    for i in range(n):
        row = [0] * (n + 2)
        row[i] = 2
        row[n] = N_scale * weights[i]
        rows_m.append(row)
    last = [1] * (n + 2)
    last[n] = N_scale * target
    last[n + 1] = 1
    rows_m.append(last)

    L = lll_mpmath(rows_m, delta=0.75, dps=70)

    sol_bits = None
    for row in L:
        if row[n] == 0 and abs(row[n + 1]) == 1:
            for sgn in (1, -1):
                cand = [(1 - sgn * row[i]) // 2 for i in range(n)]
                if all(x in (0, 1) for x in cand):
                    if sum(c * w for c, w in zip(cand, weights)) == target:
                        sol_bits = cand
                        break
            if sol_bits is not None:
                break

    assert sol_bits is not None, "Subset sum solution not found!"
    print("Bits:", "".join(map(str, sol_bits)))

    final_entries = []
    for e, bit in zip(entries, sol_bits):
        e2 = list(e)
        if bit == 1:
            e2[3], e2[4] = e2[4], e2[3]
        final_entries.append(e2)

    mat = json.dumps(final_entries, separators=(',', ':')).encode('ascii')
    key = hashlib.sha256(mat).digest()
    ct = bytes.fromhex("be764b7ebdb3b0ddbef7ab575c671ba542c58a69da32fd88de350e1b66c7444f859062fe064a4990ca755c3913498842f0147d")
    expected_sha = "6f59be620a25ce6648410557097a06d1c402785a7826034feb74a1e996e432e5"
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hmac.new(key, ctr.to_bytes(4, 'big'), hashlib.sha256).digest())
        ctr += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    sha = hashlib.sha256(pt).hexdigest()
    print(f"Final sha256={sha} (match={sha == expected_sha})")
    print("FLAG:", pt.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    main()
