import wave
import zlib
import json
import numpy as np

P = 257

def poly_divmod(num, den, p=P):
    # polynomials in ascending order [c0, c1, ...]
    num = list(num)
    while len(num) > 0 and num[-1] % p == 0:
        num.pop()
    den = list(den)
    while len(den) > 0 and den[-1] % p == 0:
        den.pop()
    if not den:
        raise ZeroDivisionError
    if len(num) < len(den):
        return [], num
    quot = [0] * (len(num) - len(den) + 1)
    inv_lead = pow(den[-1], -1, p)
    for k in range(len(num) - len(den), -1, -1):
        coeff = (num[k + len(den) - 1] * inv_lead) % p
        quot[k] = coeff
        if coeff != 0:
            for j in range(len(den)):
                num[k + j] = (num[k + j] - coeff * den[j]) % p
    rem = num[:len(den) - 1]
    while rem and rem[-1] == 0:
        rem.pop()
    while quot and quot[-1] == 0:
        quot.pop()
    return quot, rem

def poly_eval(coeffs, x, p=P):
    res = 0
    for c in reversed(coeffs):
        res = (res * x + c) % p
    return res

def berlekamp_welch(ys, p=P):
    # xs = 1..32, n=32, k=24, t=4
    # Q(x) - y_i * E(x) = 0 for i=0..31
    # deg(Q) <= 27 (28 coeffs: q_0..q_27), deg(E) <= 4 (5 coeffs: e_0..e_4)
    n = 32
    t = 4
    deg_q = 27
    num_q = deg_q + 1 # 28
    num_e = t + 1     # 5
    cols = num_q + num_e # 33
    
    # Build 32 x 33 matrix over F_p
    M = [[0] * cols for _ in range(n)]
    for i in range(n):
        x = i + 1
        y = ys[i]
        xp = 1
        for j in range(num_q):
            M[i][j] = xp
            xp = (xp * x) % p
        xp = 1
        for j in range(num_e):
            M[i][num_q + j] = (-y * xp) % p
            xp = (xp * x) % p
            
    # Gaussian elimination mod p to find nullspace
    pivots = []
    r = 0
    for c in range(cols):
        if r >= n:
            break
        piv = -1
        for i in range(r, n):
            if M[i][c] != 0:
                piv = i
                break
        if piv == -1:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], -1, p)
        for j in range(c, cols):
            M[r][j] = (M[r][j] * inv) % p
        for i in range(n):
            if i != r and M[i][c] != 0:
                factor = M[i][c]
                for j in range(c, cols):
                    M[i][j] = (M[i][j] - factor * M[r][j]) % p
        pivots.append(c)
        r += 1
        
    free_cols = [c for c in range(cols) if c not in pivots]
    assert len(free_cols) >= 1, "No nullspace vector found"
    fc = free_cols[0]
    vec = [0] * cols
    vec[fc] = 1
    for idx, pc in enumerate(pivots):
        vec[pc] = (-M[idx][fc]) % p
        
    Q = vec[:num_q]
    E = vec[num_q:]
    P_poly, rem = poly_divmod(Q, E, p)
    assert len(rem) == 0, f"Non-zero remainder: {rem}"
    assert len(P_poly) <= 24, f"Degree too high: {len(P_poly)}"
    P_poly = P_poly + [0] * (24 - len(P_poly))
    
    # Verify number of errors <= 4
    errs = sum(1 for i in range(n) if poly_eval(P_poly, i + 1, p) != ys[i])
    assert errs <= 4, f"Too many errors: {errs}"
    return P_poly, errs

def main():
    with wave.open('mercy/Mercys_Last_Resonance.wav', 'rb') as w:
        raw = w.readframes(3292800)
    arr = np.frombuffer(raw, dtype=np.int16).reshape(-1, 2)
    
    N = 96
    fs = 24000.0
    n = np.arange(N, dtype=np.float64)
    templates = []
    for sym in range(257):
        a, b = divmod(sym, 17)
        dphi = 2 * np.pi * (700.0 + 320.0 * a + 250.0 * b * n / N) / fs
        phi = np.concatenate(([0.0], np.cumsum(dphi[:-1])))
        templates.append(np.exp(-1j * phi))
    T = np.array(templates)
    
    pages = {}
    total_errs = 0
    max_errs = 0
    for p_idx in range(980):
        seg = arr[p_idx*3360:(p_idx+1)*3360]
        z = seg[:, 0].astype(np.float64) + 1j * seg[:, 1].astype(np.float64)
        z_sym = z.reshape(35, 96)
        
        s_pos = np.abs(z_sym[0] @ T.T)
        s_neg = np.abs(np.conj(z_sym[0]) @ T.T)
        if np.max(s_pos) >= np.max(s_neg):
            syms = np.argmax(np.abs(z_sym @ T.T), axis=1)
        else:
            syms = np.argmax(np.abs(np.conj(z_sym) @ T.T), axis=1)
            
        assert syms[0] == 256, f"Bad pilot at {p_idx}: {syms[0]}"
        page_num = int(syms[1]) + 257 * int(syms[2])
        assert page_num not in pages, f"Duplicate page {page_num}"
        
        coeffs, errs = berlekamp_welch([int(x) for x in syms[3:]])
        total_errs += errs
        max_errs = max(max_errs, errs)
        assert all(0 <= c < 256 for c in coeffs), f"Coeff >= 256 at page {page_num}: {coeffs}"
        pages[page_num] = bytes(coeffs)
        
    print(f"Decoded {len(pages)} pages! total_errs={total_errs}, max_errs={max_errs}")
    assert set(pages.keys()) == set(range(980)), "Missing pages!"
    stream = b"".join(pages[i] for i in range(980))[:23514]
    out = zlib.decompress(stream)
    print(f"Decompressed {len(out)} bytes!")
    with open("mercy/decoded_payload.bin", "wb") as f:
        f.write(out)
    print("First 500 bytes:", out[:500])

if __name__ == '__main__':
    main()
