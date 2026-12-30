import json
import hmac
import hashlib
import numpy as np
from fractions import Fraction
from itertools import combinations
from recover_polys import get_segments, phase_score, check_pair_signature, Fs, N, x_arr

def compute_area_ticks(roots, g):
    # D(x) = g * prod(x - r)
    # Expand D(x) in ascending powers
    poly = [Fraction(g)]
    for r in roots:
        # multiply by (x - r)
        new_poly = [Fraction(0)] * (len(poly) + 1)
        for k, c in enumerate(poly):
            new_poly[k] -= c * r
            new_poly[k + 1] += c
        poly = new_poly
    # Antiderivative
    anti = [Fraction(0)] + [c / (k + 1) for k, c in enumerate(poly)]
    def eval_anti(x):
        return sum(c * (Fraction(x) ** k) for k, c in enumerate(anti))
    total = Fraction(0)
    for a, b in zip(roots[:-1], roots[1:]):
        total += abs(eval_anti(b) - eval_anti(a))
    ticks = total * 12
    assert ticks.denominator == 1, f"Non-integer ticks: {ticks}"
    return int(ticks)

def main():
    with open('mercy/decoded_payload.bin') as f:
        meta = json.load(f)
    S = np.load('mercy/sources.npy')
    modes = meta['sweep_registry']['modes']
    bank_info = {}
    for m in modes:
        b0, b1 = m['bank_range']
        for b in range(b0, b1 + 1):
            bank_info[b] = (m['mode'], m['degree'], m['rho_quarters'])

    bank_edges = []
    for b in range(24):
        mode, deg, rhos = bank_info[b]
        best = None
        for clock in range(-3, 4):
            u = x_arr + clock * x_arr * (1.0 - x_arr) / 16.0
            for rho in rhos:
                denom = 1.0 + rho * u / 4.0
                total_err = 0.0
                a_hats = []
                for s in range(8):
                    sig = S[b, s]
                    segs = get_segments(sig)
                    us, ys = [], []
                    for s0, e0 in segs:
                        dphi = np.angle(sig[s0+1:e0] * np.conj(sig[s0:e0-1]))
                        f = dphi * Fs / (2.0 * np.pi)
                        us.append(u[s0:e0-1])
                        ys.append(f * denom[s0:e0-1])
                    uu = np.concatenate(us)
                    yy = np.concatenate(ys)
                    V = np.vstack([(16.0 * uu)**k for k in range(deg + 1)]).T
                    a_hat, _, _, _ = np.linalg.lstsq(V, yy, rcond=None)
                    a_int = np.round(a_hat).astype(np.int64)
                    total_err += np.mean((V @ a_int - yy)**2)
                    a_hats.append((a_hat, a_int, sig, segs))
                if best is None or total_err < best[0]:
                    best = (total_err, clock, rho, u, denom, a_hats)
        _, clock, rho, u, denom, a_hats = best
        polys = []
        for s, (a_hat, a_int, sig, segs) in enumerate(a_hats):
            best_a = a_int.copy()
            best_sc = phase_score(sig, segs, u, denom, best_a)
            for d0 in [-1, 0, 1]:
                for d1 in [-1, 0, 1]:
                    cand = a_int.copy()
                    cand[0] += d0
                    cand[1] += d1
                    sc = phase_score(sig, segs, u, denom, cand)
                    if sc > best_sc:
                        best_sc = sc
                        best_a = cand
            polys.append([int(best_a[k]) * (16**k) for k in range(deg + 1)])
            
        edges = []
        for i, j in combinations(range(8), 2):
            res = check_pair_signature(polys[i], polys[j], mode)
            if res is not None:
                roots, g, tag = res
                p_small, p_large = (polys[i], polys[j]) if polys[i] < polys[j] else (polys[j], polys[i])
                src = roots[0] - 1
                dst = roots[-1] - 12
                ticks = compute_area_ticks(roots, g)
                rec = [b, mode, rho, p_small, p_large, src, dst, tag, g, ticks]
                edges.append(rec)
        assert len(edges) == 4
        bank_edges.append(edges)

    # DFS to find all paths from start=2 to finish=1
    route_cfg = meta['route']
    start = route_cfg['start']
    finish = route_cfg['finish']
    c0_mod = route_cfg['checks'][0]['modulus']
    c0_val = route_cfg['checks'][0]['value']
    c1_mod = route_cfg['checks'][1]['modulus']
    c1_val = route_cfg['checks'][1]['value']

    solutions = []
    path = []
    def dfs(b, cur_node, s0, s1):
        if b == 24:
            if cur_node == finish and (s0 % c0_mod) == c0_val and (s1 % c1_mod) == c1_val:
                solutions.append(list(path))
            return
        for rec in bank_edges[b]:
            if rec[5] == cur_node:
                ticks = rec[9]
                tag = rec[7]
                g = rec[8]
                src = rec[5]
                dst = rec[6]
                ns0 = (s0 + ticks) % c0_mod
                ns1 = (s1 + (b + 1) * (ticks + 19*tag + 7*g + 11*src + 13*dst)) % c1_mod
                path.append(rec)
                dfs(b + 1, dst, ns0, ns1)
                path.pop()

    dfs(0, start, 0, 0)
    print(f"Found {len(solutions)} valid route(s)!")
    
    ct = bytes.fromhex(meta['sealed_audit']['ciphertext_hex'])
    expected_sha = meta['sealed_audit']['plaintext_sha256']
    
    for idx, sol in enumerate(solutions):
        mat = json.dumps(sol, separators=(',', ':')).encode('ascii')
        key = hashlib.sha256(mat).digest()
        stream = bytearray()
        ctr = 0
        while len(stream) < len(ct):
            stream.extend(hmac.new(key, ctr.to_bytes(4, 'big'), hashlib.sha256).digest())
            ctr += 1
        pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
        sha = hashlib.sha256(pt).hexdigest()
        print(f"Solution {idx}: sha256={sha} (match={sha == expected_sha})")
        if sha == expected_sha:
            print("PLAINTEXT RECOVERED:")
            print(pt.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    main()
