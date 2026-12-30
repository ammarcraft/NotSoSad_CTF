import json
import numpy as np
from itertools import combinations

Fs = 24000.0
N = 8192
x_arr = np.arange(N, dtype=np.float64) / N

def get_segments(sig):
    live = np.abs(sig) > 0
    edges = np.diff(np.concatenate(([0], live.astype(int), [0])))
    starts = np.where(edges == 1)[0]
    ends = np.where(edges == -1)[0]
    return list(zip(starts.tolist(), ends.tolist()))

def phase_score(sig, segs, u, denom, a_int):
    # P(u) = sum a_int[k] * (16*u)^k
    P_u = np.zeros(N, dtype=np.float64)
    u16 = 16.0 * u
    pow_u = np.ones(N, dtype=np.float64)
    for ak in a_int:
        P_u += ak * pow_u
        pow_u *= u16
    f_u = P_u / denom
    dphi = 2.0 * np.pi * f_u / Fs
    score = 0.0
    for s0, e0 in segs:
        phi = np.concatenate(([0.0], np.cumsum(dphi[s0:e0-1])))
        # coherent correlation
        score += np.abs(np.sum(sig[s0:e0] * np.exp(-1j * phi)))
    return score

def check_pair_signature(p1, p2, mode):
    # p1, p2 are [c0, c1, ...] in ascending powers of u
    # Convert to polynomials in v = 16*u: a_k = c_k // 16^k
    a1 = [c // (16**k) for k, c in enumerate(p1)]
    a2 = [c // (16**k) for k, c in enumerate(p2)]
    diff = [x - y for x, y in zip(a1, a2)]
    if all(d == 0 for d in diff):
        return None
    # Leading coeff (highest degree) must be +-g
    lead = diff[-1]
    if lead == 0:
        return None
    if lead < 0:
        diff = [-d for d in diff]
        lead = -lead
    g = lead
    # Check if all coeffs divisible by g
    if any(d % g != 0 for d in diff):
        return None
    monic = [d // g for d in diff] # monic in v = 16*u, ascending: [m0, m1, ...]
    # Find integer roots in 1..15
    roots = []
    for r in range(1, 16):
        val = sum(monic[k] * (r**k) for k in range(len(monic)))
        if val == 0:
            roots.append(r)
    if len(roots) != len(monic) - 1:
        return None
    # Verify product(v - r) == monic (no repeated roots, ascending order)
    # Check ranges
    if mode == 'Q':
        # roots: [[1,4], [12,15]], g in [3,9], tag = g-3
        if not (1 <= roots[0] <= 4 and 12 <= roots[1] <= 15 and 3 <= g <= 9):
            return None
        tag = g - 3
    else:
        # roots: [[1,4], [5,11], [12,15]], g in [1,3], tag = middle root - 5
        if not (1 <= roots[0] <= 4 and 5 <= roots[1] <= 11 and 12 <= roots[2] <= 15 and 1 <= g <= 3):
            return None
        tag = roots[1] - 5
    return (roots, g, tag)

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
            
    all_edges = []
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
        # Refine each source's a_int using coherent phase_score over +-1 around a_hat
        polys = []
        max_frac_dev = 0.0
        for s, (a_hat, a_int, sig, segs) in enumerate(a_hats):
            max_frac_dev = max(max_frac_dev, np.max(np.abs(a_hat - a_int)))
            # Local search over +-1 in each coordinate
            best_a = a_int.copy()
            best_sc = phase_score(sig, segs, u, denom, best_a)
            # Coordinate ascent / small grid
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
            
        # Check pair signatures
        matches = []
        for i, j in combinations(range(8), 2):
            res = check_pair_signature(polys[i], polys[j], mode)
            if res is not None:
                roots, g, tag = res
                p_small, p_large = (polys[i], polys[j]) if polys[i] < polys[j] else (polys[j], polys[i])
                # Compute area_ticks
                # D(x) = g * prod(x - r)
                # 12 * sum of |integral between consecutive roots|
                # Actually let's compute exact polynomial integral in Fraction!
                matches.append((i, j, roots, g, tag, p_small, p_large))
        print(f"Bank {b:2d} ({mode}): clock={clock:2d} rho={rho} max_dev={max_frac_dev:.3f} matches={len(matches)}")
        assert len(matches) == 4, f"Expected 4 matches for bank {b}, got {len(matches)}"
        all_edges.append((b, mode, rho, matches))

if __name__ == '__main__':
    main()
