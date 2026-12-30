import json
import hmac
import hashlib
import numpy as np
from itertools import combinations
from fractions import Fraction
from recover_polys import get_segments, check_pair_signature, Fs, N, x_arr

def compute_area_ticks(roots, g):
    poly = [Fraction(g)]
    for r in roots:
        new_poly = [Fraction(0)] * (len(poly) + 1)
        for k, c in enumerate(poly):
            new_poly[k] -= c * r
            new_poly[k + 1] += c
        poly = new_poly
    anti = [Fraction(0)] + [c / (k + 1) for k, c in enumerate(poly)]
    def eval_anti(x):
        return sum(c * (Fraction(x) ** k) for k, c in enumerate(anti))
    total = Fraction(0)
    for a, b in zip(roots[:-1], roots[1:]):
        total += abs(eval_anti(b) - eval_anti(a))
    ticks = total * 12
    assert ticks.denominator == 1
    return int(ticks)

def main():
    with open('mercy/decoded_payload.bin') as f:
        meta = json.load(f)
    with open('mercy/audit.json') as f:
        audit = json.load(f)
    S = np.load('mercy/sources.npy')
    modes = meta['sweep_registry']['modes']
    bank_info = {}
    for m in modes:
        b0, b1 = m['bank_range']
        for b in range(b0, b1 + 1):
            bank_info[b] = (m['mode'], m['degree'], m['rho_quarters'])

    sorted_polys = []
    bank_pairs = [] # list of dict: tuple(chosen_poly) -> (partner_poly, src, dst, tag, g, ticks)
    bank_meta = []
    for b in range(24):
        mode, deg, rhos = bank_info[b]
        best = None
        for clock in range(-3, 4):
            u = x_arr + clock * x_arr * (1.0 - x_arr) / 16.0
            for rho in rhos:
                denom = 1.0 + rho * u / 4.0
                total_err = 0.0
                polys = []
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
                    polys.append([int(a_int[k]) * (16**k) for k in range(deg + 1)])
                if best is None or total_err < best[0]:
                    best = (total_err, rho, polys)
        _, rho, polys = best
        polys_sorted = sorted(polys)
        sorted_polys.append(polys_sorted)
        bank_meta.append((mode, rho, deg))
        
        partner_map = {}
        cnt = 0
        for i, j in combinations(range(8), 2):
            res = check_pair_signature(polys_sorted[i], polys_sorted[j], mode)
            if res is not None:
                cnt += 1
                roots, g, tag = res
                src = roots[0] - 1
                dst = roots[-1] - 12
                ticks = compute_area_ticks(roots, g)
                pi, pj = polys_sorted[i], polys_sorted[j]
                assert tuple(pi) not in partner_map and tuple(pj) not in partner_map
                partner_map[tuple(pi)] = (pj, src, dst, tag, g, ticks)
                partner_map[tuple(pj)] = (pi, src, dst, tag, g, ticks)
        assert cnt == 4
        bank_pairs.append(partner_map)

    rows = audit['rows']
    max_span = max(r['right_bank'] - r['left_bank'] for r in rows)
    print("max bank span in audit rows:", max_span)
    assert max_span <= 2

    # Group rows by right_bank
    rows_by_right = [[] for _ in range(24)]
    for r in rows:
        assert r['left_bank'] < r['right_bank']
        rows_by_right[r['right_bank']].append(r)

    def proj(poly, deg, x, m):
        val = 0
        for k, c in enumerate(poly):
            val = (val + c * pow(x, k, m) * pow(16, deg - k, m)) % m
        return val

    def row_disagrees(r, c_left, c_right):
        lb, rb = r['left_bank'], r['right_bank']
        m = r['modulus']
        x = proj(sorted_polys[lb][c_left], bank_meta[lb][2], r['left_point'], m)
        y = proj(sorted_polys[rb][c_right], bank_meta[rb][2], r['right_point'], m)
        op = r['operation']
        if op == 'sum': res = (x + y) % m
        elif op == 'difference': res = (x - y) % m
        elif op == 'product': res = (x * y) % m
        elif op == 'sum_twice': res = (x + 2 * y) % m
        else: raise ValueError(op)
        return r['weight'] if res != r['observed'] else 0

    # DP state at bank b: (c_{b-1}, c_b) -> (min_cost, best_seq_tuple)
    # Initialize b=0
    dp = {}
    for c0 in range(8):
        dp[(0, c0)] = (0, (c0,))
    for b in range(1, 24):
        new_dp = {}
        r_list = rows_by_right[b]
        for c_b in range(8):
            for (c_prev2, c_prev1), (cost, seq) in dp.items():
                add_cost = 0
                for r in r_list:
                    c_l = c_prev1 if r['left_bank'] == b - 1 else c_prev2
                    add_cost += row_disagrees(r, c_l, c_b)
                nc = cost + add_cost
                nseq = seq + (c_b,)
                key = (c_prev1, c_b)
                if key not in new_dp or (nc, nseq) < new_dp[key]:
                    new_dp[key] = (nc, nseq)
        dp = new_dp

    best_cost, best_seq = min(dp.values())
    print(f"Best weighted disagreement: {best_cost} (expected {audit['minimum_weighted_disagreement']})")
    print(f"Best sequence: {best_seq}")
    assert best_cost == audit['minimum_weighted_disagreement']

    # Build terminal_material
    mat_list = []
    for b in range(24):
        mode, rho, deg = bank_meta[b]
        chosen = sorted_polys[b][best_seq[b]]
        partner, src, dst, tag, g, ticks = bank_pairs[b][tuple(chosen)]
        mat_list.append([b, mode, rho, chosen, partner, src, dst, tag, g, ticks])

    mat = json.dumps(mat_list, separators=(',', ':')).encode('ascii')
    key = hashlib.sha256(mat).digest()
    ledger = audit['sealed_polarity_ledger']
    ct = bytes.fromhex(ledger['ciphertext_hex'])
    expected_sha = ledger['plaintext_sha256']
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hmac.new(key, ctr.to_bytes(4, 'big'), hashlib.sha256).digest())
        ctr += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    sha = hashlib.sha256(pt).hexdigest()
    print(f"Ledger sha256={sha} (match={sha == expected_sha})")
    if sha == expected_sha:
        print("LEDGER PLAINTEXT:")
        print(pt.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    main()
