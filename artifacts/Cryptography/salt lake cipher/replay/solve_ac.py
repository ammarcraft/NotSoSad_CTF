import hashlib
import json
import os
import random
import struct
import sys
import zlib

sys.path.insert(0, '.')
import lib

with open('Salt Lake Cipher.json') as f:
    SL_DATA = json.load(f)

ENTRIES = SL_DATA['archive']['entries']
DISPATCH = 'DISPATCH-7273EA76C863A0149C0EB719A07BD38D95FB37F7FB16FD30'
CACHE_PATH = 'ac_solved.json'

def load_cache():
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH) as f:
            return {int(k): v for k, v in json.load(f).items()}
    return {}

def save_cache(cache):
    with open(CACHE_PATH, 'w') as f:
        json.dump(cache, f, indent=2)

def decrypt_folio(seq, prev_str):
    ct = bytes.fromhex(ENTRIES[seq - 1])
    seed = b'AC' + struct.pack('>I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(comp)
    return raw.decode('utf-8')

def mod_mat_inv(M, p):
    n = len(M)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(M)]
    R, pivots = lib.mod_rref(aug, p)
    assert len(pivots) == n and pivots == list(range(n))
    return [row[n:] for row in R]

def get_obs(c, name):
    for o in c['observations']:
        if o['name'] == name:
            return o.get('json') if 'json' in o else o
    raise KeyError(name)

def solve_composite_register(c):
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    probes = obs['probes']
    n = len(probes[0][0])
    rng = random.Random(0)
    A = []
    b = []
    for j in range(n):
        best = (-1, None)
        for _ in range(300):
            samp = rng.sample(probes, n + 1)
            eqs = [x + [1] for x, _ in samp]
            rhs = [y[j] % p for _, y in samp]
            sol = lib.mod_solve(eqs, rhs, p)
            if sol is None:
                continue
            hits = sum(1 for x, y in probes if (sum(sol[k] * x[k] for k in range(n)) + sol[n]) % p == y[j] % p)
            if hits > best[0]:
                best = (hits, sol)
                if hits == len(probes) - 5:
                    pass
        assert best[0] >= len(probes) - 5
        A.append(best[1][:n])
        b.append(best[1][n])
    A_inv = mod_mat_inv(A, p)
    msg_bytes = []
    for y in obs['target']:
        yb = [(y[i] - b[i]) % p for i in range(n)]
        x = [sum(A_inv[i][k] * yb[k] for k in range(n)) % p for i in range(n)]
        msg_bytes.extend(x)
    msg = bytes(msg_bytes).rstrip(b'\x00').decode('ascii')
    if 'answer_sha256' in obs:
        assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def hamming74_encode(nibble):
    d1 = (nibble >> 3) & 1
    d2 = (nibble >> 2) & 1
    d3 = (nibble >> 1) & 1
    d4 = nibble & 1
    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p4 = d2 ^ d3 ^ d4
    return [p1, p2, d1, p4, d2, d3, d4]

def hamming74_decode(bits):
    b = bits[:]
    p1, p2, d1, p4, d2, d3, d4 = b
    s1 = p1 ^ d1 ^ d2 ^ d4
    s2 = p2 ^ d1 ^ d3 ^ d4
    s4 = p4 ^ d2 ^ d3 ^ d4
    syn = s1 | (s2 << 1) | (s4 << 2)
    if syn != 0:
        b[syn - 1] ^= 1
    return (b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]

def solve_sheared_codebook(c):
    cal = get_obs(c, 'codebook-calibration.json')
    cap = get_obs(c, 'capture.json')
    training = cal['training']
    # Training: [known_nibble, observed_seven_bits]
    obs_bits_list = []
    for nib, ob in training:
        if isinstance(ob, str):
            ob = [int(ch) for ch in ob]
        obs_bits_list.append((hamming74_encode(nib), ob))
    # Find best (canonical_idx, polarity) for each exported bit position e in 0..6
    perm = []
    pol = []
    used = set()
    candidates = []
    for e in range(7):
        scores = []
        for ci in range(7):
            for fl in (0, 1):
                mism = sum(1 for canon, ob in obs_bits_list if (canon[ci] ^ fl) != ob[e])
                scores.append((mism, ci, fl))
        scores.sort()
        candidates.append(scores)
    # Assign greedily (best match first)
    # Each position should have a very clear winner
    for e in range(7):
        mism, ci, fl = candidates[e][0]
        assert ci not in used, f"Conflict at exported bit {e}: {candidates[e][:3]}"
        used.add(ci)
        perm.append(ci)
        pol.append(fl)
    # Capture is plane-by-plane in cap['planes'] order, mapped via cal['plane_tags']
    wc = cap['word_count']
    bits_str = cap['bits']
    plane_data = {}
    for idx, tag in enumerate(cap['planes']):
        plane_data[tag] = [int(ch) for ch in bits_str[idx * wc:(idx + 1) * wc]]
    tag_to_exp = {item['tag']: item['actual_plane'] for item in cal['plane_tags']}
    # Reconstruct words
    nibbles = []
    for w in range(wc):
        canon = [0] * 7
        for tag, exp_idx in tag_to_exp.items():
            raw_bit = plane_data[tag][w]
            canon[perm[exp_idx]] = raw_bit ^ pol[exp_idx]
        nibbles.append(hamming74_decode(canon))
    raw_bytes = bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles), 2))
    msg_bytes, crc_bytes = raw_bytes[:-4], raw_bytes[-4:]
    crc_got = struct.unpack('>I', crc_bytes)[0]
    crc_exp = zlib.crc32(msg_bytes) & 0xffffffff
    assert crc_got == crc_exp, f"CRC mismatch {crc_got:08x} != {crc_exp:08x}"
    msg = msg_bytes.decode('ascii')
    return f"{msg}|{','.join(str(x) for x in perm)}|{''.join(str(x) for x in pol)}"

def solve_residue_chronicle(c):
    from sympy.ntheory.modular import crt
    cal = get_obs(c, 'channel-calibration.json')
    cap = get_obs(c, 'captures.json')
    rng = random.Random(0)
    mods = []
    rems = []
    ch_names = []
    cap_map = {r['channel']: r['captured'] for r in cap['records']}
    for ch in cal['channels']:
        p = ch['modulus']
        tvs = ch['test_vectors']
        best = (-1, None)
        for _ in range(200):
            s = rng.sample(tvs, 2)
            sol = lib.mod_solve([[s[0][0], 1], [s[1][0], 1]], [s[0][1] % p, s[1][1] % p], p)
            if sol is None:
                continue
            hits = sum(1 for x, y in tvs if (sol[0] * x + sol[1]) % p == y % p)
            if hits > best[0]:
                best = (hits, sol)
                if hits == len(tvs) - cal['faults_per_channel']:
                    break
        g, b = best[1]
        y = cap_map[ch['channel']]
        r = ((y - b) * pow(g, -1, p)) % p
        mods.append(p)
        rems.append(r)
        ch_names.append(ch['channel'])
    # Compute A_S = (sum_{i not in S} term_i) mod M_S using fast exact integer check
    # Actually 15-channel CRT RANSAC: prob clean = C(19,15)/C(24,15) = 1/337, fast in Python!
    bit_lim = cap['bit_limit']
    max_N = 1 << bit_lim
    target_hash = cap['sha256']
    def fast_crt(idxs):
        val, mod = 0, 1
        for i in idxs:
            pi, ri = mods[i], rems[i]
            k = ((ri - val) * pow(mod, -1, pi)) % pi
            val += k * mod
            mod *= pi
        return val, mod
    found_N = None
    for _ in range(10000):
        idxs = rng.sample(range(len(mods)), 16)
        cand, _ = fast_crt(idxs)
        if cand < max_N:
            if hashlib.sha256(cand.to_bytes(19, 'big')).hexdigest() == target_hash:
                found_N = cand
                break
    assert found_N is not None, "Residue Chronicle RANSAC did not find N"
    corrupt = sorted(ch_names[i] for i in range(len(mods)) if found_N % mods[i] != rems[i])
    assert len(corrupt) == cap['faults'], f"Expected {cap['faults']} corrupt, got {corrupt}"
    return f"{found_N}|{','.join(corrupt)}"

def solve_two_half_rounds(c):
    obs = get_obs(c, 'observations.json')
    F = {}
    G = {}
    for x, y in obs['probes']:
        L, R = x >> 4, x & 0xf
        Lp, Rp = y >> 4, y & 0xf
        fval = L ^ Lp
        gval = R ^ Rp
        if R in F: assert F[R] == fval
        F[R] = fval
        if Lp in G: assert G[Lp] == gval
        G[Lp] = gval
    assert len(F) == 16 and len(G) == 16
    out = []
    for y in obs['target']:
        Lp, Rp = y >> 4, y & 0xf
        R = Rp ^ G[Lp]
        L = Lp ^ F[R]
        out.append((L << 4) | R)
    msg = bytes(out).decode('ascii')
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_unwritten_parities(c):
    obs = get_obs(c, 'parity-card.json')
    w = obs['width']
    N = w * w
    known = {int(k): int(v) for k, v in obs['known'].items()}
    unknowns = [i for i in range(N) if i not in known]
    uidx = {i: pos for pos, i in enumerate(unknowns)}
    eqs, rhs = [], []
    for p_eq in obs['parities']:
        cells = p_eq['cells']
        # find parity field name
        pval = p_eq.get('parity')
        if pval is None:
            pval = p_eq.get('value')
        row = [0] * len(unknowns)
        r = int(pval) & 1
        for cell in cells:
            if cell in known:
                r ^= known[cell]
            else:
                row[uidx[cell]] ^= 1
        eqs.append(row)
        rhs.append(r)
    sol = lib.mod_solve(eqs, rhs, 2)
    assert sol is not None
    bits = []
    for i in range(N):
        bits.append(str(known[i] if i in known else sol[uidx[i]]))
    s = ''.join(bits)
    assert (zlib.crc32(s.encode('ascii')) & 0xffffffff) == obs['checksum']
    return s

def solve_cipher_cages(c):
    obs = get_obs(c, 'cages.json')
    n = obs['size']
    N = n * n
    cages = obs['cages']
    cell_cage = [[] for _ in range(N)]
    for ci, cg in enumerate(cages):
        for cell in cg['cells']:
            cell_cage[cell].append(ci)
    full_mask = (1 << n) - 1
    dom = [full_mask] * N
    for cell, val in obs['givens']:
        dom[cell] = 1 << (val - 1)

    def propagate(d):
        d = d[:]
        changed = True
        while changed:
            changed = False
            # Row/col singles & hidden singles
            for cell in range(N):
                m = d[cell]
                if m == 0:
                    return None
                if m & (m - 1) == 0:
                    r, col = divmod(cell, n)
                    for k in range(n):
                        rc = r * n + k
                        if rc != cell and (d[rc] & m):
                            d[rc] &= ~m
                            if d[rc] == 0: return None
                            changed = True
                        cc = k * n + col
                        if cc != cell and (d[cc] & m):
                            d[cc] &= ~m
                            if d[cc] == 0: return None
                            changed = True
            # Hidden singles in rows and cols
            for r in range(n):
                for bit in range(n):
                    bm = 1 << bit
                    pos = [r * n + k for k in range(n) if d[r * n + k] & bm]
                    if not pos: return None
                    if len(pos) == 1 and d[pos[0]] != bm:
                        d[pos[0]] = bm
                        changed = True
            for col in range(n):
                for bit in range(n):
                    bm = 1 << bit
                    pos = [k * n + col for k in range(n) if d[k * n + col] & bm]
                    if not pos: return None
                    if len(pos) == 1 and d[pos[0]] != bm:
                        d[pos[0]] = bm
                        changed = True
            # Cage sum pruning
            for cg in cages:
                cells = cg['cells']
                target = cg['sum']
                fixed_sum = 0
                unfixed = []
                for cell in cells:
                    m = d[cell]
                    if m & (m - 1) == 0:
                        fixed_sum += m.bit_length()
                    else:
                        unfixed.append(cell)
                rem = target - fixed_sum
                if not unfixed:
                    if rem != 0: return None
                    continue
                if rem < len(unfixed) or rem > n * len(unfixed):
                    return None
                # Prune domain bounds for each unfixed cell
                mins = []
                maxs = []
                for cell in unfixed:
                    m = d[cell]
                    lo = (m & -m).bit_length()
                    hi = m.bit_length()
                    mins.append(lo)
                    maxs.append(hi)
                smin = sum(mins)
                smax = sum(maxs)
                if rem < smin or rem > smax:
                    return None
                for idx, cell in enumerate(unfixed):
                    lo_need = rem - (smax - maxs[idx])
                    hi_need = rem - (smin - mins[idx])
                    new_m = d[cell]
                    for v in range(1, n + 1):
                        if v < lo_need or v > hi_need:
                            new_m &= ~(1 << (v - 1))
                    if new_m == 0: return None
                    if new_m != d[cell]:
                        d[cell] = new_m
                        changed = True
        return d

    def backtrack(d):
        d = propagate(d)
        if d is None:
            return None
        unfixed = [i for i in range(N) if d[i] & (d[i] - 1) != 0]
        if not unfixed:
            return [m.bit_length() for m in d]
        cell = min(unfixed, key=lambda i: d[i].bit_count())
        m = d[cell]
        for v in range(1, n + 1):
            bm = 1 << (v - 1)
            if m & bm:
                nd = d[:]
                nd[cell] = bm
                res = backtrack(nd)
                if res is not None:
                    return res
        return None

    grid = backtrack(dom)
    assert grid is not None
    # Verify
    for r in range(n):
        assert set(grid[r*n:(r+1)*n]) == set(range(1, n + 1))
    for col in range(n):
        assert set(grid[k*n+col] for k in range(n)) == set(range(1, n + 1))
    for cg in cages:
        assert sum(grid[cell] for cell in cg['cells']) == cg['sum']
    for cell, val in obs['givens']:
        assert grid[cell] == val
    return ''.join(str(x) for x in grid)

def solve_binary_lattice(c):
    obs = get_obs(c, 'binary-calibration.json')
    w = obs['width']
    traces = obs['traces']
    max_f = obs['max_faults_per_output_bit']
    min_hits = len(traces) - max_f
    xs = [[(t[0] >> i) & 1 for i in range(w)] + [1] for t in traces]
    rng = random.Random(0)
    def solve_gf2(rows, rhs):
        # Fast bitmask GF(2) solve for (w+1) vars
        n = w + 1
        aug = []
        for row, r in zip(rows, rhs):
            m = 0
            for i, v in enumerate(row):
                if v: m |= (1 << i)
            if r: m |= (1 << n)
            aug.append(m)
        pivots = []
        r = 0
        for col in range(n):
            bm = 1 << col
            piv = next((i for i in range(r, len(aug)) if aug[i] & bm), None)
            if piv is None:
                return None
            aug[r], aug[piv] = aug[piv], aug[r]
            pr = aug[r]
            for i in range(len(aug)):
                if i != r and (aug[i] & bm):
                    aug[i] ^= pr
            r += 1
        return [(aug[i] >> n) & 1 for i in range(n)]

    A = []
    b = []
    x_masks = [t[0] for t in traces]
    for j in range(w):
        y_bits = [(t[1] >> j) & 1 for t in traces]
        best = (-1, None)
        for _ in range(1500):
            idxs = rng.sample(range(len(traces)), w + 1)
            sol = solve_gf2([xs[i] for i in idxs], [y_bits[i] for i in idxs])
            if sol is None:
                continue
            mm = sum((1 << i) for i in range(w) if sol[i])
            cc = sol[w]
            hits = sum(1 for k in range(len(traces)) if ((x_masks[k] & mm).bit_count() & 1 ^ cc) == y_bits[k])
            if hits > best[0]:
                best = (hits, sol)
                if hits >= min_hits:
                    break
        assert best[0] >= min_hits, f"Bit {j}: best={best[0]} < {min_hits}"
        A.append(best[1][:w])
        b.append(best[1][w])
    A_inv = mod_mat_inv(A, 2)
    out = []
    for y in obs['capture']:
        yb = [((y >> j) & 1) ^ b[j] for j in range(w)]
        x = 0
        for i in range(w):
            bit = sum(A_inv[i][k] * yb[k] for k in range(w)) & 1
            x |= (bit << i)
        out.append(f"{x:05x}")
    return ','.join(out)

def solve_mixed_radix(c):
    obs = get_obs(c, 'observations.json')
    bases = obs['bases']
    n = len(bases)
    def to_mr(val):
        ds = []
        for b in bases:
            ds.append(val % b)
            val //= b
        assert val == 0
        return ds
    def from_mr(ds):
        val = 0
        mul = 1
        for d, b in zip(ds, bases):
            val += d * mul
            mul *= b
        return val
    probes = [(to_mr(v), exp) for v, exp in obs['probes']]
    perm = []
    used = set()
    for e in range(n):
        cands = [ci for ci in range(n) if ci not in used and all(canon[ci] == exp[e] for canon, exp in probes)]
        assert len(cands) == 1, f"pos {e}: cands={cands}"
        perm.append(cands[0])
        used.add(cands[0])
    canon_t = [0] * n
    for e, ci in enumerate(perm):
        canon_t[ci] = obs['target'][e]
    ans = str(from_mr(canon_t))
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_split_codeword(c):
    import solve
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    F = solve.berlekamp_welch(obs['observations'], d=9, e=5, p=p)
    roots = [x for x in range(p) if solve.poly_eval_mod(F, x, p) == 0]
    assert len(roots) == 9
    ans = ','.join(str(r) for r in sorted(roots))
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_adjacent_powers(c):
    obs = get_obs(c, 'observations.json')
    perm = {}
    for _, y, z in obs['probes']:
        perm[y] = z
    inv = {v: k for k, v in perm.items()}
    ans = ','.join(str(inv[t]) for t in obs['target'])
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_broken_telegraph(c):
    from itertools import permutations
    obs = get_obs(c, 'telegraph.json')
    partial = obs['partial_lengths']
    missing_chars = sorted(k for k, v in partial.items() if v is None)
    multiset = obs['erased_length_multiset']
    lanes = obs['lanes']
    tx = obs['transmitted_bits']
    N = len(tx)
    lane_lens = [N // lanes + (1 if r < N % lanes else 0) for r in range(lanes)]
    lane_starts = [0] * lanes
    for r in range(1, lanes):
        lane_starts[r] = lane_starts[r - 1] + lane_lens[r - 1]
    # Precompute lane deinterleave mapping: raw_pos -> tx_pos
    deint_map = [lane_starts[i % lanes] + (i // lanes) for i in range(N)]
    bursts = []
    for ws, we in obs['burst_windows']:
        blist = []
        for bl in obs['burst_lengths']:
            for s in range(ws, we - bl + 1):
                blist.append((s, bl))
        bursts.append(blist)
    target_len = obs['plaintext_length']
    target_crc = obs['crc32']
    tx_arr = [int(ch) for ch in tx]

    def build_tree(lengths_dict):
        items = sorted(lengths_dict.items(), key=lambda kv: (kv[1], kv[0]))
        code = 0
        prev_len = items[0][1]
        # flat binary trie as list of [left, right, char_or_None]
        root = [-1, -1, None]
        nodes = [root]
        for ch, ln in items:
            code <<= (ln - prev_len)
            prev_len = ln
            cur = 0
            for b in range(ln - 1, -1, -1):
                bit = (code >> b) & 1
                nxt = nodes[cur][bit]
                if nxt == -1:
                    nxt = len(nodes)
                    nodes[cur][bit] = nxt
                    nodes.append([-1, -1, None])
                cur = nxt
            nodes[cur][2] = ch
            code += 1
        return nodes

    # Fast decode using trie on raw bit indices
    def try_decode(nodes, b_arr):
        out = []
        cur = 0
        for idx in deint_map:
            bit = b_arr[idx]
            nxt = nodes[cur][bit]
            if nxt == -1:
                return None
            ch = nodes[nxt][2]
            if ch is not None:
                out.append(ch)
                if len(out) > target_len:
                    return None
                cur = 0
            else:
                cur = nxt
        if cur != 0 or len(out) != target_len:
            return None
        return ''.join(out)

    # First check burst combinations against each length perm
    for perm in set(permutations(multiset)):
        ld = {k: v for k, v in partial.items() if v is not None}
        for ch, ln in zip(missing_chars, perm):
            ld[ch] = ln
        nodes = build_tree(ld)
        for s1, l1 in bursts[0]:
            for i in range(s1, s1 + l1): tx_arr[i] ^= 1
            for s2, l2 in bursts[1]:
                for i in range(s2, s2 + l2): tx_arr[i] ^= 1
                msg = try_decode(nodes, tx_arr)
                if msg is not None and (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == target_crc:
                    miss_str = ','.join(f"{ch}:{ld[ch]}" for ch in missing_chars)
                    return f"{msg}|{s1}:{l1},{s2}:{l2}|{miss_str}"
                for i in range(s2, s2 + l2): tx_arr[i] ^= 1
            for i in range(s1, s1 + l1): tx_arr[i] ^= 1
    raise ValueError("Broken Telegraph not solved")

def solve_root_register(c):
    from sympy import Symbol, Poly, GF
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    x = Symbol('x')
    # coefficients are constant-first
    poly = Poly(list(reversed(obs['coefficients'])), x, domain=GF(p))
    _, facs = poly.factor_list()
    roots = []
    for fac, mult in facs:
        assert fac.degree() == 1 and mult == 1
        # x + c0 = 0 => root = -c0 mod p
        c0 = int(fac.all_coeffs()[1])
        roots.append((-c0) % p)
    roots.sort()
    ans = ','.join(str(r) for r in roots)
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_orphan_recurrence(c):
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    probes = obs['probes']
    order = 9
    def check_stream(st, coeffs):
        return all(sum(coeffs[k] * st[t - order + k] for k in range(order)) % p == st[t] % p
                   for t in range(order, len(st)))
    coeffs = None
    for st in probes:
        eqs = [st[t - order:t] for t in range(order, 2 * order)]
        rhs = [st[t] for t in range(order, 2 * order)]
        cand = lib.mod_solve(eqs, rhs, p)
        if cand is not None and cand[0] != 0:
            matches = sum(1 for pr in probes if check_stream(pr, cand))
            if matches == 11:
                coeffs = cand
                break
    assert coeffs is not None
    # Step backwards from length-120 stream where terminal is indices 96..119
    inv_c0 = pow(coeffs[0], -1, p)
    arr = [0] * 96 + obs['terminal'][:]
    for t in range(119, order - 1, -1):
        # arr[t] = sum_{k=0..8} coeffs[k] * arr[t - 9 + k]
        known = sum(coeffs[k] * arr[t - order + k] for k in range(1, order)) % p
        arr[t - order] = ((arr[t] - known) * inv_c0) % p
    ans = ','.join(str(x) for x in arr[:9])
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_weighted_syntax(c):
    obs = get_obs(c, 'parse.json')
    syms = obs['symbols']
    terms = obs['terminals']
    leaf_costs = obs['leaf_costs']
    rules = obs['rules']
    root = obs['root']
    n = len(terms)
    # dp[i][j][sym] = (min_cost, lex_min_tree_str) for span [i, j)
    dp = [[{} for _ in range(n + 1)] for _ in range(n)]
    for i in range(n):
        t = terms[i]
        for s in syms:
            dp[i][i + 1][s] = (leaf_costs[s][t], f"{s}({t})")
    for length in range(2, n + 1):
        for i in range(n - length + 1):
            j = i + length
            cell = dp[i][j]
            for k in range(i + 1, j):
                left_c = dp[i][k]
                right_c = dp[k][j]
                for parent, lsym, rsym, rcost in rules:
                    lc, lstr = left_c[lsym]
                    rc, rstr = right_c[rsym]
                    cand = (lc + rc + rcost, f"{parent}({lstr},{rstr})")
                    if parent not in cell or cand < cell[parent]:
                        cell[parent] = cand
    cost, tree = dp[0][n][root]
    return f"{cost}|{tree}"

def solve_unglossed_register(c):
    lex = get_obs(c, 'compound-lexicon.json')
    long_ins = get_obs(c, 'long-inscription.json')
    examples = lex['examples']
    lmin, lmax = lex['minimum_lexeme_length'], lex['maximum_lexeme_length']
    symbols = lex['symbols']
    # Build candidate set per symbol
    cands = {s: None for s in symbols}
    for ex in examples:
        g, enc = ex['gloss'], ex['encoded']
        # position 0: prefix of length lmin..lmax
        p0 = {enc[:k] for k in range(lmin, min(lmax, len(enc)) + 1)}
        # position 2: suffix of length lmin..lmax
        p2 = {enc[-k:] for k in range(lmin, min(lmax, len(enc)) + 1)}
        # position 1: valid middle slice
        p1 = {enc[i:j] for i in range(lmin, len(enc)) for j in range(i + lmin, min(i + lmax, len(enc) - lmin) + 1)}
        for pos, pset in ((0, p0), (1, p1), (2, p2)):
            s = g[pos]
            cands[s] = pset if cands[s] is None else (cands[s] & pset)
    # Propagate using example splits
    def is_pf(w, others):
        return all(not w.startswith(o) and not o.startswith(w) for o in others)
    def propagate(cdict):
        cdict = {k: set(v) for k, v in cdict.items()}
        changed = True
        while changed:
            changed = False
            fixed = {k: next(iter(v)) for k, v in cdict.items() if len(v) == 1}
            if len(set(fixed.values())) != len(fixed):
                return None
            for k, v in cdict.items():
                if len(v) == 0: return None
                if len(v) > 1:
                    nv = {w for w in v if all(w != fw and not w.startswith(fw) and not fw.startswith(w) for fw in fixed.values())}
                    if len(nv) == 0: return None
                    if len(nv) < len(v):
                        cdict[k] = nv
                        changed = True
            for ex in examples:
                g, enc = ex['gloss'], ex['encoded']
                s0, s1, s2 = g[0], g[1], g[2]
                v0, v1, v2 = set(), set(), set()
                for w0 in cdict[s0]:
                    if not enc.startswith(w0): continue
                    rem = enc[len(w0):]
                    for w1 in cdict[s1]:
                        if not rem.startswith(w1): continue
                        w2 = rem[len(w1):]
                        if w2 in cdict[s2]:
                            v0.add(w0); v1.add(w1); v2.add(w2)
                for s, nv in ((s0, v0), (s1, v1), (s2, v2)):
                    if not nv: return None
                    if len(nv) < len(cdict[s]):
                        cdict[s] = nv
                        changed = True
        return cdict

    def backtrack(cdict):
        cdict = propagate(cdict)
        if cdict is None: return None
        unfixed = [k for k, v in cdict.items() if len(v) > 1]
        if not unfixed:
            return {k: next(iter(v)) for k, v in cdict.items()}
        s = min(unfixed, key=lambda k: len(cdict[k]))
        for w in sorted(cdict[s]):
            nc = {k: set(v) for k, v in cdict.items()}
            nc[s] = {w}
            res = backtrack(nc)
            if res is not None:
                return res
        return None

    mapping = backtrack(cands)
    assert mapping is not None
    rev = {v: k for k, v in mapping.items()}
    enc = long_ins['encoded']
    out = []
    pos = 0
    while pos < len(enc):
        matched = False
        for ln in range(lmin, lmax + 1):
            sub = enc[pos:pos + ln]
            if sub in rev:
                out.append(rev[sub])
                pos += ln
                matched = True
                break
        assert matched, f"Failed to decode at {pos}: {enc[pos:pos+10]}"
    msg = ''.join(out)
    assert len(msg) == long_ins['symbol_count']
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == long_ins['crc32']
    return f"{msg}|{','.join(mapping[s] for s in symbols)}"

def solve_parity_coupled_permutation(c):
    obs = get_obs(c, 'observations.json')
    probes = obs['probes']
    w = 32
    xs = [[(t[0] >> i) & 1 for i in range(w)] + [1] for t in probes]
    x_masks = [t[0] for t in probes]
    rng = random.Random(0)
    def solve_gf2(rows, rhs):
        n = w + 1
        aug = []
        for row, r in zip(rows, rhs):
            m = 0
            for i, v in enumerate(row):
                if v: m |= (1 << i)
            if r: m |= (1 << n)
            aug.append(m)
        r = 0
        for col in range(n):
            bm = 1 << col
            piv = next((i for i in range(r, len(aug)) if aug[i] & bm), None)
            if piv is None:
                return None
            aug[r], aug[piv] = aug[piv], aug[r]
            pr = aug[r]
            for i in range(len(aug)):
                if i != r and (aug[i] & bm):
                    aug[i] ^= pr
            r += 1
        return [(aug[i] >> n) & 1 for i in range(n)]

    A = []
    b = []
    min_hits = len(probes) - 17
    for j in range(w):
        y_bits = [(t[1] >> j) & 1 for t in probes]
        best = (-1, None)
        for _ in range(500):
            idxs = rng.sample(range(len(probes)), w + 1)
            sol = solve_gf2([xs[i] for i in idxs], [y_bits[i] for i in idxs])
            if sol is None:
                continue
            mm = sum((1 << i) for i in range(w) if sol[i])
            cc = sol[w]
            hits = sum(1 for k in range(len(probes)) if (((x_masks[k] & mm).bit_count() & 1) ^ cc) == y_bits[k])
            if hits > best[0]:
                best = (hits, sol)
                if hits >= min_hits:
                    break
        assert best[0] >= min_hits, f"bit {j}: best={best[0]} < {min_hits}"
        A.append(best[1][:w])
        b.append(best[1][w])
    A_inv = mod_mat_inv(A, 2)
    raw = bytearray()
    for y in obs['target']:
        yb = [((y >> j) & 1) ^ b[j] for j in range(w)]
        x = 0
        for i in range(w):
            bit = sum(A_inv[i][k] * yb[k] for k in range(w)) & 1
            x |= (bit << i)
        raw.extend(x.to_bytes(4, 'little'))
    msg = raw.rstrip(b'\x00').decode('ascii')
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_residue_mirror(c):
    from sympy.ntheory.residue_ntheory import sqrt_mod
    from sympy.ntheory.modular import crt
    obs = get_obs(c, 'observations.json')
    mods, rems = [], []
    for p, sm, pr, a, b, qt, ct in obs['rows']:
        disc = (sm * sm - 4 * pr) % p
        sd = sqrt_mod(disc, p, all_roots=True)
        inv2 = pow(2, -1, p)
        cands = [((sm + s) * inv2) % p for s in sd]
        hits = [v for v in cands if (a * v * v + b * v) % p == qt and (pow(v, 3, p) + 3 * v + 5) % p == ct]
        assert len(hits) == 1, f"p={p}: cands={cands}, hits={hits}"
        mods.append(p)
        rems.append(hits[0])
    val, _ = crt(mods, rems)
    ans = str(int(val))
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_serial_operators(c):
    from collections import defaultdict
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    by_op = defaultdict(list)
    for op, x, y in obs['probes']:
        by_op[op].append((x, y))
    ops = {}
    for op, pts in by_op.items():
        (x1, y1), (x2, y2) = pts[0], pts[1]
        a = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
        b = (y1 - a * x1) % p
        assert all((a * x + b) % p == y % p for x, y in pts)
        ops[op] = (a, b)
    cur = obs['terminal']
    for op in reversed(obs['program']):
        a, b = ops[op]
        cur = ((cur - b) * pow(a, -1, p)) % p
    ans = str(cur)
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_sparse_quadratic(c):
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    probes = obs['probes']
    def feats(x):
        f = [1] + list(x)
        for i in range(7):
            for j in range(i + 1, 7):
                f.append((x[i] * x[j]) % p)
        return f
    fs = [feats(x) for x, _ in probes]
    ys = [y % p for _, y in probes]
    n = 29
    need = len(probes) - 18
    # Note: 18 false out of len(probes). If len(probes) is ~80+, RANSAC with 29 is very fast.
    # Let's check probability!
    rng = random.Random(0)
    for attempt in range(50000):
        idxs = rng.sample(range(len(probes)), n)
        sol = lib.mod_solve([fs[i] for i in idxs], [ys[i] for i in idxs], p)
        if sol is None:
            continue
        hits = 0
        for k in range(len(probes)):
            fk = fs[k]
            if sum(sol[t] * fk[t] for t in range(n)) % p == ys[k]:
                hits += 1
        if hits == need:
            ans = ','.join(str(v) for v in sol)
            assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
            return ans
    raise ValueError(f"Sparse Quadratic not solved (len(probes)={len(probes)})")

def solve_fractional_press(c):
    obs = get_obs(c, 'press.json')
    alpha = obs['alphabet']
    weights = obs['weights']
    total = sum(weights)
    cum = [0]
    for w in weights:
        cum.append(cum[-1] + w)
    num = int(obs['tag_hex'], 16)
    den = 1 << obs['denominator_power']
    out = []
    for _ in range(obs['length']):
        scaled = (num * total) // den
        # find i such that cum[i] <= scaled < cum[i+1]
        for i in range(len(weights)):
            if cum[i] <= scaled < cum[i + 1]:
                out.append(alpha[i])
                num = num * total - den * cum[i]
                den = den * weights[i]
                break
        else:
            raise AssertionError("interval error")
    msg = ''.join(out)
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == obs['crc32']
    return msg

def solve_rotated_bit_bus(c):
    obs = get_obs(c, 'observations.json')
    probes = obs['probes']
    w = 32
    perm = []
    pol = []
    for j in range(w):
        y_bits = [(y >> j) & 1 for _, y in probes]
        best = None
        for i in range(w):
            for fl in (0, 1):
                mism = sum(1 for (x, _), yb in zip(probes, y_bits) if (((x >> i) & 1) ^ fl) != yb)
                if best is None or mism < best[0]:
                    best = (mism, i, fl)
        perm.append(best[1])
        pol.append(best[2])
    assert len(set(perm)) == w
    raw = bytearray()
    for y in obs['target']:
        x = 0
        for j in range(w):
            bit = ((y >> j) & 1) ^ pol[j]
            x |= (bit << perm[j])
        raw.extend(x.to_bytes(4, 'little'))
    msg = raw.rstrip(b'\x00').decode('ascii')
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_twin_choirs(c):
    import solve
    from sympy.ntheory.residue_ntheory import sqrt_mod
    obs = get_obs(c, 'paired-shares.json')
    p = obs['modulus']
    d = obs['degree_each']
    e = obs['bad_pairs']
    rows = [r for r in obs['rows'] if r['unordered_pair'] is not None]
    pts_s = [(r['x'], (r['unordered_pair'][0] + r['unordered_pair'][1]) % p) for r in rows]
    pts_p = [(r['x'], (r['unordered_pair'][0] * r['unordered_pair'][1]) % p) for r in rows]
    S = solve.berlekamp_welch(pts_s, d=d, e=e, p=p)
    M = solve.berlekamp_welch(pts_p, d=2 * d, e=e, p=p)
    S = S + [0] * (d + 1 - len(S))
    M = M + [0] * (2 * d + 1 - len(M))
    def poly_mul(a, b):
        res = [0] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                res[i + j] = (res[i + j] + x * y) % p
        return res
    S2 = poly_mul(S, S)
    D = [(S2[i] - 4 * M[i]) % p for i in range(2 * d + 1)]
    # Square root of D (degree 2d)
    r0s = sqrt_mod(D[0], p, all_roots=True)
    R = None
    for r0 in r0s:
        cand = [0] * (d + 1)
        cand[0] = r0
        inv2r0 = pow(2 * r0, -1, p)
        for k in range(1, d + 1):
            known = sum(cand[i] * cand[k - i] for i in range(1, k)) % p
            cand[k] = ((D[k] - known) * inv2r0) % p
        if poly_mul(cand, cand) == D:
            R = cand
            break
    assert R is not None
    inv2 = pow(2, -1, p)
    P = [((S[i] + R[i]) * inv2) % p for i in range(d + 1)]
    Q = [((S[i] - R[i]) * inv2) % p for i in range(d + 1)]
    bad_xs = []
    for r in rows:
        x = r['x']
        got = sorted(r['unordered_pair'])
        exp = sorted([solve.poly_eval_mod(P, x, p), solve.poly_eval_mod(Q, x, p)])
        if got != exp:
            bad_xs.append(x)
    bad_xs.sort()
    assert len(bad_xs) == e, f"Expected {e} bad, got {len(bad_xs)}"
    P, Q = sorted([P, Q])
    return f"{','.join(str(v) for v in P)}|{','.join(str(v) for v in Q)}|{','.join(str(x) for x in bad_xs)}"

def solve_prism_matrix(c):
    cal = get_obs(c, 'calibration.json')
    cap = get_obs(c, 'capture.json')
    p = cal['modulus']
    n = 6
    # Recover permutation: exported[e] == canonical[perm[e]]
    perm = []
    for e in range(n):
        best = (-1, None)
        for ci in range(n):
            hits = sum(1 for row in cal['channel_labels'] if row['exported'][e] == row['canonical'][ci])
            if hits > best[0]:
                best = (hits, ci)
        perm.append(best[1])
    assert len(set(perm)) == n
    def unperm(vec):
        res = [0] * n
        for e, ci in enumerate(perm):
            res[ci] = vec[e]
        return res
    samples = [(s['id'], s['stimulus'], unperm(s['exported'])) for s in cal['samples']]
    need = len(samples) - cal['sample_faults']
    rng = random.Random(0)
    A = []
    b = []
    for j in range(n):
        best = (-1, None)
        for _ in range(500):
            samp = rng.sample(samples, n + 1)
            eqs = [st + [1] for _, st, _ in samp]
            rhs = [ex[j] % p for _, _, ex in samp]
            sol = lib.mod_solve(eqs, rhs, p)
            if sol is None:
                continue
            hits = sum(1 for _, st, ex in samples if (sum(sol[k] * st[k] for k in range(n)) + sol[n]) % p == ex[j] % p)
            if hits > best[0]:
                best = (hits, sol)
                if hits >= need:
                    break
        assert best[0] >= need
        A.append(best[1][:n])
        b.append(best[1][n])
    damaged = sorted(sid for sid, st, ex in samples
                     if any((sum(A[j][k] * st[k] for k in range(n)) + b[j]) % p != ex[j] % p for j in range(n)))
    assert len(damaged) == cal['sample_faults']
    A_inv = mod_mat_inv(A, p)
    alpha = cap['alphabet']
    prev = cap['initial_feedback']
    chars = []
    for blk in cap['blocks']:
        y = unperm(blk)
        yb = [(y[i] - b[i]) % p for i in range(n)]
        u = [sum(A_inv[i][k] * yb[k] for k in range(n)) % p for i in range(n)]
        pt = [(u[i] - prev[i]) % p for i in range(n)]
        chars.extend(alpha[v] for v in pt)
        prev = y
    msg = ''.join(chars)
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == cap['crc32']
    return f"{msg}|{','.join(damaged)}"

def solve_field_of_mirrors(c):
    import solve
    from sympy import isprime
    from sympy.ntheory.residue_ntheory import sqrt_mod
    bench = get_obs(c, 'bench.json')
    mir = get_obs(c, 'mirrors.json')
    lo, hi = bench['prime_interval']
    tests = bench['register_tests']
    need_t = len(tests) - bench['register_faults']
    p = None
    for cand in range(lo, hi + 1):
        if not isprime(cand):
            continue
        hits = sum(1 for a, b, cc, r in tests if (a * b + cc) % cand == r % cand)
        if hits == need_t:
            p = cand
            break
    assert p is not None
    tcal = bench['tag_calibration']
    need_tc = len(tcal) - bench['tag_faults']
    rng = random.Random(0)
    best = (-1, None)
    for _ in range(300):
        s = rng.sample(tcal, 2)
        sol = lib.mod_solve([[s[0][0], 1], [s[1][0], 1]], [s[0][1] % p, s[1][1] % p], p)
        if sol is None or sol[0] == 0:
            continue
        hits = sum(1 for x, t in tcal if (sol[0] * x + sol[1]) % p == t % p)
        if hits > best[0]:
            best = (hits, sol)
            if hits == need_tc:
                break
    assert best[0] == need_tc
    gain, bias = best[1]
    inv_g = pow(gain, -1, p)
    d = mir['degree']
    e = mir['corrupted_pairs']
    rows = []
    for r in mir['rows']:
        x = ((r['tag'] - bias) * inv_g) % p
        rows.append((x, r['pair']))
    pts_s = [(x, (pr[0] + pr[1]) % p) for x, pr in rows]
    pts_p = [(x, (pr[0] * pr[1]) % p) for x, pr in rows]
    S = solve.berlekamp_welch(pts_s, d=d, e=e, p=p)
    M = solve.berlekamp_welch(pts_p, d=2 * d, e=e, p=p)
    S = S + [0] * (d + 1 - len(S))
    M = M + [0] * (2 * d + 1 - len(M))
    def poly_mul(a, b):
        res = [0] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                res[i + j] = (res[i + j] + x * y) % p
        return res
    S2 = poly_mul(S, S)
    D = [(S2[i] - 4 * M[i]) % p for i in range(2 * d + 1)]
    r0s = sqrt_mod(D[0], p, all_roots=True)
    R = None
    for r0 in r0s:
        cand = [0] * (d + 1)
        cand[0] = r0
        inv2r0 = pow(2 * r0, -1, p)
        for k in range(1, d + 1):
            known = sum(cand[i] * cand[k - i] for i in range(1, k)) % p
            cand[k] = ((D[k] - known) * inv2r0) % p
        if poly_mul(cand, cand) == D:
            R = cand
            break
    assert R is not None
    inv2 = pow(2, -1, p)
    P = [((S[i] + R[i]) * inv2) % p for i in range(d + 1)]
    Q = [((S[i] - R[i]) * inv2) % p for i in range(d + 1)]
    bad_xs = []
    for x, pr in rows:
        exp = sorted([solve.poly_eval_mod(P, x, p), solve.poly_eval_mod(Q, x, p)])
        if sorted(pr) != exp:
            bad_xs.append(x)
    bad_xs.sort()
    assert len(bad_xs) == e
    P, Q = sorted([P, Q])
    return f"{p},{gain},{bias}|{','.join(str(v) for v in P)}|{','.join(str(v) for v in Q)}|{','.join(str(x) for x in bad_xs)}"

def solve_numbered_shares(c):
    import solve
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    pos_map = {((x*x + 17*x + 9) % p, (x*x*x + 3*x) % p): x for x in range(1, 101)}
    pts = [(pos_map[(a, b)], y) for a, b, y in obs['shares']]
    F = solve.berlekamp_welch(pts, d=11, e=9, p=p)
    F = F + [0] * (12 - len(F))
    ans = ','.join(str(v) for v in F)
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_exponent_ledger(c):
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    dlog = {}
    cur = 1
    for e in range(p - 1):
        dlog[cur] = e
        cur = (cur * 3) % p
    ds = []
    for base, y in obs['calibration']:
        assert base == 3
        e = dlog[y]
        ds.append(pow(e, -1, p - 1))
    msg = ''.join(chr(pow(y, ds[j % len(ds)], p)) for j, y in enumerate(obs['target']))
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_triangular_function(c):
    obs = get_obs(c, 'observations.json')
    w = obs['width']
    probes = obs['probes']
    def check_affine(i, rhs_bits):
        # Variables: x_0..x_{i-1}, 1  (total i+1)
        n = i + 1
        aug = []
        for (x, _), r in zip(probes, rhs_bits):
            m = (x & ((1 << i) - 1)) | (1 << i)
            if r: m |= (1 << n)
            aug.append(m)
        # GF(2) RREF
        row = 0
        piv_cols = []
        for col in range(n):
            bm = 1 << col
            piv = next((k for k in range(row, len(aug)) if aug[k] & bm), None)
            if piv is None:
                continue
            aug[row], aug[piv] = aug[piv], aug[row]
            pr = aug[row]
            for k in range(len(aug)):
                if k != row and (aug[k] & bm):
                    aug[k] ^= pr
            piv_cols.append(col)
            row += 1
        # Check consistency
        for k in range(row, len(aug)):
            if aug[k] & (1 << n):
                return None
        if len(piv_cols) != n:
            return None
        return [(aug[k] >> n) & 1 for k in range(n)]

    funcs = []
    for i in range(w):
        base_rhs = [((x ^ y) >> i) & 1 for x, y in probes]
        if i < 2:
            sol = check_affine(i, base_rhs)
            assert sol is not None
            mask = sum((1 << k) for k in range(i) if sol[k])
            const = sol[i]
            funcs.append((mask, const, None))
        else:
            found = None
            for a in range(i):
                for b in range(a + 1, i):
                    rhs = [r ^ (((x >> a) & 1) & ((x >> b) & 1)) for r, (x, _) in zip(base_rhs, probes)]
                    sol = check_affine(i, rhs)
                    if sol is not None:
                        mask = sum((1 << k) for k in range(i) if sol[k])
                        const = sol[i]
                        found = (mask, const, (a, b))
                        break
                if found is not None:
                    break
            assert found is not None, f"bit {i} not found"
            funcs.append(found)

    raw = bytearray()
    for y in obs['target']:
        x = 0
        for i in range(w):
            mask, const, quad = funcs[i]
            val = ((y >> i) & 1) ^ const ^ ((x & mask).bit_count() & 1)
            if quad is not None:
                a, b = quad
                val ^= (((x >> a) & 1) & ((x >> b) & 1))
            x |= (val << i)
        raw.extend(x.to_bytes(3, 'little'))
    msg = raw.rstrip(b'\x00').decode('ascii')
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_projective_alphabet(c):
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    probes = obs['probes']
    def to_proj(v): return (1, 0) if v == p else (v % p, 1)
    def from_proj(u, v): return p if v % p == 0 else (u * pow(v, -1, p)) % p
    def apply_m(M, val):
        u, v = to_proj(val)
        return from_proj((M[0][0]*u + M[0][1]*v) % p, (M[1][0]*u + M[1][1]*v) % p)
    def eq_for(x, y):
        ux, vx = to_proj(x)
        uy, vy = to_proj(y)
        return [(vy*ux)%p, (vy*vx)%p, (-uy*ux)%p, (-uy*vx)%p]
    need = len(probes) - 9
    rng = random.Random(0)
    M_found = None
    for _ in range(1000):
        samp = rng.sample(probes, 3)
        ns = lib.mod_nullspace([eq_for(*pt) for pt in samp], p)
        if len(ns) == 1:
            a, b, cc, d = ns[0]
            if (a * d - b * cc) % p == 0:
                continue
            M = [[a, b], [cc, d]]
            hits = sum(1 for x, y in probes if apply_m(M, x) == y)
            if hits == need:
                M_found = M
                break
    assert M_found is not None
    a, b = M_found[0]
    cc, d = M_found[1]
    M_inv = [[d, (-b) % p], [(-cc) % p, a]]
    msg = ''.join(chr(apply_m(M_inv, t)) for t in obs['target'])
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_frozen_recurrence(c):
    obs = get_obs(c, 'recurrence.json')
    p = obs['modulus']
    order = obs['order']
    traces = obs['traces']
    # Build (seed_newest_first, y_pos11) pairs
    pairs = [(list(reversed(t[:order])), t[order]) for t in traces]
    rng = random.Random(0)
    def verify_coeffs(coeffs):
        for t in traces:
            seq = t[:order]
            for _ in range(len(t) - order):
                nxt = sum(coeffs[i] * seq[-1 - i] for i in range(order)) % p
                seq.append(nxt)
            errs = sum(1 for j in range(order, len(t)) if seq[j] != t[j])
            if errs != 1:
                return False
        return True
    coeffs = None
    for _ in range(2000):
        samp = rng.sample(pairs, order)
        cand = lib.mod_solve([s[0] for s in samp], [s[1] for s in samp], p)
        if cand is None:
            continue
        if verify_coeffs(cand):
            coeffs = cand
            break
    assert coeffs is not None
    seq = obs['terminal_seed'][:]
    fc = []
    for _ in range(obs['forecast_count']):
        nxt = sum(coeffs[i] * seq[-1 - i] for i in range(order)) % p
        seq.append(nxt)
        fc.append(nxt)
    return f"{','.join(str(x) for x in coeffs)}|{','.join(str(x) for x in fc)}"

def solve_composite_ring(c):
    obs = get_obs(c, 'observations.json')
    mod = obs['modulus']
    probes = obs['probes']
    n = 6
    def solve_mod_m(eqs, rhs):
        m = len(eqs)
        aug = [row[:] + [r % mod] for row, r in zip(eqs, rhs)]
        for col in range(m):
            piv = next((i for i in range(col, m) if aug[i][col] % 2 == 1), None)
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, mod)
            aug[col] = [(x * inv) % mod for x in aug[col]]
            for i in range(m):
                if i != col and aug[i][col] != 0:
                    fac = aug[i][col]
                    aug[i] = [(aug[i][k] - fac * aug[col][k]) % mod for k in range(m + 1)]
        return [aug[i][m] for i in range(m)]
    def inv_mod_m(mat):
        m = len(mat)
        aug = [row[:] + [1 if i == j else 0 for j in range(m)] for i, row in enumerate(mat)]
        for col in range(m):
            piv = next((i for i in range(col, m) if aug[i][col] % 2 == 1), None)
            assert piv is not None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, mod)
            aug[col] = [(x * inv) % mod for x in aug[col]]
            for i in range(m):
                if i != col and aug[i][col] != 0:
                    fac = aug[i][col]
                    aug[i] = [(aug[i][k] - fac * aug[col][k]) % mod for k in range(2 * m)]
        return [row[m:] for row in aug]

    rng = random.Random(0)
    need = len(probes) - 4
    A, b = [], []
    for j in range(n):
        best = (-1, None)
        for _ in range(500):
            samp = rng.sample(probes, n + 1)
            sol = solve_mod_m([x + [1] for x, _ in samp], [y[j] for _, y in samp])
            if sol is None:
                continue
            hits = sum(1 for x, y in probes if (sum(sol[k] * x[k] for k in range(n)) + sol[n]) % mod == y[j] % mod)
            if hits > best[0]:
                best = (hits, sol)
                if hits >= need:
                    break
        assert best[0] >= need
        A.append(best[1][:n])
        b.append(best[1][n])
    A_inv = inv_mod_m(A)
    raw = bytearray()
    for y in obs['target']:
        yb = [(y[i] - b[i]) % mod for i in range(n)]
        x = [sum(A_inv[i][k] * yb[k] for k in range(n)) % mod for i in range(n)]
        for v in x:
            raw.extend(struct.pack('>H', v))
    msg = raw.rstrip(b'\x00').decode('ascii')
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_column_cipher(c):
    from itertools import permutations
    obs = get_obs(c, 'observations.json')
    bs = 7
    blocks = []
    for pin, pout in obs['probes']:
        for i in range(0, len(pin), bs):
            blocks.append((pin[i:i+bs], pout[i:i+bs]))
    found = None
    for perm in permutations(range(bs)):
        sub = {}
        rev = {}
        ok = True
        for bi, bo in blocks:
            for e in range(bs):
                ci = bi[perm[e]]
                co = bo[e]
                if ci in sub:
                    if sub[ci] != co:
                        ok = False; break
                else:
                    if co in rev:
                        ok = False; break
                    sub[ci] = co
                    rev[co] = ci
            if not ok:
                break
        if ok:
            found = (perm, rev)
            break
    assert found is not None
    perm, rev = found
    t = obs['target']
    out = []
    for i in range(0, len(t), bs):
        bo = t[i:i+bs]
        bi = [''] * bs
        for e in range(bs):
            bi[perm[e]] = rev[bo[e]]
        out.extend(bi)
    msg = ''.join(out)[:obs['length']]
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_interaction_ghost(c):
    import numpy as np
    obs = get_obs(c, 'samples.json')
    rows = obs['rows']
    nf = obs['features']
    bnd = obs['bound']
    need = len(rows) - obs['corrupt_rows']
    rng = random.Random(0)
    ys = np.array([r['output'] for r in rows], dtype=np.int64)
    for a in range(nf):
        for b in range(a + 1, nf):
            X = np.array([[1] + r['features'] + [r['features'][a] * r['features'][b]] for r in rows], dtype=np.float64)
            Xi = np.array([[1] + r['features'] + [r['features'][a] * r['features'][b]] for r in rows], dtype=np.int64)
            for _ in range(400):
                idxs = rng.sample(range(len(rows)), 8)
                try:
                    w = np.linalg.solve(X[idxs], ys[idxs].astype(np.float64))
                except np.linalg.LinAlgError:
                    continue
                wi = np.rint(w).astype(np.int64)
                if np.max(np.abs(wi)) > bnd or wi[-1] == 0:
                    continue
                preds = Xi @ wi
                hits = int(np.sum(preds == ys))
                if hits == need:
                    bad = sorted(rows[i]['id'] for i in range(len(rows)) if preds[i] != ys[i])
                    wlist = [int(v) for v in wi]
                    return f"{a},{b}|{','.join(str(v) for v in wlist)}|{','.join(bad)}"
    raise ValueError("Interaction Ghost not solved")

def solve_carry_cipher(c):
    obs = get_obs(c, 'observations.json')
    p = obs['p']
    probes = obs['probes']
    (x0, y0), (x1, y1) = probes[0], probes[1]
    a, c0 = lib.mod_solve([[x0[0], 1], [x1[0], 1]], [y0[0], y1[0]], p)
    c1 = (y0[1] - a * x0[1] - 5 * x0[0] - y0[0]) % p
    S0 = ((c1 - c0) * pow(2, -1, p)) % p
    b = (c0 - S0) % p
    # Verify on all probes
    for xs, ys in probes:
        S = S0
        for x, y in zip(xs, ys):
            assert (a * x + b + S) % p == y % p
            S = (3 * S + 5 * x + y) % p
    inv_a = pow(a, -1, p)
    S = S0
    out = []
    for y in obs['target']:
        x = ((y - b - S) * inv_a) % p
        out.append(chr(x))
        S = (3 * S + 5 * x + y) % p
    msg = ''.join(out)
    assert hashlib.sha256(msg.encode('ascii')).hexdigest() == obs['answer_sha256']
    return msg

def solve_trellis_echo(c):
    ke = get_obs(c, 'known-experiments.json')
    cap = get_obs(c, 'capture.json')
    mem = ke['memory']
    nch = ke['output_channels']
    state_mask = (1 << mem) - 1
    # Collect (x, [o0, o1, o2]) pairs
    pairs = []
    for ex in ke['training']:
        inp = ex['input']
        out = ex['output']
        hist = 0
        for t, ch in enumerate(inp):
            b = int(ch)
            x = (hist << 1) | b
            pairs.append((x, [int(out[nch * t + k]) for k in range(nch)]))
            hist = x & state_mask
    masks, pols = [], []
    for ch_i in range(nch):
        best = None
        for m in range(1, 1 << (mem + 1)):
            for pol in (0, 1):
                mism = sum(1 for x, os_ in pairs if (((x & m).bit_count() & 1) ^ pol) != os_[ch_i])
                if best is None or mism < best[0]:
                    best = (mism, m, pol)
        masks.append(best[1])
        pols.append(best[2])
    # Viterbi decode
    enc = cap['encoded']
    T = len(enc) // nch
    assert len(enc) == T * nch
    n_states = 1 << mem
    # Precompute emit[x]
    emit = [[((x & masks[k]).bit_count() & 1) ^ pols[k] for k in range(nch)] for x in range(1 << (mem + 1))]
    INF = 10**9
    dp = [INF] * n_states
    dp[0] = 0
    parent = [None] * T
    for t in range(T):
        obs_bits = [int(enc[nch * t + k]) for k in range(nch)]
        ndp = [INF] * n_states
        par = [None] * n_states
        for s in range(n_states):
            if dp[s] == INF:
                continue
            for b in (0, 1):
                x = (s << 1) | b
                ns = x & state_mask
                em = emit[x]
                cost = dp[s] + sum(em[k] != obs_bits[k] for k in range(nch))
                if cost < ndp[ns]:
                    ndp[ns] = cost
                    par[ns] = (s, b)
        dp = ndp
        parent[t] = par
    # Traceback from state 0
    s = 0
    bits = []
    for t in range(T - 1, -1, -1):
        ps, b = parent[t][s]
        bits.append(b)
        s = ps
    bits.reverse()
    bits = bits[:-cap['tail_bits']]
    assert len(bits) == cap['payload_bytes'] * 8
    raw = bytes(int(''.join(str(b) for b in bits[i:i+8]), 2) for i in range(0, len(bits), 8))
    msg_b, crc_b = raw[:-4], raw[-4:]
    assert struct.unpack('>I', crc_b)[0] == (zlib.crc32(msg_b) & 0xffffffff)
    msg = msg_b.decode('ascii')
    return f"{msg}|{','.join(str(m) for m in masks)}|{''.join(str(p) for p in pols)}"

def solve_integer_lifts(c):
    obs = get_obs(c, 'observations.json')
    cells = [int(v) for v in obs['terminal']]
    for i, j, k in reversed(obs['operations']):
        cells[i] -= k * (cells[j] * cells[j])
    ans = ','.join(str(v) for v in cells)
    assert hashlib.sha256(ans.encode('ascii')).hexdigest() == obs['answer_sha256']
    return ans

def solve_latent_channel(c):
    obs = get_obs(c, 'automaton.json')
    states = obs['states']
    n = len(states)
    tc = obs['transition_cost']
    ec = obs['emission_cost']
    start = obs['start']
    term = obs['terminal']
    seq = obs['observations']
    # dp[j] = (min_cost, lex_min_path_str)
    dp = [(tc[start][j] + ec[j][seq[0]], states[j]) for j in range(n)]
    for o in seq[1:]:
        ndp = [None] * n
        for j in range(n):
            em = ec[j][o]
            sj = states[j]
            best = None
            for i in range(n):
                cand = (dp[i][0] + tc[i][j] + em, dp[i][1] + sj)
                if best is None or cand < best:
                    best = cand
            ndp[j] = best
        dp = ndp
    cost, path = dp[term]
    return f"{cost}|{path}"

SOLVERS = {
    'Composite Register': solve_composite_register,
    'Sheared Codebook': solve_sheared_codebook,
    'Residue Chronicle': solve_residue_chronicle,
    'Two Half-Rounds': solve_two_half_rounds,
    'Unwritten Parities': solve_unwritten_parities,
    'Cipher Cages': solve_cipher_cages,
    'Binary Lattice': solve_binary_lattice,
    'Mixed Radix': solve_mixed_radix,
    'Split Codeword': solve_split_codeword,
    'Adjacent Powers': solve_adjacent_powers,
    'Broken Telegraph: Lost Codebook': solve_broken_telegraph,
    'Root Register': solve_root_register,
    'Orphan Recurrence': solve_orphan_recurrence,
    'Weighted Syntax': solve_weighted_syntax,
    'Unglossed Register': solve_unglossed_register,
    'Parity-Coupled Permutation': solve_parity_coupled_permutation,
    'Residue Mirror': solve_residue_mirror,
    'Serial Operators': solve_serial_operators,
    'Sparse Quadratic Instrument': solve_sparse_quadratic,
    'Fractional Press': solve_fractional_press,
    'Rotated Bit Bus': solve_rotated_bit_bus,
    'Parity Cathedral: Twin Choirs': solve_twin_choirs,
    'Prism Matrix': solve_prism_matrix,
    'Field of Mirrors': solve_field_of_mirrors,
    'Numbered Shares': solve_numbered_shares,
    'Exponent Ledger': solve_exponent_ledger,
    'Triangular Function': solve_triangular_function,
    'Projective Alphabet': solve_projective_alphabet,
    'Frozen Recurrence': solve_frozen_recurrence,
    'Composite-Ring Cipher': solve_composite_ring,
    'Column Cipher': solve_column_cipher,
    'Interaction Ghost': solve_interaction_ghost,
    'Carry Cipher': solve_carry_cipher,
    'Trellis Echo': solve_trellis_echo,
    'Integer Lifts': solve_integer_lifts,
    'Latent Channel': solve_latent_channel,
}

def main():
    cache = load_cache()
    prev = DISPATCH
    for seq in range(1, len(ENTRIES) + 1):
        pt = decrypt_folio(seq, prev)
        if seq == len(ENTRIES):
            print(f"\n[!!!] FOLIO {seq} (TERMINAL FLAG):")
            print(pt)
            return
        folio = json.loads(pt)
        if seq in cache:
            answers = cache[seq]
        else:
            answers = []
            for idx, c in enumerate(folio['cryptograms']):
                rec = c['record']
                if rec in SOLVERS:
                    ans = SOLVERS[rec](c)
                    print(f"[+] Folio {seq:02d}.{idx} ({rec}): {str(ans)[:120]}")
                    answers.append(ans)
                else:
                    print(f"\n=== UNSOLVED FOLIO {seq:02d}.{idx}: {rec} ===")
                    print(c['specification'])
                    for o in c['observations']:
                        name = o['name']
                        if 'json' in o:
                            obj = o['json']
                            print(f"  [{name}] keys={list(obj.keys())}")
                            for k, v in obj.items():
                                s = json.dumps(v)
                                print(f"    {k}: {s[:200]}{'...' if len(s)>200 else ''}")
                        else:
                            print(f"  [{name}] keys={list(o.keys())}")
                    return
            cache[seq] = answers
            save_cache(cache)
        prev = '\n'.join(answers)

if __name__ == '__main__':
    main()
