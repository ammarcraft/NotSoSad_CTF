import json
import sys
import time
sys.path.insert(0, '/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call')
import stage2_solve as s

def expand_run_options(runs, total, n):
    null_idxs = [i for i, v in enumerate(runs) if v is None]
    if not null_idxs:
        return [tuple(runs)]
    known_sum = sum(v for v in runs if v is not None)
    missing = total - known_sum
    k = len(runs)
    # Check min space required: total + k - 1 <= n
    if total + k - 1 > n or missing < len(null_idxs):
        return []
    if len(null_idxs) == 1:
        r = list(runs)
        r[null_idxs[0]] = missing
        return [tuple(r)]
    if len(null_idxs) == 2:
        i0, i1 = null_idxs
        opts = []
        for x in range(1, missing):
            y = missing - x
            r = list(runs)
            r[i0] = x
            r[i1] = y
            opts.append(tuple(r))
        return opts
    raise NotImplementedError(f"{len(null_idxs)} nulls")

def propagate_line_dp(runs, n, k1, k0):
    """Return (possible, can1_mask, can0_mask) for a single concrete run tuple."""
    k = len(runs)
    # pref[i] = bitmask of positions p in [0..n] where runs[0..i-1] can end (with a gap after unless p==n and i==k)
    # Better: use pref[i][p] meaning runs[0..i-1] are placed completely within cells [0..p-1],
    # and if i < k, cell p is NOT forced inside run i-1 (so gap already handled).
    # Actually simplest exact formulation:
    # start_ok[i][s] = run i can start at s (0..n-run_i) AND runs 0..i-1 fit in 0..s-2 AND no known_1 in gap.
    pref = [0] * (k + 1)
    # pref[0] bit p: no known_1 in [0..p-1]
    m = 1  # bit 0 always valid
    ok = True
    for p in range(n):
        if ok and not ((k1 >> p) & 1):
            m |= (1 << (p + 1))
        else:
            ok = False
    pref[0] = m

    # Actually let's use simple boolean arrays of length n+2; n=24 is tiny!
    # fwd[i][p]: runs 0..i-1 placed strictly inside [0..p-1]
    # Transition:
    #   cell p is 0 (not in k1): fwd[i][p+1] |= fwd[i][p]
    #   run i placed at [p, p+L) (no k0 in [p, p+L)):
    #     if i+1 < k and p+L < n and cell p+L not in k1: fwd[i+1][p+L+1] |= fwd[i][p]
    #     if i+1 == k: fwd[i+1][p+L] |= fwd[i][p]
    fwd = [[False] * (n + 1) for _ in range(k + 1)]
    fwd[0][0] = True
    for i in range(k + 1):
        fi = fwd[i]
        for p in range(n):
            if not fi[p]:
                continue
            if not ((k1 >> p) & 1):
                fi[p + 1] = True
            if i < k:
                L = runs[i]
                end = p + L
                if end <= n:
                    rmask = ((1 << L) - 1) << p
                    if (k0 & rmask) == 0:
                        if i + 1 < k:
                            if end < n and not ((k1 >> end) & 1):
                                fwd[i + 1][end + 1] = True
                        else:
                            fwd[i + 1][end] = True
    if not fwd[k][n]:
        return False, 0, 0

    # Backward DP: bwd[i][p]: runs i..k-1 placed strictly inside [p..n-1]
    bwd = [[False] * (n + 1) for _ in range(k + 1)]
    bwd[k][n] = True
    for i in range(k, -1, -1):
        bi = bwd[i]
        for p in range(n, 0, -1):
            if not bi[p]:
                continue
            if not ((k1 >> (p - 1)) & 1):
                bi[p - 1] = True
        if i > 0:
            L = runs[i - 1]
            bi_prev = bwd[i - 1]
            for p in range(n - L, -1, -1):
                rmask = ((1 << L) - 1) << p
                if (k0 & rmask) != 0:
                    continue
                if i < k:
                    end = p + L
                    if end < n and not ((k1 >> end) & 1) and bi[end + 1]:
                        bi_prev[p] = True
                else:
                    if bi[p + L]:
                        bi_prev[p] = True

    can0 = 0
    can1 = 0
    # Cell p can be 0 iff there is some i in 0..k with fwd[i][p] and bwd[i][p+1]
    for p in range(n):
        if not ((k1 >> p) & 1):
            for i in range(k + 1):
                if fwd[i][p] and bwd[i][p + 1]:
                    can0 |= (1 << p)
                    break
    # Run i can occupy [p, p+L) iff fwd[i][p] and (no k0 in [p,p+L)) and gap/end matches bwd[i+1]
    for i in range(k):
        L = runs[i]
        fi = fwd[i]
        bi1 = bwd[i + 1]
        for p in range(n - L + 1):
            if not fi[p]:
                continue
            rmask = ((1 << L) - 1) << p
            if (k0 & rmask) != 0:
                continue
            if i + 1 < k:
                end = p + L
                if end < n and not ((k1 >> end) & 1) and bi1[end + 1]:
                    can1 |= rmask
                    can0 |= (1 << end)
            else:
                if bi1[p + L]:
                    can1 |= rmask
    return True, can1, can0

def solve_ivory(data):
    n = data['size']
    row_opts = [expand_run_options(r['runs'], r['total'], n) for r in data['rows']]
    col_opts = [expand_run_options(c['runs'], c['total'], n) for c in data['columns']]
    row_tot = [r['total'] for r in data['rows']]
    col_tot = [c['total'] for c in data['columns']]
    quads = data['quadrants']
    diag_main, diag_anti = data['diagonals']
    half = n // 2

    # Grid stored as row bitmasks (r_k1, r_k0) and col bitmasks (c_k1, c_k0)
    def set_cell(rk1, rk0, ck1, ck0, r, c, val):
        if val == 1:
            if (rk0[r] >> c) & 1:
                return False
            rk1[r] |= (1 << c)
            ck1[c] |= (1 << r)
        else:
            if (rk1[r] >> c) & 1:
                return False
            rk0[r] |= (1 << c)
            ck0[c] |= (1 << r)
        return True

    def check_global_counts(rk1, rk0, ck1, ck0):
        changed = False
        # Quadrants: TL, TR, BL, BR
        q_ranges = [
            (0, half, 0, half, quads[0]),
            (0, half, half, n, quads[1]),
            (half, n, 0, half, quads[2]),
            (half, n, half, n, quads[3]),
        ]
        for r0, r1, c0, c1, target in q_ranges:
            cmask = ((1 << (c1 - c0)) - 1) << c0
            ones = 0
            unk = []
            for r in range(r0, r1):
                o = rk1[r] & cmask
                z = rk0[r] & cmask
                ones += o.bit_count()
                u = cmask & ~(o | z)
                while u:
                    lsb = u & -u
                    unk.append((r, lsb.bit_length() - 1))
                    u ^= lsb
            rem = target - ones
            if rem < 0 or rem > len(unk):
                return False, False
            if unk:
                if rem == 0:
                    for r, c in unk:
                        set_cell(rk1, rk0, ck1, ck0, r, c, 0)
                    changed = True
                elif rem == len(unk):
                    for r, c in unk:
                        set_cell(rk1, rk0, ck1, ck0, r, c, 1)
                    changed = True
        # Main diag
        ones = 0
        unk = []
        for i in range(n):
            if (rk1[i] >> i) & 1:
                ones += 1
            elif not ((rk0[i] >> i) & 1):
                unk.append((i, i))
        rem = diag_main - ones
        if rem < 0 or rem > len(unk):
            return False, False
        if unk:
            if rem == 0:
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 0)
                changed = True
            elif rem == len(unk):
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 1)
                changed = True
        # Anti diag
        ones = 0
        unk = []
        for i in range(n):
            j = n - 1 - i
            if (rk1[i] >> j) & 1:
                ones += 1
            elif not ((rk0[i] >> j) & 1):
                unk.append((i, j))
        rem = diag_anti - ones
        if rem < 0 or rem > len(unk):
            return False, False
        if unk:
            if rem == 0:
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 0)
                changed = True
            elif rem == len(unk):
                for r, c in unk:
                    set_cell(rk1, rk0, ck1, ck0, r, c, 1)
                changed = True
        return True, changed

    def propagate(rk1, rk0, ck1, ck0, ropts, copts):
        changed = True
        full = (1 << n) - 1
        while changed:
            changed = False
            for r in range(n):
                k1, k0 = rk1[r], rk0[r]
                if k1 & k0:
                    return False
                new_opts = []
                u1 = 0
                u0 = 0
                for opt in ropts[r]:
                    ok, c1, c0 = propagate_line_dp(opt, n, k1, k0)
                    if ok:
                        new_opts.append(opt)
                        u1 |= c1
                        u0 |= c0
                if not new_opts:
                    return False
                ropts[r] = new_opts
                f1 = u1 & ~u0 & ~k1
                f0 = u0 & ~u1 & ~k0
                if f1 | f0:
                    changed = True
                    m = f1
                    while m:
                        lsb = m & -m
                        c = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 1):
                            return False
                        m ^= lsb
                    m = f0
                    while m:
                        lsb = m & -m
                        c = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 0):
                            return False
                        m ^= lsb
            for c in range(n):
                k1, k0 = ck1[c], ck0[c]
                if k1 & k0:
                    return False
                new_opts = []
                u1 = 0
                u0 = 0
                for opt in copts[c]:
                    ok, c1, c0 = propagate_line_dp(opt, n, k1, k0)
                    if ok:
                        new_opts.append(opt)
                        u1 |= c1
                        u0 |= c0
                if not new_opts:
                    return False
                copts[c] = new_opts
                f1 = u1 & ~u0 & ~k1
                f0 = u0 & ~u1 & ~k0
                if f1 | f0:
                    changed = True
                    m = f1
                    while m:
                        lsb = m & -m
                        r = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 1):
                            return False
                        m ^= lsb
                    m = f0
                    while m:
                        lsb = m & -m
                        r = lsb.bit_length() - 1
                        if not set_cell(rk1, rk0, ck1, ck0, r, c, 0):
                            return False
                        m ^= lsb
            ok, ch2 = check_global_counts(rk1, rk0, ck1, ck0)
            if not ok:
                return False
            if ch2:
                changed = True
        return True

    sols = set()

    def bt(rk1, rk0, ck1, ck0, ropts, copts):
        rk1, rk0, ck1, ck0 = rk1[:], rk0[:], ck1[:], ck0[:]
        ropts = [x[:] for x in ropts]
        copts = [x[:] for x in copts]
        if not propagate(rk1, rk0, ck1, ck0, ropts, copts):
            return
        full = (1 << n) - 1
        # Check if solved
        unk = None
        for r in range(n):
            u = full & ~(rk1[r] | rk0[r])
            if u:
                c = (u & -u).bit_length() - 1
                unk = (r, c)
                break
        if unk is None:
            sols.add(''.join(str((rk1[r] >> c) & 1) for r in range(n) for c in range(n)))
            return
        # Branch on an unknown cell inside a row/col with fewest unknowns
        best_pos = unk
        best_cnt = 100
        for r in range(n):
            u = full & ~(rk1[r] | rk0[r])
            if u and u.bit_count() < best_cnt:
                best_cnt = u.bit_count()
                best_pos = (r, (u & -u).bit_length() - 1)
        for c in range(n):
            u = full & ~(ck1[c] | ck0[c])
            if u and u.bit_count() < best_cnt:
                best_cnt = u.bit_count()
                best_pos = ((u & -u).bit_length() - 1, c)
        r, c = best_pos
        for val in (1, 0):
            nrk1, nrk0, nck1, nck0 = rk1[:], rk0[:], ck1[:], ck0[:]
            set_cell(nrk1, nrk0, nck1, nck0, r, c, val)
            bt(nrk1, nrk0, nck1, nck0, ropts, copts)

    t0 = time.time()
    bt([0] * n, [0] * n, [0] * n, [0] * n, row_opts, col_opts)
    print(f"Solved in {time.time() - t0:.2f}s, {len(sols)} sols")
    assert len(sols) == 1
    return next(iter(sols))

if __name__ == '__main__':
    cache = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/stage2_cache.json'))
    ar = s.load_archives()
    txt = s.decrypt_stage('WC', 8, cache['7']['joined'], ar[8])
    recs = s.parse_records(txt)
    ans = solve_ivory(recs[0]['observations'][0]['json'])
    print("ANS len:", len(ans), "preview:", ans[:48])
