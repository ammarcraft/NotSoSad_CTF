import base64
import hashlib
import itertools
import json
import math
import random
import re
import struct
import zlib

DATA_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/scratch/obsidian/Obsidian_Lattice.json"
DISPATCH = "DISPATCH-5A8F7C43DF5FAB6B4A1B5560EFD573BBFCB4A3488276062B"


def decrypt_entry(entries, seq_1based, previous_str):
    ct = bytes.fromhex(entries[seq_1based - 1])
    ks = hashlib.shake_256(
        b"OL" + struct.pack(">I", seq_1based) + previous_str.encode("utf-8")
    ).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")


def solve_differential_stream(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["card.json"]["json"]
    expected_sha = card["archive_sha256"]
    expected_size = card["size"]
    expected_term_crc = card["terminal_crc"]

    # Header: sequence:u16, parent_crc:u32, payload_len:u16, pt_crc:u32 (12 bytes BE)
    valid_frames = {}  # seq -> (parent_crc, pt_crc, plaintext)
    for name, o in obs_by_name.items():
        if "base64" not in o:
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) < 12:
            continue
        seq, parent_crc, length, pt_crc = struct.unpack(">HIHI", raw[:12])
        body = raw[12:]
        if len(body) != length:
            continue
        mask = (parent_crc ^ (seq * 41)) & 0xFF
        pt = bytearray(length)
        prev = 0
        for i, b in enumerate(body):
            cur = b ^ prev ^ mask
            pt[i] = cur
            prev = cur
        if (zlib.crc32(pt) & 0xFFFFFFFF) != pt_crc:
            continue
        valid_frames.setdefault(seq, []).append((parent_crc, pt_crc, bytes(pt)))

    # Chain from seq 0, parent_crc 0
    full = bytearray()
    seq = 0
    parent_crc = 0
    while seq in valid_frames:
        matches = [f for f in valid_frames[seq] if f[0] == parent_crc]
        assert len(matches) == 1, f"Expected 1 match at seq {seq}, got {len(matches)}"
        _, pt_crc, pt = matches[0]
        full.extend(pt)
        parent_crc = pt_crc
        seq += 1

    assert len(full) == expected_size, f"Size mismatch: {len(full)} != {expected_size}"
    assert parent_crc == expected_term_crc, f"Term CRC mismatch: {parent_crc} != {expected_term_crc}"
    assert hashlib.sha256(full).hexdigest() == expected_sha, "SHA256 mismatch"
    return full[offset : offset + n_bytes].decode("ascii")


def crt(moduli, residues):
    x = 0
    M = 1
    for m, r in zip(moduli, residues):
        inv = pow(M, -1, m)
        k = ((r - x) * inv) % m
        x = x + M * k
        M *= m
    return x, M


def solve_residue_chronicle(cg):
    spec = cg["specification"]
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    captures = obs_by_name["captures.json"]["json"]
    cal_data = obs_by_name["channel-calibration.json"]["json"]

    bit_limit = captures["bit_limit"]
    faults = captures["faults"]
    expected_sha = captures["sha256"]
    n_bytes = (bit_limit + 7) // 8
    limit = 1 << bit_limit
    faults_per_ch = cal_data["faults_per_channel"]

    ch_map = {}
    for ch in cal_data["channels"]:
        cid = ch["channel"]
        p = ch["modulus"]
        tvs = ch["test_vectors"]
        needed = len(tvs) - faults_per_ch
        # Find (gain, bias) fitting >= needed test vectors
        found = None
        for i in range(len(tvs)):
            x1, y1 = tvs[i]
            for j in range(i + 1, len(tvs)):
                x2, y2 = tvs[j]
                dx = (x1 - x2) % p
                if dx == 0:
                    continue
                gain = ((y1 - y2) * pow(dx, -1, p)) % p
                if gain == 0:
                    continue
                bias = (y1 - gain * x1) % p
                matches = sum(1 for x, y in tvs if (gain * x + bias) % p == y)
                if matches >= needed:
                    found = (gain, bias, p)
                    break
            if found:
                break
        assert found is not None, f"Calibration failed for {cid}"
        ch_map[cid] = found

    residues = []
    for rec in captures["records"]:
        cid = rec["channel"]
        cap = rec["captured"]
        gain, bias, p = ch_map[cid]
        r = ((cap - bias) * pow(gain, -1, p)) % p
        residues.append((cid, p, r))

    # Minimum number of primes needed so product > limit
    sorted_p = sorted(r[1] for r in residues)
    prod = 1
    k = 0
    for pp in sorted_p:
        prod *= pp
        k += 1
        if prod >= limit:
            break

    n = len(residues)
    n_good = n - faults
    # RANSAC: pick k random channels, CRT, check if < limit and matches n_good channels
    rng = random.Random(0)
    for _ in range(5000):
        sub = rng.sample(residues, k)
        val, M = crt([s[1] for s in sub], [s[2] for s in sub])
        if val >= limit:
            continue
        good = [cid for cid, p, r in residues if val % p == r]
        if len(good) >= n_good:
            bad = sorted(cid for cid, p, r in residues if val % p != r)
            if len(bad) == faults:
                sha = hashlib.sha256(val.to_bytes(n_bytes, "big")).hexdigest()
                if sha == expected_sha:
                    return f"{val}|{','.join(bad)}"
    raise RuntimeError("Failed to recover Residue Chronicle")


def solve_state_bus(cg):
    obs = cg["observations"][0]["json"]
    # (state, output) -> (input, next_state)
    trans = {}
    for st, inp, out, nxt in obs["probes"]:
        trans[(st, out)] = (inp, nxt)
    st = 0
    out_seq = []
    for y in obs["target"]:
        inp, nxt = trans[(st, y)]
        out_seq.append(str(inp))
        st = nxt
    return "".join(out_seq)


def _solve_linear_mod(A, b, mod):
    n = len(A)
    m = len(A[0])
    M = [[v % mod for v in row] + [b[i] % mod] for i, row in enumerate(A)]
    r = 0
    pivots = []
    for c in range(m):
        piv = None
        for i in range(r, n):
            if M[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], -1, mod)
        row_r = [(v * inv) % mod for v in M[r]]
        M[r] = row_r
        for i in range(n):
            if i != r and M[i][c] != 0:
                fac = M[i][c]
                M[i] = [(M[i][j] - fac * row_r[j]) % mod for j in range(m + 1)]
        pivots.append(c)
        r += 1
    if len(pivots) < m:
        return None
    for i in range(r, n):
        if M[i][m] != 0:
            return None
    sol = [0] * m
    for i, c in enumerate(pivots):
        sol[c] = M[i][m]
    return sol


def solve_network_projection(cg):
    net = cg["observations"][0]["json"]
    nodes = net["nodes"]
    n = len(nodes)
    cal = net["label_calibration"]
    # Find perm: exported slot j -> canonical index perm[j]
    # Majority vote per slot across pairs
    perm = []
    for j in range(n):
        votes = {}
        for can, exp in cal:
            val = exp[j]
            matches = [i for i, cv in enumerate(can) if cv == val]
            if len(matches) == 1:
                i = matches[0]
                votes[i] = votes.get(i, 0) + 1
        best_i = max(votes, key=votes.get)
        assert votes[best_i] >= len(cal) - 3, f"Weak vote at slot {j}: {votes}"
        perm.append(best_i)
    assert len(set(perm)) == n, "Invalid permutation"
    inv_perm = [0] * n
    for j, i in enumerate(perm):
        inv_perm[i] = j

    probes = net["probe_tests"]
    max_bad = net["max_corrupt_per_channel"]
    m_tests = len(probes)
    min_good = m_tests - max_bad
    X_all = [pt["probe"] for pt in probes]
    mod = 1000000007
    rng = random.Random(0)

    adj = [[0] * n for _ in range(n)]
    cols_by_i = [[j for j in range(n) if j != i] for i in range(n)]
    for i in range(n):
        slot = inv_perm[i]
        y_all = [pt["measured"][slot] for pt in probes]
        cols = cols_by_i[i]
        found = None
        for _ in range(500):
            idxs = rng.sample(range(m_tests), n - 1)
            A = [[X_all[t][j] for j in cols] for t in idxs]
            b = [y_all[t] for t in idxs]
            sol = _solve_linear_mod(A, b, mod)
            if sol is None:
                continue
            if not all(v in (0, 1) for v in sol):
                continue
            good = 0
            for t in range(m_tests):
                s = 0
                xt = X_all[t]
                for idx_c, j in enumerate(cols):
                    if sol[idx_c]:
                        s += xt[j]
                if s == y_all[t]:
                    good += 1
            if good >= min_good:
                found = sol
                break
        assert found is not None, f"Failed to solve row {i}"
        for idx_c, j in enumerate(cols):
            adj[i][j] = found[idx_c]

    # Verify symmetry
    edges = []
    for i in range(n):
        for j in range(i + 1, n):
            assert adj[i][j] == adj[j][i], f"Asymmetry at ({i},{j})"
            if adj[i][j]:
                edges.append(f"{nodes[i]}>{nodes[j]}")
    edges.sort()
    return f"{','.join(edges)}|{','.join(str(v) for v in perm)}"


def solve_split_codeword(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    pts = obs["observations"]
    expected_sha = obs.get("answer_sha256")
    # Infer degree from spec or default 9
    spec = cg["specification"]
    deg_words = {"five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
    deg = 9
    m_deg = re.search(r"degree-(\w+)", spec)
    if m_deg:
        w = m_deg.group(1)
        deg = int(w) if w.isdigit() else deg_words[w]

    # Monic degree d: f(x) = x^d + sum_{j=0}^{d-1} c_j x^j
    # So sum c_j x^j = y - x^d (mod p)
    n = len(pts)
    rng = random.Random(0)
    # Try RANSAC first (also Berlekamp-Welch fallback)
    def eval_monic(coeffs, x):
        res = pow(x, deg, p)
        xp = 1
        for c in coeffs:
            res = (res + c * xp) % p
            xp = (xp * x) % p
        return res

    # Exact Berlekamp-Welch for e errors (degree d, n pts)
    def try_bw(e):
        # Q(x) = f(x)*E(x), deg(Q) <= d+e, E monic deg e
        # y*x^e + sum_{i=0}^{e-1} e_i * y * x^i - sum_{j=0}^{d+e} q_j * x^j = 0
        # Wait: Q is monic too? Yes, f monic and E monic -> Q monic deg d+e!
        # So sum_{j=0}^{d+e-1} q_j x^j - sum_{i=0}^{e-1} e_i y x^i = y x^e - x^{d+e}
        m_vars = (d + e) + e
        A = []
        b = []
        for x, y in pts:
            row = [pow(x, j, p) for j in range(d + e)] + [(-y * pow(x, i, p)) % p for i in range(e)]
            A.append(row)
            b.append((y * pow(x, e, p) - pow(x, d + e, p)) % p)
        sol = _solve_linear_mod(A, b, p)
        if sol is None:
            return None
        q = sol[: d + e] + [1]
        ec = sol[d + e :] + [1]
        # Polynomial division q / ec mod p
        rem = q[:]
        quot = [0] * (deg + 1)
        for i in range(deg, -1, -1):
            coef = rem[i + e] % p
            quot[i] = coef
            for j in range(e + 1):
                rem[i + j] = (rem[i + j] - coef * ec[j]) % p
        if any(v % p != 0 for v in rem):
            return None
        return quot[:-1]

    d = deg
    coeffs = None
    for e in range(0, (n - d) // 2 + 1):
        c = try_bw(e)
        if c is not None:
            roots = [x for x in range(p) if eval_monic(c, x) == 0]
            if len(roots) == d:
                ans = ",".join(str(r) for r in roots)
                if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                    return ans
    # Fallback RANSAC
    for _ in range(5000):
        sub = rng.sample(pts, deg)
        A = [[pow(x, j, p) for j in range(deg)] for x, y in sub]
        b = [(y - pow(x, deg, p)) % p for x, y in sub]
        c = _solve_linear_mod(A, b, p)
        if c is None:
            continue
        good = sum(1 for x, y in pts if eval_monic(c, x) == y)
        if good >= n - 6:
            roots = [x for x in range(p) if eval_monic(c, x) == 0]
            if len(roots) == d:
                ans = ",".join(str(r) for r in roots)
                if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                    return ans
    raise RuntimeError("Failed to solve Split Codeword")


def solve_adjacent_powers(cg):
    obs = cg["observations"][0]["json"]
    inv = {}
    for _, a, b in obs["probes"]:
        inv[b] = a
    targets = obs.get("targets") or obs.get("target")
    return ",".join(str(inv[t]) for t in targets)


def solve_black_pendulum(cg):
    import numpy as np
    s = cg["observations"][0]["json"]
    impulses = s["impulses"]
    T = len(impulses)
    fp = s["final_position"]
    fv_lo, fv_hi = s["final_velocity_bounds"]
    x0_lo, x0_hi = s["initial_x_bounds"]
    v0_lo, v0_hi = s["initial_v_bounds"]
    d_lo, d_hi = s["divisors"]
    k_lo, k_hi = s["clock_shifts"]
    gains = s["gain_options"]
    b_lo, b_hi = s["bias_bounds"]
    corrupt_count = s["corrupt_count"]
    readings = s["readings"]
    needed = len(readings) - corrupt_count
    rticks = [r["tick"] for r in readings]
    rsens = np.array([r["sensor"] for r in readings], dtype=np.int64)

    x0_grid = np.arange(x0_lo, x0_hi + 1, dtype=np.int64)
    v0_grid = np.arange(v0_lo, v0_hi + 1, dtype=np.int64)
    X0, V0 = np.meshgrid(x0_grid, v0_grid, indexing="ij")
    X0 = X0.ravel()
    V0 = V0.ravel()

    matches = []
    for d in range(d_lo, d_hi + 1):
        x = X0.copy()
        v = V0.copy()
        for imp in impulses:
            v = v + imp - (x // d)
            x = x + v
        mask = (x == fp) & (v >= fv_lo) & (v <= fv_hi)
        idxs = np.nonzero(mask)[0]
        for idx in idxs:
            ix0 = int(X0[idx])
            iv0 = int(V0[idx])
            ifv = int(v[idx])
            # Re-simulate single trajectory (xs[t] = position AFTER tick t update)
            xs = []
            cx, cv = ix0, iv0
            for imp in impulses:
                cv = cv + imp - (cx // d)
                cx = cx + cv
                xs.append(cx)
            for k in range(k_lo, k_hi + 1):
                # Record labeled t measures physical tick t+k
                if any(t + k < 0 or t + k >= len(xs) for t in rticks):
                    continue
                x_vals = [xs[t + k] for t in rticks]
                for gain in gains:
                    counts = {}
                    for xv, sv in zip(x_vals, rsens):
                        b = int(sv) - gain * xv
                        if b_lo <= b <= b_hi:
                            counts[b] = counts.get(b, 0) + 1
                    for b, cnt in counts.items():
                        if cnt >= needed:
                            bad = sorted(
                                t for t, xv, sv in zip(rticks, x_vals, rsens)
                                if gain * xv + b != int(sv)
                            )
                            if len(bad) == corrupt_count:
                                matches.append(
                                    f"{ix0},{iv0},{d},{ifv},{k},{gain},{b}|{','.join(str(t) for t in bad)}"
                                )
    assert len(matches) == 1, f"Expected 1 match in Black Pendulum, got {len(matches)}: {matches[:5]}"
    return matches[0]


def solve_stripe_morgue(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["rack-card.json"]["json"]
    p = card["field"]
    deg = card["degree"]
    tag_bytes = card["classification_tag_bytes"]
    val_cols = card["value_columns"]
    corrupt_per_group = card["corrupt_per_group"]

    groups = {}  # tag -> list of (shard_id, coord, values[val_cols])
    for name, o in obs_by_name.items():
        if not name.startswith("shards/"):
            continue
        shard_id = name.split("/")[-1].rsplit(".", 1)[0]
        raw = base64.b64decode(o["base64"])
        tag = raw[:tag_bytes]
        coord = raw[tag_bytes]
        vals = list(struct.unpack(f">{val_cols}H", raw[tag_bytes + 1 : tag_bytes + 1 + 2 * val_cols]))
        groups.setdefault(tag, []).append((shard_id, coord, vals))

    def eval_poly(coeffs, x):
        res = 0
        for c in reversed(coeffs):
            res = (res * x + c) % p
        return res

    def bw_decode(xs, ys, e):
        # Q(x) = f(x) E(x), deg(f) <= deg, deg(E) = e monic, deg(Q) <= deg + e
        # Q(x) - y E(x) = 0 -> sum_{j=0}^{deg+e} q_j x^j - sum_{i=0}^{e-1} e_i y x^i = y x^e
        n_q = deg + e + 1
        A = []
        b = []
        for x, y in zip(xs, ys):
            row = [pow(x, j, p) for j in range(n_q)] + [(-y * pow(x, i, p)) % p for i in range(e)]
            A.append(row)
            b.append((y * pow(x, e, p)) % p)
        sol = _solve_linear_mod(A, b, p)
        if sol is None:
            return None
        q = sol[:n_q]
        ec = sol[n_q:] + [1]
        # Polynomial division q / ec mod p
        rem = [v % p for v in q]
        quot = [0] * (deg + 1)
        for i in range(deg, -1, -1):
            coef = rem[i + e] % p
            quot[i] = coef
            for j in range(e + 1):
                rem[i + j] = (rem[i + j] - coef * ec[j]) % p
        if any(v % p != 0 for v in rem):
            return None
        return quot

    chunks = {}
    bad_shards = set()
    for tag, items in groups.items():
        xs = [it[1] for it in items]
        group_bad = None
        # Coefficients: (deg+1) rows of val_cols bytes
        rows = [[0] * val_cols for _ in range(deg + 1)]
        for col in range(val_cols):
            ys = [it[2][col] for it in items]
            coeffs = bw_decode(xs, ys, corrupt_per_group)
            assert coeffs is not None, f"BW failed for group {tag} col {col}"
            for r in range(deg + 1):
                assert 0 <= coeffs[r] < 256
                rows[r][col] = coeffs[r]
            col_bad = {items[i][0] for i in range(len(items)) if eval_poly(coeffs, xs[i]) != ys[i]}
            if group_bad is None:
                group_bad = col_bad
            else:
                assert group_bad == col_bad, f"Bad shard mismatch in group {tag}"
        bad_shards.update(group_bad)
        buf = bytes(b for row in rows for b in row)
        idx = buf[0]
        length = buf[1]
        text = buf[2 : 2 + length]
        crc = struct.unpack(">I", buf[2 + length : 2 + length + 4])[0]
        assert (zlib.crc32(buf[: 2 + length]) & 0xFFFFFFFF) == crc, f"CRC mismatch for chunk {idx}"
        chunks[idx] = text.decode("ascii")

    full_text = "".join(chunks[i] for i in sorted(chunks))
    return f"{full_text}|{','.join(sorted(bad_shards))}"


def solve_transposed_bitplanes(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["card.json"]["json"]
    expected_sha = card["archive_sha256"]
    expected_size = card["size"]
    samples = card["samples"]

    # For each exported bit j in 0..7, find (src_bit i, pol in 0..1) maximizing matches
    # exp_bit_j == ((src >> i) & 1) ^ pol
    mapping = []  # (src_bit, pol) for each exp_bit j
    for j in range(8):
        best = (-1, None)
        for i in range(8):
            for pol in (0, 1):
                cnt = sum(1 for src, exp in samples if (((src >> i) & 1) ^ pol) == ((exp >> j) & 1))
                if cnt > best[0]:
                    best = (cnt, (i, pol))
        mapping.append(best[1])

    # Decode RLE planes
    planes = []
    for j in range(8):
        raw = base64.b64decode(obs_by_name[f"planes/{j}.rle"]["base64"])
        bits = []
        pos = 0
        while pos < len(raw):
            bval = raw[pos]
            count = struct.unpack_from("<I", raw, pos + 1)[0]
            pos += 5
            bits.extend([bval] * count)
        assert len(bits) == expected_size, f"Plane {j} len {len(bits)} != {expected_size}"
        planes.append(bits)

    # Reconstruct source bytes
    out = bytearray(expected_size)
    for k in range(expected_size):
        b = 0
        for j in range(8):
            src_bit, pol = mapping[j]
            if planes[j][k] ^ pol:
                b |= 1 << src_bit
        out[k] = b

    assert hashlib.sha256(out).hexdigest() == expected_sha, "Transposed Bitplanes SHA256 mismatch"
    return out[offset : offset + n_bytes].decode("ascii")


def solve_reversible_loom(cg):
    loom = cg["observations"][0]["json"]
    W = loom["width"]
    mask = (1 << W) - 1
    cal = loom["calibration"]
    target_steps = loom["main_steps"]
    target_exp = tuple(loom["exported_terminal"])

    def apply_F(row, rule):
        # neighborhood: 4*left + 2*center + right, left = (i-1)%W, right = (i+1)%W
        # bit (i-1)%W at position i: (row << 1 | row >> (W-1)) & mask
        # bit (i+1)%W at position i: (row >> 1 | row << (W-1)) & mask
        left = ((row << 1) | (row >> (W - 1))) & mask
        right = ((row >> 1) | (row << (W - 1))) & mask
        out = 0
        for i in range(W):
            idx = (((left >> i) & 1) << 2) | (((row >> i) & 1) << 1) | ((right >> i) & 1)
            if (rule >> idx) & 1:
                out |= 1 << i
        return out

    def rotl(row, r):
        if r == 0:
            return row
        return ((row << r) | (row >> (W - r))) & mask

    def rotr(row, r):
        if r == 0:
            return row
        return ((row >> r) | (row << (W - r))) & mask

    def sim_fwd(a, b, rule, steps):
        for _ in range(steps):
            a, b = b, a ^ apply_F(b, rule)
        return a, b

    def sim_rev(a, b, rule, steps):
        for _ in range(steps):
            a, b = b ^ apply_F(a, rule), a
        return a, b

    found = []
    c0 = cal[0]
    for rule in range(256):
        ea, eb = sim_fwd(c0["initial"][0], c0["initial"][1], rule, c0["steps"])
        ta, tb = c0["exported"]
        # Find r such that rotl(ea, r) == ta and rotl(eb, r) == tb
        for r in range(W):
            if rotl(ea, r) == ta and rotl(eb, r) == tb:
                # Check all remaining calibrations
                ok = True
                for c in cal[1:]:
                    xa, xb = sim_fwd(c["initial"][0], c["initial"][1], rule, c["steps"])
                    if rotl(xa, r) != c["exported"][0] or rotl(xb, r) != c["exported"][1]:
                        ok = False
                        break
                if ok:
                    found.append((rule, r))
    assert len(found) == 1, f"Expected 1 (rule, rot) match, got {found}"
    rule, r = found[0]
    cur_a, cur_b = rotr(target_exp[0], r), rotr(target_exp[1], r)
    init_a, init_b = sim_rev(cur_a, cur_b, rule, target_steps)
    # Sanity check forward
    chk_a, chk_b = sim_fwd(init_a, init_b, rule, target_steps)
    assert (rotl(chk_a, r), rotl(chk_b, r)) == target_exp
    return f"{rule},{r},{init_a},{init_b}"


def solve_serpentine_film(cg):
    sf = cg["observations"][0]["json"]
    rows = {}
    for y, pix, m in sf["rows"]:
        mask = m ^ 17
        dec = [p ^ mask for p in pix]
        if y % 2 == 1:
            dec = dec[::-1]
        rows[y] = dec
    flat = [v for y in sorted(rows) for v in rows[y]]
    alpha = sf["alphabet"]
    ans = "".join(alpha[flat[i]] for i in sf["indices"])
    expected_sha = sf.get("answer_sha256")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Serpentine Film SHA mismatch"
    return ans


def solve_ivory_mosaic(cg):
    im = cg["observations"][0]["json"]
    N = im["size"]
    FULL = (1 << N) - 1
    row_clues = im["rows"]
    col_clues = im["columns"]
    q_tl, q_tr, q_bl, q_br = im["quadrants"]
    diag_main, diag_anti = im["diagonals"]
    half = N // 2

    def expand_runs(clue):
        runs = clue["runs"]
        total = clue["total"]
        nulls = [i for i, r in enumerate(runs) if r is None]
        if not nulls:
            return [tuple(runs)]
        rem = total - sum(r for r in runs if r is not None)
        k = len(nulls)
        res = []
        def gen(idx, left, cur):
            if idx == k - 1:
                if left >= 1:
                    cur[nulls[idx]] = left
                    res.append(tuple(cur))
                return
            for v in range(1, left - (k - 1 - idx) + 1):
                cur[nulls[idx]] = v
                gen(idx + 1, left - v, cur)
        gen(0, rem, list(runs))
        return res

    row_opts = [expand_runs(c) for c in row_clues]
    col_opts = [expand_runs(c) for c in col_clues]

    # Precompute bitmask check for placing a single run list on (m1, m0)
    # Using DP with memo on (run_idx, pos) returning (ok, union_ones, union_zeros)
    def deduce_line(runs_list, m1, m0):
        all_ones = FULL
        all_zeros = FULL
        possible_runs = []
        for runs in runs_list:
            nr = len(runs)
            # Suffix min lengths
            suf = [0] * (nr + 1)
            for i in range(nr - 1, -1, -1):
                suf[i] = runs[i] + (1 + suf[i + 1] if i < nr - 1 else 0)
            memo = {}
            def dp(ri, pos):
                if ri == nr:
                    # Remaining cells [pos..N-1] must have no forced 1s
                    rem_mask = FULL ^ ((1 << pos) - 1) if pos < N else 0
                    if m1 & rem_mask:
                        return False, 0, 0
                    return True, 0, rem_mask
                key = (ri, pos)
                if key in memo:
                    return memo[key]
                rlen = runs[ri]
                max_start = N - suf[ri]
                ok_any = False
                u1 = FULL
                u0 = FULL
                zeros_before = 0
                for start in range(pos, max_start + 1):
                    if start > pos and ((m1 >> (start - 1)) & 1):
                        break  # Cannot skip a forced 1
                    run_mask = ((1 << rlen) - 1) << start
                    if m0 & run_mask:
                        zeros_before |= 1 << start
                        continue
                    sep_pos = start + rlen
                    if ri < nr - 1:
                        if (m1 >> sep_pos) & 1:
                            zeros_before |= 1 << start
                            continue
                        sub_ok, s1, s0 = dp(ri + 1, sep_pos + 1)
                        if sub_ok:
                            ok_any = True
                            u1 &= run_mask | s1
                            u0 &= zeros_before | (1 << sep_pos) | s0
                    else:
                        sub_ok, s1, s0 = dp(ri + 1, sep_pos)
                        if sub_ok:
                            ok_any = True
                            u1 &= run_mask | s1
                            u0 &= zeros_before | s0
                    zeros_before |= 1 << start
                res = (ok_any, u1 if ok_any else 0, u0 if ok_any else 0)
                memo[key] = res
                return res
            ok, u1, u0 = dp(0, 0)
            if ok:
                possible_runs.append(runs)
                all_ones &= u1
                all_zeros &= u0
        if not possible_runs:
            return None, 0, 0
        return possible_runs, all_ones, all_zeros

    def propagate(row1, row0, ropts, copts):
        changed = True
        while changed:
            changed = False
            # Rows
            for r in range(N):
                m1, m0 = row1[r], row0[r]
                if (m1 | m0) == FULL and len(ropts[r]) == 1:
                    continue
                new_opts, a1, a0 = deduce_line(ropts[r], m1, m0)
                if new_opts is None:
                    return None
                ropts[r] = new_opts
                n1 = m1 | a1
                n0 = m0 | a0
                if n1 & n0:
                    return None
                if n1 != m1 or n0 != m0:
                    row1[r], row0[r] = n1, n0
                    changed = True
            # Cols
            for c in range(N):
                bit = 1 << c
                m1 = 0
                m0 = 0
                for r in range(N):
                    if row1[r] & bit:
                        m1 |= 1 << r
                    elif row0[r] & bit:
                        m0 |= 1 << r
                if (m1 | m0) == FULL and len(copts[c]) == 1:
                    continue
                new_opts, a1, a0 = deduce_line(copts[c], m1, m0)
                if new_opts is None:
                    return None
                copts[c] = new_opts
                n1 = m1 | a1
                n0 = m0 | a0
                if n1 & n0:
                    return None
                if n1 != m1 or n0 != m0:
                    diff1 = n1 ^ m1
                    diff0 = n0 ^ m0
                    for r in range(N):
                        if (diff1 >> r) & 1:
                            row1[r] |= bit
                        if (diff0 >> r) & 1:
                            row0[r] |= bit
                    changed = True
            # Quadrants
            quad_defs = [
                (range(0, half), (1 << half) - 1, q_tl),
                (range(0, half), ((1 << half) - 1) << half, q_tr),
                (range(half, N), (1 << half) - 1, q_bl),
                (range(half, N), ((1 << half) - 1) << half, q_br),
            ]
            for rrange, cmask, target in quad_defs:
                ones = 0
                unk = 0
                for r in rrange:
                    ones += (row1[r] & cmask).bit_count()
                    unk += (cmask & ~(row1[r] | row0[r])).bit_count()
                if ones > target or ones + unk < target:
                    return None
                if unk > 0 and ones == target:
                    for r in rrange:
                        u = cmask & ~(row1[r] | row0[r])
                        if u:
                            row0[r] |= u
                            changed = True
                elif unk > 0 and ones + unk == target:
                    for r in rrange:
                        u = cmask & ~(row1[r] | row0[r])
                        if u:
                            row1[r] |= u
                            changed = True
            # Diagonals
            for coords, target in [
                ([(i, i) for i in range(N)], diag_main),
                ([(i, N - 1 - i) for i in range(N)], diag_anti),
            ]:
                ones = 0
                unks = []
                for r, c in coords:
                    if (row1[r] >> c) & 1:
                        ones += 1
                    elif not ((row0[r] >> c) & 1):
                        unks.append((r, c))
                if ones > target or ones + len(unks) < target:
                    return None
                if unks and ones == target:
                    for r, c in unks:
                        row0[r] |= 1 << c
                    changed = True
                elif unks and ones + len(unks) == target:
                    for r, c in unks:
                        row1[r] |= 1 << c
                    changed = True
        return row1, row0, ropts, copts

    def search(row1, row0, ropts, copts):
        res = propagate(row1, row0, ropts, copts)
        if res is None:
            return None
        row1, row0, ropts, copts = res
        # Find unknown cell in row with fewest unknowns (or fewest options)
        best = None
        for r in range(N):
            u = FULL & ~(row1[r] | row0[r])
            if u:
                score = (len(ropts[r]), u.bit_count())
                if best is None or score < best[0]:
                    # Lowest set bit
                    c = (u & -u).bit_length() - 1
                    best = (score, r, c)
        if best is None:
            return row1
        _, r, c = best
        bit = 1 << c
        for val in (1, 0):
            nr1 = row1[:]
            nr0 = row0[:]
            if val == 1:
                nr1[r] |= bit
            else:
                nr0[r] |= bit
            ans = search(nr1, nr0, ropts[:], copts[:])
            if ans is not None:
                return ans
        return None

    sol = search([0] * N, [0] * N, row_opts, col_opts)
    assert sol is not None, "Ivory Mosaic unsolvable"
    return "".join(str((sol[r] >> c) & 1) for r in range(N) for c in range(N))


def solve_subset_transcript(cg):
    obs = cg["observations"][0]["json"]
    weights = obs["weights"]
    target_sum = obs["sum"]
    target_check = obs["check"]
    expected_sha = obs.get("answer_sha256")
    m_k = re.search(r"exactly\s+(\d+)\s+set bits", cg["specification"])
    k_total = int(m_k.group(1))
    n = len(weights)
    mid = n // 2
    cubes = [(i + 1) ** 3 for i in range(n)]

    # Meet in the middle keyed by (cnt, sum) -> list of (check, mask)
    left = {}
    for mask in range(1 << mid):
        cnt = mask.bit_count()
        if cnt > k_total:
            continue
        s = 0
        c = 0
        m = mask
        while m:
            b = (m & -m).bit_length() - 1
            s += weights[b]
            c += cubes[b]
            m &= m - 1
        left.setdefault((cnt, s), []).append((c, mask))

    rn = n - mid
    for rmask in range(1 << rn):
        rcnt = rmask.bit_count()
        if rcnt > k_total:
            continue
        need_cnt = k_total - rcnt
        rs = 0
        rc = 0
        m = rmask
        while m:
            b = (m & -m).bit_length() - 1
            rs += weights[mid + b]
            rc += cubes[mid + b]
            m &= m - 1
        key = (need_cnt, target_sum - rs)
        if key in left:
            for lc, lmask in left[key]:
                if lc + rc == target_check:
                    full = lmask | (rmask << mid)
                    idxs = [i for i in range(n) if (full >> i) & 1]
                    ans = ",".join(str(i) for i in idxs)
                    if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                        return ans
    raise RuntimeError("Failed to solve Subset Transcript")


def solve_overlapping_export(cg):
    obs = cg["observations"][0]["json"]
    m_len = re.search(r"(\d+)-cell source", cg["specification"])
    L = int(m_len.group(1))
    src = [None] * L
    for start, rot, frag in obs["records"]:
        # frag is cyclic left rotation by rot -> rotate right by rot to undo
        r = rot % len(frag)
        orig = frag[-r:] + frag[:-r] if r else frag
        for i, v in enumerate(orig):
            pos = (start + i) % L
            if src[pos] is None:
                src[pos] = v
            else:
                assert src[pos] == v, f"Overlap mismatch at {pos}: {src[pos]} != {v}"
    ans = ",".join(str(src[i]) for i in obs["indices"])
    expected_sha = obs.get("answer_sha256")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Overlapping Export SHA mismatch"
    return ans


def _parse_bmp_24(raw):
    # Standard 24-bit uncompressed BMP
    px_off = struct.unpack_from("<I", raw, 10)[0]
    w, h = struct.unpack_from("<ii", raw, 18)
    top_down = h < 0
    h = abs(h)
    row_stride = (w * 3 + 3) & ~3
    grid = []
    for y in range(h):
        sy = y if top_down else (h - 1 - y)
        base = px_off + sy * row_stride
        row = raw[base : base + w * 3]
        grid.append(row)
    return w, h, grid


def solve_glass_orchard(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["plate-card.json"]["json"]
    f0, f1, f2 = [bytes(rgb) for rgb in card["fiducial_bgr"]]
    combined_crc = card["combined_crc32"]
    frame_bytes = card["frame_bytes"]

    plate_nums = sorted({
        int(m.group(1))
        for name in obs_by_name
        for m in [re.match(r"plate-(\d+)-reference\.bmp$", name)]
        if m
    })

    parts = {}  # part_idx -> set of candidate 20-byte ASCII messages
    for pn in plate_nums:
        ref_raw = base64.b64decode(obs_by_name[f"plate-{pn}-reference.bmp"]["base64"])
        exp_raw = base64.b64decode(obs_by_name[f"plate-{pn}-exposed.bmp"]["base64"])
        w, h, ref = _parse_bmp_24(ref_raw)
        _, _, exp = _parse_bmp_24(exp_raw)

        # Find all pixels matching each fiducial BGR
        p0s, p1s, p2s = [], [], []
        for y in range(h):
            row = ref[y]
            for x in range(w):
                pix = row[3 * x : 3 * x + 3]
                if pix == f0:
                    p0s.append((x, y))
                elif pix == f1:
                    p1s.append((x, y))
                elif pix == f2:
                    p2s.append((x, y))

        p1_set = set(p1s)
        p2_set = set(p2s)
        found_plate = False
        for x0, y0 in p0s:
            for x1, y1 in p1s:
                dx, dy = x1 - x0, y1 - y0
                if dx == 0 and dy == 0:
                    continue
                # Must be axis-aligned square basis
                if not (dx == 0 or dy == 0):
                    continue
                # Two perpendicular equal-length candidates for (0,1)
                for qx, qy in [(-dy, dx), (dy, -dx)]:
                    x2, y2 = x0 + qx, y0 + qy
                    if (x2, y2) not in p2_set:
                        continue
                    # Check all logical cells (1..15, 1..15) in bounds
                    corners = [
                        (x0 + 1 * dx + 1 * qx, y0 + 1 * dy + 1 * qy),
                        (x0 + 15 * dx + 1 * qx, y0 + 15 * dy + 1 * qy),
                        (x0 + 1 * dx + 15 * qx, y0 + 1 * dy + 15 * qy),
                        (x0 + 15 * dx + 15 * qx, y0 + 15 * dy + 15 * qy),
                    ]
                    if not all(0 <= cx < w and 0 <= cy < h for cx, cy in corners):
                        continue
                    # Try c in {0, 1, 2}
                    for c in (0, 1, 2):
                        bits = []
                        for ly in range(1, 16):
                            for lx in range(1, 16):
                                px = x0 + lx * dx + ly * qx
                                py = y0 + lx * dy + ly * qy
                                ch = (lx + 2 * ly + c) % 3
                                b = (ref[py][3 * px + ch] ^ exp[py][3 * px + ch]) & 1
                                bits.append(b)
                        data = bytearray()
                        for bi in range(0, frame_bytes * 8, 8):
                            byte = 0
                            for k in range(8):
                                byte = (byte << 1) | bits[bi + k]
                            data.append(byte)
                        part_idx = data[0]
                        length = data[1]
                        if part_idx not in (0, 1, 2) or length != 20:
                            continue
                        crc = struct.unpack(">I", data[22:26])[0]
                        if (zlib.crc32(data[:22]) & 0xFFFFFFFF) != crc:
                            continue
                        msg = bytes(data[2:22])
                        if all(32 <= ch < 127 for ch in msg):
                            parts.setdefault(part_idx, set()).add(msg.decode("ascii"))
                            found_plate = True
        assert found_plate, f"No valid frame found on plate {pn}"

    for p0 in parts.get(0, ()):
        for p1 in parts.get(1, ()):
            for p2 in parts.get(2, ()):
                cand = p0 + p1 + p2
                if (zlib.crc32(cand.encode("ascii")) & 0xFFFFFFFF) == combined_crc:
                    return cand
    raise RuntimeError("No combination matched combined_crc32 in Glass Orchard")


def solve_matching_vault(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    left = obs_by_name["left-register.json"]["json"]["records"]
    right_data = obs_by_name["right-register.json"]["json"]
    right = right_data["records"]
    cal = right_data["calibration"]
    cal_faults = right_data["calibration_faults"]
    rec_faults = right_data["record_faults_per_signature"]
    dim = len(cal[0][0])
    needed = len(cal) - cal_faults

    # right[j] = sign[j] * left[perm[j]] + bias[j]
    transform = []  # for each right axis j: (left_axis i, sign, bias)
    for j in range(dim):
        found = None
        for i in range(dim):
            for sgn in (1, -1):
                counts = {}
                for lv, rv in cal:
                    b = rv[j] - sgn * lv[i]
                    counts[b] = counts.get(b, 0) + 1
                best_b, best_c = max(counts.items(), key=lambda kv: kv[1])
                if best_c >= needed:
                    found = (i, sgn, best_b)
                    break
            if found:
                break
        assert found is not None, f"Failed to find transform for axis {j}"
        transform.append(found)

    # Precompute expected right signatures for each left record
    min_agree = dim - rec_faults
    pairs = []
    for lr in left:
        exp = [sgn * lr["signature"][i] + bias for i, sgn, bias in transform]
        hits = []
        for rr in right:
            agree = sum(1 for a, b in zip(exp, rr["signature"]) if a == b)
            if agree >= min_agree:
                hits.append(rr["id"])
        assert len(hits) == 1, f"Ambiguous match for {lr['id']}: {hits}"
        pairs.append((lr["id"], hits[0]))
    pairs.sort()
    return ",".join(f"{l}:{r}" for l, r in pairs)


def _inv_matrix_mod(M, mod):
    n = len(M)
    A = [[M[i][j] % mod for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if A[r][col] != 0:
                piv = r
                break
        assert piv is not None, "Matrix not invertible"
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], -1, mod)
        row_c = [(v * inv) % mod for v in A[col]]
        A[col] = row_c
        for r in range(n):
            if r != col and A[r][col] != 0:
                fac = A[r][col]
                A[r] = [(A[r][j] - fac * row_c[j]) % mod for j in range(2 * n)]
    return [row[n:] for row in A]


def solve_composite_register(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    dim = len(probes[0][0])
    n = len(probes)
    expected_sha = obs.get("answer_sha256")
    rng = random.Random(0)

    A_mat = []
    b_vec = []
    for row_idx in range(dim):
        # Solve y[row_idx] = sum a_j x_j + b (mod p) with RANSAC
        found = None
        for _ in range(1000):
            sub = rng.sample(probes, dim + 1)
            M = [x[:] + [1] for x, _ in sub]
            rhs = [y[row_idx] for _, y in sub]
            sol = _solve_linear_mod(M, rhs, p)
            if sol is None:
                continue
            good = sum(
                1 for x, y in probes
                if (sum(sol[j] * x[j] for j in range(dim)) + sol[dim]) % p == y[row_idx]
            )
            if good >= n - 5:
                found = sol
                break
        assert found is not None, f"Failed row {row_idx} in Composite Register"
        A_mat.append(found[:dim])
        b_vec.append(found[dim])

    A_inv = _inv_matrix_mod(A_mat, p)
    out = []
    for y in obs["target"]:
        ym = [(y[j] - b_vec[j]) % p for j in range(dim)]
        x = [sum(A_inv[i][j] * ym[j] for j in range(dim)) % p for i in range(dim)]
        out.extend(x)
    while out and out[-1] == 0:
        out.pop()
    ans = bytes(out).decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Composite Register SHA mismatch"
    return ans


def solve_resonance_kernel(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cal = obs_by_name["impulse-calibration.json"]["json"]
    ring = obs_by_name["shuffled-ring.json"]["json"]
    K = cal["kernel_length"]
    c_lo, c_hi = cal["coefficient_range"]
    b_lo, b_hi = cal["bias_range"]
    faults = cal["faults"]
    trials = cal["trials"]
    needed = len(trials) - faults
    mod = 1000000007
    rng = random.Random(0)

    # k[0] = 1, solve k[1..K-1] and bias (K unknowns total)
    found = None
    for _ in range(5000):
        sub = rng.sample(trials, K)
        M = [x[1:] + [1] for x, _ in sub]
        rhs = [y - x[0] for x, y in sub]
        sol = _solve_linear_mod(M, rhs, mod)
        if sol is None:
            continue
        # Convert mod -> signed
        signed = [v - mod if v > mod // 2 else v for v in sol]
        coeffs = [1] + signed[:-1]
        bias = signed[-1]
        if not (b_lo <= bias <= b_hi and all(c_lo <= c <= c_hi for c in coeffs)):
            continue
        good = sum(
            1 for x, y in trials
            if bias + sum(coeffs[i] * x[i] for i in range(K)) == y
        )
        if good >= needed:
            found = (coeffs, bias)
            break
    assert found is not None, "Failed to recover Resonance Kernel"
    coeffs, bias = found

    hist_init = ring["history_oldest_first"]  # length K-1, oldest first
    samples = ring["samples"]
    expected_crc = ring["message_crc32"]
    n_s = len(samples)

    for r in range(n_s):
        seq = samples[r:] + samples[:r]
        hist = list(hist_init)
        msg = bytearray()
        ok = True
        for y in seq:
            # y = bias + 1*x_new + sum_{i=1}^{K-1} coeffs[i] * hist[-i]
            val = y - bias - sum(coeffs[i] * hist[-i] for i in range(1, K))
            if not (32 <= val < 127):
                ok = False
                break
            msg.append(val)
            hist.append(val)
        if ok and (zlib.crc32(msg) & 0xFFFFFFFF) == expected_crc:
            text = msg.decode("ascii")
            return f"{text}|{','.join(str(v) for v in coeffs + [bias])}"
    raise RuntimeError("Failed to find rotation in Resonance Kernel")


def solve_state_echo(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    ct = obs_by_name["compound-traces.json"]["json"]
    rec = obs_by_name["recording.json"]["json"]
    states = ct["states"]
    syms = ct["input_symbols"]
    traces = ct["traces"]

    # 1. All first emissions are trusted -> exact out[(s, a)]
    out_map = {}
    for tr in traces:
        k = (tr["start"], tr["inputs"][0])
        v = tr["outputs"][0]
        if k in out_map:
            assert out_map[k] == v, f"Inconsistent first emission for {k}"
        out_map[k] = v
    assert len(out_map) == len(states) * len(syms), f"Missing emissions: {len(out_map)}"

    # 2. Recover next[(s, a)] using majority vote over traces matching outputs[1] (and 1-step traces)
    nxt_map = {}
    for s in states:
        for a in syms:
            votes = {}
            for tr in traces:
                if tr["start"] == s and tr["inputs"][0] == a:
                    if len(tr["inputs"]) == 1:
                        votes[tr["end"]] = votes.get(tr["end"], 0) + 100
                    else:
                        a2 = tr["inputs"][1]
                        y2 = tr["outputs"][1]
                        for cand in states:
                            if out_map[(cand, a2)] == y2:
                                votes[cand] = votes.get(cand, 0) + 1
            best_ns, best_cnt = max(votes.items(), key=lambda kv: kv[1])
            nxt_map[(s, a)] = best_ns

    # Sanity check: refine using full traces (2+ steps) where end state matches
    # First check if current nxt_map already gives valid trace end matches
    cur_s = rec["initial"]
    inv_out = {(s, out_map[(s, a)]): (a, nxt_map[(s, a)]) for s in states for a in syms}
    seq = []
    for y in rec["encoded"]:
        a, cur_s = inv_out[(cur_s, y)]
        seq.append(a)
    ans_str = "".join(seq)
    if cur_s != rec["terminal"] or (zlib.crc32(ans_str.encode("ascii")) & 0xFFFFFFFF) != rec["crc32"]:
        # Iterative refinement: score candidate next states using full traces (allowing 1 wrong output at idx 1)
        for _ in range(10):
            changed = False
            for s in states:
                for a in syms:
                    scores = {cand: 0 for cand in states}
                    for tr in traces:
                        if tr["start"] != s or tr["inputs"][0] != a:
                            continue
                        for cand in states:
                            cs = cand
                            ok = True
                            for i in range(1, len(tr["inputs"])):
                                ai = tr["inputs"][i]
                                if i != 1 and out_map[(cs, ai)] != tr["outputs"][i]:
                                    ok = False
                                    break
                                cs = nxt_map[(cs, ai)]
                            if ok and cs == tr["end"]:
                                bonus = 2 if (len(tr["inputs"]) > 1 and out_map[(cand, tr["inputs"][1])] == tr["outputs"][1]) else 1
                                scores[cand] += bonus
                    best_ns = max(scores, key=scores.get)
                    if best_ns != nxt_map[(s, a)]:
                        nxt_map[(s, a)] = best_ns
                        changed = True
            if not changed:
                break
        cur_s = rec["initial"]
        inv_out = {(s, out_map[(s, a)]): (a, nxt_map[(s, a)]) for s in states for a in syms}
        seq = []
        for y in rec["encoded"]:
            a, cur_s = inv_out[(cur_s, y)]
            seq.append(a)
        ans_str = "".join(seq)

    assert cur_s == rec["terminal"], f"Terminal state mismatch: {cur_s} != {rec['terminal']}"
    assert (zlib.crc32(ans_str.encode("ascii")) & 0xFFFFFFFF) == rec["crc32"], "State Echo CRC mismatch"

    lines = [
        f"{s},{a},{out_map[(s, a)]},{nxt_map[(s, a)]}"
        for s in sorted(states)
        for a in syms
    ]
    tbl_sha = hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()
    return f"{ans_str}|{tbl_sha}"


def solve_orphan_recurrence(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    term = obs["terminal"]
    expected_sha = obs.get("answer_sha256")
    m_ord = re.search(r"order-(\w+)", cg["specification"])
    ord_words = {"five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
    order = int(m_ord.group(1)) if m_ord.group(1).isdigit() else ord_words[m_ord.group(1)]
    m_len = re.search(r"length-(\d+)", cg["specification"])
    total_len = int(m_len.group(1))

    # Find recurrence s[t] = sum_{i=0}^{order-1} c_i * s[t - order + i] mod p
    coeffs = None
    for st in probes:
        A = [st[t : t + order] for t in range(order)]
        b = [st[t + order] for t in range(order)]
        c = _solve_linear_mod(A, b, p)
        if c is None or c[0] == 0:
            continue
        matches = 0
        for s2 in probes:
            ok = True
            for t in range(order, len(s2)):
                pred = sum(c[i] * s2[t - order + i] for i in range(order)) % p
                if pred != s2[t]:
                    ok = False
                    break
            if ok:
                matches += 1
        if matches >= len(probes) // 2 + 1:
            coeffs = c
            break
    assert coeffs is not None, "Failed to recover Orphan Recurrence"

    # Verify terminal matches forward recurrence
    for t in range(order, len(term)):
        pred = sum(coeffs[i] * term[t - order + i] for i in range(order)) % p
        assert pred == term[t], "Terminal does not match recurrence"

    # Step backwards from start of term to index 0
    steps_back = total_len - len(term)
    inv_c0 = pow(coeffs[0], -1, p)
    window = list(term[:order])
    for _ in range(steps_back):
        # window = [s[k+1], ..., s[k+order]] -> compute s[k]
        # s[k+order] = c0*s[k] + sum_{i=1}^{order-1} c_i * window[i-1]
        rhs = (window[-1] - sum(coeffs[i] * window[i - 1] for i in range(1, order))) % p
        prev_v = (rhs * inv_c0) % p
        window = [prev_v] + window[:-1]

    ans = ",".join(str(v) for v in window)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Orphan Recurrence SHA mismatch"
    return ans


def solve_column_cipher(cg):
    obs = cg["observations"][0]["json"]
    m_b = re.search(r"(\w+)-symbol block", cg["specification"])
    words = {"five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
    bs = int(m_b.group(1)) if m_b.group(1).isdigit() else words[m_b.group(1)]

    blocks = []
    for pin, pout in obs["probes"]:
        for k in range(0, len(pin), bs):
            blocks.append((pin[k : k + bs], pout[k : k + bs]))

    # Find (perm[j] = i) where out[j] = sub[in[i]] is consistent across all blocks
    # Also sub must be the same bijection across all j
    cand_i = []
    for j in range(bs):
        good = []
        for i in range(bs):
            f = {}
            ok = True
            for bi, bo in blocks:
                ci, co = bi[i], bo[j]
                if ci in f and f[ci] != co:
                    ok = False
                    break
                f[ci] = co
            if ok:
                good.append((i, f))
        assert good, f"No consistent source position for out[{j}]"
        cand_i.append(good)

    # Combine consistently into a single bijection
    perm = []
    sub = {}
    for j in range(bs):
        chosen = None
        for i, f in cand_i[j]:
            if i in perm:
                continue
            if all(sub.get(k, v) == v for k, v in f.items()):
                chosen = (i, f)
                break
        assert chosen is not None, f"Failed to merge mapping at {j}"
        perm.append(chosen[0])
        sub.update(chosen[1])

    inv_sub = {v: k for k, v in sub.items()}
    tgt = obs["target"]
    out = []
    for k in range(0, len(tgt), bs):
        blk = tgt[k : k + bs]
        orig = [""] * bs
        for j in range(bs):
            orig[perm[j]] = inv_sub[blk[j]]
        out.extend(orig)
    ans = "".join(out[: obs["length"]])
    expected_sha = obs.get("answer_sha256")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Column Cipher SHA mismatch"
    return ans


def solve_threefold_budget(cg):
    obs = cg["observations"][0]["json"]
    items = sorted(obs["items"], key=lambda it: it["id"])
    B0, B1, B2 = obs["budgets"]
    n = len(items)
    # Branch and bound with value-per-normalized-cost ordering
    order = sorted(
        range(n),
        key=lambda i: items[i]["value"] / max(
            1e-9,
            items[i]["costs"][0] / max(1, B0)
            + items[i]["costs"][1] / max(1, B1)
            + items[i]["costs"][2] / max(1, B2),
        ),
        reverse=True,
    )
    o_c0 = [items[i]["costs"][0] for i in order]
    o_c1 = [items[i]["costs"][1] for i in order]
    o_c2 = [items[i]["costs"][2] for i in order]
    o_v = [items[i]["value"] for i in order]
    o_id = [items[i]["id"] for i in order]

    # Tight suffix upper bound: min of fractional 1D knapsacks on each dimension
    def ub(idx, r0, r1, r2):
        # Fractional knapsack on dim 0, 1, 2
        best_ub = float("inf")
        for costs, rem in ((o_c0, r0), (o_c1, r1), (o_c2, r2)):
            # Simple sum of remaining values if easy; or quick greedy by v/c
            s_v = 0
            s_c = 0
            for j in range(idx, n):
                s_v += o_v[j]
                s_c += costs[j]
            if s_c <= rem:
                if s_v < best_ub:
                    best_ub = s_v
            else:
                # Tighter: sort remaining by value/cost
                # Since n<=24, sorting is cheap enough or just use precomputed orders
                pass
        return best_ub

    # Precompute suffix value sums and cost sums
    suf_v = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_v[i] = suf_v[i + 1] + o_v[i]

    # Precompute fractional-knapsack ordering indices for each dim
    dim_orders = []
    for d in range(3):
        dim_orders.append(sorted(range(n), key=lambda j: o_v[j] / max(1e-9, [o_c0, o_c1, o_c2][d][j]), reverse=True))
    o_cs = [o_c0, o_c1, o_c2]

    def tight_ub(idx, r0, r1, r2):
        rems = (r0, r1, r2)
        best_u = suf_v[idx]
        for d in range(3):
            rem = rems[d]
            cs = o_cs[d]
            val = 0.0
            for j in dim_orders[d]:
                if j < idx:
                    continue
                cj = cs[j]
                if cj <= rem:
                    rem -= cj
                    val += o_v[j]
                else:
                    if cj > 0:
                        val += o_v[j] * (rem / cj)
                    break
            iv = int(val)
            if iv < best_u:
                best_u = iv
        return best_u

    best_val = -1
    best_ids = None
    chosen = []

    def dfs(idx, r0, r1, r2, cur_v):
        nonlocal best_val, best_ids
        if idx == n:
            if cur_v > best_val:
                best_val = cur_v
                best_ids = sorted(chosen)
            elif cur_v == best_val:
                s = sorted(chosen)
                if s < best_ids:
                    best_ids = s
            return
        if cur_v + tight_ub(idx, r0, r1, r2) < best_val:
            return
        # Include
        if o_c0[idx] <= r0 and o_c1[idx] <= r1 and o_c2[idx] <= r2:
            chosen.append(o_id[idx])
            dfs(idx + 1, r0 - o_c0[idx], r1 - o_c1[idx], r2 - o_c2[idx], cur_v + o_v[idx])
            chosen.pop()
        # Exclude
        dfs(idx + 1, r0, r1, r2, cur_v)

    dfs(0, B0, B1, B2, 0)
    return f"{best_val}|{','.join(best_ids)}"


def solve_erased_stripes(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["card.json"]["json"]
    expected_sha = card["archive_sha256"]
    expected_size = card["size"]
    data_lanes = card["data_lanes"]
    block_bytes = card["block_bytes"]
    n_stripes = card["stripes"]

    stripes = {}  # stripe_num -> dict(lane -> block)
    for name, o in obs_by_name.items():
        if not name.startswith("shards/"):
            continue
        raw = base64.b64decode(o["base64"])
        stripe_no, lane = struct.unpack_from(">HB", raw, 0)
        block = raw[3 : 3 + block_bytes]
        crc = struct.unpack_from(">I", raw, 3 + block_bytes)[0]
        if (zlib.crc32(raw[: 3 + block_bytes]) & 0xFFFFFFFF) != crc:
            continue
        stripes.setdefault(stripe_no, {})[lane] = block

    full = bytearray()
    for s in range(n_stripes):
        lanes = stripes[s]
        missing = [l for l in range(data_lanes + 1) if l not in lanes]
        assert len(missing) == 1, f"Stripe {s} missing {missing}"
        ml = missing[0]
        rec = bytearray(block_bytes)
        for l, blk in lanes.items():
            for i in range(block_bytes):
                rec[i] ^= blk[i]
        lanes[ml] = bytes(rec)
        for l in range(data_lanes):
            full.extend(lanes[l])

    full = full[:expected_size]
    assert hashlib.sha256(full).hexdigest() == expected_sha, "Erased Stripes SHA mismatch"
    return full[offset : offset + n_bytes].decode("ascii")


def _poly_mul_mod(a, b, p):
    res = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            res[i + j] = (res[i + j] + x * y) % p
    while len(res) > 1 and res[-1] == 0:
        res.pop()
    return res


def _poly_sub_mod(a, b, p):
    n = max(len(a), len(b))
    res = [((a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)) % p for i in range(n)]
    while len(res) > 1 and res[-1] == 0:
        res.pop()
    return res


def _tonelli_shanks(n, p):
    n %= p
    if n == 0:
        return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(n, q, p)
    r = pow(n, (q + 1) // 2, p)
    while t != 1:
        i = 1
        tt = (t * t) % p
        while tt != 1:
            tt = (tt * tt) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return r


def _poly_sqrt_mod(D, p):
    deg = len(D) - 1
    assert deg % 2 == 0
    d = deg // 2
    Dr = D[::-1]
    lead = _tonelli_shanks(Dr[0], p)
    assert lead is not None, f"Leading coeff {Dr[0]} not QR mod {p}"
    Wr = [0] * (d + 1)
    Wr[0] = lead
    inv2l = pow((2 * lead) % p, -1, p)
    for k in range(1, d + 1):
        s = sum(Wr[i] * Wr[k - i] for i in range(1, k)) % p
        Wr[k] = ((Dr[k] - s) * inv2l) % p
    W = Wr[::-1]
    assert _poly_mul_mod(W, W, p) == D, "poly_sqrt verification failed"
    return W


def _eval_poly_mod(coeffs, x, p):
    res = 0
    for c in reversed(coeffs):
        res = (res * x + c) % p
    return res


def _bw_decode_mod(xs, ys, deg, e, p):
    n_q = deg + e + 1
    A = []
    b = []
    for x, y in zip(xs, ys):
        row = [pow(x, j, p) for j in range(n_q)] + [(-y * pow(x, i, p)) % p for i in range(e)]
        A.append(row)
        b.append((y * pow(x, e, p)) % p)
    sol = _solve_linear_mod(A, b, p)
    if sol is None:
        return None
    q = sol[:n_q]
    ec = sol[n_q:] + [1]
    rem = [v % p for v in q]
    quot = [0] * (deg + 1)
    for i in range(deg, -1, -1):
        coef = rem[i + e] % p
        quot[i] = coef
        for j in range(e + 1):
            rem[i + j] = (rem[i + j] - coef * ec[j]) % p
    if any(v % p != 0 for v in rem):
        return None
    return quot


def solve_parity_cathedral(cg):
    obs = cg["observations"][0]["json"]
    p = obs["modulus"]
    d = obs["degree_each"]
    e = obs["bad_pairs"]
    rows = [r for r in obs["rows"] if r["unordered_pair"] is not None]

    xs = [r["x"] for r in rows]
    Ss = [(r["unordered_pair"][0] + r["unordered_pair"][1]) % p for r in rows]
    Rs = [(r["unordered_pair"][0] * r["unordered_pair"][1]) % p for r in rows]

    S_poly = _bw_decode_mod(xs, Ss, d, e, p)
    assert S_poly is not None, "BW failed for S(x)"
    inliers = [i for i in range(len(rows)) if _eval_poly_mod(S_poly, xs[i], p) == Ss[i]]
    bad_xs = sorted(xs[i] for i in range(len(rows)) if _eval_poly_mod(S_poly, xs[i], p) != Ss[i])
    assert len(bad_xs) == e, f"Expected {e} bad pairs, got {len(bad_xs)}"

    # Interpolate R(x) of degree 2*d from 2*d+1 inliers
    need = 2 * d + 1
    sub = inliers[:need]
    A = [[pow(xs[i], j, p) for j in range(need)] for i in sub]
    b = [Rs[i] for i in sub]
    R_poly = _solve_linear_mod(A, b, p)
    assert R_poly is not None
    # Verify all inliers match R_poly
    for i in inliers:
        assert _eval_poly_mod(R_poly, xs[i], p) == Rs[i]

    S2 = _poly_mul_mod(S_poly, S_poly, p)
    R4 = [(4 * c) % p for c in R_poly]
    D = _poly_sub_mod(S2, R4, p)
    W = _poly_sqrt_mod(D, p)
    inv2 = pow(2, -1, p)
    P = [((s + w) * inv2) % p for s, w in zip(S_poly, W)]
    Q = [((s - w) * inv2) % p for s, w in zip(S_poly, W)]
    # Lexicographically smaller first
    if Q < P:
        P, Q = Q, P
    return (
        f"{','.join(str(c) for c in P)}"
        f"|{','.join(str(c) for c in Q)}"
        f"|{','.join(str(x) for x in bad_xs)}"
    )


def solve_calibration_film(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["card.json"]["json"]
    expected_sha = card["archive_sha256"]
    expected_size = card["size"]
    shifts = card["row_left_shifts"]
    width = card["width"]
    height = card["height"]

    # Map red prototype -> nibble using mean of samples
    protos = []
    for c in card["calibration"]:
        nib = c["nibble"]
        mean = sum(c["samples"]) / len(c["samples"])
        protos.append((mean, nib))

    raw = base64.b64decode(obs_by_name["film.ppm"]["base64"])
    # Parse P6 header
    pos = 0
    tokens = []
    while len(tokens) < 4:
        while pos < len(raw) and raw[pos] in b" \t\r\n":
            pos += 1
        if raw[pos] == ord("#"):
            while pos < len(raw) and raw[pos] != ord("\n"):
                pos += 1
            continue
        start = pos
        while pos < len(raw) and raw[pos] not in b" \t\r\n":
            pos += 1
        tokens.append(raw[start:pos])
    assert tokens[0] == b"P6"
    w, h, maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
    assert w == width and h == height
    # Skip single whitespace byte after maxv
    px_start = pos + 1
    pixels = raw[px_start:]

    nibbles = []
    for y in range(h):
        row_r = [pixels[(y * w + x) * 3] for x in range(w)]
        # Undo cyclic left shift by rotating right
        r = shifts[y] % w
        orig_r = row_r[-r:] + row_r[:-r] if r else row_r
        for val in orig_r:
            best_nib = min(protos, key=lambda pr: abs(val - pr[0]))[1]
            nibbles.append(best_nib)

    out = bytearray()
    for i in range(0, expected_size * 2, 2):
        out.append((nibbles[i] << 4) | nibbles[i + 1])

    assert hashlib.sha256(out).hexdigest() == expected_sha, "Calibration Film SHA mismatch"
    return out[offset : offset + n_bytes].decode("ascii")


def solve_reservoir_relay(cg):
    import heapq
    res = cg["observations"][0]["json"]
    n = res["nodes"]
    demand = res["demand"]
    edges = res["edges"]  # [id, u, v, cap, cost]

    # Standard successive shortest augmenting path with Johnson potentials
    graph = [[] for _ in range(n)]
    edge_refs = []
    for eid, u, v, cap, cost in edges:
        fwd_idx = len(graph[u])
        rev_idx = len(graph[v])
        graph[u].append([v, cap, cost, rev_idx, cap])  # [to, cap, cost, rev, orig_cap]
        graph[v].append([u, 0, -cost, fwd_idx, 0])
        edge_refs.append((eid, u, fwd_idx))

    INF = 10**30
    pot = [0] * n
    src, sink = 0, n - 1
    total_cost = 0
    flow = 0

    while flow < demand:
        dist = [INF] * n
        dist[src] = 0
        prev_v = [-1] * n
        prev_e = [-1] * n
        pq = [(0, src)]
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist[u]:
                continue
            for ei, e in enumerate(graph[u]):
                v, cap, cost = e[0], e[1], e[2]
                if cap > 0:
                    nd = d + cost + pot[u] - pot[v]
                    if nd < dist[v]:
                        dist[v] = nd
                        prev_v[v] = u
                        prev_e[v] = ei
                        heapq.heappush(pq, (nd, v))
        assert dist[sink] < INF, "Cannot route full demand"
        for i in range(n):
            if dist[i] < INF:
                pot[i] += dist[i]
        # Augment
        add = demand - flow
        v = sink
        while v != src:
            u = prev_v[v]
            e = graph[u][prev_e[v]]
            if e[1] < add:
                add = e[1]
            v = u
        flow += add
        total_cost += add * pot[sink]
        v = sink
        while v != src:
            u = prev_v[v]
            ei = prev_e[v]
            e = graph[u][ei]
            e[1] -= add
            graph[v][e[3]][1] += add
            v = u

    used = []
    for eid, u, fwd_idx in edge_refs:
        e = graph[u][fwd_idx]
        f = e[4] - e[1]
        if f > 0:
            used.append((eid, f))
    used.sort()
    return f"{total_cost}|{','.join(f'{eid}:{f}' for eid, f in used)}"


def solve_projection_calc(cg):
    obs = cg["observations"][0]["json"]
    W = obs["width"]
    H = obs["height"]
    N = W * H
    max_c = obs["max_cell"]
    rt = obs["row_totals"]
    ct = obs["column_totals"]
    meas = obs["measurements"]
    faults = obs["faults"]
    needed = len(meas) - faults

    # Fixed equations: H row totals + (W-1) col totals
    fixed_A = []
    fixed_b = []
    for r in range(H):
        row = [0] * N
        for c in range(W):
            row[r * W + c] = 1
        fixed_A.append(row)
        fixed_b.append(rt[r])
    for c in range(W - 1):
        row = [0] * N
        for r in range(H):
            row[r * W + c] = 1
        fixed_A.append(row)
        fixed_b.append(ct[c])

    need_m = N - len(fixed_A)
    mod = 1000000007
    rng = random.Random(0)
    for _ in range(3000):
        sub = rng.sample(meas, need_m)
        A = fixed_A + [m["mask"] for m in sub]
        b = fixed_b + [m["reading"] for m in sub]
        sol = _solve_linear_mod(A, b, mod)
        if sol is None:
            continue
        if not all(0 <= v <= max_c for v in sol):
            continue
        # Verify remaining col total too
        if sum(sol[r * W + (W - 1)] for r in range(H)) != ct[W - 1]:
            continue
        bad = []
        for m in meas:
            dot = sum(a * x for a, x in zip(m["mask"], sol))
            if dot != m["reading"]:
                bad.append(m["id"])
        if len(bad) == faults:
            bad.sort()
            return f"{''.join(str(v) for v in sol)}|{','.join(bad)}"
    raise RuntimeError("Failed to solve Projection Calc")


def solve_unglossed_register(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cl = obs_by_name["compound-lexicon.json"]["json"]
    li = obs_by_name["long-inscription.json"]["json"]
    examples = cl["examples"]
    lmin = cl["minimum_lexeme_length"]
    lmax = cl["maximum_lexeme_length"]
    symbols = cl["symbols"]

    # Candidate sets from first/last position intersections
    cands = {}
    for s in symbols:
        cset = None
        for ex in examples:
            g, enc = ex["gloss"], ex["encoded"]
            if g[0] == s:
                s_prefs = {enc[:k] for k in range(lmin, min(lmax, len(enc)) + 1)}
                cset = s_prefs if cset is None else (cset & s_prefs)
            if g[-1] == s:
                s_sufs = {enc[-k:] for k in range(lmin, min(lmax, len(enc)) + 1)}
                cset = s_sufs if cset is None else (cset & s_sufs)
        cands[s] = sorted(cset) if cset is not None else []

    # Iteratively prune using all examples
    # An example (g0, g1, g2) -> enc requires there exist w0 in cands[g0], w1 in cands[g1], w2 in cands[g2] with w0+w1+w2 == enc
    def is_prefix_free(w, chosen_set):
        for u in chosen_set:
            if w.startswith(u) or u.startswith(w):
                return False
        return True

    changed = True
    while changed:
        changed = False
        # Build prefix-free forced set
        forced = {cands[s][0] for s in symbols if len(cands[s]) == 1}
        for s in symbols:
            if len(cands[s]) > 1:
                new_c = [w for w in cands[s] if is_prefix_free(w, forced)]
                if len(new_c) < len(cands[s]):
                    cands[s] = new_c
                    changed = True
        for ex in examples:
            g0, g1, g2 = ex["gloss"]
            enc = ex["encoded"]
            ok0, ok1, ok2 = set(), set(), set()
            for w0 in cands[g0]:
                if not enc.startswith(w0):
                    continue
                rem0 = enc[len(w0):]
                for w2 in cands[g2]:
                    if not rem0.endswith(w2):
                        continue
                    mid = rem0[: len(rem0) - len(w2)]
                    if mid in cands[g1]:
                        ok0.add(w0)
                        ok1.add(mid)
                        ok2.add(w2)
            for s, oks in ((g0, ok0), (g1, ok1), (g2, ok2)):
                if len(oks) < len(cands[s]):
                    cands[s] = sorted(oks)
                    changed = True

    # Backtrack if any symbol still has >1 candidate
    lex = {}
    used = set()
    order = sorted(symbols, key=lambda s: len(cands[s]))

    def bt(idx):
        if idx == len(order):
            return True
        s = order[idx]
        for w in cands[s]:
            if w in used or not is_prefix_free(w, used):
                continue
            lex[s] = w
            used.add(w)
            ok = True
            for ex in examples:
                g0, g1, g2 = ex["gloss"]
                if g0 in lex and g1 in lex and g2 in lex:
                    if lex[g0] + lex[g1] + lex[g2] != ex["encoded"]:
                        ok = False
                        break
            if ok and bt(idx + 1):
                return True
            used.remove(w)
            del lex[s]
        return False

    assert bt(0), "Failed to infer lexicon in Unglossed Register"

    # Decode long inscription
    inv = {v: k for k, v in lex.items()}
    enc = li["encoded"]
    out = []
    pos = 0
    while pos < len(enc):
        matched = None
        for k in range(lmin, lmax + 1):
            sub = enc[pos : pos + k]
            if sub in inv:
                matched = (inv[sub], k)
                break
        assert matched is not None, f"Decode failed at pos {pos}"
        out.append(matched[0])
        pos += matched[1]
    msg = "".join(out)
    assert len(msg) == li["symbol_count"], f"Count mismatch: {len(msg)} != {li['symbol_count']}"
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == li["crc32"], "Unglossed Register CRC mismatch"
    return f"{msg}|{','.join(lex[s] for s in symbols)}"


def solve_interaction_ghost(cg):
    obs = cg["observations"][0]["json"]
    nf = obs["features"]
    bound = obs["bound"]
    corrupt = obs["corrupt_rows"]
    rows = obs["rows"]
    n_rows = len(rows)
    needed = n_rows - corrupt
    mod = 1000000007
    rng = random.Random(0)

    matches = []
    for i in range(nf):
        for j in range(i + 1, nf):
            vecs = [([1] + r["features"] + [r["features"][i] * r["features"][j]], r["output"], r["id"]) for r in rows]
            found = None
            for _ in range(300):
                sub = rng.sample(vecs, nf + 2)
                A = [v[0] for v in sub]
                b = [v[1] for v in sub]
                sol = _solve_linear_mod(A, b, mod)
                if sol is None:
                    continue
                signed = [v - mod if v > mod // 2 else v for v in sol]
                if not all(-bound <= v <= bound for v in signed) or signed[-1] == 0:
                    continue
                bad = [
                    rid for x, y, rid in vecs
                    if sum(a * c for a, c in zip(x, signed)) != y
                ]
                if len(bad) == corrupt:
                    found = (signed, sorted(bad))
                    break
            if found:
                matches.append((i, j, found[0], found[1]))
    assert len(matches) == 1, f"Expected 1 match in Interaction Ghost, got {len(matches)}"
    i, j, coeffs, bad = matches[0]
    return f"{i},{j}|{','.join(str(c) for c in coeffs)}|{','.join(bad)}"


def solve_frozen_recurrence(cg):
    obs = cg["observations"][0]["json"]
    p = obs["modulus"]
    order = obs["order"]
    traces = obs["traces"]
    seed = obs["terminal_seed"]
    fcnt = obs["forecast_count"]

    # First post-seed value tr[order] = sum_{k=0}^{order-1} c_k * tr[order - 1 - k] mod p
    eqs = [(tr[:order][::-1], tr[order]) for tr in traces]
    rng = random.Random(0)
    coeffs = None
    for _ in range(2000):
        sub = rng.sample(eqs, order)
        A = [e[0] for e in sub]
        b = [e[1] for e in sub]
        sol = _solve_linear_mod(A, b, p)
        if sol is None:
            continue
        # Verify against every trace: simulate from seed and count mismatches (must be exactly 1 per trace)
        ok_all = True
        for tr in traces:
            seq = list(tr[:order])
            mismatches = 0
            for t in range(order, len(tr)):
                pred = sum(sol[k] * seq[-1 - k] for k in range(order)) % p
                if pred != tr[t]:
                    mismatches += 1
                    if mismatches > 1:
                        break
                seq.append(pred)
            if mismatches != 1:
                ok_all = False
                break
        if ok_all:
            coeffs = sol
            break
    assert coeffs is not None, "Failed to recover Frozen Recurrence"

    seq = list(seed)
    forecast = []
    for _ in range(fcnt):
        nxt = sum(coeffs[k] * seq[-1 - k] for k in range(order)) % p
        forecast.append(nxt)
        seq.append(nxt)
    return f"{','.join(str(c) for c in coeffs)}|{','.join(str(v) for v in forecast)}"


def solve_archive_of_echoes(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["directory-card.json"]["json"]
    n_blocks = card["blocks"]
    term_crc = card["terminal_crc32"]
    exp_sha = card["archive_sha256"]

    def try_parse(raw, rev):
        if len(raw) < 8:
            return None
        if rev == "A":
            parent_tag, ordinal, plen, pcrc = struct.unpack_from("<BBHI", raw, 0)
        else:
            pcrc, ordinal, parent_tag, plen = struct.unpack_from(">IBBH", raw, 0)
        if len(raw) != 8 + plen or plen % 2 != 0:
            return None
        if ordinal >= 8:
            return None
        key = (parent_tag ^ (ordinal * 29)) & 0xFF
        unw = bytes(b ^ key for b in raw[8:])
        # Expand RLE
        expanded = bytearray()
        for i in range(0, len(unw), 2):
            if rev == "A":
                cnt, val = unw[i], unw[i + 1]
            else:
                val, cnt = unw[i], unw[i + 1]
            if cnt == 0:
                return None
            expanded.extend([val] * cnt)
        # Undo XOR-delta
        pt = bytearray(len(expanded))
        prev = 0
        for i, d in enumerate(expanded):
            cur = d ^ prev
            pt[i] = cur
            prev = cur
        if (zlib.crc32(pt) & 0xFFFFFFFF) != pcrc:
            return None
        return (parent_tag, ordinal, pcrc, bytes(pt))

    # Deduplicate valid blocks indexed by (parent_tag, ordinal)
    by_key = {}
    seen = set()
    for name, o in obs_by_name.items():
        if not name.startswith("fragments/"):
            continue
        raw = base64.b64decode(o["base64"])
        for rev in ("A", "B"):
            res = try_parse(raw, rev)
            if res is not None and res not in seen:
                seen.add(res)
                ptag, ord_, pcrc, pt = res
                by_key.setdefault((ptag, ord_), []).append((pcrc, pt))

    # DFS to find chain of length n_blocks
    def dfs(pos, ptag, chain):
        if pos == n_blocks:
            if chain[-1][0] != term_crc:
                return None
            full = b"".join(x[1] for x in chain)
            if hashlib.sha256(full).hexdigest() == exp_sha:
                return full
            return None
        for pcrc, pt in by_key.get((ptag, pos % 8), ()):
            chain.append((pcrc, pt))
            ans = dfs(pos + 1, pcrc & 0xFF, chain)
            if ans is not None:
                return ans
            chain.pop()
        return None

    full = dfs(0, 0, [])
    assert full is not None, "Archive of Echoes chain not found"
    return full.decode("ascii")


def solve_rational_refraction(cg):
    obs = cg["observations"][0]["json"]
    p = obs["prime"]
    dn = obs["numerator_degree"]
    dd = obs["denominator_degree"]
    faults = obs["faults"]
    rows = obs["rows"]
    n_vars = (dn + 1) + dd
    rng = random.Random(0)

    def eval_poly(coeffs, x):
        res = 0
        for c in reversed(coeffs):
            res = (res * x + c) % p
        return res

    for _ in range(5000):
        sub = rng.sample(rows, n_vars)
        A = []
        b = []
        for x, y in sub:
            row = [pow(x, j, p) for j in range(dn + 1)] + [(-y * pow(x, j, p)) % p for j in range(dd)]
            A.append(row)
            b.append((y * pow(x, dd, p)) % p)
        sol = _solve_linear_mod(A, b, p)
        if sol is None:
            continue
        num = sol[: dn + 1]
        den = sol[dn + 1 :] + [1]
        if num[-1] == 0:
            continue
        bad = []
        ok_den = True
        for x, y in rows:
            dv = eval_poly(den, x)
            if dv == 0:
                ok_den = False
                break
            nv = eval_poly(num, x)
            if (nv * pow(dv, -1, p)) % p != y:
                bad.append(x)
        if ok_den and len(bad) == faults:
            bad.sort()
            return (
                f"{','.join(str(c) for c in num)}"
                f"|{','.join(str(c) for c in den)}"
                f"|{','.join(str(x) for x in bad)}"
            )
    raise RuntimeError("Failed to solve Rational Refraction")


def solve_interference_spectrum(cg):
    obs = cg["observations"][0]["json"]
    costs = obs["costs"]
    n = len(costs)
    k = len(costs[0])
    adj = [0] * n
    for u, v in obs["edges"]:
        adj[u] |= 1 << v
        adj[v] |= 1 << u

    # Sort vertices by MRV dynamically in branch-and-bound
    # Order color choices by cost ascending
    color_orders = [sorted(range(k), key=lambda c: (costs[v][c], c)) for v in range(n)]
    best_cost = 10**18
    best_assign = None
    assign = [-1] * n
    used_mask = [0] * k  # bitmask of vertices using color c

    def dfs(unassigned_mask, cur_cost):
        nonlocal best_cost, best_assign
        if unassigned_mask == 0:
            if cur_cost < best_cost or (cur_cost == best_cost and tuple(assign) < best_assign):
                best_cost = cur_cost
                best_assign = tuple(assign)
            return
        # Compute LB and select MRV vertex
        lb = cur_cost
        best_v = -1
        best_key = None
        m = unassigned_mask
        while m:
            v = (m & -m).bit_length() - 1
            m &= m - 1
            legal = []
            av = adj[v]
            min_c = 10**18
            for c in color_orders[v]:
                if not (av & used_mask[c]):
                    legal.append(c)
                    if costs[v][c] < min_c:
                        min_c = costs[v][c]
            if not legal:
                return
            lb += min_c
            if lb > best_cost:
                return
            if len(legal) == 1:
                # Forced choice immediately
                c = legal[0]
                assign[v] = c
                used_mask[c] |= 1 << v
                dfs(unassigned_mask ^ (1 << v), cur_cost + costs[v][c])
                used_mask[c] ^= 1 << v
                assign[v] = -1
                return
            # MRV, tie-break by regret (2nd min - 1st min) desc, then degree desc
            regret = costs[v][legal[1]] - costs[v][legal[0]]
            key = (len(legal), -regret, -av.bit_count(), v)
            if best_key is None or key < best_key:
                best_key = key
                best_v = v
                best_legal = legal

        v = best_v
        nm = unassigned_mask ^ (1 << v)
        for c in best_legal:
            nc = cur_cost + costs[v][c]
            if nc >= best_cost and nc > best_cost:
                continue
            assign[v] = c
            used_mask[c] |= 1 << v
            dfs(nm, nc)
            used_mask[c] ^= 1 << v
            assign[v] = -1

    dfs((1 << n) - 1, 0)
    assert best_assign is not None
    return f"{best_cost}|{''.join(str(c) for c in best_assign)}"


def _solve_gf2_bitmask(rows, rhs_bits, m):
    # rows: list of ints with m variable bits (0..m-1); rhs_bits: int bit i is rhs of row i
    # Return int of m bits or None
    aug = [rows[i] | (((rhs_bits >> i) & 1) << m) for i in range(len(rows))]
    pivots = {}
    for row in aug:
        while row:
            x = row & ((1 << m) - 1)
            if x == 0:
                if (row >> m) & 1:
                    return None
                break
            b = (x & -x).bit_length() - 1
            if b in pivots:
                row ^= pivots[b]
            else:
                pivots[b] = row
                break
    if len(pivots) < m:
        return None
    # Back-substitute
    sol = 0
    for b in sorted(pivots, reverse=True):
        row = pivots[b]
        rhs = (row >> m) & 1
        other = (row & ((1 << m) - 1)) ^ (1 << b)
        val = rhs ^ ((other & sol).bit_count() & 1)
        if val:
            sol |= 1 << b
    return sol


def _inv_gf2_matrix(row_masks, w):
    aug = [row_masks[i] | (1 << (w + i)) for i in range(w)]
    for col in range(w):
        piv = None
        for r in range(col, w):
            if (aug[r] >> col) & 1:
                piv = r
                break
        assert piv is not None, "GF(2) matrix not invertible"
        aug[col], aug[piv] = aug[piv], aug[col]
        row_c = aug[col]
        for r in range(w):
            if r != col and ((aug[r] >> col) & 1):
                aug[r] ^= row_c
    return [row >> w for row in aug]


def solve_binary_lattice(cg):
    obs = cg["observations"][0]["json"]
    W = obs["width"]
    traces = obs["traces"]
    capture = obs["capture"]
    max_bad = obs["max_faults_per_output_bit"]
    n = len(traces)
    min_good = n - max_bad
    # Augmented input bitmask: bit W is constant 1
    xs = [t[0] | (1 << W) for t in traces]
    ys = [t[1] for t in traces]
    rng = random.Random(0)

    row_masks = []
    const_vec = 0
    for out_b in range(W):
        found = None
        for _ in range(1000):
            idxs = rng.sample(range(n), W + 1)
            rows = [xs[i] for i in idxs]
            rhs = 0
            for k, i in enumerate(idxs):
                if (ys[i] >> out_b) & 1:
                    rhs |= 1 << k
            sol = _solve_gf2_bitmask(rows, rhs, W + 1)
            if sol is None:
                continue
            good = 0
            for i in range(n):
                pred = (xs[i] & sol).bit_count() & 1
                if pred == ((ys[i] >> out_b) & 1):
                    good += 1
            if good >= min_good:
                found = sol
                break
        assert found is not None, f"Failed GF(2) row {out_b}"
        row_masks.append(found & ((1 << W) - 1))
        if (found >> W) & 1:
            const_vec |= 1 << out_b

    inv_rows = _inv_gf2_matrix(row_masks, W)
    out = []
    for y in capture:
        ym = y ^ const_vec
        x = 0
        for i in range(W):
            if (ym & inv_rows[i]).bit_count() & 1:
                x |= 1 << i
        out.append(f"{x:05x}")
    return ",".join(out)


def solve_clockwork_oracle(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cal = obs_by_name["calibration.json"]["json"]
    prog = obs_by_name["program.json"]["json"]
    traces = cal["compound_traces"]
    n_regs = len(bytes.fromhex(traces[0]["before"]))

    # 1. Recover export permutation perm[slot] = canon_idx using untouched registers
    # A register is guaranteed untouched if it doesn't appear as a or (b if b < n_regs)
    cands = [set(range(n_regs)) for _ in range(n_regs)]
    votes = [{} for _ in range(n_regs)]
    for tr in traces:
        bef = bytes.fromhex(tr["before"])
        aft = bytes.fromhex(tr["exported_after"])
        touched = set()
        for op, a, b in tr["instructions"]:
            touched.add(a)
            if b < n_regs:
                touched.add(b)
        for i in range(n_regs):
            if i in touched:
                continue
            val = bef[i]
            slots = [j for j in range(n_regs) if aft[j] == val]
            if len(slots) == 1:
                j = slots[0]
                votes[j][i] = votes[j].get(i, 0) + 1
    perm = []
    for j in range(n_regs):
        best_i = max(votes[j], key=votes[j].get)
        perm.append(best_i)
    assert len(set(perm)) == n_regs, f"Failed to recover unique perm: {perm}"

    # 2. Recover opcode bijection (only 7! = 5040)
    all_ops = sorted({op for tr in traces for op, _, _ in tr["instructions"]})
    assert len(all_ops) == 7
    op_names = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]

    def apply_op(r, name, a, b):
        if name == "XOR":
            r[a] ^= b & 0xFF
        elif name == "ADD":
            r[a] = (r[a] + b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] + r[b]) & 0xFF
        elif name == "MUL":
            r[a] = (r[a] * (b | 1)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    def inv_op(r, name, a, b):
        if name == "XOR":
            r[a] ^= b & 0xFF
        elif name == "ADD":
            r[a] = (r[a] - b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] - r[b]) & 0xFF
        elif name == "MUL":
            m = b | 1
            r[a] = (r[a] * pow(m, -1, 256)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    # Pre-unpermute traces into canonical after
    prep_traces = []
    for tr in traces:
        bef = bytes.fromhex(tr["before"])
        aft_exp = bytes.fromhex(tr["exported_after"])
        aft = bytearray(n_regs)
        for j, i in enumerate(perm):
            aft[i] = aft_exp[j]
        prep_traces.append((bef, tr["instructions"], bytes(aft)))

    # First filter per-op feasibility on traces containing only one distinct opcode (if any), else full brute force
    # Full 7! = 5040 is super fast with early exit!
    # Also prune immediately if any trace uses SWAP/MIX/XORMIX with b >= n_regs
    possible = {op: set(op_names) for op in all_ops}
    for _, insts, _ in prep_traces:
        for op, a, b in insts:
            if b >= n_regs:
                possible[op].discard("SWAP")
                possible[op].discard("MIX")
                possible[op].discard("XORMIX")
    for op, a, b in prog["instructions"]:
        if b >= n_regs:
            possible[op].discard("SWAP")
            possible[op].discard("MIX")
            possible[op].discard("XORMIX")
        elif a == b:
            possible[op].discard("SWAP")
            possible[op].discard("MIX")
            possible[op].discard("XORMIX")

    # Sort traces shortest first for fast rejection
    prep_traces.sort(key=lambda t: len(t[1]))

    found_map = None
    for p_names in itertools.permutations(op_names):
        if not all(p_names[i] in possible[all_ops[i]] for i in range(7)):
            continue
        omap = {all_ops[i]: p_names[i] for i in range(7)}
        ok = True
        for bef, insts, aft in prep_traces:
            r = bytearray(bef)
            for op, a, b in insts:
                apply_op(r, omap[op], a, b)
            if r != aft:
                ok = False
                break
        if ok:
            found_map = omap
            break
    assert found_map is not None, "Failed to recover opcode bijection"

    # Unpermute terminal and invert program
    term_exp = bytes.fromhex(prog["exported_terminal"])
    r = bytearray(n_regs)
    for j, i in enumerate(perm):
        r[i] = term_exp[j]
    for op, a, b in reversed(prog["instructions"]):
        inv_op(r, found_map[op], a, b)

    # Verify forward
    chk = bytearray(r)
    for op, a, b in prog["instructions"]:
        apply_op(chk, found_map[op], a, b)
    chk_exp = bytes(chk[perm[j]] for j in range(n_regs))
    assert chk_exp == term_exp, "Clockwork Oracle forward check failed"

    return (
        f"{r.hex()}"
        f"|{','.join(str(v) for v in perm)}"
        f"|{','.join(f'{op}:{found_map[op]}' for op in sorted(found_map))}"
    )


def solve_balanced_severance(cg):
    obs = cg["observations"][0]["json"]
    n = obs["vertices"]
    left_size = obs["left_size"]
    edges = obs["edges"]
    quotas = obs["quotas"]

    # Adjacency list
    adj = [[] for _ in range(n)]
    for u, v, w in edges:
        adj[u].append((v, w))
        adj[v].append((u, w))

    # Quota bitmasks and targets
    q_masks = []
    q_targets = []
    for q in quotas:
        m = 0
        for v in q["vertices"]:
            m |= 1 << v
        q_masks.append(m)
        q_targets.append(q["left_count"])

    # Compute exact cut weight given left bitmask
    # Using incremental cut updates in DFS
    best_cut = 10**18
    best_left = None

    # Vertex 0 is fixed on left (bit 0 = 1)
    # Branch on vertices 1..n-1
    # Maintain left_mask, cnt, cur_cut, rem_mask (vertices >= idx)
    def dfs(idx, left_mask, cnt, cur_cut):
        nonlocal best_cut, best_left
        if cur_cut > best_cut:
            return
        if cnt > left_size or cnt + (n - idx) < left_size:
            return
        rem = ((1 << n) - 1) ^ ((1 << idx) - 1)
        for qm, qt in zip(q_masks, q_targets):
            have = (left_mask & qm).bit_count()
            can = (rem & qm).bit_count()
            if have > qt or have + can < qt:
                return
        if idx == n:
            tup = tuple(v for v in range(n) if (left_mask >> v) & 1)
            if cur_cut < best_cut or (cur_cut == best_cut and tup < best_left):
                best_cut = cur_cut
                best_left = tup
            return

        # Compute delta cut if idx goes LEFT vs RIGHT (only counting edges to vertices < idx)
        # Edge (idx, u) with u < idx:
        #   if idx LEFT and u RIGHT -> +w
        #   if idx RIGHT and u LEFT -> +w
        add_left = 0
        add_right = 0
        for u, w in adj[idx]:
            if u < idx:
                if (left_mask >> u) & 1:
                    add_right += w
                else:
                    add_left += w

        # Try LEFT first (favors smaller lexicographic tuples on ties)
        dfs(idx + 1, left_mask | (1 << idx), cnt + 1, cur_cut + add_left)
        dfs(idx + 1, left_mask, cnt, cur_cut + add_right)

    dfs(1, 1, 1, 0)
    assert best_left is not None
    return f"{best_cut}|{','.join(str(v) for v in best_left)}"


def solve_congruence_matrix(cg):
    obs = cg["observations"][0]["json"]
    tables = obs["tables"]
    expected_sha = obs.get("answer_sha256")
    moduli = []
    vecs = []
    rng = random.Random(0)
    for tbl in tables:
        p = tbl["p"]
        rows = tbl["rows"]
        dim = len(rows[0]) - 1
        needed = len(rows) - 3
        found = None
        for _ in range(1000):
            sub = rng.sample(rows, dim)
            A = [r[:-1] for r in sub]
            b = [r[-1] for r in sub]
            sol = _solve_linear_mod(A, b, p)
            if sol is None:
                continue
            good = sum(
                1 for r in rows
                if sum(r[j] * sol[j] for j in range(dim)) % p == r[-1]
            )
            if good >= needed:
                found = sol
                break
        assert found is not None, f"Failed Congruence Matrix for p={p}"
        moduli.append(p)
        vecs.append(found)

    dim = len(vecs[0])
    out = []
    for j in range(dim):
        val, _ = crt(moduli, [v[j] for v in vecs])
        out.append(str(val))
    ans = ",".join(out)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Congruence Matrix SHA mismatch"
    return ans


def solve_packed_oracle(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    af = obs_by_name["assembler-fixtures.json"]["json"]
    ct = obs_by_name["compound-traces.json"]["json"]
    prog_raw = base64.b64decode(obs_by_name["program.bin"]["base64"])
    term_exp = bytes.fromhex(obs_by_name["terminal.json"]["json"]["exported"])

    fixtures = [(f["logical"], bytes.fromhex(f["packed"])) for f in af["fixtures"]]
    # Find for each serialized byte position s in 0..2: (logical field f, xor mask m)
    field_order = []
    masks = []
    for s in range(3):
        best = (-1, None)
        for f in range(3):
            counts = {}
            for log, pk in fixtures:
                m = pk[s] ^ log[f]
                counts[m] = counts.get(m, 0) + 1
            bm, bc = max(counts.items(), key=lambda kv: kv[1])
            if bc > best[0]:
                best = (bc, (f, bm))
        field_order.append(best[1][0])
        masks.append(best[1][1])
    assert len(set(field_order)) == 3

    def unpack_stream(raw):
        insts = []
        for pos in range(0, len(raw), 3):
            log = [0, 0, 0]
            for s in range(3):
                log[field_order[s]] = raw[pos + s] ^ masks[s]
            insts.append(log)
        return insts

    n_regs = ct["registers"]
    traces = []
    for tr in ct["traces"]:
        bef = bytes.fromhex(tr["before"])
        insts = unpack_stream(bytes.fromhex(tr["packed_stream"]))
        aft_exp = bytes.fromhex(tr["exported_after"])
        traces.append((bef, insts, aft_exp))

    # Recover export permutation perm[slot] = canon_idx
    votes = [{} for _ in range(n_regs)]
    for bef, insts, aft_exp in traces:
        touched = set()
        for op, a, b in insts:
            touched.add(a)
            if b < n_regs:
                touched.add(b)
        for i in range(n_regs):
            if i in touched:
                continue
            val = bef[i]
            slots = [j for j in range(n_regs) if aft_exp[j] == val]
            if len(slots) == 1:
                j = slots[0]
                votes[j][i] = votes[j].get(i, 0) + 1
    perm = [max(votes[j], key=votes[j].get) for j in range(n_regs)]
    assert len(set(perm)) == n_regs, f"Failed perm: {perm}"

    prog_insts = unpack_stream(prog_raw)
    all_ops = sorted({op for _, insts, _ in traces for op, _, _ in insts} | {op for op, _, _ in prog_insts})
    assert len(all_ops) == 7
    op_names = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]

    def apply_op(r, name, a, b):
        if name == "XOR":
            r[a] ^= b & 0xFF
        elif name == "ADD":
            r[a] = (r[a] + b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] + r[b]) & 0xFF
        elif name == "MUL":
            r[a] = (r[a] * (b | 1)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    def inv_op(r, name, a, b):
        if name == "XOR":
            r[a] ^= b & 0xFF
        elif name == "ADD":
            r[a] = (r[a] - b) & 0xFF
        elif name == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF if s else v
        elif name == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif name == "MIX":
            r[a] = (r[a] - r[b]) & 0xFF
        elif name == "MUL":
            m = b | 1
            r[a] = (r[a] * pow(m, -1, 256)) & 0xFF
        elif name == "XORMIX":
            r[a] ^= r[b]

    prep = []
    for bef, insts, aft_exp in traces:
        aft = bytearray(n_regs)
        for j, i in enumerate(perm):
            aft[i] = aft_exp[j]
        prep.append((bef, insts, bytes(aft)))
    prep.sort(key=lambda t: len(t[1]))

    possible = {op: set(op_names) for op in all_ops}
    for _, insts, _ in prep:
        for op, a, b in insts:
            if b >= n_regs or a == b:
                possible[op].discard("SWAP")
                possible[op].discard("MIX")
                possible[op].discard("XORMIX")
    for op, a, b in prog_insts:
        if b >= n_regs or a == b:
            possible[op].discard("SWAP")
            possible[op].discard("MIX")
            possible[op].discard("XORMIX")

    found_map = None
    for p_names in itertools.permutations(op_names):
        if not all(p_names[i] in possible[all_ops[i]] for i in range(7)):
            continue
        omap = {all_ops[i]: p_names[i] for i in range(7)}
        ok = True
        for bef, insts, aft in prep:
            r = bytearray(bef)
            for op, a, b in insts:
                apply_op(r, omap[op], a, b)
            if r != aft:
                ok = False
                break
        if ok:
            found_map = omap
            break
    assert found_map is not None, "Failed opcode map in Packed Oracle"

    r = bytearray(n_regs)
    for j, i in enumerate(perm):
        r[i] = term_exp[j]
    for op, a, b in reversed(prog_insts):
        inv_op(r, found_map[op], a, b)

    chk = bytearray(r)
    for op, a, b in prog_insts:
        apply_op(chk, found_map[op], a, b)
    assert bytes(chk[perm[j]] for j in range(n_regs)) == term_exp

    return (
        f"{r.hex()}"
        f"|{','.join(str(v) for v in field_order)}"
        f"|{','.join(str(v) for v in masks)}"
        f"|{','.join(str(v) for v in perm)}"
        f"|{','.join(f'{op}:{found_map[op]}' for op in sorted(found_map))}"
    )


def _solve_gf2_consistent(rows, rhs_list, m):
    pivots = {}
    for row_x, rhs in zip(rows, rhs_list):
        row = row_x | (rhs << m)
        while row:
            x = row & ((1 << m) - 1)
            if x == 0:
                if (row >> m) & 1:
                    return None
                break
            b = (x & -x).bit_length() - 1
            if b in pivots:
                row ^= pivots[b]
            else:
                pivots[b] = row
                break
    if len(pivots) < m:
        return None
    sol = 0
    for b in sorted(pivots, reverse=True):
        row = pivots[b]
        rhs = (row >> m) & 1
        other = (row & ((1 << m) - 1)) ^ (1 << b)
        val = rhs ^ ((other & sol).bit_count() & 1)
        if val:
            sol |= 1 << b
    return sol


def solve_triangular_function(cg):
    obs = cg["observations"][0]["json"]
    W = obs["width"]
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")

    # model[i] = (lin_mask_with_const_at_W, pair_or_None)
    # y_i ^ x_i == c_i ^ sum_{j<i} l_j x_j ^ (x_a & x_b if pair else 0)
    models = []
    for i in range(W):
        m = i + 1  # bits 0..i-1 are x_j, bit i is const 1
        if i < 2:
            rows = [(x & ((1 << i) - 1)) | (1 << i) for x, _ in probes]
            rhs = [((y ^ x) >> i) & 1 for x, y in probes]
            sol = _solve_gf2_consistent(rows, rhs, m)
            assert sol is not None, f"Failed Triangular bit {i}"
            models.append((sol, None))
        else:
            found = None
            base_rows = [(x & ((1 << i) - 1)) | (1 << i) for x, _ in probes]
            base_rhs = [((y ^ x) >> i) & 1 for x, y in probes]
            for a in range(i):
                for b in range(a + 1, i):
                    rhs = [r ^ (((x >> a) & 1) & ((x >> b) & 1)) for (x, _), r in zip(probes, base_rhs)]
                    sol = _solve_gf2_consistent(base_rows, rhs, m)
                    if sol is not None:
                        found = (sol, (a, b))
                        break
                if found:
                    break
            assert found is not None, f"Failed Triangular bit {i}"
            models.append(found)

    # Invert target word by word, bit 0..W-1
    out = bytearray()
    for y in target:
        x = 0
        for i in range(W):
            sol, pair = models[i]
            aug = (x & ((1 << i) - 1)) | (1 << i)
            extra = (((x >> pair[0]) & 1) & ((x >> pair[1]) & 1)) if pair else 0
            yi = (y >> i) & 1
            xi = yi ^ ((aug & sol).bit_count() & 1) ^ extra
            if xi:
                x |= 1 << i
        out.extend(x.to_bytes(W // 8, "little"))
    while out and out[-1] == 0:
        out.pop()
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Triangular Function SHA mismatch"
    return ans


def solve_carry_cipher(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")

    # Step 0: y_0 = a*x_0 + (b + S_0)
    # Step 1: y_1 = a*x_1 + (b + 3*S_0) + 5*x_0 + y_0
    # Wait: use 2 probes to get (a, c0=b+S0), then step 1 gives c1=b+3*S0
    A0 = [[xs[0], 1] for xs, _ in probes[:4]]
    r0 = [ys[0] for _, ys in probes[:4]]
    s0 = _solve_linear_mod(A0, r0, p)
    assert s0 is not None
    a, c0 = s0
    xs, ys = probes[0]
    c1 = (ys[1] - a * xs[1] - 5 * xs[0] - ys[0]) % p
    S0 = ((c1 - c0) * pow(2, -1, p)) % p
    b = (c0 - S0) % p
    # Verify on all probes
    for xs, ys in probes:
        S = S0
        for x, y in zip(xs, ys):
            assert (a * x + b + S) % p == y
            S = (3 * S + 5 * x + y) % p
    inv_a = pow(a, -1, p)
    S = S0
    out = []
    for y in target:
        x = ((y - b - S) * inv_a) % p
        out.append(x)
        S = (3 * S + 5 * x + y) % p
    ans = bytes(out).decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Carry Cipher SHA mismatch"
    return ans


def solve_prism_matrix(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cal = obs_by_name["calibration.json"]["json"]
    cap = obs_by_name["capture.json"]["json"]
    p = cal["modulus"]
    labels = cal["channel_labels"]
    dim = len(labels[0]["canonical"])

    # Recover perm[slot] = canon_idx
    perm = []
    for j in range(dim):
        votes = {}
        for row in labels:
            val = row["exported"][j]
            matches = [i for i, cv in enumerate(row["canonical"]) if cv == val]
            if len(matches) == 1:
                i = matches[0]
                votes[i] = votes.get(i, 0) + 1
        perm.append(max(votes, key=votes.get))
    assert len(set(perm)) == dim

    # Unpermute sample outputs
    samples = []
    for s in cal["samples"]:
        y = [0] * dim
        for j, i in enumerate(perm):
            y[i] = s["exported"][j]
        samples.append((s["id"], s["stimulus"], y))
    n = len(samples)
    faults = cal["sample_faults"]
    needed = n - faults
    rng = random.Random(0)

    A_mat = []
    b_vec = []
    for r in range(dim):
        found = None
        for _ in range(2000):
            sub = rng.sample(samples, dim + 1)
            M = [x[:] + [1] for _, x, _ in sub]
            rhs = [y[r] for _, _, y in sub]
            sol = _solve_linear_mod(M, rhs, p)
            if sol is None:
                continue
            good = sum(
                1 for _, x, y in samples
                if (sum(sol[j] * x[j] for j in range(dim)) + sol[dim]) % p == y[r]
            )
            if good >= needed:
                found = sol
                break
        assert found is not None, f"Prism Matrix failed row {r}"
        A_mat.append(found[:dim])
        b_vec.append(found[dim])

    bad_ids = sorted(
        sid for sid, x, y in samples
        if any((sum(A_mat[r][j] * x[j] for j in range(dim)) + b_vec[r]) % p != y[r] for r in range(dim))
    )
    assert len(bad_ids) == faults, f"Expected {faults} bad IDs, got {len(bad_ids)}"

    A_inv = _inv_matrix_mod(A_mat, p)
    alpha = cap["alphabet"]
    prev_y = cap["initial_feedback"]
    chars = []
    for blk in cap["blocks"]:
        y = [0] * dim
        for j, i in enumerate(perm):
            y[i] = blk[j]
        ym = [(y[j] - b_vec[j]) % p for j in range(dim)]
        x = [sum(A_inv[i][j] * ym[j] for j in range(dim)) % p for i in range(dim)]
        pt = [(x[i] - prev_y[i]) % p for i in range(dim)]
        chars.extend(alpha[v] for v in pt)
        prev_y = y
    msg = "".join(chars)
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == cap["crc32"], "Prism Matrix CRC mismatch"
    return f"{msg}|{','.join(bad_ids)}"


def _solve_linear_mod2k(A, b, mod):
    n = len(A)
    m = len(A[0])
    M = [[v % mod for v in row] + [b[i] % mod] for i, row in enumerate(A)]
    for col in range(m):
        piv = None
        for r in range(col, n):
            if M[r][col] & 1:
                piv = r
                break
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, mod)
        row_c = [(v * inv) % mod for v in M[col]]
        M[col] = row_c
        for r in range(n):
            if r != col and M[r][col] != 0:
                fac = M[r][col]
                M[r] = [(M[r][j] - fac * row_c[j]) % mod for j in range(m + 1)]
    return [M[i][m] % mod for i in range(m)]


def _inv_matrix_mod2k(M, mod):
    n = len(M)
    A = [[M[i][j] % mod for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if A[r][col] & 1:
                piv = r
                break
        assert piv is not None, "Matrix not invertible mod 2^k"
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], -1, mod)
        row_c = [(v * inv) % mod for v in A[col]]
        A[col] = row_c
        for r in range(n):
            if r != col and A[r][col] != 0:
                fac = A[r][col]
                A[r] = [(A[r][j] - fac * row_c[j]) % mod for j in range(2 * n)]
    return [row[n:] for row in A]


def solve_composite_ring_cipher(cg):
    obs = cg["observations"][0]["json"]
    mod = obs["modulus"]
    probes = obs["probes"]
    dim = len(probes[0][0])
    n = len(probes)
    expected_sha = obs.get("answer_sha256")
    rng = random.Random(0)

    A_mat = []
    b_vec = []
    for r in range(dim):
        found = None
        for _ in range(5000):
            sub = rng.sample(probes, dim + 1)
            M = [x[:] + [1] for x, _ in sub]
            rhs = [y[r] for _, y in sub]
            sol = _solve_linear_mod2k(M, rhs, mod)
            if sol is None:
                continue
            good = sum(
                1 for x, y in probes
                if (sum(sol[j] * x[j] for j in range(dim)) + sol[dim]) % mod == y[r]
            )
            if good >= n - 4:
                found = sol
                break
        assert found is not None, f"Composite-Ring Cipher failed row {r}"
        A_mat.append(found[:dim])
        b_vec.append(found[dim])

    A_inv = _inv_matrix_mod2k(A_mat, mod)
    out = bytearray()
    for y in obs["target"]:
        ym = [(y[j] - b_vec[j]) % mod for j in range(dim)]
        x = [sum(A_inv[i][j] * ym[j] for j in range(dim)) % mod for i in range(dim)]
        for v in x:
            out.extend(struct.pack(">H", v))
    while out and out[-1] == 0:
        out.pop()
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Composite-Ring Cipher SHA mismatch"
    return ans


def solve_polyform_foundry(cg):
    obs = cg["observations"][0]["json"]
    W = obs["width"]
    H = obs["height"]
    holes = {(x, y) for x, y in obs["holes"]}
    pieces = obs["pieces"]
    anchors = obs["anchors"]
    pids = sorted(pieces.keys())

    # Valid board cells bitmask (bit = y*W + x)
    board_mask = 0
    for y in range(H):
        for x in range(W):
            if (x, y) not in holes:
                board_mask |= 1 << (y * W + x)

    # All 8 D4 orientations normalized to min x=0, min y=0
    def orientations(cells):
        seen = set()
        res = []
        for sx in (1, -1):
            for sy in (1, -1):
                for swap in (False, True):
                    pts = []
                    for x, y in cells:
                        tx, ty = sx * x, sy * y
                        if swap:
                            tx, ty = ty, tx
                        pts.append((tx, ty))
                    mx = min(p[0] for p in pts)
                    my = min(p[1] for p in pts)
                    norm = tuple(sorted((p[0] - mx, p[1] - my) for p in pts))
                    if norm not in seen:
                        seen.add(norm)
                        res.append(norm)
        return res

    # Generate valid placements for each piece (must cover its anchor if present)
    p_placements = []
    for pid in pids:
        anc = tuple(anchors[pid]) if pid in anchors else None
        anc_bit = (1 << (anc[1] * W + anc[0])) if anc is not None else 0
        pl = []
        seen_m = set()
        for ori in orientations(pieces[pid]):
            ow = max(p[0] for p in ori) + 1
            oh = max(p[1] for p in ori) + 1
            for oy in range(H - oh + 1):
                for ox in range(W - ow + 1):
                    m = 0
                    ok = True
                    for dx, dy in ori:
                        gx, gy = ox + dx, oy + dy
                        if (gx, gy) in holes:
                            ok = False
                            break
                        m |= 1 << (gy * W + gx)
                    if ok and (anc_bit == 0 or (m & anc_bit)) and m not in seen_m:
                        seen_m.add(m)
                        pl.append(m)
        p_placements.append(pl)

    # Backtracking with MRV on pieces
    sol_masks = [0] * len(pids)

    def dfs(rem_pieces_mask, used_board):
        if rem_pieces_mask == 0:
            return used_board == board_mask
        # Pick piece with fewest legal placements
        best_pi = -1
        best_legal = None
        pm = rem_pieces_mask
        while pm:
            pi = (pm & -pm).bit_length() - 1
            pm &= pm - 1
            legal = [m for m in p_placements[pi] if not (m & used_board)]
            if not legal:
                return False
            if best_legal is None or len(legal) < len(best_legal):
                best_legal = legal
                best_pi = pi
                if len(legal) == 1:
                    break
        npm = rem_pieces_mask ^ (1 << best_pi)
        for m in best_legal:
            sol_masks[best_pi] = m
            if dfs(npm, used_board | m):
                return True
        return False

    assert dfs((1 << len(pids)) - 1, 0), "Polyform Foundry unsolvable"
    parts = []
    for pi, pid in enumerate(pids):
        m = sol_masks[pi]
        cells = []
        for y in range(H):
            for x in range(W):
                if (m >> (y * W + x)) & 1:
                    cells.append(f"{x}.{y}")
        parts.append(f"{pid}:{','.join(cells)}")
    return "|".join(parts)


def solve_perspective_survey(cg):
    from fractions import Fraction
    obs = cg["observations"][0]["json"]
    ctrl = [
        (x, y, Fraction(u), Fraction(v))
        for x, y, u, v in obs["control"]
    ]
    pu, pv = Fraction(obs["photograph"][0]), Fraction(obs["photograph"][1])
    expected_sha = obs.get("answer_sha256")
    mod = 1000000007

    def frac_mod(fr):
        return (fr.numerator * pow(fr.denominator, -1, mod)) % mod

    def eval_hom_exact(params, x, y):
        a, b, c, d, e, f, g, h = params
        den = g * x + h * y + 101
        if den == 0:
            return None
        return (Fraction(a * x + b * y + c, den), Fraction(d * x + e * y + f, den))

    rng = random.Random(0)
    found = None
    for _ in range(2000):
        sub = rng.sample(ctrl, 4)
        A = []
        rhs = []
        for x, y, u, v in sub:
            um, vm = frac_mod(u), frac_mod(v)
            # a*x + b*y + c - g*u*x - h*u*y = 101*u
            A.append([x % mod, y % mod, 1, 0, 0, 0, (-um * x) % mod, (-um * y) % mod])
            rhs.append((101 * um) % mod)
            # d*x + e*y + f - g*v*x - h*v*y = 101*v
            A.append([0, 0, 0, x % mod, y % mod, 1, (-vm * x) % mod, (-vm * y) % mod])
            rhs.append((101 * vm) % mod)
        sol = _solve_linear_mod(A, rhs, mod)
        if sol is None:
            continue
        signed = [val - mod if val > mod // 2 else val for val in sol]
        if any(abs(val) > 100000 for val in signed):
            continue
        good = sum(1 for x, y, u, v in ctrl if eval_hom_exact(signed, x, y) == (u, v))
        if good >= len(ctrl) - 5:
            found = signed
            break
    assert found is not None, "Perspective Survey failed"

    for x in range(1, 12):
        for y in range(1, 12):
            if eval_hom_exact(found, x, y) == (pu, pv):
                ans = f"{x},{y}"
                if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                    return ans
    raise RuntimeError("Perspective Survey target not found in [1,11]^2")


def solve_circular_multiplication(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    n = len(probes[0][0])
    expected_sha = obs.get("answer_sha256")

    # Solve y[i] = sum_k h[k] * x[(i - k) % n] mod p
    x0, y0 = probes[0]
    A = [[x0[(i - k) % n] for k in range(n)] for i in range(n)]
    h = _solve_linear_mod(A, y0, p)
    if h is None:
        # Stack multiple probes
        A = [[x[(i - k) % n] for k in range(n)] for x, _ in probes[:3] for i in range(n)]
        b = [y[i] for _, y in probes[:3] for i in range(n)]
        h = _solve_linear_mod(A, b, p)
    assert h is not None
    # Verify on all probes
    for x, y in probes:
        for i in range(n):
            assert sum(h[k] * x[(i - k) % n] for k in range(n)) % p == y[i]

    C = [[h[(i - j) % n] for j in range(n)] for i in range(n)]
    C_inv = _inv_matrix_mod(C, p)
    out = []
    for y in obs["target"]:
        x = [sum(C_inv[i][j] * y[j] for j in range(n)) % p for i in range(n)]
        out.extend(x)
    while out and out[-1] == 0:
        out.pop()
    ans = bytes(out).decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Circular Multiplication SHA mismatch"
    return ans


def solve_weighted_syntax(cg):
    obs = cg["observations"][0]["json"]
    symbols = obs["symbols"]
    terms = obs["terminals"]
    leaf_costs = obs["leaf_costs"]
    rules = obs["rules"]
    root = obs["root"]
    n = len(terms)

    # dp[i][j][sym] = (cost, tree_str)
    dp = [[{} for _ in range(n)] for _ in range(n)]
    for i in range(n):
        t = terms[i]
        for s in symbols:
            dp[i][i][s] = (leaf_costs[s][t], f"{s}({t})")

    for length in range(2, n + 1):
        for i in range(n - length + 1):
            j = i + length - 1
            best = {}
            for mid in range(i, j):
                left_d = dp[i][mid]
                right_d = dp[mid + 1][j]
                for par, lsym, rsym, rcost in rules:
                    if lsym in left_d and rsym in right_d:
                        lc, lt = left_d[lsym]
                        rc, rt = right_d[rsym]
                        nc = lc + rc + rcost
                        prev = best.get(par)
                        if prev is None or nc < prev[0]:
                            best[par] = (nc, f"{par}({lt},{rt})")
                        elif nc == prev[0]:
                            cand = f"{par}({lt},{rt})"
                            if cand < prev[1]:
                                best[par] = (nc, cand)
            dp[i][j] = best

    cost, tree = dp[0][n - 1][root]
    return f"{cost}|{tree}"


def solve_trellis_echo(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cap = obs_by_name["capture.json"]["json"]
    ke = obs_by_name["known-experiments.json"]["json"]
    mem = ke["memory"]
    n_ch = ke["output_channels"]
    mask_all = (1 << mem) - 1
    n_states = 1 << mem

    # Build (x, out_bits) pairs from training
    pairs = []
    for tr in ke["training"]:
        inp = tr["input"]
        out = tr["output"]
        hist = 0
        for t, ch_b in enumerate(inp):
            b = 1 if ch_b == "1" else 0
            x = (hist << 1) | b
            pairs.append((x, out[t * n_ch : (t + 1) * n_ch]))
            hist = x & mask_all

    # Recover (mask, pol) for each output channel
    masks = []
    pols = []
    for c in range(n_ch):
        best = (-1, None)
        for m in range(1, 1 << (mem + 1)):
            for pol in (0, 1):
                cnt = sum(
                    1 for x, ob in pairs
                    if (((x & m).bit_count() & 1) ^ pol) == (1 if ob[c] == "1" else 0)
                )
                if cnt > best[0]:
                    best = (cnt, (m, pol))
        masks.append(best[1][0])
        pols.append(best[1][1])

    # Precompute emission table for each x in 0..(2^(mem+1)-1)
    emits = []
    for x in range(1 << (mem + 1)):
        emits.append([((x & masks[c]).bit_count() & 1) ^ pols[c] for c in range(n_ch)])

    # Viterbi decoding
    enc = cap["encoded"]
    n_steps = len(enc) // n_ch
    INF = 10**9
    dp = [INF] * n_states
    dp[0] = 0
    bt_prev = []
    bt_bit = []
    for t in range(n_steps):
        obs_bits = [1 if enc[t * n_ch + c] == "1" else 0 for c in range(n_ch)]
        ndp = [INF] * n_states
        prev_s = [0] * n_states
        in_b = [0] * n_states
        for s in range(n_states):
            d = dp[s]
            if d >= INF:
                continue
            for b in (0, 1):
                x = (s << 1) | b
                ns = x & mask_all
                em = emits[x]
                cost = d + sum(1 for c in range(n_ch) if em[c] != obs_bits[c])
                if cost < ndp[ns]:
                    ndp[ns] = cost
                    prev_s[ns] = s
                    in_b[ns] = b
        dp = ndp
        bt_prev.append(prev_s)
        bt_bit.append(in_b)

    # Traceback from state 0
    s = 0
    bits = []
    for t in range(n_steps - 1, -1, -1):
        bits.append(bt_bit[t][s])
        s = bt_prev[t][s]
    bits.reverse()

    tail = cap["tail_bits"]
    data_bits = bits[:-tail] if tail else bits
    raw = bytearray()
    for i in range(0, len(data_bits), 8):
        byte = 0
        for k in range(8):
            byte = (byte << 1) | data_bits[i + k]
        raw.append(byte)
    assert len(raw) == cap["payload_bytes"]
    msg = bytes(raw[:-4])
    crc = struct.unpack(">I", raw[-4:])[0]
    assert (zlib.crc32(msg) & 0xFFFFFFFF) == crc, "Trellis Echo CRC mismatch"
    return (
        f"{msg.decode('ascii')}"
        f"|{','.join(str(m) for m in masks)}"
        f"|{''.join(str(p) for p in pols)}"
    )


def solve_clockwork_labyrinth(cg):
    import heapq
    lab = cg["observations"][0]["json"]
    grid = lab["rows"]
    H = len(grid)
    W = len(grid[0])
    limit = lab["time_limit"]

    start = target = None
    for r in range(H):
        for c in range(W):
            if grid[r][c] == "S":
                start = (r, c)
            elif grid[r][c] == "X":
                target = (r, c)

    # Compact state: (r, c, keys, doors, sw, tmod5)
    # keys/doors bit 0..2 for a/b/c, A/B/C
    # sw bit 0..3 for 1/2/3/4
    init_state = (start[0], start[1], 0, 0, 0, 0)
    # Dijkstra with priority (dist, move_str)
    dist = {init_state: 0}
    best_path = {init_state: ""}
    pq = [(0, "", init_state)]
    moves = [("D", 1, 0), ("L", 0, -1), ("R", 0, 1), ("U", -1, 0), ("W", 0, 0)]

    while pq:
        d, path, st = heapq.heappop(pq)
        if d > limit:
            break
        if d > dist[st] or (d == dist[st] and path > best_path[st]):
            continue
        r, c, keys, doors, sw, tmod = st
        if (r, c) == target and doors == 7 and sw == 15:
            return f"{d}|{path}"
        for mv, dr, dc in moves:
            if mv == "W":
                nd = d + 1
                if nd > limit:
                    continue
                nst = (r, c, keys, doors, sw, nd % 5)
            else:
                nr, nc = r + dr, c + dc
                if not (0 <= nr < H and 0 <= nc < W):
                    continue
                ch = grid[nr][nc]
                if ch == "#":
                    continue
                step = 3 if ch == "~" else 1
                nd = d + step
                if nd > limit:
                    continue
                nkeys, ndoors, nsw = keys, doors, sw
                if ch == "!":
                    if sw != 15:
                        continue
                elif ch == "%":
                    if (sw & 5) != 5:
                        continue
                elif ch == "?":
                    if (nd % 5) not in (0, 1):
                        continue
                elif ch in "abc":
                    bi = ord(ch) - ord("a")
                    if not ((keys >> bi) & 1) and not ((doors >> bi) & 1):
                        nkeys |= 1 << bi
                elif ch in "ABC":
                    bi = ord(ch) - ord("A")
                    if not ((doors >> bi) & 1):
                        if not ((keys >> bi) & 1):
                            continue
                        nkeys ^= 1 << bi
                        ndoors |= 1 << bi
                elif ch in "1234":
                    bi = ord(ch) - ord("1")
                    nsw ^= 1 << bi
                elif ch == "X":
                    if ndoors != 7 or nsw != 15 or nkeys != 0:
                        continue
                nst = (nr, nc, nkeys, ndoors, nsw, nd % 5)
            np = path + mv
            pd = dist.get(nst)
            if pd is None or nd < pd or (nd == pd and np < best_path[nst]):
                dist[nst] = nd
                best_path[nst] = np
                heapq.heappush(pq, (nd, np, nst))
    raise RuntimeError("Clockwork Labyrinth unsolvable within time limit")


def solve_integer_lifts(cg):
    obs = cg["observations"][0]["json"]
    cells = [int(x) for x in obs["terminal"]]
    for i, j, c in reversed(obs["operations"]):
        cells[i] -= c * cells[j] * cells[j]
    ans = ",".join(str(x) for x in cells)
    expected_sha = obs.get("answer_sha256")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Integer Lifts SHA mismatch"
    return ans


def _bwt_inverse(L, primary):
    n = len(L)
    # Build LF-mapping: stable sort (byte, orig_idx)
    order = sorted(range(n), key=lambda i: (L[i], i))
    res = bytearray(n)
    idx = primary
    for k in range(n):
        idx = order[idx]
        res[k] = L[idx]
    return bytes(res)


def solve_textile_codec(cg):
    from collections import Counter
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["archive-card.json"]["json"]
    cal = obs_by_name["codec-calibration.json"]["json"]
    n_parts = card["parts"]
    term_crc = card["terminal_crc32"]
    exp_sha = card["archive_sha256"]

    # Recover initial MTF table via majority vote
    init_mtf = [0] * len(cal["possible_characters"])
    for w in cal["witnesses"]:
        val, cnt = Counter(w["observations"]).most_common(1)[0]
        assert cnt >= 3
        init_mtf[w["index"]] = val

    # Decode all valid weave files
    by_parent = {}  # parent_tag -> list of (idx_num, pcrc, msg_bytes)
    seen = set()
    for name, o in obs_by_name.items():
        if not name.startswith("weaves/"):
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) < 7:
            continue
        pcrc, size, ptag = struct.unpack_from(">IHB", raw, 0)
        body = raw[7:]
        if len(body) % 2 != 0:
            continue
        # RLE decode
        idxs = []
        ok = True
        for i in range(0, len(body), 2):
            cnt, ix = body[i], body[i + 1]
            if cnt == 0 or ix >= len(init_mtf):
                ok = False
                break
            idxs.extend([ix] * cnt)
        if not ok or len(idxs) != size:
            continue
        # MTF decode
        tbl = list(init_mtf)
        L = bytearray(size)
        for k, ix in enumerate(idxs):
            ch = tbl.pop(ix)
            tbl.insert(0, ch)
            L[k] = ch
        L = bytes(L)
        # Try all primary rows
        for prim in range(size):
            pt = _bwt_inverse(L, prim)
            if (zlib.crc32(pt) & 0xFFFFFFFF) != pcrc:
                continue
            if len(pt) >= 3 and pt[2] == ord("|") and pt[:2].isdigit():
                key = (ptag, pcrc, pt)
                if key not in seen:
                    seen.add(key)
                    idx_num = int(pt[:2].decode("ascii"))
                    by_parent.setdefault(ptag, []).append((idx_num, pcrc, pt[3:]))

    def dfs(pos, ptag, chain):
        if pos == n_parts:
            if chain[-1][0] != term_crc:
                return None
            full = b"".join(x[1] for x in chain)
            if hashlib.sha256(full).hexdigest() == exp_sha:
                return full
            return None
        for idx_num, pcrc, msg in by_parent.get(ptag, ()):
            if idx_num != pos:
                continue
            chain.append((pcrc, msg))
            ans = dfs(pos + 1, pcrc & 0xFF, chain)
            if ans is not None:
                return ans
            chain.pop()
        return None

    full = dfs(0, 0, [])
    assert full is not None, "Textile Codec chain not found"
    return full.decode("ascii")


def solve_parity_coupled_permutation(cg):
    obs = cg["observations"][0]["json"]
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")
    W = 32
    n = len(probes)
    xs = [p[0] | (1 << W) for p in probes]
    ys = [p[1] for p in probes]
    rng = random.Random(0)

    row_masks = []
    const_vec = 0
    for j in range(W):
        found = None
        for _ in range(1000):
            idxs = rng.sample(range(n), W + 1)
            rows = [xs[i] for i in idxs]
            rhs = 0
            for k, i in enumerate(idxs):
                if (ys[i] >> j) & 1:
                    rhs |= 1 << k
            sol = _solve_gf2_bitmask(rows, rhs, W + 1)
            if sol is None:
                continue
            good = sum(
                1 for i in range(n)
                if ((xs[i] & sol).bit_count() & 1) == ((ys[i] >> j) & 1)
            )
            if good >= n - 17:
                found = sol
                break
        assert found is not None, f"PCP failed bit {j}"
        row_masks.append(found & ((1 << W) - 1))
        if (found >> W) & 1:
            const_vec |= 1 << j

    inv_rows = _inv_gf2_matrix(row_masks, W)
    out = bytearray()
    for y in target:
        ym = y ^ const_vec
        x = 0
        for i in range(W):
            if (ym & inv_rows[i]).bit_count() & 1:
                x |= 1 << i
        out.extend(struct.pack("<I", x))
    while out and out[-1] == 0:
        out.pop()
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "PCP SHA mismatch"
    return ans


def solve_twofold_inventory(cg):
    obs = cg["observations"][0]["json"]
    items = sorted(obs["items"], key=lambda it: it["id"])
    t_mass = obs["total_mass"]
    t_flux = obs["total_flux"]
    cc = tuple(obs["class_counts"])
    n_cls = len(cc)
    n = len(items)

    # Split items into two halves of ~equal size
    mid = n // 2
    left_items = items[:mid]
    right_items = items[mid:]

    # Build left table keyed by (class_counts_tuple, mass) -> list of (flux, mask)
    left_max_cc = [0] * n_cls
    for it in left_items:
        left_max_cc[it["class"]] += 1
    right_max_cc = [0] * n_cls
    for it in right_items:
        right_max_cc[it["class"]] += 1

    # Enumerate valid subsets of a half given min/max per class
    left = {}
    def enum_left(idx, counts, mass, flux, mask):
        if idx == len(left_items):
            left.setdefault((tuple(counts), mass), []).append((flux, mask))
            return
        it = left_items[idx]
        c = it["class"]
        # Exclude
        enum_left(idx + 1, counts, mass, flux, mask)
        # Include if doesn't exceed cc[c] and mass <= t_mass
        if counts[c] + 1 <= cc[c] and mass + it["mass"] <= t_mass:
            counts[c] += 1
            enum_left(idx + 1, counts, mass + it["mass"], flux + it["flux"], mask | (1 << idx))
            counts[c] -= 1

    enum_left(0, [0] * n_cls, 0, 0, 0)

    def enum_right(idx, counts, mass, flux, mask):
        if idx == len(right_items):
            need_cc = tuple(cc[c] - counts[c] for c in range(n_cls))
            key = (need_cc, t_mass - mass)
            if key in left:
                need_f = t_flux - flux
                for lf, lm in left[key]:
                    if lf == need_f:
                        return lm | (mask << mid)
            return None
        it = right_items[idx]
        c = it["class"]
        # Include
        if counts[c] + 1 <= cc[c] and mass + it["mass"] <= t_mass:
            counts[c] += 1
            res = enum_right(idx + 1, counts, mass + it["mass"], flux + it["flux"], mask | (1 << idx))
            counts[c] -= 1
            if res is not None:
                return res
        # Exclude
        return enum_right(idx + 1, counts, mass, flux, mask)

    full = enum_right(0, [0] * n_cls, 0, 0, 0)
    assert full is not None, "Twofold Inventory not found"
    ids = [items[i]["id"] for i in range(n) if (full >> i) & 1]
    return ",".join(ids)


def solve_sable_grammar(cg):
    from collections import Counter
    obs = cg["observations"][0]["json"]
    examples = obs["examples"]
    queries = obs["queries"]

    def lcp(strs):
        if not strs:
            return ""
        s = min(strs, key=len)
        for i in range(len(s)):
            if any(x[i] != s[i] for x in strs):
                return s[:i]
        return s

    def lcs(strs):
        return lcp([x[::-1] for x in strs])[::-1]

    # Identify tense word-order and affixes by finding which word position shares a common suffix/prefix per tense
    tenses = sorted({e["gloss"][5] for e in examples})
    tense_info = {}  # tense -> (v_pos, v_suf, s_pos, o_pos)
    all_s_words = []
    all_o_words = []
    # First find role prefixes across all examples (try position matching with tense)
    for t in tenses:
        sub = [e for e in examples if e["gloss"][5] == t]
        toks = [e["utterance"].split() for e in sub]
        pos_lcp = [lcp([tk[p] for tk in toks]) for p in range(3)]
        pos_lcs = [lcs([tk[p] for tk in toks]) for p in range(3)]
        # Verb position is the one with a nonempty common suffix (and empty prefix)
        v_pos = max(range(3), key=lambda p: (len(pos_lcs[p]), -len(pos_lcp[p])))
        tense_info[t] = (v_pos, pos_lcs[v_pos])

    # Identify which of the remaining 2 positions is subject vs object by matching stem correlation with gloss[0] vs gloss[3]
    role_pref = {}
    s_pos_by_tense = {}
    o_pos_by_tense = {}
    for t in tenses:
        sub = [e for e in examples if e["gloss"][5] == t]
        toks = [e["utterance"].split() for e in sub]
        v_pos, _ = tense_info[t]
        others = [p for p in range(3) if p != v_pos]
        # Score how cleanly position p predicts gloss[0] (subject) vs gloss[3] (object) using prefix-stripped words
        p_lcps = {p: lcp([tk[p] for tk in toks]) for p in others}
        def purity(p, gidx):
            groups = {}
            for tk, e in zip(toks, sub):
                g = e["gloss"][gidx]
                if g == "?":
                    continue
                groups.setdefault(tk[p], set()).add(g)
            # Smaller average set size is better; ideally 1.0
            return sum(1 for v in groups.values() if len(v) == 1) / max(1, len(groups))
        score_a = purity(others[0], 0) + purity(others[1], 3)
        score_b = purity(others[0], 3) + purity(others[1], 0)
        if score_a >= score_b:
            sp, op = others[0], others[1]
        else:
            sp, op = others[1], others[0]
        s_pos_by_tense[t] = sp
        o_pos_by_tense[t] = op
        all_s_words.extend(tk[sp] for tk in toks)
        all_o_words.extend(tk[op] for tk in toks)

    s_pref = lcp(all_s_words)
    o_pref = lcp(all_o_words)

    # Number suffixes: check lcs of all 'one' nouns and 'many' nouns (after stripping s_pref/o_pref)
    one_words = []
    many_words = []
    for e in examples:
        t = e["gloss"][5]
        tk = e["utterance"].split()
        sw = tk[s_pos_by_tense[t]][len(s_pref):]
        ow = tk[o_pos_by_tense[t]][len(o_pref):]
        (one_words if e["gloss"][1] == "one" else many_words).append(sw)
        (one_words if e["gloss"][4] == "one" else many_words).append(ow)
    one_suf = lcs(one_words)
    many_suf = lcs(many_words)

    def strip_noun_suf(w):
        if w.endswith(one_suf) and not w.endswith(many_suf):
            return w[: -len(one_suf)], "one"
        if w.endswith(many_suf) and not w.endswith(one_suf):
            return w[: -len(many_suf)], "many"
        # Disambiguate if both match by length
        if w.endswith(many_suf):
            return w[: -len(many_suf)], "many"
        if w.endswith(one_suf):
            return w[: -len(one_suf)], "one"
        raise ValueError(f"Unknown noun suffix: {w}")

    # Build dictionaries: (stem, num) -> noun, and stem -> noun (fallback), and verb_stem -> verb
    noun_by_stem_num = {}
    noun_by_stem = {}
    verb_by_stem = {}
    tense_by_suf = {v_suf: t for t, (_, v_suf) in tense_info.items()}

    for e in examples:
        g = e["gloss"]
        t = g[5]
        tk = e["utterance"].split()
        v_pos, v_suf = tense_info[t]
        vw = tk[v_pos]
        v_stem = vw[: -len(v_suf)] if v_suf else vw
        if g[2] != "?":
            verb_by_stem[v_stem] = g[2]
        for pos, g_noun, g_num, pref in (
            (s_pos_by_tense[t], g[0], g[1], s_pref),
            (o_pos_by_tense[t], g[3], g[4], o_pref),
        ):
            stem, num = strip_noun_suf(tk[pos][len(pref):])
            if g_noun != "?" and g_num != "?":
                noun_by_stem_num[(stem, num)] = g_noun
                noun_by_stem[stem] = g_noun

    out = []
    for q in queries:
        tk = q.split()
        # Identify verb, subject, object by prefix
        s_tok = o_tok = v_tok = None
        for w in tk:
            if w.startswith(s_pref):
                s_tok = w
            elif w.startswith(o_pref):
                o_tok = w
            else:
                v_tok = w
        assert s_tok and o_tok and v_tok, f"Bad query parse: {q}"
        t = None
        v_stem = None
        for suf, tn in sorted(tense_by_suf.items(), key=lambda kv: -len(kv[0])):
            if v_tok.endswith(suf):
                t = tn
                v_stem = v_tok[: -len(suf)]
                break
        assert t is not None, f"Unknown tense for {v_tok}"
        s_stem, s_num = strip_noun_suf(s_tok[len(s_pref):])
        o_stem, o_num = strip_noun_suf(o_tok[len(o_pref):])
        s_noun = noun_by_stem_num.get((s_stem, s_num)) or noun_by_stem[s_stem]
        o_noun = noun_by_stem_num.get((o_stem, o_num)) or noun_by_stem[o_stem]
        verb = verb_by_stem[v_stem]
        out.append(f"{s_noun}-{s_num}-{verb}-{o_noun}-{o_num}-{t}".lower())
    return "|".join(out)


def solve_field_of_mirrors(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    bench = obs_by_name["bench.json"]["json"]
    mirrors = obs_by_name["mirrors.json"]["json"]

    rtests = bench["register_tests"]
    rfaults = bench["register_faults"]
    p_lo, p_hi = bench["prime_interval"]
    # Find prime p by pairwise GCD
    vals = [a * b + c - r for a, b, c, r in rtests]
    cand_p = set()
    for i in range(len(vals)):
        for j in range(i + 1, len(vals)):
            g = math.gcd(vals[i], vals[j])
            if p_lo <= g <= p_hi:
                cand_p.add(g)
    p = None
    for cp in sorted(cand_p):
        if sum(1 for a, b, c, r in rtests if (a * b + c) % cp == r) == len(rtests) - rfaults:
            p = cp
            break
    assert p is not None, "Field of Mirrors prime not found"

    # Recover (gain, bias) from tag_calibration: tag = gain * x + bias mod p
    tc = bench["tag_calibration"]
    tfaults = bench["tag_faults"]
    needed_t = len(tc) - tfaults
    gain = bias = None
    for i in range(len(tc)):
        x1, t1 = tc[i]
        for j in range(i + 1, len(tc)):
            x2, t2 = tc[j]
            dx = (x1 - x2) % p
            if dx == 0:
                continue
            g = ((t1 - t2) * pow(dx, -1, p)) % p
            if g == 0:
                continue
            b = (t1 - g * x1) % p
            if sum(1 for x, t in tc if (g * x + b) % p == t) >= needed_t:
                gain, bias = g, b
                break
        if gain is not None:
            break
    assert gain is not None, "Field of Mirrors tag calibration failed"

    inv_gain = pow(gain, -1, p)
    d = mirrors["degree"]
    e = mirrors["corrupted_pairs"]
    rows = mirrors["rows"]
    xs = [((r["tag"] - bias) * inv_gain) % p for r in rows]
    Ss = [(r["pair"][0] + r["pair"][1]) % p for r in rows]
    Rs = [(r["pair"][0] * r["pair"][1]) % p for r in rows]

    S_poly = _bw_decode_mod(xs, Ss, d, e, p)
    assert S_poly is not None, "Field of Mirrors BW failed"
    inliers = [i for i in range(len(rows)) if _eval_poly_mod(S_poly, xs[i], p) == Ss[i]]
    bad_xs = sorted(xs[i] for i in range(len(rows)) if _eval_poly_mod(S_poly, xs[i], p) != Ss[i])
    assert len(bad_xs) == e

    need = 2 * d + 1
    sub = inliers[:need]
    A = [[pow(xs[i], j, p) for j in range(need)] for i in sub]
    b = [Rs[i] for i in sub]
    R_poly = _solve_linear_mod(A, b, p)
    assert R_poly is not None
    for i in inliers:
        assert _eval_poly_mod(R_poly, xs[i], p) == Rs[i]

    S2 = _poly_mul_mod(S_poly, S_poly, p)
    R4 = [(4 * c) % p for c in R_poly]
    D = _poly_sub_mod(S2, R4, p)
    W = _poly_sqrt_mod(D, p)
    inv2 = pow(2, -1, p)
    P = [((s + w) * inv2) % p for s, w in zip(S_poly, W)]
    Q = [((s - w) * inv2) % p for s, w in zip(S_poly, W)]
    if Q < P:
        P, Q = Q, P
    return (
        f"{p},{gain},{bias}"
        f"|{','.join(str(c) for c in P)}"
        f"|{','.join(str(c) for c in Q)}"
        f"|{','.join(str(x) for x in bad_xs)}"
    )


def solve_exponent_ledger(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    order = p - 1
    cal = obs["calibration"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")

    # Build discrete log map for base (all calibration bases are likely the same)
    inv_exps = []
    cache_dlog = {}
    for base, val in cal:
        if base not in cache_dlog:
            tbl = {}
            cur = 1
            for e in range(order):
                if e & 1:
                    tbl[cur] = e
                cur = (cur * base) % p
            cache_dlog[base] = tbl
        e = cache_dlog[base][val]
        inv_exps.append(pow(e, -1, order))

    n_ch = len(inv_exps)
    out = bytes(pow(v, inv_exps[j % n_ch], p) for j, v in enumerate(target))
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Exponent Ledger SHA mismatch"
    return ans


def _parse_ppm(raw):
    pos = 0
    tokens = []
    while len(tokens) < 4:
        while pos < len(raw) and raw[pos] in b" \t\r\n":
            pos += 1
        if raw[pos] == ord("#"):
            while pos < len(raw) and raw[pos] != ord("\n"):
                pos += 1
            continue
        start = pos
        while pos < len(raw) and raw[pos] not in b" \t\r\n":
            pos += 1
        tokens.append(raw[start:pos])
    assert tokens[0] == b"P6"
    w, h = int(tokens[1]), int(tokens[2])
    px = raw[pos + 1 :]
    return w, h, px


def solve_mosaic_of_salt(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["mural-card.json"]["json"]
    N = card["size"]
    anchor_id = card["anchor"]
    thresh = card["threshold"]

    tiles = {}  # id -> (edges_4_clockwise, dark_4)
    for name, o in obs_by_name.items():
        if not name.startswith("tiles/"):
            continue
        tid = name.split("/")[-1].rsplit(".", 1)[0]
        w, h, px = _parse_ppm(base64.b64decode(o["base64"]))
        def rgb(x, y):
            i = (y * w + x) * 3
            return (px[i], px[i + 1], px[i + 2])
        # Clockwise edges of non-corner pixels
        e_top = [rgb(x, 0) for x in range(1, w - 1)]
        e_right = [rgb(w - 1, y) for y in range(1, h - 1)]
        e_bot = [rgb(x, h - 1) for x in range(w - 2, 0, -1)]
        e_left = [rgb(0, y) for y in range(h - 2, 0, -1)]
        edges = (e_top, e_right, e_bot, e_left)
        dark = tuple(all(c <= 6 for p in e for c in p) for e in edges)
        tiles[tid] = (edges, dark)

    tids = sorted(tiles.keys())
    tidx = {t: i for i, t in enumerate(tids)}
    M = len(tids)

    def edge_dist(e1, e2):
        # reverse second edge
        s = 0
        for p1, p2 in zip(e1, reversed(e2)):
            s += abs(p1[0] - p2[0]) + abs(p1[1] - p2[1]) + abs(p1[2] - p2[2])
            if s > thresh:
                return s
        return s

    # Precompute dark flags and oriented edge lists
    # State o = (tile_i, k) -> oriented edge d is orig edge (d - k) % 4
    dark_o = {}
    edge_o = {}
    for i, tid in enumerate(tids):
        edges, dark = tiles[tid]
        for k in range(4):
            dark_o[(i, k)] = tuple(dark[(d - k) % 4] for d in range(4))
            edge_o[(i, k)] = tuple(edges[(d - k) % 4] for d in range(4))

    # Precompute compatible right neighbors: right_compat[(i, k)] = list of (j, l)
    # Also down_compat[(i, k)] = list of (j, l)
    # And exact pair lookup for (top, left)
    # Two dark edges may never face each other
    right_ok = {}
    down_ok = {}
    for i in range(M):
        for k in range(4):
            er = edge_o[(i, k)][1]
            eb = edge_o[(i, k)][2]
            dr = dark_o[(i, k)][1]
            db = dark_o[(i, k)][2]
            ro = []
            do = []
            if not dr:
                for j in range(M):
                    if j == i:
                        continue
                    for l in range(4):
                        if not dark_o[(j, l)][3]:
                            if edge_dist(er, edge_o[(j, l)][3]) <= thresh:
                                ro.append((j, l))
            if not db:
                for j in range(M):
                    if j == i:
                        continue
                    for l in range(4):
                        if not dark_o[(j, l)][0]:
                            if edge_dist(eb, edge_o[(j, l)][0]) <= thresh:
                                do.append((j, l))
            right_ok[(i, k)] = set(ro)
            down_ok[(i, k)] = set(do)

    # Filter candidates by dark edge position (border vs interior)
    grid = [[None] * N for _ in range(N)]
    used = [False] * M

    anc_i = tidx[anchor_id]
    anc_ks = [k for k in range(4) if dark_o[(anc_i, k)][0] and dark_o[(anc_i, k)][3] and not dark_o[(anc_i, k)][1] and not dark_o[(anc_i, k)][2]]
    assert len(anc_ks) == 1, f"Ambiguous anchor orientation: {anc_ks}"
    grid[0][0] = (anc_i, anc_ks[0])
    used[anc_i] = True

    def cell_ok_dark(st, r, c):
        d = dark_o[st]
        if (r == 0) != d[0]:
            return False
        if (c == N - 1) != d[1]:
            return False
        if (r == N - 1) != d[2]:
            return False
        if (c == 0) != d[3]:
            return False
        return True

    def dfs(pos):
        if pos == N * N:
            return True
        r, c = divmod(pos, N)
        if r == 0:
            cands = right_ok[grid[r][c - 1]]
        elif c == 0:
            cands = down_ok[grid[r - 1][c]]
        else:
            cands = right_ok[grid[r][c - 1]] & down_ok[grid[r - 1][c]]
        for st in cands:
            ti = st[0]
            if used[ti]:
                continue
            if not cell_ok_dark(st, r, c):
                continue
            used[ti] = True
            grid[r][c] = st
            if dfs(pos + 1):
                return True
            used[ti] = False
            grid[r][c] = None
        return False

    assert dfs(1), "Mosaic of Salt unsolvable"
    return ",".join(f"{tids[grid[r][c][0]]}:{grid[r][c][1]}" for r in range(N) for c in range(N))


def solve_signed_road_register(cg):
    obs = cg["observations"][0]["json"]
    constraints = obs["constraints"]
    expected_sha = obs.get("answer_sha256")
    nodes = sorted({a for a, _, _ in constraints} | {b for _, b, _ in constraints})
    n_nodes = len(nodes)
    needed = len(constraints) - 6
    rng = random.Random(0)

    # Randomized spanning-tree RANSAC (6 bad out of ~89 edges -> high prob tree is clean)
    for _ in range(5000):
        edges = list(constraints)
        rng.shuffle(edges)
        parent = {u: u for u in nodes}
        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        adj = {u: [] for u in nodes}
        used = 0
        for a, b, d in edges:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb
                adj[a].append((b, d))
                adj[b].append((a, -d))
                used += 1
                if used == n_nodes - 1:
                    break
        if used < n_nodes - 1:
            continue
        pos = {nodes[0]: 0}
        stack = [nodes[0]]
        while stack:
            u = stack.pop()
            for v, d in adj[u]:
                if v not in pos:
                    pos[v] = pos[u] + d
                    stack.append(v)
        good = sum(1 for a, b, d in constraints if pos[b] - pos[a] == d)
        if good >= needed:
            order = sorted(nodes, key=lambda u: pos[u])
            ans = ",".join(order)
            if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                return ans
    raise RuntimeError("Signed Road Register failed")


def solve_unwritten_parities(cg):
    obs = cg["observations"][0]["json"]
    W = obs["width"]
    N = W * W
    known = {int(k): v for k, v in obs["known"].items()}
    missing = [i for i in range(N) if i not in known]
    miss_idx = {cell: i for i, cell in enumerate(missing)}
    m = len(missing)

    rows = []
    rhs = []
    for eq in obs["parities"]:
        idxs = eq["indices"] if "indices" in eq else eq["cells"]
        val = eq["parity"] if "parity" in eq else eq["value"]
        rmask = 0
        rval = val
        for cell in idxs:
            if cell in known:
                rval ^= known[cell]
            else:
                rmask |= 1 << miss_idx[cell]
        rows.append(rmask)
        rhs.append(rval)

    sol = _solve_gf2_consistent(rows, rhs, m)
    assert sol is not None, "Unwritten Parities GF(2) failed"
    grid = [0] * N
    for cell, v in known.items():
        grid[cell] = v
    for i, cell in enumerate(missing):
        grid[cell] = (sol >> i) & 1
    ans = "".join(str(v) for v in grid)
    assert (zlib.crc32(ans.encode("ascii")) & 0xFFFFFFFF) == obs["checksum"], "Unwritten Parities CRC mismatch"
    return ans


def solve_phase_mesh(cg):
    from collections import Counter
    obs = cg["observations"][0]["json"]
    p = obs["modulus"]
    anc_id, anc_val = obs["anchor"]
    nodes = obs["nodes"]
    readings = obs["readings"]
    faults = obs["faults"]

    # diff[(u, v)] = (phase[v] - phase[u]) % p
    diff = {}
    for r in readings:
        a, b, d = r["a"], r["b"], r["delta"]
        diff[(a, b)] = d % p
        diff[(b, a)] = (-d) % p

    phases = {anc_id: anc_val % p}
    for v in nodes:
        if v == anc_id:
            continue
        votes = Counter()
        for k in nodes:
            if k == anc_id or k == v:
                continue
            votes[(anc_val + diff[(anc_id, k)] + diff[(k, v)]) % p] += 1
        phases[v] = votes.most_common(1)[0][0]

    bad_ids = sorted(
        r["id"] for r in readings
        if (phases[r["b"]] - phases[r["a"]]) % p != r["delta"] % p
    )
    assert len(bad_ids) == faults, f"Phase Mesh bad count {len(bad_ids)} != {faults}"
    return f"{','.join(str(phases[u]) for u in nodes)}|{','.join(bad_ids)}"


def solve_hidden_dendrite(cg):
    from collections import Counter
    obs = cg["observations"][0]["json"]
    leaves = obs["leaves"]
    reps = obs["replicates"]

    pair_votes = {}
    for a, b, h in reps:
        k = (a, b) if a < b else (b, a)
        pair_votes.setdefault(k, Counter())[h] += 1

    dist = {}
    for (a, b), cnt in pair_votes.items():
        val, c = cnt.most_common(1)[0]
        dist[(a, b)] = dist[(b, a)] = val

    # Agglomerative clustering by increasing height
    clusters = {l: [l] for l in leaves}
    merges = []
    # Collect distinct heights in order
    all_pairs = sorted(
        ((dist[(leaves[i], leaves[j])], leaves[i], leaves[j])
         for i in range(len(leaves)) for j in range(i + 1, len(leaves)))
    )
    owner = {l: l for l in leaves}
    for h, a, b in all_pairs:
        ca, cb = owner[a], owner[b]
        if ca == cb:
            continue
        # Verify all cross-pairs have height h
        for x in clusters[ca]:
            for y in clusters[cb]:
                assert dist[(x, y)] == h, f"Ultrametric violation: {dist[(x, y)]} != {h}"
        merged = sorted(clusters[ca] + clusters[cb])
        merges.append((h, merged))
        new_id = merged[0]
        del clusters[ca]
        del clusters[cb]
        clusters[new_id] = merged
        for x in merged:
            owner[x] = new_id

    merges.sort(key=lambda m: m[0])
    assert len(merges) == len(leaves) - 1
    return ";".join(f"{h}:{','.join(ms)}" for h, ms in merges)


def solve_feedback_cell(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    inputs = obs["inputs"]
    term = obs["terminal"]
    expected_sha = obs.get("answer_sha256")
    rng = random.Random(0)

    a = b = None
    for _ in range(500):
        sub = rng.sample(probes, 2)
        A = [[s, inp] for s, inp, _ in sub]
        rhs = [sn for _, _, sn in sub]
        sol = _solve_linear_mod(A, rhs, p)
        if sol is None or sol[0] == 0:
            continue
        good = sum(1 for s, inp, sn in probes if (sol[0] * s + sol[1] * inp) % p == sn)
        if good >= len(probes) - 4:
            a, b = sol
            break
    assert a is not None, "Feedback Cell failed"

    inv_a = pow(a, -1, p)
    S = term
    for inp in reversed(inputs):
        S = ((S - b * inp) * inv_a) % p
    ans = str(S)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Feedback Cell SHA mismatch"
    return ans


def solve_feedback_alphabet(cg):
    obs = cg["observations"][0]["json"]
    p = 251
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")
    rng = random.Random(0)

    # Flatten (i, c_prev, m_i, c_i) for i >= 1
    eqs = []
    for ms, cs in probes:
        for i in range(1, len(ms)):
            eqs.append((i, cs[i - 1], ms[i], cs[i]))

    for period in range(5, 11):
        # Unknowns: k[0..period-1], a
        found = None
        for _ in range(200):
            sub = rng.sample(eqs, period + 1)
            A = []
            rhs = []
            for i, cp, mi, ci in sub:
                row = [0] * (period + 1)
                row[i % period] = 1
                row[period] = cp
                A.append(row)
                rhs.append((ci - mi) % p)
            sol = _solve_linear_mod(A, rhs, p)
            if sol is None:
                continue
            k = sol[:period]
            a = sol[period]
            good = sum(1 for i, cp, mi, ci in eqs if (mi + k[i % period] + a * cp) % p == ci)
            if good >= len(eqs) - 2:
                found = (k, a)
                break
        if found is None:
            continue
        k, a = found
        # Recover IV from i=0 across probes (majority vote)
        ivs = {}
        for ms, cs in probes:
            iv_term = (cs[0] - ms[0] - k[0]) % p
            ivs[iv_term] = ivs.get(iv_term, 0) + 1
        a_iv = max(ivs, key=ivs.get)
        out = []
        for i, ci in enumerate(target):
            prev_term = a_iv if i == 0 else (a * target[i - 1]) % p
            mi = (ci - k[i % period] - prev_term) % p
            out.append(mi)
        if all(32 <= b < 127 for b in out):
            ans = bytes(out).decode("ascii")
            if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                return ans
    raise RuntimeError("Feedback Alphabet failed")


def solve_circular_bloom(cg):
    from collections import Counter
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    sr = obs_by_name["short-reads.json"]["json"]
    pr = obs_by_name["paired-reads.json"]["json"]
    L = sr["length"]
    k = sr["k"]
    depth = sr["nominal_depth"]
    anchor = sr["anchor"]
    comp_tbl = str.maketrans("ACGT", "TGCA")

    def revcomp(s):
        return s.translate(comp_tbl)[::-1]

    def canon(s):
        rc = revcomp(s)
        return s if s < rc else rc

    cnt = Counter(canon(r) for r in sr["reads"])
    mult = {}
    for ck, c in cnt.items():
        m = int(round(c / depth))
        if m > 0:
            mult[ck] = m
    assert sum(mult.values()) == L, f"Total multiplicity {sum(mult.values())} != {L}"

    # Build directed adjacency for each (k-1)-mer -> list of (next_(k-1)-mer, canon_kmer)
    # Using only genuine k-mers (in either strand)
    adj = {}
    for ck in mult:
        for km in (ck, revcomp(ck)):
            u, v = km[:-1], km[1:]
            adj.setdefault(u, []).append((v, ck))

    # Build unitigs (maximal non-branching paths of k-mers) starting from anchor
    # Actually simple: contract nodes with out-deg 1 (counting only k-mers reachable from anchor)
    # First check how many nodes have multiple outgoing edges where both directions are in mult
    # Better: just DFS with memo? Wait: compute exact bridge set (canonically oriented pairs)
    bridges = []
    for br in pr["bridges"]:
        l, r, dist = br["left"], br["right"], br["start_distance"]
        bridges.append(((l, r, dist), (revcomp(r), revcomp(l), dist)))

    # First, find reachable directed k-mers in the same strand component as anchor (or just use unitigs from (k-1)-mers)
    # For each directed edge km, next edges are those with mult[canon(nkm)] > 0
    # Let's contract ONLY directed paths: a k-mer km has a unique next if sum(1 for v, ck in adj[km[1:]]) == 1
    # Actually, since both strands exist in adj, let's check branching directly!
    # A better way: remember that `anchor` fixes the strand, and a single-stranded Eulerian cycle has in_deg == out_deg on its strand.
    # For a given node u, its outgoing edges in the SINGLE-strand cycle are a subset of adj[u].
    # Since the molecule is 742bp and repeats are sparse, let's just DFS k-mer by k-mer, jumping along non-branching paths!
    # Build quick step helper:
    def next_cands(km, rem):
        u = km[1:]
        res = []
        for v, ck in adj.get(u, ()):
            if rem[ck] > 0:
                nkm = u + v[-1]
                # Avoid immediate hairpin revcomp(km)
                if nkm != revcomp(km):
                    res.append((nkm, ck))
        return res

    # Deduplicate adj entries
    for u in adj:
        adj[u] = list(dict.fromkeys(adj[u]))

    def check_bridges(seq):
        # seq is full circular string of length L
        dbl = seq + seq
        for (l1, r1, d1), (l2, r2, d2) in bridges:
            ok = False
            start = 0
            while True:
                p = dbl.find(l1, start)
                if p == -1 or p >= L:
                    break
                if dbl[p + d1 : p + d1 + k] == r1:
                    ok = True
                    break
                start = p + 1
            if not ok:
                start = 0
                while True:
                    p = dbl.find(l2, start)
                    if p == -1 or p >= L:
                        break
                    if dbl[p + d2 : p + d2 + k] == r2:
                        ok = True
                        break
                    start = p + 1
            if not ok:
                return False
        return True

    # Recursive DFS over maximal non-branching segments
    rem = dict(mult)
    c_anc = canon(anchor)
    rem[c_anc] -= 1
    found = [None]

    def dfs(km, seq_chars, used_len):
        if found[0] is not None:
            return
        # Fast-forward along forced moves
        undo = []
        cur = km
        ulen = used_len
        appended = 0
        while ulen < L:
            cs = next_cands(cur, rem)
            if not cs:
                break
            if len(cs) > 1:
                break
            nkm, nck = cs[0]
            rem[nck] -= 1
            undo.append(nck)
            seq_chars.append(nkm[-1])
            appended += 1
            cur = nkm
            ulen += 1

        if ulen == L:
            if cur[1:] == anchor[:-1]:
                # Actually seq_chars has L + k - 1 chars; verify last k-1 == anchor[:-1]
                # Since anchor starts at pos 0, full circular seq is first L chars
                cand = "".join(seq_chars[:L])
                # Verify wrap-around closes to anchor
                dbl = cand + cand[: k - 1]
                # Verify multiplicities already exact (rem all 0)
                if check_bridges(cand):
                    # Verify every sliding window k-mer matches mult
                    wc = Counter(canon(dbl[i : i + k]) for i in range(L))
                    if wc == mult:
                        found[0] = cand
        elif ulen < L:
            cs = next_cands(cur, rem)
            for nkm, nck in cs:
                rem[nck] -= 1
                seq_chars.append(nkm[-1])
                dfs(nkm, seq_chars, ulen + 1)
                seq_chars.pop()
                rem[nck] += 1
                if found[0] is not None:
                    break

        if appended:
            del seq_chars[-appended:]
            for nck in undo:
                rem[nck] += 1

    dfs(anchor, list(anchor), 1)
    assert found[0] is not None, "Circular Bloom assembly failed"
    return found[0]


def solve_affine_transport(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cap = base64.b64decode(obs_by_name["capture.bin"]["base64"])
    card = obs_by_name["card.json"]["json"]
    cal = card["calibration"]
    faults = card["faults"]
    needed = len(cal) - faults
    iv = card["initial_feedback"]
    exp_sha = card["archive_sha256"]

    found = None
    for a in range(1, 256, 2):
        for b in range(256):
            if sum(1 for x, y in cal if (a * x + b) & 0xFF == y) >= needed:
                found = (a, b)
                break
        if found:
            break
    assert found is not None, "Affine Transport calibration failed"
    a, b = found
    inv_a = pow(a, -1, 256)

    out = bytearray(len(cap))
    prev = iv
    for i, y in enumerate(cap):
        out[i] = (((y - b) * inv_a) & 0xFF) ^ prev
        prev = y
    out = out[: card["size"]]
    assert hashlib.sha256(out).hexdigest() == exp_sha, "Affine Transport SHA mismatch"
    return out[offset : offset + n_bytes].decode("ascii")


def solve_lane_permutation(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["card.json"]["json"]
    W = card["width"]
    faults = card["faults"]
    cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card["calibration"]]
    needed = len(cal) - faults

    mapping = []  # slot s -> (src_lane i, mask m)
    for s in range(W):
        best = (-1, None)
        for i in range(W):
            counts = {}
            for inp, out in cal:
                m = out[s] ^ inp[i]
                counts[m] = counts.get(m, 0) + 1
            bm, bc = max(counts.items(), key=lambda kv: kv[1])
            if bc > best[0]:
                best = (bc, (i, bm))
        assert best[0] >= needed, f"Lane perm failed slot {s}: {best}"
        mapping.append(best[1])

    lanes = [base64.b64decode(obs_by_name[f"lanes/{s}.bin"]["base64"]) for s in range(W)]
    n_words = len(lanes[0])
    out = bytearray()
    for w_idx in range(n_words):
        word = bytearray(W)
        for s in range(W):
            src_i, mask = mapping[s]
            word[src_i] = lanes[s][w_idx] ^ mask
        out.extend(word)
    out = out[: card["size"]]
    assert hashlib.sha256(out).hexdigest() == card["archive_sha256"], "Lane Permutation SHA mismatch"
    return out[offset : offset + n_bytes].decode("ascii")


def solve_nonlinear_parity(cg):
    obs = cg["observations"][0]["json"]
    W = obs["width"]
    examples = obs["examples"]
    ct = obs["ciphertext"]
    exp_crc = obs["crc32"]
    n = len(examples)

    # Monomials of degree <= 2: const (1), linear (W), quadratic (W*(W-1)//2)
    def feat_mask(x):
        m = 1  # bit 0 = const 1
        bit = 1
        for i in range(W):
            if (x >> i) & 1:
                m |= 1 << bit
            bit += 1
        for i in range(W):
            xi = (x >> i) & 1
            for j in range(i + 1, W):
                if xi and ((x >> j) & 1):
                    m |= 1 << bit
                bit += 1
        return m

    n_feat = 1 + W + W * (W - 1) // 2
    xs = [feat_mask(x) for x, _ in examples]
    ys = [y for _, y in examples]
    all_feat = [feat_mask(x) for x in range(256)]
    rng = random.Random(0)

    anfs = []
    for ob in range(W):
        best = (-1, None)
        for _ in range(1500):
            idxs = rng.sample(range(n), n_feat)
            rows = [xs[i] for i in idxs]
            rhs = 0
            for k, i in enumerate(idxs):
                if (ys[i] >> ob) & 1:
                    rhs |= 1 << k
            sol = _solve_gf2_bitmask(rows, rhs, n_feat)
            if sol is None:
                continue
            good = sum(
                1 for i in range(n)
                if ((xs[i] & sol).bit_count() & 1) == ((ys[i] >> ob) & 1)
            )
            if good > best[0]:
                best = (good, sol)
            if good >= n - 12:
                break
        assert best[1] is not None and best[0] >= n - 25, f"Nonlinear parity failed bit {ob}: {best[0]}/{n}"
        anfs.append(best[1])

    sbox = []
    for x in range(256):
        fx = all_feat[x]
        y = 0
        for ob in range(W):
            if (fx & anfs[ob]).bit_count() & 1:
                y |= 1 << ob
        sbox.append(y)
    assert len(set(sbox)) == 256, "Recovered S-box is not a bijection!"
    inv = [0] * 256
    for x, y in enumerate(sbox):
        inv[y] = x
    msg = bytes(inv[c] for c in ct)
    assert (zlib.crc32(msg) & 0xFFFFFFFF) == exp_crc, "Nonlinear Parity CRC mismatch"
    return f"{msg.decode('ascii')}|{bytes(sbox).hex()}"


def solve_sequence_alignment(cg):
    obs = cg["observations"][0]["json"]
    s1 = obs["first"]
    s2 = obs["second"]
    sub = obs["substitution"]
    dele = obs["deletion"]
    ins = obs["insertion"]
    n, m = len(s1), len(s2)

    # dp[i][j] = (cost, path_str)
    dp = [[None] * (m + 1) for _ in range(n + 1)]
    dp[0][0] = (0, "")
    for i in range(1, n + 1):
        c, p = dp[i - 1][0]
        dp[i][0] = (c + dele[s1[i - 1]], p + "D")
    for j in range(1, m + 1):
        c, p = dp[0][j - 1]
        dp[0][j] = (c + ins[s2[j - 1]], p + "I")
    for i in range(1, n + 1):
        a = s1[i - 1]
        for j in range(1, m + 1):
            b = s2[j - 1]
            cands = [
                (dp[i - 1][j][0] + dele[a], dp[i - 1][j][1] + "D"),
                (dp[i][j - 1][0] + ins[b], dp[i][j - 1][1] + "I"),
                (dp[i - 1][j - 1][0] + sub[a][b], dp[i - 1][j - 1][1] + "M"),
            ]
            dp[i][j] = min(cands)
    cost, path = dp[n][m]
    return f"{cost}|{path}"


def solve_numbered_shares(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    expected_sha = obs.get("answer_sha256")
    pos_map = {((x * x + 17 * x + 9) % p, (x * x * x + 3 * x) % p): x for x in range(1, 101)}
    xs = []
    ys = []
    for p1, p2, y in obs["shares"]:
        xs.append(pos_map[(p1, p2)])
        ys.append(y)
    coeffs = _bw_decode_mod(xs, ys, 11, 9, p)
    assert coeffs is not None, "Numbered Shares BW failed"
    ans = ",".join(str(c) for c in coeffs)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Numbered Shares SHA mismatch"
    return ans


def solve_ghost_instrument(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cal = obs_by_name["calibration.json"]["json"]
    inst_a = obs_by_name["instrument-a.json"]["json"]
    inst_b = obs_by_name["instrument-b.json"]["json"]

    fps = cal["feature_pairs"]
    dim = len(fps[0]["canonical"])
    perm = []
    for j in range(dim):
        votes = {}
        for fp in fps:
            val = fp["sensor_b"][j]
            ms = [i for i, cv in enumerate(fp["canonical"]) if cv == val]
            if len(ms) == 1:
                votes[ms[0]] = votes.get(ms[0], 0) + 1
        perm.append(max(votes, key=votes.get))
    assert len(set(perm)) == dim

    q = cal["quantum"]
    b_lo, b_hi = cal["bias_bounds"]
    gc = cal["gain_calibration"]
    needed_g = len(gc) - cal["gain_faults"]
    gain = bias = None
    for g in cal["gain_options"]:
        for b in range(b_lo, b_hi + 1):
            if sum(1 for row in gc if ((g * row["level"] + b) // q) * q == row["reading"]) >= needed_g:
                gain, bias = g, b
                break
        if gain is not None:
            break
    assert gain is not None, "Ghost Instrument gain/bias failed"

    rows_a = inst_a["rows"]
    bad_a_target = inst_a["bad_count"]
    good_a_target = len(rows_a) - bad_a_target

    # Unpermute B features into canonical order
    rows_b = []
    for row in inst_b["rows"]:
        f = [0] * dim
        for j, i in enumerate(perm):
            f[i] = row["features"][j]
        rows_b.append((row["id"], f, row["reading"]))
    bad_b_target = inst_b["bad_count"]
    good_b_target = len(rows_b) - bad_b_target

    mod = 1000000007
    rng = random.Random(0)
    # P(9 random rows from 48 are all in the 23 genuine) ≈ (23/48)^9 ≈ 0.0013 -> ~750 trials avg
    found = None
    for _ in range(15000):
        sub = rng.sample(rows_a, dim + 1)
        A = [[1] + r["features"] for r in sub]
        rhs = [r["reading"] for r in sub]
        sol = _solve_linear_mod(A, rhs, mod)
        if sol is None:
            continue
        coeffs = [v - mod if v > mod // 2 else v for v in sol]
        if not all(-27 <= c <= 27 for c in coeffs):
            continue
        bad_a = [
            r["id"] for r in rows_a
            if coeffs[0] + sum(coeffs[j + 1] * r["features"][j] for j in range(dim)) != r["reading"]
        ]
        if len(bad_a) != bad_a_target:
            continue
        bad_b = []
        for bid, f, y in rows_b:
            mv = coeffs[0] + sum(coeffs[j + 1] * f[j] for j in range(dim))
            if ((gain * mv + bias) // q) * q != y:
                bad_b.append(bid)
        if len(bad_b) == bad_b_target:
            found = (coeffs, sorted(bad_a + bad_b))
            break
    assert found is not None, "Ghost Instrument model not found"
    coeffs, bad_all = found
    return (
        f"{','.join(str(c) for c in coeffs)}"
        f"|{','.join(str(v) for v in perm)}"
        f"|{gain},{bias}"
        f"|{','.join(bad_all)}"
    )


def solve_sheared_codebook(cg):
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cap = obs_by_name["capture.json"]["json"]
    cal = obs_by_name["codebook-calibration.json"]["json"]
    plane_tags = cal["plane_tags"]  # plane_tags[canon_or_exp_idx] -> tag

    def hamming_encode(nib):
        d1 = (nib >> 3) & 1
        d2 = (nib >> 2) & 1
        d3 = (nib >> 1) & 1
        d4 = nib & 1
        p1 = d1 ^ d2 ^ d4
        p2 = d1 ^ d3 ^ d4
        p4 = d2 ^ d3 ^ d4
        return [p1, p2, d1, p4, d2, d3, d4]

    def hamming_decode(bits7):
        b = list(bits7)
        s1 = b[0] ^ b[2] ^ b[4] ^ b[6]
        s2 = b[1] ^ b[2] ^ b[5] ^ b[6]
        s4 = b[3] ^ b[4] ^ b[5] ^ b[6]
        syn = s1 | (s2 << 1) | (s4 << 2)
        if syn:
            b[syn - 1] ^= 1
        return (b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]

    training = [(hamming_encode(nib), obs_bits) for nib, obs_bits in cal["training"]]
    # For each exported position j in 0..6, find (canon_bit i, pol) maximizing matches
    perm = []
    pols = []
    for j in range(7):
        best = (-1, None)
        for i in range(7):
            for pol in (0, 1):
                cnt = sum(1 for cw, ob in training if (cw[i] ^ pol) == ob[j])
                if cnt > best[0]:
                    best = (cnt, (i, pol))
        perm.append(best[1][0])
        pols.append(best[1][1])
    assert len(set(perm)) == 7, f"Sheared Codebook perm not bijective: {perm}"

    # Read plane-by-plane using plane_tags to map tag -> exported bit index j
    tag_to_exp = {entry["tag"]: entry["actual_plane"] for entry in plane_tags}
    n_words = cap["word_count"]
    bits_str = cap["bits"]
    planes = cap["planes"]
    words = [[0] * 7 for _ in range(n_words)]
    for pi, tag in enumerate(planes):
        j = tag_to_exp[tag]
        seg = bits_str[pi * n_words : (pi + 1) * n_words]
        canon_i = perm[j]
        pol = pols[j]
        for w in range(n_words):
            words[w][canon_i] = (1 if seg[w] == "1" else 0) ^ pol

    nibs = [hamming_decode(w) for w in words]
    raw = bytes((nibs[i] << 4) | nibs[i + 1] for i in range(0, len(nibs), 2))
    msg = raw[:-4]
    crc = struct.unpack(">I", raw[-4:])[0]
    assert (zlib.crc32(msg) & 0xFFFFFFFF) == crc, "Sheared Codebook CRC mismatch"
    return (
        f"{msg.decode('ascii')}"
        f"|{','.join(str(v) for v in perm)}"
        f"|{''.join(str(v) for v in pols)}"
    )


def solve_rotated_bit_bus(cg):
    obs = cg["observations"][0]["json"]
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")
    W = 32

    mapping = []
    for j in range(W):
        best = (-1, None)
        for i in range(W):
            for pol in (0, 1):
                cnt = sum(1 for x, y in probes if (((x >> i) & 1) ^ pol) == ((y >> j) & 1))
                if cnt > best[0]:
                    best = (cnt, (i, pol))
        mapping.append(best[1])

    out = bytearray()
    for y in target:
        x = 0
        for j in range(W):
            src_i, pol = mapping[j]
            if ((y >> j) & 1) ^ pol:
                x |= 1 << src_i
        out.extend(struct.pack("<I", x))
    while out and out[-1] == 0:
        out.pop()
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Rotated Bit Bus SHA mismatch"
    return ans


def solve_latent_channel(cg):
    obs = cg["observations"][0]["json"]
    states = obs["states"]
    n_s = len(states)
    tc = obs["transition_cost"]
    ec = obs["emission_cost"]
    start = obs["start"]
    term = obs["terminal"]
    seq = obs["observations"]

    # dp[s] = (cost, path_str)
    o0 = seq[0]
    dp = [(tc[start][s] + ec[s][o0], states[s]) for s in range(n_s)]
    for o in seq[1:]:
        ndp = [None] * n_s
        for s in range(n_s):
            emit_c = ec[s][o]
            ch = states[s]
            best = None
            for p in range(n_s):
                pc, pp = dp[p]
                cand = (pc + tc[p][s] + emit_c, pp + ch)
                if best is None or cand < best:
                    best = cand
            ndp[s] = best
        dp = ndp
    cost, path = dp[term]
    return f"{cost}|{path}"


def solve_causal_order(cg):
    obs = cg["observations"][0]["json"]
    events = obs["events"]
    n = len(events)
    eidx = {e: i for i, e in enumerate(events)}
    prec = [(eidx[a], eidx[b]) for a, b in obs["precedence"]]
    exp_crc = obs["order_crc32"]

    # Transitive closure for precedence
    before = [0] * n  # before[v] bitmask of nodes that must precede v
    after = [0] * n
    for a, b in prec:
        before[b] |= 1 << a
        after[a] |= 1 << b
    changed = True
    while changed:
        changed = False
        for u in range(n):
            nb = before[u]
            m = nb
            while m:
                x = (m & -m).bit_length() - 1
                m &= m - 1
                nb |= before[x]
            if nb != before[u]:
                before[u] = nb
                changed = True
    for u in range(n):
        m = before[u]
        while m:
            x = (m & -m).bit_length() - 1
            m &= m - 1
            after[x] |= 1 << u

    # Groups with weighted sums
    groups = []
    ev_group = [-1] * n
    ev_rank = [0] * n
    for gi, g in enumerate(obs["groups"]):
        ms = sorted(g["members"])
        g_idxs = []
        for rk, name in enumerate(ms, 1):
            i = eidx[name]
            ev_group[i] = gi
            ev_rank[i] = rk
            g_idxs.append(i)
        groups.append((g_idxs, g["slot_sum"], g["weighted"]))

    # Quick check: each group sums to consecutive block?
    # Generic DFS filling positions 0..n-1 with precedence + group sum/weighted pruning
    order = [-1] * n
    g_rem = [len(g[0]) for g in groups]
    g_ss = [0] * len(groups)
    g_ws = [0] * len(groups)
    g_target_ss = [g[1] for g in groups]
    g_target_ws = [g[2] for g in groups]
    g_rem_ranks = [sum(ev_rank[i] for i in g[0]) for g in groups]

    # Precompute min/max rank remaining per group when assigning positions
    def group_ok(gi, next_pos):
        r = g_rem[gi]
        if r == 0:
            return g_ss[gi] == g_target_ss[gi] and g_ws[gi] == g_target_ws[gi]
        # Remaining positions must be in [next_pos .. n-1]
        min_ss = g_ss[gi] + sum(range(next_pos, next_pos + r))
        max_ss = g_ss[gi] + sum(range(n - r, n))
        if not (min_ss <= g_target_ss[gi] <= max_ss):
            return False
        # Weighted bounds using remaining ranks of that group
        rem_ranks = sorted(ev_rank[i] for i in groups[gi][0] if not ((used_mask >> i) & 1))
        pos_lo = list(range(next_pos, next_pos + r))
        pos_hi = list(range(n - r, n))
        min_ws = g_ws[gi] + sum(rk * p for rk, p in zip(rem_ranks, reversed(pos_lo)))
        max_ws = g_ws[gi] + sum(rk * p for rk, p in zip(rem_ranks, pos_hi))
        return min_ws <= g_target_ws[gi] <= max_ws

    used_mask = 0
    found = [None]

    def dfs(pos):
        nonlocal used_mask
        if found[0] is not None:
            return
        if pos == n:
            s = ",".join(events[i] for i in order)
            if (zlib.crc32(s.encode("ascii")) & 0xFFFFFFFF) == exp_crc:
                found[0] = s
            return
        # Available nodes: not used and all predecessors used
        for i in range(n):
            if (used_mask >> i) & 1:
                continue
            if (before[i] & used_mask) != before[i]:
                continue
            # Also check pos <= n - 1 - popcount(after[i])
            if pos > n - 1 - after[i].bit_count():
                continue
            gi = ev_group[i]
            rk = ev_rank[i]
            old_used = used_mask
            used_mask |= 1 << i
            order[pos] = i
            g_rem[gi] -= 1
            g_ss[gi] += pos
            g_ws[gi] += rk * pos
            if all(group_ok(g_j, pos + 1) for g_j in range(len(groups))):
                dfs(pos + 1)
            g_ws[gi] -= rk * pos
            g_ss[gi] -= pos
            g_rem[gi] += 1
            used_mask = old_used
            if found[0] is not None:
                return

    dfs(0)
    assert found[0] is not None, "Causal Order unsolvable"
    return found[0]


def solve_mixed_radix(cg):
    obs = cg["observations"][0]["json"]
    bases = obs["bases"]
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")
    n = len(bases)

    def to_digits(val):
        d = []
        for b in bases:
            d.append(val % b)
            val //= b
        return d

    p_digs = [(to_digits(val), exp) for val, exp in probes]
    # Find perm[exp_slot] = canon_idx
    perm = []
    for j in range(n):
        cands = [i for i in range(n) if all(cd[i] == ed[j] for cd, ed in p_digs)]
        assert len(cands) == 1, f"Ambiguous mixed-radix slot {j}: {cands}"
        perm.append(cands[0])
    canon = [0] * n
    for j, i in enumerate(perm):
        canon[i] = target[j]
    val = 0
    mult = 1
    for d, b in zip(canon, bases):
        val += d * mult
        mult *= b
    ans = str(val)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Mixed Radix SHA mismatch"
    return ans


def solve_residue_mirror(cg):
    obs = cg["observations"][0]["json"]
    expected_sha = obs.get("answer_sha256")
    moduli = []
    residues = []
    for p, s, prod, a, b, qtag, ctag in obs["rows"]:
        D = (s * s - 4 * prod) % p
        w = _tonelli_shanks(D, p)
        assert w is not None
        inv2 = pow(2, -1, p)
        r1 = ((s + w) * inv2) % p
        r2 = ((s - w) * inv2) % p
        hits = [
            v for v in (r1, r2)
            if (a * v * v + b * v) % p == qtag and (v * v * v + 3 * v + 5) % p == ctag
        ]
        assert len(hits) == 1, f"Ambiguous Residue Mirror row mod {p}: {hits}"
        moduli.append(p)
        residues.append(hits[0])
    val, M = crt(moduli, residues)
    assert val < (1 << 105)
    ans = str(val)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Residue Mirror SHA mismatch"
    return ans


def solve_two_half_rounds(cg):
    obs = cg["observations"][0]["json"]
    expected_sha = obs.get("answer_sha256")
    F = {}
    G = {}
    for x, y in obs["probes"]:
        L, R = (x >> 4) & 0xF, x & 0xF
        Lp, Rp = (y >> 4) & 0xF, y & 0xF
        fval = L ^ Lp
        gval = R ^ Rp
        if R in F:
            assert F[R] == fval
        F[R] = fval
        if Lp in G:
            assert G[Lp] == gval
        G[Lp] = gval
    assert len(F) == 16 and len(G) == 16
    out = bytearray()
    for y in obs["target"]:
        Lp, Rp = (y >> 4) & 0xF, y & 0xF
        R = Rp ^ G[Lp]
        L = Lp ^ F[R]
        out.append((L << 4) | R)
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Two Half-Rounds SHA mismatch"
    return ans


def solve_reordered_alphabet(cg):
    spec = cg["specification"]
    m_off = re.search(r"(\d+)\s+ASCII bytes at zero-based offset\s+(\d+)", spec)
    n_bytes, offset = int(m_off.group(1)), int(m_off.group(2))

    obs_by_name = {o["name"]: o for o in cg["observations"]}
    card = obs_by_name["card.json"]["json"]
    records = obs_by_name["records.json"]["json"]

    # Build custom -> standard base32 char mapping
    cmap = {}
    for ex in card["examples"]:
        std = base64.b32encode(bytes.fromhex(ex["raw"])).decode("ascii").rstrip("=")
        enc = ex["encoded"]
        assert len(std) == len(enc)
        for c_std, c_enc in zip(std, enc):
            if c_enc in cmap:
                assert cmap[c_enc] == c_std
            cmap[c_enc] = c_std
    assert len(cmap) == 32

    valid = {}
    for rec in records:
        content = rec["content"]
        if (zlib.crc32(content.encode("ascii")) & 0xFFFFFFFF) == rec["crc32"]:
            valid[rec["order"]] = content
    joined = "".join(valid[i] for i in sorted(valid))
    std_s = "".join(cmap[ch] for ch in joined)
    pad = (-len(std_s)) % 8
    out = base64.b32decode(std_s + "=" * pad)
    out = out[: card["size"]]
    assert hashlib.sha256(out).hexdigest() == card["archive_sha256"], "Reordered Alphabet SHA mismatch"
    return out[offset : offset + n_bytes].decode("ascii")


def solve_sparse_quadratic_instrument(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    expected_sha = obs.get("answer_sha256")
    nf = len(probes[0][0])

    def feats(x):
        f = [1] + list(x)
        for i in range(nf):
            xi = x[i]
            for j in range(i + 1, nf):
                f.append((xi * x[j]) % p)
        return f

    m_vars = len(feats(probes[0][0]))
    all_f = [(feats(x), y) for x, y in probes]
    n = len(all_f)
    needed = n - 18
    rng = random.Random(0)

    for _ in range(5000):
        sub = rng.sample(all_f, m_vars)
        A = [f for f, _ in sub]
        b = [y for _, y in sub]
        sol = _solve_linear_mod(A, b, p)
        if sol is None:
            continue
        good = sum(
            1 for f, y in all_f
            if sum(a * c for a, c in zip(f, sol)) % p == y
        )
        if good >= needed:
            ans = ",".join(str(c) for c in sol)
            if not expected_sha or hashlib.sha256(ans.encode()).hexdigest() == expected_sha:
                return ans
    raise RuntimeError("Sparse Quadratic Instrument failed")


def solve_scarred_inscription(cg):
    from collections import Counter
    obs = cg["observations"][0]["json"]
    L = obs["original_length"]
    recs = {}
    for r in obs["records"]:
        copies = r["copies"]
        exp_crc = r["crc32"]
        # Align each copy using progressive lookahead pointer
        ptrs = [0] * len(copies)
        out = []
        for i in range(L):
            cnt = Counter()
            for ci, s in enumerate(copies):
                if ptrs[ci] < len(s):
                    cnt[s[ptrs[ci]]] += 1
            ch = cnt.most_common(1)[0][0]
            out.append(ch)
            # Advance pointers: match at ptr -> +1; else lookahead +1 for insertion -> +2; else substitution -> +1 (or deletion -> +0 if len-1 < L-1)
            for ci, s in enumerate(copies):
                p = ptrs[ci]
                if p < len(s) and s[p] == ch:
                    ptrs[ci] += 1
                elif len(s) == L + 1 and p + 1 < len(s) and s[p + 1] == ch:
                    ptrs[ci] += 2
                elif len(s) == L - 1:
                    # Could be deletion here or substitution
                    if p < len(s) and i + 1 < L:
                        # Check if s[p] matches next position majority
                        nxt_cnt = Counter(
                            copies[cj][ptrs[cj] + (1 if copies[cj][ptrs[cj]] == ch else 0)]
                            for cj in range(len(copies))
                            if ptrs[cj] + (1 if copies[cj][ptrs[cj]] == ch else 0) < len(copies[cj])
                        )
                        if s[p] == nxt_cnt.most_common(1)[0][0]:
                            continue  # deletion here!
                    ptrs[ci] += 1
                else:
                    ptrs[ci] += 1
        cand = "".join(out)
        if (zlib.crc32(cand.encode("ascii")) & 0xFFFFFFFF) != exp_crc:
            # Fallback: try single-char substitution fixes
            fixed = None
            alpha = obs["alphabet"]
            for pos in range(L):
                for a in alpha:
                    t = cand[:pos] + a + cand[pos + 1 :]
                    if (zlib.crc32(t.encode("ascii")) & 0xFFFFFFFF) == exp_crc:
                        fixed = t
                        break
                if fixed:
                    break
            assert fixed is not None, f"Scarred Inscription CRC failed for idx {r['index']}: {cand}"
            cand = fixed
        recs[r["index"]] = cand
    return "".join(recs[i] for i in sorted(recs))


def solve_cipher_cages(cg):
    obs = cg["observations"][0]["json"]
    N = obs["size"]
    FULL = (1 << N) - 1  # bits 0..N-1 represent digits 1..N
    cages = obs["cages"]
    givens = obs["givens"]

    grid = [0] * (N * N)
    row_used = [0] * N
    col_used = [0] * N
    cell_cage = [-1] * (N * N)
    cage_rem = [c["sum"] for c in cages]
    cage_left = [len(c["cells"]) for c in cages]
    for ci, c in enumerate(cages):
        for cell in c["cells"]:
            cell_cage[cell] = ci

    for cell, val in givens:
        r, c = divmod(cell, N)
        bit = 1 << (val - 1)
        grid[cell] = val
        row_used[r] |= bit
        col_used[c] |= bit
        ci = cell_cage[cell]
        if ci != -1:
            cage_rem[ci] -= val
            cage_left[ci] -= 1

    # MRV backtracking with row/col uniqueness and cage sum bounds
    def dfs():
        best_cell = -1
        best_cands = None
        for cell in range(N * N):
            if grid[cell] != 0:
                continue
            r, c = divmod(cell, N)
            used = row_used[r] | col_used[c]
            avail = FULL & ~used
            ci = cell_cage[cell]
            if ci != -1:
                rem = cage_rem[ci]
                left = cage_left[ci]
                lo = max(1, rem - (left - 1) * N)
                hi = min(N, rem - (left - 1) * 1)
                if lo > hi:
                    return False
                cands = []
                for d in range(lo, hi + 1):
                    if (avail >> (d - 1)) & 1:
                        cands.append(d)
            else:
                cands = [d for d in range(1, N + 1) if (avail >> (d - 1)) & 1]
            if not cands:
                return False
            if best_cands is None or len(cands) < len(best_cands):
                best_cands = cands
                best_cell = cell
                if len(cands) == 1:
                    break
        if best_cell == -1:
            return all(r == 0 for r in cage_rem)
        r, c = divmod(best_cell, N)
        ci = cell_cage[best_cell]
        for d in best_cands:
            bit = 1 << (d - 1)
            grid[best_cell] = d
            row_used[r] |= bit
            col_used[c] |= bit
            if ci != -1:
                cage_rem[ci] -= d
                cage_left[ci] -= 1
            if dfs():
                return True
            if ci != -1:
                cage_rem[ci] += d
                cage_left[ci] += 1
            row_used[r] ^= bit
            col_used[c] ^= bit
            grid[best_cell] = 0
        return False

    assert dfs(), "Cipher Cages unsolvable"
    return "".join(str(v) for v in grid)


def solve_drifted_public_clocks(cg):
    obs = cg["observations"][0]["json"]
    expected_sha = obs.get("answer_sha256")
    by_ch = {}
    for ch, t, loc in obs["tie_points"]:
        by_ch.setdefault(ch, []).append((t, loc))

    mod = 1000000000039  # large prime > all coords
    models = {}
    rng = random.Random(0)
    for ch, pts in by_ch.items():
        best = (-1, None)
        for _ in range(300):
            sub = rng.sample(pts, 3)
            # Exact Lagrange/linear mod prime
            A = [[(t * t) % mod, t % mod, 1] for t, _ in sub]
            rhs = [loc % mod for _, loc in sub]
            sol = _solve_linear_mod(A, rhs, mod)
            if sol is None:
                continue
            signed = [v - mod if v > mod // 2 else v for v in sol]
            a, b, c = signed
            if a <= 0:
                continue
            good = sum(1 for t, loc in pts if a * t * t + b * t + c == loc)
            if good > best[0]:
                best = (good, (a, b, c))
            if good >= len(pts) - 2:
                break
        assert best[1] is not None and best[0] >= 5, f"Clock fit failed for ch {ch}: {best}"
        models[ch] = best[1]

    out = []
    for ch, loc in obs["targets"]:
        a, b, c = models[ch]
        D = b * b - 4 * a * (c - loc)
        s = math.isqrt(D)
        assert s * s == D
        hits = []
        for num in (-b + s, -b - s):
            if num % (2 * a) == 0:
                t = num // (2 * a)
                if 0 <= t < 100000:
                    hits.append(t)
        assert len(hits) == 1, f"Ambiguous clock invert for {(ch, loc)}: {hits}"
        out.append(str(hits[0]))
    ans = ",".join(out)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Drifted Public Clocks SHA mismatch"
    return ans


def solve_mutual_preference(cg):
    obs = cg["observations"][0]["json"]
    lpref = obs["left_preferences"]
    rpref = obs["right_preferences"]
    costs = obs["costs"]
    n = len(lpref)

    lrank = [[0] * n for _ in range(n)]
    rrank = [[0] * n for _ in range(n)]
    for i in range(n):
        for rk, j in enumerate(lpref[i]):
            lrank[i][j] = rk
        for rk, j in enumerate(rpref[i]):
            rrank[i][j] = rk

    # Min remaining cost LB
    min_row = [min(costs[i]) for i in range(n)]
    suf_min = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_min[i] = suf_min[i + 1] + min_row[i]

    best_cost = 10**18
    best_vec = None
    match_l = [-1] * n
    match_r = [-1] * n

    def is_stable():
        for l in range(n):
            cur_r = match_l[l]
            cur_lr = lrank[l][cur_r]
            for r in lpref[l][:cur_lr]:
                if rrank[r][l] < rrank[r][match_r[r]]:
                    return False
        return True

    def dfs(l, cur_cost):
        nonlocal best_cost, best_vec
        if cur_cost + suf_min[l] > best_cost:
            return
        if l == n:
            if is_stable():
                tup = tuple(match_l)
                if cur_cost < best_cost or (cur_cost == best_cost and tup < best_vec):
                    best_cost = cur_cost
                    best_vec = tup
            return
        for r in range(n):
            if match_r[r] != -1:
                continue
            # Quick blocking check against already-matched pairs l2 < l
            blocked = False
            for l2 in range(l):
                r2 = match_l[l2]
                if lrank[l2][r] < lrank[l2][r2] and rrank[r][l2] < rrank[r][l]:
                    blocked = True
                    break
                if lrank[l][r2] < lrank[l][r] and rrank[r2][l] < rrank[r2][l2]:
                    blocked = True
                    break
            if blocked:
                continue
            match_l[l] = r
            match_r[r] = l
            dfs(l + 1, cur_cost + costs[l][r])
            match_r[r] = -1
            match_l[l] = -1

    dfs(0, 0)
    assert best_vec is not None
    return f"{best_cost}|{','.join(str(v) for v in best_vec)}"


def solve_postfix_scriptorium(cg):
    obs = cg["observations"][0]["json"]
    ops = obs["operators"]
    faults = obs["faults"]
    cal = obs["calibration"]
    prog = obs["program"]
    exp_crc = obs["crc32"]
    needed = len(cal) - faults
    op_names = ["ADD", "SUB", "MUL", "XOR", "ROL", "MIX"]

    def eval_expr(expr, omap):
        st = []
        for tok in expr:
            if isinstance(tok, int):
                st.append(tok & 0xFF)
            else:
                b = st.pop()
                a = st.pop()
                fn = omap[tok]
                if fn == "ADD":
                    st.append((a + b) & 0xFF)
                elif fn == "SUB":
                    st.append((a - b) & 0xFF)
                elif fn == "MUL":
                    st.append((a * b) & 0xFF)
                elif fn == "XOR":
                    st.append(a ^ b)
                elif fn == "ROL":
                    s = b & 7
                    st.append(((a << s) | (a >> (8 - s))) & 0xFF if s else a)
                elif fn == "MIX":
                    st.append((3 * a + 5 * b) & 0xFF)
        return st[0]

    found = None
    for perm in itertools.permutations(op_names):
        omap = dict(zip(ops, perm))
        ok = 0
        bad = 0
        for row in cal:
            if eval_expr(row["expression"], omap) == row["result"]:
                ok += 1
            else:
                bad += 1
                if bad > faults:
                    break
        if ok >= needed:
            msg = bytes(eval_expr(e, omap) for e in prog)
            if (zlib.crc32(msg) & 0xFFFFFFFF) == exp_crc:
                found = (msg.decode("ascii"), omap)
                break
    assert found is not None, "Postfix Scriptorium failed"
    msg, omap = found
    return f"{msg}|{','.join(f'{t}:{omap[t]}' for t in sorted(omap))}"


def solve_coupled_placement(cg):
    obs = cg["observations"][0]["json"]
    dist = obs["distance"]
    place = obs["placement"]
    inter = obs["interaction"]
    n = len(place)

    # Order instruments by fewest allowed sites, then highest interaction sum
    legal_sites = [[s for s in range(n) if place[i][s] is not None] for i in range(n)]
    order = sorted(
        range(n),
        key=lambda i: (len(legal_sites[i]), -sum(inter[i])),
    )

    # Precompute min pairwise distance contribution for each pair (not strictly needed if we do dynamic LB)
    best_cost = 10**18
    best_assign = None
    pos = [-1] * n
    used_mask = 0

    def dfs(step, cur_cost):
        nonlocal best_cost, best_assign, used_mask
        if cur_cost >= best_cost:
            return
        if step == n:
            best_cost = cur_cost
            best_assign = tuple(pos)
            return
        # Lower bound: for each unassigned instrument, min legal free site cost (including interactions to already placed)
        lb = cur_cost
        for st in range(step, n):
            i = order[st]
            best_s_c = 10**18
            for s in legal_sites[i]:
                if (used_mask >> s) & 1:
                    continue
                c = place[i][s]
                for p_st in range(step):
                    j = order[p_st]
                    c += inter[i][j] * dist[s][pos[j]]
                if c < best_s_c:
                    best_s_c = c
            if best_s_c >= 10**18:
                return
            lb += best_s_c
            if lb >= best_cost:
                return

        i = order[step]
        cands = []
        for s in legal_sites[i]:
            if (used_mask >> s) & 1:
                continue
            add = place[i][s]
            for p_st in range(step):
                j = order[p_st]
                add += inter[i][j] * dist[s][pos[j]]
            cands.append((add, s))
        cands.sort()
        for add, s in cands:
            if cur_cost + add >= best_cost:
                break
            pos[i] = s
            used_mask |= 1 << s
            dfs(step + 1, cur_cost + add)
            used_mask ^= 1 << s
            pos[i] = -1

    dfs(0, 0)
    assert best_assign is not None
    return f"{','.join(str(v) for v in best_assign)}|{best_cost}"


def _gf256_mul(a, b):
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return res


def _gf256_inv(a):
    # a^254 in GF(2^8)
    res = 1
    base = a
    e = 254
    while e:
        if e & 1:
            res = _gf256_mul(res, base)
        base = _gf256_mul(base, base)
        e >>= 1
    return res


def _solve_linear_gf256(A, b):
    n = len(A)
    m = len(A[0])
    M = [row[:] + [b[i]] for i, row in enumerate(A)]
    for col in range(m):
        piv = None
        for r in range(col, n):
            if M[r][col] != 0:
                piv = r
                break
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        inv = _gf256_inv(M[col][col])
        row_c = [_gf256_mul(v, inv) for v in M[col]]
        M[col] = row_c
        for r in range(n):
            if r != col and M[r][col] != 0:
                fac = M[r][col]
                M[r] = [M[r][j] ^ _gf256_mul(fac, row_c[j]) for j in range(m + 1)]
    return [M[i][m] for i in range(m)]


def _inv_matrix_gf256(Mat):
    n = len(Mat)
    A = [Mat[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if A[r][col] != 0:
                piv = r
                break
        assert piv is not None, "GF(256) matrix not invertible"
        A[col], A[piv] = A[piv], A[col]
        inv = _gf256_inv(A[col][col])
        row_c = [_gf256_mul(v, inv) for v in A[col]]
        A[col] = row_c
        for r in range(n):
            if r != col and A[r][col] != 0:
                fac = A[r][col]
                A[r] = [A[r][j] ^ _gf256_mul(fac, row_c[j]) for j in range(2 * n)]
    return [row[n:] for row in A]


def solve_extension_field_bus(cg):
    obs = cg["observations"][0]["json"]
    probes = obs["probes"]
    dim = len(probes[0][0])
    n = len(probes)
    expected_sha = obs.get("answer_sha256")
    rng = random.Random(0)

    A_mat = []
    b_vec = []
    for r in range(dim):
        found = None
        for _ in range(2000):
            sub = rng.sample(probes, dim + 1)
            M = [x[:] + [1] for x, _ in sub]
            rhs = [y[r] for _, y in sub]
            sol = _solve_linear_gf256(M, rhs)
            if sol is None:
                continue
            good = 0
            for x, y in probes:
                val = sol[dim]
                for j in range(dim):
                    val ^= _gf256_mul(sol[j], x[j])
                if val == y[r]:
                    good += 1
            if good >= n - 11:
                found = sol
                break
        assert found is not None, f"Extension Field Bus failed row {r}"
        A_mat.append(found[:dim])
        b_vec.append(found[dim])

    A_inv = _inv_matrix_gf256(A_mat)
    out = bytearray()
    for y in obs["target"]:
        ym = [y[j] ^ b_vec[j] for j in range(dim)]
        for i in range(dim):
            val = 0
            for j in range(dim):
                val ^= _gf256_mul(A_inv[i][j], ym[j])
            out.append(val)
    while out and out[-1] == 0:
        out.pop()
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Extension Field Bus SHA mismatch"
    return ans


def solve_broken_telegraph(cg):
    obs = cg["observations"][0]["json"]
    partial = obs["partial_lengths"]
    erased = obs["erased_length_multiset"]
    lanes = obs["lanes"]
    tx = obs["transmitted_bits"]
    N = len(tx)
    w0, w1 = obs["burst_windows"]
    blens = obs["burst_lengths"]
    pt_len = obs["plaintext_length"]
    exp_crc = obs["crc32"]

    missing_chars = sorted(ch for ch, l in partial.items() if l is None)

    # Precompute lane slice positions for deinterleaving
    lane_pos = [0] * lanes
    q, rem = divmod(N, lanes)
    lane_starts = []
    cur = 0
    for l in range(lanes):
        sz = q + (1 if l < rem else 0)
        lane_starts.append(cur)
        cur += sz
    # raw_idx i -> tx_idx deint_map[i]
    deint_map = [lane_starts[i % lanes] + (i // lanes) for i in range(N)]

    def build_trie(lengths_dict):
        ordered = sorted(lengths_dict.items(), key=lambda kv: (kv[1], kv[0]))
        code = 0
        prev_l = ordered[0][1]
        trie = {}
        for ch, l in ordered:
            if l > prev_l:
                code <<= l - prev_l
                prev_l = l
            node = trie
            for bit in range(l - 1, -1, -1):
                b = (code >> bit) & 1
                if bit == 0:
                    node[b] = ch
                else:
                    if b not in node:
                        node[b] = {}
                    node = node[b]
            code += 1
        return trie

    b0 = [(s, bl) for s in range(w0[0], w0[1]) for bl in blens if s + bl <= w0[1]]
    b1 = [(s, bl) for s in range(w1[0], w1[1]) for bl in blens if s + bl <= w1[1]]

    base_tx = [1 if c == "1" else 0 for c in tx]

    def decode_raw(bits_tx, trie):
        node = trie
        out = []
        for i in deint_map:
            b = bits_tx[i]
            nxt = node.get(b)
            if nxt is None:
                return None
            if isinstance(nxt, str):
                out.append(nxt)
                if len(out) > pt_len:
                    return None
                node = trie
            else:
                node = nxt
        if node is not trie or len(out) != pt_len:
            return None
        return "".join(out)

    # Note: try all 24 permutations of erased length multiset
    seen_p = set()
    for p in itertools.permutations(erased):
        if p in seen_p:
            continue
        seen_p.add(p)
        ld = dict(partial)
        for ch, l in zip(missing_chars, p):
            ld[ch] = l
        trie = build_trie(ld)
        for s0, l0 in b0:
            for k in range(s0, s0 + l0):
                base_tx[k] ^= 1
            for s1, l1 in b1:
                for k in range(s1, s1 + l1):
                    base_tx[k] ^= 1
                cand = decode_raw(base_tx, trie)
                if cand is not None and (zlib.crc32(cand.encode("ascii")) & 0xFFFFFFFF) == exp_crc:
                    miss_str = ",".join(f"{ch}:{ld[ch]}" for ch in missing_chars)
                    return f"{cand}|{s0}:{l0},{s1}:{l1}|{miss_str}"
                for k in range(s1, s1 + l1):
                    base_tx[k] ^= 1
            for k in range(s0, s0 + l0):
                base_tx[k] ^= 1
    raise RuntimeError("Broken Telegraph failed")


def solve_serial_operators(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    expected_sha = obs.get("answer_sha256")
    by_op = {}
    for op, x, y in obs["probes"]:
        by_op.setdefault(op, []).append((x, y))

    ops = {}
    for op, pts in by_op.items():
        (x1, y1), (x2, y2) = pts[0], pts[1]
        a = ((y1 - y2) * pow((x1 - x2) % p, -1, p)) % p
        b = (y1 - a * x1) % p
        for x, y in pts:
            assert (a * x + b) % p == y
        ops[op] = (a, b, pow(a, -1, p))

    val = obs["terminal"]
    seq = obs["program"]
    for op in reversed(seq):
        a, b, inv_a = ops[op]
        val = ((val - b) * inv_a) % p
    ans = str(val)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Serial Operators SHA mismatch"
    return ans


def solve_projective_alphabet(cg):
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    target = obs["target"]
    expected_sha = obs.get("answer_sha256")
    finite = [(x, y) for x, y in probes if x != p and y != p]
    needed = len(probes) - 9
    rng = random.Random(0)

    def eval_mob(a, b, c, d, x):
        if x == p:
            return (a * pow(c, -1, p)) % p if c else p
        den = (c * x + d) % p
        if den == 0:
            return p
        return ((a * x + b) * pow(den, -1, p)) % p

    def inv_mob(a, b, c, d, y):
        return eval_mob(d, (-b) % p, (-c) % p, a, y)

    found = None
    for _ in range(3000):
        sub = rng.sample(finite, 3)
        # Try normalizing c = 1: a*x + b - d*y = x*y
        A = [[x, 1, (-y) % p] for x, y in sub]
        rhs = [(x * y) % p for x, y in sub]
        sol = _solve_linear_mod(A, rhs, p)
        if sol is not None:
            a, b, d = sol
            c = 1
            if (a * d - b * c) % p != 0:
                good = sum(1 for x, y in probes if eval_mob(a, b, c, d, x) == y)
                if good >= needed:
                    found = (a, b, c, d)
                    break
        # Try normalizing c = 0, d = 1
        A2 = [[x, 1] for x, _ in sub[:2]]
        r2 = [y for _, y in sub[:2]]
        sol2 = _solve_linear_mod(A2, r2, p)
        if sol2 is not None:
            a, b = sol2
            if a != 0:
                good = sum(1 for x, y in probes if eval_mob(a, b, 0, 1, x) == y)
                if good >= needed:
                    found = (a, b, 0, 1)
                    break
    assert found is not None, "Projective Alphabet failed"
    a, b, c, d = found
    out = bytes(inv_mob(a, b, c, d, y) for y in target)
    ans = out.decode("ascii")
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Projective Alphabet SHA mismatch"
    return ans


def solve_fragmented_seating(cg):
    obs = cg["observations"][0]["json"]
    names = obs["names"]
    n = len(names)
    idx = {name: i for i, name in enumerate(names)}
    adj = [[] for _ in range(n)]
    for c in obs["constraints"]:
        a, b, kind, val = idx[c["a"]], idx[c["b"]], c["kind"], c["value"]
        adj[a].append((b, kind, val, True))
        adj[b].append((a, kind, val, False))

    pos = [-1] * n
    used = 0
    order = sorted(range(n), key=lambda i: -len(adj[i]))
    found = [None]

    def ok_pair(pa, pb, kind, val, is_ab):
        if kind == "distance":
            return abs(pa - pb) == val
        if kind == "before":
            return (pa < pb) if is_ab else (pb < pa)
        if kind == "parity":
            return (abs(pa - pb) & 1) == val
        if kind == "gap":
            return abs(pa - pb) >= val
        raise ValueError(f"Unknown constraint kind: {kind}")

    def dfs(step):
        nonlocal used
        if found[0] is not None:
            return
        if step == n:
            slots = [None] * n
            for i, p in enumerate(pos):
                slots[p] = names[i]
            found[0] = ",".join(slots)
            return
        u = order[step]
        for p in range(n):
            if (used >> p) & 1:
                continue
            good = True
            for v, kind, val, is_ab in adj[u]:
                if pos[v] != -1 and not ok_pair(p, pos[v], kind, val, is_ab):
                    good = False
                    break
            if not good:
                continue
            pos[u] = p
            used |= 1 << p
            dfs(step + 1)
            used ^= 1 << p
            pos[u] = -1
            if found[0] is not None:
                return

    dfs(0)
    assert found[0] is not None, "Fragmented Seating unsolvable"
    return found[0]


def solve_fracture_plane(cg):
    obs = cg["observations"][0]["json"]
    n = obs["vertices"]
    cost = obs["diagonal_cost"]

    # dp[i][j] = min cost of triangulating subpolygon (i, i+1, ..., j), NOT including boundary edge (i,j)
    dp = [[0] * n for _ in range(n)]
    split = [[-1] * n for _ in range(n)]

    for length in range(3, n + 1):
        for i in range(n - length + 1):
            j = i + length - 1
            best = 10**18
            best_k = -1
            for k in range(i + 1, j):
                c = dp[i][k] + dp[k][j]
                if k > i + 1:
                    c += cost[i][k]
                if j > k + 1:
                    c += cost[k][j]
                if c < best:
                    best = c
                    best_k = k
            dp[i][j] = best
            split[i][j] = best_k

    # Collect internal diagonals (checking ties by rebuilding only when tied? Here try single first; if tied do full tuple compare)
    diags = []
    def collect(i, j):
        k = split[i][j]
        if k == -1:
            return
        if k > i + 1:
            diags.append((i, k))
            collect(i, k)
        if j > k + 1:
            diags.append((k, j))
            collect(k, j)
    collect(0, n - 1)
    diags.sort()
    assert len(diags) == n - 3
    assert sum(cost[a][b] for a, b in diags) == dp[0][n - 1]
    return f"{dp[0][n - 1]}|{','.join(f'{a}-{b}' for a, b in diags)}"


def solve_quiet_carrier(cg):
    import numpy as np
    obs_by_name = {o["name"]: o for o in cg["observations"]}
    cap_raw = base64.b64decode(obs_by_name["capture.i16"]["base64"])
    pilot_raw = base64.b64decode(obs_by_name["pilot.i16"]["base64"])
    rcv = obs_by_name["receiver.json"]["json"]

    cap = np.frombuffer(cap_raw, dtype="<i2").astype(np.int64)
    pilot = np.frombuffer(pilot_raw, dtype="<i2").astype(np.int64)

    # Infer base and extra_period from pilot alternating sign runs
    runs = []
    cur_s = 1 if pilot[0] >= 0 else -1
    cnt = 0
    for v in pilot:
        s = 1 if v >= 0 else -1
        if s == cur_s:
            cnt += 1
        else:
            runs.append(cnt)
            cur_s = s
            cnt = 1
    runs.append(cnt)
    base = min(runs[:-1])
    extra_idx = [i + 1 for i, r in enumerate(runs[:-1]) if r == base + 1]
    extra_period = extra_idx[0]

    sync_bits = [1 if c == "1" else 0 for c in rcv["sync"]]
    sync_signs = np.array([1 if b else -1 for b in sync_bits], dtype=np.int64)
    n_sync = len(sync_bits)
    payload_bytes = rcv["payload_bytes"]
    n_codewords = payload_bytes * 2
    n_payload_bits = n_codewords * 7
    total_bits = n_sync + n_payload_bits
    s_lo, s_hi = rcv["start_interval"]
    chip_cands = [np.array(c, dtype=np.int64) for c in rcv["chip_candidates"]]
    chip_len = len(chip_cands[0])
    total_chips = total_bits * chip_len

    # Precompute chip start/len for one frame starting at 0
    # chip index c (0-based): extra sample if (c+1) % extra_period == 0
    c_lens = np.full(total_chips, base, dtype=np.int64)
    c_lens[extra_period - 1 :: extra_period] += 1
    c_ends = np.cumsum(c_lens)
    c_starts = np.empty(total_chips, dtype=np.int64)
    c_starts[0] = 0
    c_starts[1:] = c_ends[:-1]
    frame_samp_len = int(c_ends[-1])

    def hamming_decode(b):
        s1 = b[0] ^ b[2] ^ b[4] ^ b[6]
        s2 = b[1] ^ b[2] ^ b[5] ^ b[6]
        s4 = b[3] ^ b[4] ^ b[5] ^ b[6]
        syn = s1 | (s2 << 1) | (s4 << 2)
        if syn:
            b[syn - 1] ^= 1
        return (b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]

    # Prefix sum for O(1) chip sums
    pref = np.empty(len(cap) + 1, dtype=np.int64)
    pref[0] = 0
    np.cumsum(cap, out=pref[1:])

    n_sync_chips = n_sync * chip_len
    sync_c_starts = c_starts[:n_sync_chips]
    sync_c_ends = c_ends[:n_sync_chips]

    # Score (start, code_idx, pol) by correlation with sync chips
    hits = []
    for start in range(s_lo, s_hi + 1):
        if start + frame_samp_len > len(cap):
            break
        csums = pref[start + sync_c_ends] - pref[start + sync_c_starts]
        csums_2d = csums.reshape(n_sync, chip_len)
        for ci, code in enumerate(chip_cands):
            # expected sign per chip: sync_signs[:, None] * code[None, :]
            pat = sync_signs[:, None] * code[None, :]
            corr = int(np.sum(csums_2d * pat))
            if abs(corr) > 3000:
                hits.append((abs(corr), start, ci, 1 if corr > 0 else -1))

    hits.sort(reverse=True)
    # Test top unique candidates
    for _, start, ci, pol in hits[:10]:
        code = chip_cands[ci] * pol
        csums = (pref[start + c_ends] - pref[start + c_starts]).reshape(total_bits, chip_len)
        corrs = csums @ code
        bits = [1 if v > 0 else 0 for v in corrs]
        if bits[:n_sync] != sync_bits:
            continue
        pbits = bits[n_sync:]
        # Deinterleave column-major: all 1st bits (length n_codewords), then 2nd, etc.
        words = [[pbits[col * n_codewords + w] for col in range(7)] for w in range(n_codewords)]
        nibs = [hamming_decode(w) for w in words]
        raw = bytes((nibs[i] << 4) | nibs[i + 1] for i in range(0, len(nibs), 2))
        msg = raw[:-4]
        crc = struct.unpack(">I", raw[-4:])[0]
        if (zlib.crc32(msg) & 0xFFFFFFFF) == crc:
            return msg.decode("ascii")
    raise RuntimeError("Quiet Carrier genuine frame not found")


def solve_fractional_press(cg):
    obs = cg["observations"][0]["json"]
    alpha = obs["alphabet"]
    weights = obs["weights"]
    L = obs["length"]
    tag = int(obs["tag_hex"], 16)
    den_pow = obs["denominator_power"]
    exp_crc = obs["crc32"]

    W = sum(weights)
    cum = [0]
    for w in weights:
        cum.append(cum[-1] + w)

    # Exact integer arithmetic: tag / 2^den_pow in [low / W^k, high / W^k)
    # Multiply through: num = tag * W^k, compare against low * 2^den_pow .. high * 2^den_pow
    # Equivalently keep scaled interval [num, denom) where at step k:
    # find s with cum[s] <= (num * W) // denom < cum[s+1]
    num = tag
    denom = 1 << den_pow
    out = []
    for _ in range(L):
        q = (num * W) // denom
        # Find s with cum[s] <= q < cum[s+1]
        s = None
        for i in range(len(weights)):
            if cum[i] <= q < cum[i + 1]:
                s = i
                break
        assert s is not None
        out.append(alpha[s])
        # Update: (num/denom - cum[s]/W) / (weights[s]/W) = (num*W - cum[s]*denom) / (weights[s]*denom)
        num = num * W - cum[s] * denom
        denom = denom * weights[s]
    msg = "".join(out)
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == exp_crc, "Fractional Press CRC mismatch"
    return msg


def solve_root_register(cg):
    import numpy as np
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    coeffs = obs["coefficients"]  # low to high
    expected_sha = obs.get("answer_sha256")
    xs = np.arange(p, dtype=np.int64)
    val = np.full(p, coeffs[-1], dtype=np.int64)
    for c in reversed(coeffs[:-1]):
        val = (val * xs + c) % p
    roots = np.nonzero(val == 0)[0].tolist()
    assert len(roots) == len(coeffs) - 1
    ans = ",".join(str(r) for r in roots)
    if expected_sha:
        assert hashlib.sha256(ans.encode()).hexdigest() == expected_sha, "Root Register SHA mismatch"
    return ans


def solve_sealed_cargo(cg):
    obs = cg["observations"][0]["json"]
    weights = obs["weights"]
    cap = obs["capacity"]
    n = len(weights)
    incomp = [0] * n
    for a, b in obs["incompatibilities"]:
        incomp[a] |= 1 << b
        incomp[b] |= 1 << a

    # Precompute valid non-empty bin masks
    valid_bins = []
    for mask in range(1, 1 << n):
        w = 0
        ok = True
        m = mask
        while m:
            i = (m & -m).bit_length() - 1
            m &= m - 1
            w += weights[i]
            if w > cap or (incomp[i] & mask):
                ok = False
                break
        if ok:
            valid_bins.append(mask)

    # Sort valid_bins by lowest set bit, then lexicographically by item tuple
    valid_set = set(valid_bins)
    by_first = [[] for _ in range(n)]
    for m in valid_bins:
        f = (m & -m).bit_length() - 1
        by_first[f].append(m)

    def mask_to_tup(m):
        return tuple(i for i in range(n) if (m >> i) & 1)

    for f in range(n):
        by_first[f].sort(key=mask_to_tup)

    # Try k = ceil(sum(w)/cap) upwards; first k with valid cover is minimum!
    # Within that k, enumerate canonical covers (each bin contains the lowest remaining item)
    # and pick lexicographically smallest.
    # For speed, do DP to get min_bins[mask] first!
    FULL = (1 << n) - 1
    INF = n + 1
    min_bins = [INF] * (1 << n)
    min_bins[0] = 0
    for mask in range(1, 1 << n):
        f = (mask & -mask).bit_length() - 1
        best = INF
        # Only subsets of mask containing f
        for bm in by_first[f]:
            if (bm & mask) == bm:
                v = min_bins[mask ^ bm] + 1
                if v < best:
                    best = v
        min_bins[mask] = best

    opt = min_bins[FULL]
    # Reconstruct lexicographically smallest cover of size opt
    def build_best(rem_mask, left_k):
        if rem_mask == 0:
            return []
        f = (rem_mask & -rem_mask).bit_length() - 1
        for bm in by_first[f]:
            if (bm & rem_mask) == bm and min_bins[rem_mask ^ bm] == left_k - 1:
                rest = build_best(rem_mask ^ bm, left_k - 1)
                return [mask_to_tup(bm)] + rest
        raise RuntimeError("Sealed Cargo reconstruct failed")

    bins = build_best(FULL, opt)
    bins.sort()
    return f"{opt}|{';'.join(','.join(str(i) for i in b) for b in bins)}"


SOLVERS = {
    "Differential Stream": solve_differential_stream,
    "Residue Chronicle": solve_residue_chronicle,
    "State Bus": solve_state_bus,
    "Network Projection": solve_network_projection,
    "Split Codeword": solve_split_codeword,
    "Adjacent Powers": solve_adjacent_powers,
    "Black Pendulum: Phantom Clock": solve_black_pendulum,
    "Stripe Morgue": solve_stripe_morgue,
    "Transposed Bitplanes": solve_transposed_bitplanes,
    "Reversible Loom": solve_reversible_loom,
    "Serpentine Film": solve_serpentine_film,
    "Ivory Mosaic: Missing Runs": solve_ivory_mosaic,
    "Subset Transcript": solve_subset_transcript,
    "Overlapping Export": solve_overlapping_export,
    "Glass Orchard: False Plates": solve_glass_orchard,
    "Matching Vault": solve_matching_vault,
    "Composite Register": solve_composite_register,
    "Resonance Kernel": solve_resonance_kernel,
    "State Echo": solve_state_echo,
    "Orphan Recurrence": solve_orphan_recurrence,
    "Column Cipher": solve_column_cipher,
    "Threefold Budget": solve_threefold_budget,
    "Erased Stripes": solve_erased_stripes,
    "Parity Cathedral: Twin Choirs": solve_parity_cathedral,
    "Calibration Film": solve_calibration_film,
    "Reservoir Relay": solve_reservoir_relay,
    "Projection Calc": solve_projection_calc,
    "Unglossed Register": solve_unglossed_register,
    "Interaction Ghost": solve_interaction_ghost,
    "Frozen Recurrence": solve_frozen_recurrence,
    "Archive of Echoes: Broken Directory": solve_archive_of_echoes,
    "Rational Refraction": solve_rational_refraction,
    "Interference Spectrum": solve_interference_spectrum,
    "Binary Lattice": solve_binary_lattice,
    "Clockwork Oracle: Scrambled Register Bus": solve_clockwork_oracle,
    "Balanced Severance": solve_balanced_severance,
    "Congruence Matrix": solve_congruence_matrix,
    "Packed Oracle": solve_packed_oracle,
    "Triangular Function": solve_triangular_function,
    "Carry Cipher": solve_carry_cipher,
    "Prism Matrix": solve_prism_matrix,
    "Composite-Ring Cipher": solve_composite_ring_cipher,
    "Polyform Foundry": solve_polyform_foundry,
    "Perspective Survey": solve_perspective_survey,
    "Circular Multiplication": solve_circular_multiplication,
    "Weighted Syntax": solve_weighted_syntax,
    "Trellis Echo": solve_trellis_echo,
    "Locked Circuit: Clockwork Labyrinth": solve_clockwork_labyrinth,
    "Integer Lifts": solve_integer_lifts,
    "Textile Codec": solve_textile_codec,
    "Parity-Coupled Permutation": solve_parity_coupled_permutation,
    "Twofold Inventory": solve_twofold_inventory,
    "Sable Grammar: Fractured Dialects": solve_sable_grammar,
    "Field of Mirrors": solve_field_of_mirrors,
    "Exponent Ledger": solve_exponent_ledger,
    "Mosaic of Salt: Damaged Tesserae": solve_mosaic_of_salt,
    "Signed Road Register": solve_signed_road_register,
    "Unwritten Parities": solve_unwritten_parities,
    "Phase Mesh": solve_phase_mesh,
    "Hidden Dendrite": solve_hidden_dendrite,
    "Feedback Cell": solve_feedback_cell,
    "Feedback Alphabet": solve_feedback_alphabet,
    "Circular Bloom: Repeated Islands": solve_circular_bloom,
    "Affine Transport": solve_affine_transport,
    "Lane Permutation": solve_lane_permutation,
    "Nonlinear Parity": solve_nonlinear_parity,
    "Sequence Alignment": solve_sequence_alignment,
    "Numbered Shares": solve_numbered_shares,
    "Ghost Instrument: Coupled Sensors": solve_ghost_instrument,
    "Sheared Codebook": solve_sheared_codebook,
    "Rotated Bit Bus": solve_rotated_bit_bus,
    "Latent Channel": solve_latent_channel,
    "Causal Order": solve_causal_order,
    "Mixed Radix": solve_mixed_radix,
    "Residue Mirror": solve_residue_mirror,
    "Two Half-Rounds": solve_two_half_rounds,
    "Reordered Alphabet": solve_reordered_alphabet,
    "Sparse Quadratic Instrument": solve_sparse_quadratic_instrument,
    "Scarred Inscription": solve_scarred_inscription,
    "Cipher Cages": solve_cipher_cages,
    "Drifted Public Clocks": solve_drifted_public_clocks,
    "Mutual Preference": solve_mutual_preference,
    "Postfix Scriptorium": solve_postfix_scriptorium,
    "Coupled Placement": solve_coupled_placement,
    "Extension Field Bus": solve_extension_field_bus,
    "Broken Telegraph: Lost Codebook": solve_broken_telegraph,
    "Serial Operators": solve_serial_operators,
    "Projective Alphabet": solve_projective_alphabet,
    "Fragmented Seating": solve_fragmented_seating,
    "Fracture Plane": solve_fracture_plane,
    "Quiet Carrier: Overlapping Frames": solve_quiet_carrier,
    "Fractional Press": solve_fractional_press,
    "Root Register": solve_root_register,
    "Sealed Cargo": solve_sealed_cargo,
}


CACHE_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/30dbc368-a469-4f8a-8697-ac09f3caac36/scratch/obsidian/cache.json"


def main():
    import os
    with open(DATA_PATH) as f:
        data = json.load(f)
    entries = data["archive"]["entries"]
    cache = {}
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH) as f:
            cache = json.load(f)
    cache["0"] = DISPATCH
    for seq in range(1, len(entries) + 1):
        if str(seq) in cache:
            continue
        prev = cache[str(seq - 1)]
        txt = decrypt_entry(entries, seq, prev)
        if seq == len(entries):
            print(f"\n=== FINAL (seq {seq}) ===")
            print(txt)
            with open(CACHE_PATH, "w") as f:
                json.dump(cache, f)
            return
        rec = json.loads(txt)
        answers = []
        unknown = []
        for cg in rec["cryptograms"]:
            rtype = cg["record"]
            if rtype in SOLVERS:
                ans = SOLVERS[rtype](cg)
                answers.append(ans)
            else:
                unknown.append((rtype, cg))
        if unknown:
            with open(CACHE_PATH, "w") as f:
                json.dump(cache, f)
            print(f"\n[folio {seq}] solved {len(answers)}/{len(rec['cryptograms'])}, unknown types:")
            for rtype, cg in unknown:
                print(f"\n--- RECORD TYPE: {rtype} ---")
                print("SPEC:", cg["specification"])
                for o in cg["observations"]:
                    if "json" in o:
                        s = json.dumps(o["json"])
                        print(f"  OBS {o['name']} (json, len={len(s)}): {s[:400]}")
                    elif "base64" in o:
                        print(f"  OBS {o['name']} (base64, len={len(o['base64'])}): {o['base64'][:120]}")
                    else:
                        print(f"  OBS {o['name']} keys={list(o.keys())}")
            return
        print(f"[folio {seq:2d}] OK ({len(answers)} cryptograms)")
        cache[str(seq)] = "\n".join(answers)
    with open(CACHE_PATH, "w") as f:
        json.dump(cache, f)


if __name__ == "__main__":
    main()
