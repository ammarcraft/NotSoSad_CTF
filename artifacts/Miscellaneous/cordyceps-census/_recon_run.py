from collections import Counter
import base64, hashlib, json, random, struct, zlib
from itertools import combinations

with open("Obsidian_Lattice.json", "r") as f:
    data = json.load(f)

entries = data["archive"]["entries"]
DISPATCH = "DISPATCH-5A8F7C43DF5FAB6B4A1B5560EFD573BBFCB4A3488276062B"

def decrypt_entry(seq, prev_text):
    ct = bytes.fromhex(entries[seq - 1])
    key_in = b"OL" + struct.pack(">I", seq) + prev_text.encode("utf-8")
    stream = hashlib.shake_256(key_in).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    return zlib.decompress(pt).decode("utf-8")

def solve_diff_stream(cg):
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    valid = {}
    for o in obs:
        if "base64" not in o:
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) < 12:
            continue
        seq, parent_crc, length, plain_crc = struct.unpack(">HIHI", raw[:12])
        payload = raw[12:]
        if len(payload) != length:
            continue
        key = (parent_crc ^ (seq * 41)) & 0xFF
        prev = 0
        out = bytearray()
        for b in payload:
            p = b ^ prev ^ key
            out.append(p)
            prev = p
        if (zlib.crc32(out) & 0xFFFFFFFF) == plain_crc:
            valid[seq] = (parent_crc, plain_crc, bytes(out))
    full = bytearray()
    prev_crc = 0
    seq = 0
    while seq in valid:
        p_crc, my_crc, chunk = valid[seq]
        if p_crc != prev_crc:
            break
        full.extend(chunk)
        prev_crc = my_crc
        seq += 1
    assert len(full) == card["size"], f"size mismatch {len(full)} != {card['size']}"
    assert prev_crc == card["terminal_crc"], "terminal crc mismatch"
    assert hashlib.sha256(full).hexdigest() == card["archive_sha256"], "sha mismatch"
    return full[256:256 + 48].decode("ascii")

def solve_residue_chronicle(cg):
    obs = cg["observations"]
    caps = next(o["json"] for o in obs if o["name"] == "captures.json")
    cals = next(o["json"] for o in obs if o["name"] == "channel-calibration.json")
    cal_map = {c["channel"]: c for c in cals["channels"]}
    faults_per_ch = cals["faults_per_channel"]
    residues = []
    for rec in caps["records"]:
        ch = rec["channel"]
        m = cal_map[ch]["modulus"]
        vecs = cal_map[ch]["test_vectors"]
        best = None
        for (x1, y1), (x2, y2) in combinations(vecs, 2):
            dx = (x1 - x2) % m
            if dx == 0:
                continue
            g = ((y1 - y2) * pow(dx, -1, m)) % m
            if g == 0:
                continue
            b = (y1 - g * x1) % m
            if sum((g * x + b) % m == y for x, y in vecs) == len(vecs) - faults_per_ch:
                best = (g, b)
                break
        if best is None:
            raise ValueError(f"Failed calibration on {ch}")
        g, b = best
        r = ((rec["captured"] - b) * pow(g, -1, m)) % m
        residues.append((ch, m, r))

    k = len(residues) - caps["faults"]
    target_sha = caps["sha256"]
    nbytes = (caps["bit_limit"] + 7) // 8
    limit = 1 << caps["bit_limit"]
    rng = random.Random(0)

    def crt(items):
        x, mod = 0, 1
        for _, m, r in items:
            inv = pow(mod, -1, m)
            t = ((r - x) * inv) % m
            x += mod * t
            mod *= m
        return x, mod

    for _ in range(50000):
        subset = rng.sample(residues, k)
        x, _ = crt(subset)
        if x < limit:
            if hashlib.sha256(x.to_bytes(nbytes, "big")).hexdigest() == target_sha:
                bad = sorted(ch for ch, m, r in residues if x % m != r)
                return f"{x}|{','.join(bad)}"
    raise RuntimeError("Residue Chronicle CRT failed")


def solve_state_bus(cg):
    obs = cg["observations"][0]["json"]
    inv = {}
    for st, inp, out, nxt in obs["probes"]:
        inv[(st, out)] = (inp, nxt)
    state = 0
    inputs = []
    for out in obs["target"]:
        inp, state = inv[(state, out)]
        inputs.append(str(inp))
    return "".join(inputs)


def solve_network_projection(cg):
    import numpy as np
    import random
    obs = cg["observations"][0]["json"]
    nodes = obs["nodes"]
    n = len(nodes)
    # 1. Recover export permutation: exported[slot] == canonical[perm[slot]]
    cal = obs["label_calibration"]
    perm = []
    for slot in range(n):
        c = Counter()
        for inp, out in cal:
            val = out[slot]
            for i in range(n):
                if inp[i] == val:
                    c[i] += 1
        best_i, best_cnt = c.most_common(1)[0]
        perm.append(best_i)
    assert len(set(perm)) == n, f"perm collision: {perm}"
    inv_perm = [0] * n
    for slot, canon in enumerate(perm):
        inv_perm[canon] = slot

    # 2. Extract probes (support flexible key names)
    probes = obs["probe_tests"]
    if isinstance(probes[0], dict):
        ks = list(probes[0].keys())
        in_k = next((k for k in ks if "in" in k.lower() or "probe" in k.lower() or "x" == k.lower()), ks[0])
        out_k = next((k for k in ks if k != in_k), ks[1])
        X = np.array([p[in_k] for p in probes], dtype=np.float64)
        Y_exp = np.array([p[out_k] for p in probes], dtype=np.float64)
    else:
        X = np.array([p[0] for p in probes], dtype=np.float64)
        Y_exp = np.array([p[1] for p in probes], dtype=np.float64)
    # Un-permute Y back to canonical order: Y_canon[:, canon] = Y_exp[:, inv_perm[canon]]
    Y = Y_exp[:, inv_perm]

    # 3. Recover binary adjacency matrix via IRLS / RANSAC per vertex
    adj = [[0] * n for _ in range(n)]
    rng = random.Random(42)
    m_probes = X.shape[0]
    for u in range(n):
        cols = [v for v in range(n) if v != u]
        Xu = X[:, cols]
        yu = Y[:, u]
        best_row = None
        best_inliers = -1
        for _ in range(2500):
            idx = rng.sample(range(m_probes), n - 1)
            A = Xu[idx]
            if abs(np.linalg.det(A)) < 1e-6:
                continue
            try:
                w = np.linalg.solve(A, yu[idx])
            except np.linalg.LinAlgError:
                continue
            w_bin = np.rint(w).astype(int)
            if not np.all((w_bin == 0) | (w_bin == 1)):
                continue
            preds = Xu @ w_bin
            inliers = int(np.sum(np.abs(preds - yu) < 1e-6))
            if inliers > best_inliers:
                best_inliers = inliers
                best_row = w_bin
            if inliers >= m_probes - obs.get('max_corrupt_per_channel', 6):
                break
        assert best_row is not None, f"Failed vertex {u}"
        for k, v in enumerate(cols):
            adj[u][v] = int(best_row[k])

    # 4. Symmetrize check and format edges
    edges = []
    for u in range(n):
        for v in range(u + 1, n):
            if adj[u][v] or adj[v][u]:
                assert adj[u][v] == adj[v][u], f"Asymmetric edge ({u},{v})"
                edges.append(f"{nodes[u]}>{nodes[v]}")
    edges.sort()
    return f"{','.join(edges)}|{','.join(str(x) for x in perm)}"


def solve_split_codeword(cg):
    import random, hashlib
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    pts = [(x, y) for x, y in obs["observations"]]
    target_sha = obs.get("answer_sha256")
    rng = random.Random(42)

    def eval_poly(coeffs, x):
        res = 0
        for c in reversed(coeffs):
            res = (res * x + c) % p
        return res

    def interp_monic_deg9(sub):
        # f(x) - x^9 has degree <= 8, 9 points determine it
        n = len(sub)
        ys = [(y - pow(x, 9, p)) % p for x, y in sub]
        coeffs = [0] * (n + 1)
        coeffs[9] = 1
        for i in range(n):
            xi, yi = sub[i][0], ys[i]
            num = [1]
            den = 1
            for j in range(n):
                if i == j:
                    continue
                xj = sub[j][0]
                new_num = [0] * (len(num) + 1)
                for k, c in enumerate(num):
                    new_num[k] = (new_num[k] - c * xj) % p
                    new_num[k + 1] = (new_num[k + 1] + c) % p
                num = new_num
                den = (den * (xi - xj)) % p
            scale = (yi * pow(den, -1, p)) % p
            for k, c in enumerate(num):
                coeffs[k] = (coeffs[k] + c * scale) % p
        return coeffs

    for _ in range(5000):
        sub = rng.sample(pts, 9)
        c = interp_monic_deg9(sub)
        hits = sum(eval_poly(c, x) == y for x, y in pts)
        if hits >= len(pts) - 5:
            roots = [x for x in range(p) if eval_poly(c, x) == 0]
            if len(roots) == 9:
                ans = ",".join(str(r) for r in sorted(roots))
                if not target_sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha:
                    return ans
    raise RuntimeError("Split Codeword failed")


def solve_adjacent_powers(cg):
    obs = cg["observations"][0]["json"]
    inv = {}
    for x, y, z in obs["probes"]:
        inv[z] = y
    tkey = next((k for k in obs.keys() if "target" in k.lower()), "targets")
    return ",".join(str(inv[t]) for t in obs[tkey])


def solve_black_pendulum(cg):
    from collections import Counter
    obs = cg["observations"][0]["json"]
    impulses = obs["impulses"]
    n_ticks = len(impulses)
    fx = obs["final_position"]
    fv_lo, fv_hi = obs["final_velocity_bounds"]
    ix_lo, ix_hi = obs["initial_x_bounds"]
    iv_lo, iv_hi = obs["initial_v_bounds"]
    d_lo, d_hi = obs["divisors"]
    k_lo, k_hi = obs["clock_shifts"]
    gains = obs["gain_options"]
    b_lo, b_hi = obs["bias_bounds"]
    corrupt_count = obs["corrupt_count"]
    readings = obs["readings"]
    needed = len(readings) - corrupt_count

    for d in range(d_lo, d_hi + 1):
        for fv in range(fv_lo, fv_hi + 1):
            # Rewind deterministically from tick n_ticks down to 0
            x, v = fx, fv
            xs = [0] * (n_ticks + 1)
            xs[n_ticks] = x
            for t in range(n_ticks - 1, -1, -1):
                x = x - v
                v = v - impulses[t] + (x // d)
                xs[t] = x
            if not (ix_lo <= x <= ix_hi and iv_lo <= v <= iv_hi):
                continue
            # Check clock shift k, gain, and bias
            for k in range(k_lo, k_hi + 1):
                # Physical tick index is t_rec + k
                # Note: readings are 0-based or 1-based after update; check bounds
                if any(not (0 <= r["tick"] + k <= n_ticks) for r in readings):
                    continue
                for g in gains:
                    c = Counter(r["sensor"] - g * xs[r["tick"] + k] for r in readings)
                    bias, hits = c.most_common(1)[0]
                    if hits == needed and b_lo <= bias <= b_hi:
                        bad = sorted(r["tick"] for r in readings if r["sensor"] != g * xs[r["tick"] + k] + bias)
                        return f"{x},{v},{d},{fv},{k},{g},{bias}|{','.join(str(t) for t in bad)}"
    raise RuntimeError("Black Pendulum failed")


def solve_stripe_morgue(cg):
    import base64, struct, zlib, random, os
    from collections import defaultdict
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "rack-card.json")
    p = card["field"]
    deg = card["degree"]
    k = deg + 1
    tag_len = card["classification_tag_bytes"]
    ncols = card["value_columns"]
    corrupt_per_group = card["corrupt_per_group"]

    def eval_poly(coeffs, x):
        res = 0
        for c in reversed(coeffs):
            res = (res * x + c) % p
        return res

    def lagrange(pts):
        n = len(pts)
        coeffs = [0] * n
        for i in range(n):
            xi, yi = pts[i]
            num = [1]
            den = 1
            for j in range(n):
                if i == j:
                    continue
                xj = pts[j][0]
                new_num = [0] * (len(num) + 1)
                for m, c in enumerate(num):
                    new_num[m] = (new_num[m] - c * xj) % p
                    new_num[m + 1] = (new_num[m + 1] + c) % p
                num = new_num
                den = (den * (xi - xj)) % p
            scale = (yi * pow(den, -1, p)) % p
            for m, c in enumerate(num):
                coeffs[m] = (coeffs[m] + c * scale) % p
        return coeffs

    groups = defaultdict(list)
    for o in obs:
        if "base64" not in o:
            continue
        raw = base64.b64decode(o["base64"])
        tag = raw[:tag_len]
        x = raw[tag_len]
        vals = list(struct.unpack(f">{ncols}H", raw[tag_len + 1:]))
        shard_id = os.path.splitext(os.path.basename(o["name"]))[0]
        groups[tag].append((shard_id, x, vals))

    rng = random.Random(42)
    chunks = {}
    bad_ids = []
    for tag, items in groups.items():
        needed = len(items) - corrupt_per_group
        clean_items = None
        for _ in range(2000):
            sub = rng.sample(items, k)
            c0 = lagrange([(x, vals[0]) for _, x, vals in sub])
            good = [it for it in items if eval_poly(c0, it[1]) == it[2][0]]
            if len(good) == needed:
                clean_items = good
                bad = [it[0] for it in items if eval_poly(c0, it[1]) != it[2][0]]
                bad_ids.extend(bad)
                break
        assert clean_items is not None, f"Failed group {tag}"
        # Recover 8 rows x 20 cols
        rows = [[0] * ncols for _ in range(k)]
        sub_clean = clean_items[:k]
        for col in range(ncols):
            cc = lagrange([(x, vals[col]) for _, x, vals in sub_clean])
            for r in range(k):
                rows[r][col] = cc[r]
        frame = bytes(b for row in rows for b in row)
        idx = frame[0]
        length = frame[1]
        chars = frame[2:2 + length]
        crc_exp = struct.unpack(">I", frame[2 + length:2 + length + 4])[0]
        assert (zlib.crc32(frame[:2 + length]) & 0xFFFFFFFF) == crc_exp, f"CRC fail on chunk {idx}"
        chunks[idx] = chars.decode("ascii")

    text = "".join(chunks[i] for i in sorted(chunks.keys()))
    bad_ids.sort()
    return f"{text}|{','.join(bad_ids)}"


def debug_bp_all(cg, a1):
    from collections import Counter
    obs = cg["observations"][0]["json"]
    impulses = obs["impulses"]
    n_ticks = len(impulses)
    fx = obs["final_position"]
    fv_lo, fv_hi = obs["final_velocity_bounds"]
    ix_lo, ix_hi = obs["initial_x_bounds"]
    iv_lo, iv_hi = obs["initial_v_bounds"]
    d_lo, d_hi = obs["divisors"]
    k_lo, k_hi = obs["clock_shifts"]
    gains = obs["gain_options"]
    b_lo, b_hi = obs["bias_bounds"]
    corrupt_count = obs["corrupt_count"]
    readings = obs["readings"]
    needed = len(readings) - corrupt_count
    t_part, b_part = a1.split("|")
    b_list = b_part.split(",")
    a1_cands = [
        ("id", a1),
        ("bin", f"{t_part}|{','.join(x+'.bin' for x in b_list)}"),
        ("shards", f"{t_part}|{','.join('shards/'+x+'.bin' for x in b_list)}"),
    ]
    for offset in (0, 1):
        for d in range(d_lo, d_hi + 1):
            for fv in range(fv_lo, fv_hi + 1):
                x, v = fx, fv
                xs = [0] * (n_ticks + 1)
                xs[n_ticks] = x
                for t in range(n_ticks - 1, -1, -1):
                    x = x - v
                    v = v - impulses[t] + (x // d)
                    xs[t] = x
                if not (ix_lo <= x <= ix_hi and iv_lo <= v <= iv_hi):
                    continue
                for k in range(k_lo, k_hi + 1):
                    if any(not (0 <= r["tick"] + offset + k <= n_ticks) for r in readings):
                        continue
                    for g in gains:
                        c = Counter(r["sensor"] - g * xs[r["tick"] + offset + k] for r in readings)
                        bias, hits = c.most_common(1)[0]
                        if hits == needed and b_lo <= bias <= b_hi:
                            bad = sorted(r["tick"] for r in readings if r["sensor"] != g * xs[r["tick"] + offset + k] + bias)
                            cand_a0 = f"{x},{v},{d},{fv},{k},{g},{bias}|{','.join(str(t) for t in bad)}"
                            print(f"BP cand (offset={offset}): {cand_a0}")
                            for name, cand_a1 in a1_cands:
                                try:
                                    _ = decrypt_entry(5, cand_a0 + "\n" + cand_a1)
                                    print(f"  [MATCH!] offset={offset}, a1={name}")
                                    return cand_a0, cand_a1
                                except Exception:
                                    pass
    print("No BP candidate decrypted Folio 5.")
    return None, None


def solve_transposed_bitplanes(cg):
    import base64, hashlib, struct
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    size = card["size"]
    samples = card["samples"]
    n_planes = card["planes"]

    # 1. Decode RLE bit planes: each run is bit:u8 + count:u32 LE
    planes = {}
    for o in obs:
        if "base64" not in o:
            continue
        pidx = int(o["name"].split("/")[-1].split(".")[0])
        raw = base64.b64decode(o["base64"])
        bits = []
        for off in range(0, len(raw), 5):
            b, cnt = struct.unpack("<BI", raw[off:off + 5])
            bits.extend([b] * cnt)
        assert len(bits) == size, f"plane {pidx} len {len(bits)} != {size}"
        planes[pidx] = bits

    # 2. Recover bit permutation and polarity by calibration consensus
    # For each exported bit j, find (src_bit i, pol) maximizing matches
    mapping = {}
    for j in range(n_planes):
        best = (-1, None, None)
        for i in range(n_planes):
            for pol in (0, 1):
                hits = sum((((s >> i) & 1) ^ pol) == ((e >> j) & 1) for s, e in samples)
                if hits > best[0]:
                    best = (hits, i, pol)
        mapping[j] = (best[1], best[2])

    # 3. Reconstruct original bytes (try LSB-first plane numbering j->bit j)
    full = bytearray(size)
    for idx in range(size):
        val = 0
        for j in range(n_planes):
            src_i, pol = mapping[j]
            src_bit = planes[j][idx] ^ pol
            val |= (src_bit << src_i)
        full[idx] = val

    if hashlib.sha256(full).hexdigest() != card["archive_sha256"]:
        # Fallback if planes are stored MSB-first (planes[0] = bit 7)
        full = bytearray(size)
        for idx in range(size):
            val = 0
            for j in range(n_planes):
                src_i, pol = mapping[j]
                src_bit = planes[n_planes - 1 - j][idx] ^ pol
                val |= (src_bit << src_i)
            full[idx] = val
    assert hashlib.sha256(full).hexdigest() == card["archive_sha256"], "Transposed Bitplanes SHA mismatch"
    return full[256:256 + 48].decode("ascii")


def solve_reversible_loom(cg):
    obs = cg["observations"][0]["json"]
    w = obs["width"]
    mask = (1 << w) - 1
    cals = obs["calibration"]
    main_steps = obs["main_steps"]
    etA, etB = obs["exported_terminal"]

    def rot_l(x, r):
        r %= w
        return ((x << r) | (x >> (w - r))) & mask if r else x

    def rot_r(x, r):
        r %= w
        return ((x >> r) | (x << (w - r))) & mask if r else x

    def apply_F(x, rule):
        out = 0
        for i in range(w):
            l = (x >> ((i - 1) % w)) & 1
            c = (x >> i) & 1
            ri = (x >> ((i + 1) % w)) & 1
            idx = (l << 2) | (c << 1) | ri
            if (rule >> idx) & 1:
                out |= (1 << i)
        return out

    def step_fwd(a, b, rule, steps):
        for _ in range(steps):
            a, b = b, a ^ apply_F(b, rule)
        return a, b

    def step_bwd(a, b, rule, steps):
        for _ in range(steps):
            a, b = b ^ apply_F(a, rule), a
        return a, b

    found = None
    c0 = cals[0]
    for rule in range(256):
        a0, b0 = c0["initial"]
        a, b = step_fwd(a0, b0, rule, c0["steps"])
        ea0, eb0 = c0["exported"]
        for rot in range(w):
            if rot_l(a, rot) == ea0 and rot_l(b, rot) == eb0:
                if all(
                    (rot_l(ra, rot), rot_l(rb, rot)) == tuple(c["exported"])
                    for c in cals[1:]
                    for ra, rb in [step_fwd(c["initial"][0], c["initial"][1], rule, c["steps"])]
                ):
                    found = (rule, rot, rot_r)
                    break
            if rot_r(a, rot) == ea0 and rot_r(b, rot) == eb0:
                if all(
                    (rot_r(ra, rot), rot_r(rb, rot)) == tuple(c["exported"])
                    for c in cals[1:]
                    for ra, rb in [step_fwd(c["initial"][0], c["initial"][1], rule, c["steps"])]
                ):
                    found = (rule, rot, rot_l)
                    break
        if found:
            break

    assert found is not None, "Reversible Loom rule/rot not found"
    rule, rot, inv_rot = found
    aT, bT = inv_rot(etA, rot), inv_rot(etB, rot)
    a_init, b_init = step_bwd(aT, bT, rule, main_steps)
    return f"{rule},{rot},{a_init},{b_init}"


def solve_serpentine_film(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    w = obs["width"]
    rows = obs["rows"]
    indices = obs["indices"]
    alphabet = obs["alphabet"]
    target_sha = obs.get("answer_sha256")

    grid = {}
    for y, pixels, masked in rows:
        mask = masked ^ 17
        vals = [p ^ mask for p in pixels]
        if y % 2 == 1:
            vals = vals[::-1]
        grid[y] = vals

    flat = []
    for y in sorted(grid.keys()):
        flat.extend(grid[y])

    ans = "".join(alphabet[flat[i]] for i in indices)
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Serpentine SHA mismatch: {ans}"
    return ans


def solve_ivory_mosaic(cg):
    obs = cg["observations"][0]["json"]
    n = obs["size"]
    half = n // 2
    rows_spec = obs["rows"]
    cols_spec = obs["columns"]
    quad_targets = obs["quadrants"]  # [TL, TR, BL, BR]
    diag_main_t, diag_anti_t = obs["diagonals"]

    def gen_patterns_for_runs(runs, length):
        k = len(runs)
        if k == 0:
            yield 0
            return
        min_tail = [0] * k
        s = 0
        for i in range(k - 1, -1, -1):
            min_tail[i] = s
            s += runs[i] + 1
        def rec(i, pos, mask):
            if i == k:
                yield mask
                return
            r = runs[i]
            max_start = length - r - min_tail[i]
            rmask = ((1 << r) - 1)
            for start in range(pos, max_start + 1):
                yield from rec(i + 1, start + r + 1, mask | (rmask << start))
        yield from rec(0, 0, 0)

    def gen_all_patterns(spec):
        runs = spec["runs"]
        total = spec["total"]
        null_idx = [i for i, v in enumerate(runs) if v is None]
        if not null_idx:
            return list(gen_patterns_for_runs(runs, n))
        known_sum = sum(v for v in runs if v is not None)
        missing_sum = total - known_sum
        res = []
        if len(null_idx) == 1:
            r_copy = list(runs)
            r_copy[null_idx[0]] = missing_sum
            res.extend(gen_patterns_for_runs(r_copy, n))
        elif len(null_idx) == 2:
            i0, i1 = null_idx
            for a in range(1, missing_sum):
                b = missing_sum - a
                r_copy = list(runs)
                r_copy[i0] = a
                r_copy[i1] = b
                res.extend(gen_patterns_for_runs(r_copy, n))
        else:
            raise ValueError(f"Unsupported null count: {len(null_idx)}")
        return res

    row_cands = [gen_all_patterns(s) for s in rows_spec]
    col_cands = [gen_all_patterns(s) for s in cols_spec]

    full_mask = (1 << n) - 1

    def propagate(rc, cc):
        changed = True
        while changed:
            changed = False
            # Deduce forced bits from rows
            row_ones = [full_mask] * n
            row_zeros = [full_mask] * n
            for r in range(n):
                if not rc[r]:
                    return None
                o = full_mask
                z = full_mask
                for m in rc[r]:
                    o &= m
                    z &= (~m) & full_mask
                row_ones[r] = o
                row_zeros[r] = z
            # Filter columns
            new_cc = []
            for c in range(n):
                req_1 = 0
                req_0 = 0
                bit = 1 << c
                for r in range(n):
                    if row_ones[r] & bit:
                        req_1 |= (1 << r)
                    elif row_zeros[r] & bit:
                        req_0 |= (1 << r)
                filt = [m for m in cc[c] if (m & req_1) == req_1 and (m & req_0) == 0]
                if not filt:
                    return None
                if len(filt) < len(cc[c]):
                    changed = True
                new_cc.append(filt)
            cc = new_cc

            # Deduce forced bits from cols
            col_ones = [full_mask] * n
            col_zeros = [full_mask] * n
            for c in range(n):
                o = full_mask
                z = full_mask
                for m in cc[c]:
                    o &= m
                    z &= (~m) & full_mask
                col_ones[c] = o
                col_zeros[c] = z
            # Filter rows
            new_rc = []
            for r in range(n):
                req_1 = 0
                req_0 = 0
                bit = 1 << r
                for c in range(n):
                    if col_ones[c] & bit:
                        req_1 |= (1 << c)
                    elif col_zeros[c] & bit:
                        req_0 |= (1 << c)
                filt = [m for m in rc[r] if (m & req_1) == req_1 and (m & req_0) == 0]
                if not filt:
                    return None
                if len(filt) < len(rc[r]):
                    changed = True
                new_rc.append(filt)
            rc = new_rc
        return rc, cc

    def check_global(rc):
        # Compute min/max counts for quadrants & diagonals if partial, exact if solved
        tl = tr = bl = br = dm = da = 0
        lo_mask = (1 << half) - 1
        for r in range(n):
            o = full_mask
            z = full_mask
            for m in rc[r]:
                o &= m
            if r < half:
                tl += (o & lo_mask).bit_count()
                tr += ((o >> half) & lo_mask).bit_count()
            else:
                bl += (o & lo_mask).bit_count()
                br += ((o >> half) & lo_mask).bit_count()
            if (o >> r) & 1:
                dm += 1
            if (o >> (n - 1 - r)) & 1:
                da += 1
        return (tl, tr, bl, br) == tuple(quad_targets) and dm == diag_main_t and da == diag_anti_t

    def search(rc, cc):
        res = propagate(rc, cc)
        if res is None:
            return None
        rc, cc = res
        # Find unfixed line with minimum candidates (>1)
        best = None
        best_len = 10**9
        for r in range(n):
            if 1 < len(rc[r]) < best_len:
                best_len = len(rc[r])
                best = ("r", r)
        for c in range(n):
            if 1 < len(cc[c]) < best_len:
                best_len = len(cc[c])
                best = ("c", c)
        if best is None:
            if check_global(rc):
                return [rc[r][0] for r in range(n)]
            return None
        kind, idx = best
        if kind == "r":
            for cand in rc[idx]:
                rc2 = list(rc)
                rc2[idx] = [cand]
                sol = search(rc2, cc)
                if sol is not None:
                    return sol
        else:
            for cand in cc[idx]:
                cc2 = list(cc)
                cc2[idx] = [cand]
                sol = search(rc, cc2)
                if sol is not None:
                    return sol
        return None

    sol = search(row_cands, col_cands)
    assert sol is not None, "Ivory Mosaic no solution found"
    return "".join("1" if (sol[r] >> c) & 1 else "0" for r in range(n) for c in range(n))


def solve_subset_transcript(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    weights = obs["weights"]
    n = len(weights)
    target_sum = obs["sum"]
    target_check = obs["check"]
    target_sha = obs.get("answer_sha256")
    cubes = [(i + 1) ** 3 for i in range(n)]
    target_k = 15

    mid = n // 2
    left_map = {}
    for mask in range(1 << mid):
        k = mask.bit_count()
        if k > target_k:
            continue
        s = 0
        c = 0
        m = mask
        while m:
            lsb = m & -m
            i = lsb.bit_length() - 1
            s += weights[i]
            c += cubes[i]
            m ^= lsb
        key = (k, s, c)
        if key not in left_map:
            left_map[key] = mask
        else:
            if not isinstance(left_map[key], list):
                left_map[key] = [left_map[key]]
            left_map[key].append(mask)

    r_len = n - mid
    for rmask in range(1 << r_len):
        rk = rmask.bit_count()
        need_k = target_k - rk
        if need_k < 0 or need_k > mid:
            continue
        rs = 0
        rc = 0
        m = rmask
        while m:
            lsb = m & -m
            i = mid + (lsb.bit_length() - 1)
            rs += weights[i]
            rc += cubes[i]
            m ^= lsb
        need = (need_k, target_sum - rs, target_check - rc)
        if need in left_map:
            cands = left_map[need]
            if not isinstance(cands, list):
                cands = [cands]
            for lmask in cands:
                full_mask = lmask | (rmask << mid)
                idxs = [str(i) for i in range(n) if (full_mask >> i) & 1]
                ans = ",".join(idxs)
                if not target_sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha:
                    return ans
    raise RuntimeError("Subset Transcript failed")


def solve_overlapping_export(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    records = obs["records"]
    indices = obs["indices"]
    target_sha = obs.get("answer_sha256")
    n = 101

    src = [None] * n
    for start, rot, frag in records:
        L = len(frag)
        r = rot % L
        # Undo cyclic left rotation -> cyclic right rotation
        unrot = frag[-r:] + frag[:-r] if r else list(frag)
        for i, val in enumerate(unrot):
            pos = (start + i) % n
            if src[pos] is None:
                src[pos] = val
            else:
                assert src[pos] == val, f"Overlap mismatch at {pos}: {src[pos]} != {val}"

    ans = ",".join(str(src[i]) for i in indices)
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, "Overlapping Export SHA mismatch"
    return ans


def solve_glass_orchard(cg):
    import base64, struct, zlib
    from collections import defaultdict
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "plate-card.json")
    f0, fx, fy = [tuple(c) for c in card["fiducial_bgr"]]
    combined_crc = card["combined_crc32"] & 0xFFFFFFFF

    def parse_bmp(b64_data):
        raw = base64.b64decode(b64_data)
        pixel_off = struct.unpack_from("<I", raw, 10)[0]
        w = struct.unpack_from("<i", raw, 18)[0]
        h_signed = struct.unpack_from("<i", raw, 22)[0]
        bpp = struct.unpack_from("<H", raw, 28)[0]
        assert bpp == 24, f"Unsupported bpp: {bpp}"
        top_down = h_signed < 0
        h = abs(h_signed)
        stride = ((w * 3) + 3) & ~3
        rows = []
        for r in range(h):
            src_r = r if top_down else (h - 1 - r)
            off = pixel_off + src_r * stride
            rows.append(raw[off:off + w * 3])
        return w, h, rows

    obs_map = {o["name"]: o["base64"] for o in obs if "base64" in o}
    plate_cands = defaultdict(set)

    for pi in range(4):
        w, h, ref_rows = parse_bmp(obs_map[f"plate-{pi}-reference.bmp"])
        _, _, exp_rows = parse_bmp(obs_map[f"plate-{pi}-exposed.bmp"])
        pts0, ptsx, ptsy = [], [], []
        b0, bx, by = bytes(f0), bytes(fx), bytes(fy)
        for y in range(h):
            row = ref_rows[y]
            for x in range(w):
                px = row[x * 3:x * 3 + 3]
                if px == b0:
                    pts0.append((x, y))
                elif px == bx:
                    ptsx.append((x, y))
                elif px == by:
                    ptsy.append((x, y))
        sx_set = set(ptsx)
        sy_set = set(ptsy)
        # Square axis-aligned perpendicular equal-length basis vectors
        valid_frames = []
        for x0, y0 in pts0:
            for x1, y1 in ptsx:
                vx, vy = x1 - x0, y1 - y0
                if (vx == 0) == (vy == 0):
                    continue
                for sx, sy in ((-vy, vx), (vy, -vx)):
                    if (x0 + sx, y0 + sy) not in sy_set:
                        continue
                    # Check all logical cells x=1..15, y=1..15 in bounds
                    mx_x = x0 + 15 * vx + 15 * sx
                    mx_y = y0 + 15 * vy + 15 * sy
                    cx1 = x0 + 1 * vx + 15 * sx
                    cy1 = y0 + 1 * vy + 15 * sy
                    cx2 = x0 + 15 * vx + 1 * sx
                    cy2 = y0 + 15 * vy + 1 * sy
                    if not (0 <= mx_x < w and 0 <= mx_y < h and 0 <= cx1 < w and 0 <= cy1 < h and 0 <= cx2 < w and 0 <= cy2 < h):
                        continue
                    for c_off in (0, 1, 2):
                        bits = []
                        for ly in range(1, 16):
                            for lx in range(1, 16):
                                px_x = x0 + lx * vx + ly * sx
                                px_y = y0 + lx * vy + ly * sy
                                ch = (lx + 2 * ly + c_off) % 3
                                b_bit = (exp_rows[px_y][px_x * 3 + ch] ^ ref_rows[px_y][px_x * 3 + ch]) & 1
                                bits.append(b_bit)
                        frame = bytearray(26)
                        for bi in range(26):
                            val = 0
                            for k in range(8):
                                val = (val << 1) | bits[bi * 8 + k]
                            frame[bi] = val
                        idx, length = frame[0], frame[1]
                        if idx not in (0, 1, 2) or length != 20:
                            continue
                        crc_exp = struct.unpack_from(">I", frame, 22)[0]
                        if (zlib.crc32(frame[:22]) & 0xFFFFFFFF) != crc_exp:
                            continue
                        try:
                            msg = frame[2:22].decode("ascii")
                        except UnicodeDecodeError:
                            continue
                        if all(32 <= ord(ch) <= 126 for ch in msg):
                            plate_cands[idx].add(msg)

    for p0 in plate_cands[0]:
        for p1 in plate_cands[1]:
            for p2 in plate_cands[2]:
                full = p0 + p1 + p2
                if (zlib.crc32(full.encode("ascii")) & 0xFFFFFFFF) == combined_crc:
                    return full
    raise RuntimeError(f"Glass Orchard failed. Cands: { {k: len(v) for k,v in plate_cands.items()} }")


def solve_matching_vault(cg):
    from collections import Counter
    obs = cg["observations"]
    left_data = next(o["json"] for o in obs if o["name"] == "left-register.json")
    right_data = next(o["json"] for o in obs if o["name"] == "right-register.json")

    left_recs = left_data["records"]
    right_recs = right_data["records"]
    cal = right_data["calibration"]
    cal_faults = right_data["calibration_faults"]
    rec_faults = right_data["record_faults_per_signature"]
    dim = len(left_recs[0]["signature"])
    min_cal_hits = len(cal) - cal_faults
    min_rec_hits = dim - rec_faults

    # Infer axis permutation, signs, and offsets from calibration
    transform = []
    for j in range(dim):
        best = (-1, None, None, None)
        for i in range(dim):
            for s in (1, -1):
                c = Counter(R[j] - s * L[i] for L, R in cal)
                off, hits = c.most_common(1)[0]
                if hits > best[0]:
                    best = (hits, i, s, off)
        assert best[0] >= min_cal_hits, f"Channel {j} calibration failed: {best}"
        transform.append((best[1], best[2], best[3]))

    # Match left records to right records by agreement on >= 4 channels
    pairs = []
    used_right = set()
    for lrec in sorted(left_recs, key=lambda r: r["id"]):
        lsig = lrec["signature"]
        expected = [s * lsig[i] + off for i, s, off in transform]
        matches = []
        for rrec in right_recs:
            rsig = rrec["signature"]
            hits = sum(expected[j] == rsig[j] for j in range(dim))
            if hits >= min_rec_hits:
                matches.append(rrec["id"])
        assert len(matches) == 1, f"Ambiguous match for {lrec['id']}: {matches}"
        rid = matches[0]
        assert rid not in used_right, f"Duplicate right match: {rid}"
        used_right.add(rid)
        pairs.append(f"{lrec['id']}:{rid}")

    return ",".join(pairs)


def solve_composite_register(cg):
    import hashlib, random
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    targets = obs["target"]
    target_sha = obs.get("answer_sha256")
    d = len(probes[0][0])

    def gauss_solve(mat, vec):
        n = len(vec)
        aug = [list(mat[i]) + [vec[i] % p] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    def inv_matrix(A):
        n = len(A)
        aug = [list(A[i]) + [1 if i == j else 0 for j in range(n)] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            assert piv is not None, "Matrix not invertible"
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(2 * n)]
        return [aug[i][n:] for i in range(n)]

    rng = random.Random(42)
    A = []
    b = []
    needed = len(probes) - 5
    for j in range(d):
        found = None
        for _ in range(3000):
            sub = rng.sample(probes, d + 1)
            mat = [list(x) + [1] for x, y in sub]
            vec = [y[j] for x, y in sub]
            sol = gauss_solve(mat, vec)
            if sol is None:
                continue
            hits = sum(
                (sum(sol[k] * x[k] for k in range(d)) + sol[d]) % p == y[j]
                for x, y in probes
            )
            if hits >= needed:
                found = sol
                break
        assert found is not None, f"RANSAC failed for coord {j}"
        A.append(found[:d])
        b.append(found[d])

    A_inv = inv_matrix(A)
    out = []
    for y in targets:
        yb = [(y[i] - b[i]) % p for i in range(d)]
        x = [sum(A_inv[i][k] * yb[k] for k in range(d)) % p for i in range(d)]
        out.extend(x)
    while out and out[-1] == 0:
        out.pop()
    ans = bytes(out).decode("ascii")
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Composite Register SHA mismatch: {ans}"
    return ans


def solve_resonance_kernel(cg):
    import random, zlib
    from fractions import Fraction
    obs = cg["observations"]
    cal = next(o["json"] for o in obs if o["name"] == "impulse-calibration.json")
    ring = next(o["json"] for o in obs if o["name"] == "shuffled-ring.json")

    trials = cal["trials"]
    faults = cal["faults"]
    klen = cal["kernel_length"]
    c_lo, c_hi = cal["coefficient_range"]
    b_lo, b_hi = cal["bias_range"]
    needed = len(trials) - faults

    def solve_exact(mat, vec):
        n = len(vec)
        aug = [[Fraction(v) for v in mat[i]] + [Fraction(vec[i])] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            pv = aug[col][col]
            aug[col] = [v / pv for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [aug[r][c] - f * aug[col][c] for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    rng = random.Random(123)
    coeffs = None
    bias = None
    for _ in range(5000):
        sub = rng.sample(trials, klen)
        mat = [list(x[1:]) + [1] for x, y in sub]
        vec = [y - x[0] for x, y in sub]
        sol = solve_exact(mat, vec)
        if sol is None:
            continue
        if any(v.denominator != 1 for v in sol):
            continue
        iv = [int(v) for v in sol]
        c_tail, b = iv[:-1], iv[-1]
        if not (all(c_lo <= v <= c_hi for v in c_tail) and b_lo <= b <= b_hi):
            continue
        c_full = [1] + c_tail
        hits = sum(sum(c_full[i] * x[i] for i in range(klen)) + b == y for x, y in trials)
        if hits >= needed:
            coeffs = c_full
            bias = b
            break

    assert coeffs is not None, "Resonance Kernel RANSAC failed"

    hist = ring["history_oldest_first"]
    samples = ring["samples"]
    target_crc = ring["message_crc32"] & 0xFFFFFFFF
    n = len(samples)

    for r in range(n):
        buf = list(hist)
        msg_bytes = bytearray()
        ok = True
        for i in range(n):
            y = samples[(r + i) % n]
            x_new = y - bias - sum(coeffs[k] * buf[-k] for k in range(1, klen))
            if not (32 <= x_new <= 126):
                ok = False
                break
            buf.append(x_new)
            msg_bytes.append(x_new)
        if ok and (zlib.crc32(msg_bytes) & 0xFFFFFFFF) == target_crc:
            msg = msg_bytes.decode("ascii")
            params = ",".join(str(v) for v in coeffs + [bias])
            return f"{msg}|{params}"

    raise RuntimeError("Resonance Kernel ring rotation failed")


def solve_state_echo(cg):
    import hashlib, zlib
    from collections import Counter, defaultdict
    obs = cg["observations"]
    ct = next(o["json"] for o in obs if o["name"] == "compound-traces.json")
    rec = next(o["json"] for o in obs if o["name"] == "recording.json")

    states = ct["states"]
    alpha = ct["input_symbols"]
    traces = ct["traces"]

    # 1. Exact first-step output for every (state, input)
    out = {}
    for tr in traces:
        q0 = tr["start"]
        c0 = tr["inputs"][0]
        y0 = tr["outputs"][0]
        if (q0, c0) in out:
            assert out[(q0, c0)] == y0, f"Trusted first emission conflict at {(q0, c0)}"
        out[(q0, c0)] = y0
    assert len(out) == len(states) * len(alpha), f"Missing first emissions: {len(out)}"

    # Map (input, output) -> list of states that emit that output on that input
    by_in_out = defaultdict(list)
    for (q, c), y in out.items():
        by_in_out[(c, y)].append(q)

    # 2. Recover next_state[q, c] by majority vote from step-1 (and step-2+) consistency
    nxt = {}
    votes = defaultdict(Counter)
    for tr in traces:
        q0 = tr["start"]
        inp = tr["inputs"]
        outs = tr["outputs"]
        if len(inp) >= 2:
            c0, c1, y1 = inp[0], inp[1], outs[1]
            for cand in by_in_out[(c1, y1)]:
                votes[(q0, c0)][cand] += 1
        if len(inp) == 1:
            votes[(q0, inp[0])][tr["end"]] += 100

    for q in states:
        for c in alpha:
            nxt[(q, c)] = votes[(q, c)].most_common(1)[0][0]

    # Refine using full-trace consistency (ignoring at most step index 1)
    for _ in range(5):
        changed = False
        for q in states:
            for c in alpha:
                best_q = nxt[(q, c)]
                best_score = -1
                for cand in states:
                    score = 0
                    for tr in traces:
                        if tr["start"] == q and tr["inputs"][0] == c:
                            cur = cand
                            ok = True
                            for i in range(1, len(tr["inputs"])):
                                ci = tr["inputs"][i]
                                if i != 1 and out[(cur, ci)] != tr["outputs"][i]:
                                    ok = False
                                    break
                                if i == 1 and out[(cur, ci)] == tr["outputs"][i]:
                                    score += 1
                                cur = nxt[(cur, ci)]
                            if ok and cur == tr["end"]:
                                score += 5
                    if score > best_score:
                        best_score = score
                        best_q = cand
                if best_q != nxt[(q, c)]:
                    nxt[(q, c)] = best_q
                    changed = True
        if not changed:
            break

    # 3. Serialize table & compute SHA-256
    lines = [f"{q},{c},{out[(q, c)]},{nxt[(q, c)]}" for q in sorted(states) for c in alpha]
    table_sha = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()

    # 4. Reconstruct recording input stream
    rec_outs = rec["encoded"]
    rec_start = rec["initial"]
    rec_end = rec["terminal"]
    rec_crc = rec["crc32"]

    # Fast exact backtracking (outputs are distinct per state!)
    def solve_rec(idx, cur_state, path):
        if idx == len(rec_outs):
            if rec_end and cur_state != rec_end:
                return None
            s = "".join(path)
            if rec_crc is not None:
                if (zlib.crc32(s.encode("ascii")) & 0xFFFFFFFF) != (rec_crc & 0xFFFFFFFF):
                    return None
            return s
        y = rec_outs[idx]
        for c in alpha:
            if out[(cur_state, c)] == y:
                path.append(c)
                res = solve_rec(idx + 1, nxt[(cur_state, c)], path)
                if res is not None:
                    return res
                path.pop()
        return None

    starts = [rec_start] if rec_start else states
    stream = None
    for st in starts:
        stream = solve_rec(0, st, [])
        if stream is not None:
            break
    assert stream is not None, "State Echo failed to reconstruct recording"
    return f"{stream}|{table_sha}"


def solve_orphan_recurrence(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    terminal = obs["terminal"]
    target_sha = obs.get("answer_sha256")
    order = 9
    total_len = 120

    def gauss_solve(mat, vec):
        n = len(vec)
        aug = [list(mat[i]) + [vec[i] % p] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    def matches_stream(c, stream):
        for t in range(order, len(stream)):
            pred = sum(c[k] * stream[t - order + k] for k in range(order)) % p
            if pred != stream[t] % p:
                return False
        return True

    # Find recurrence matching 11 of 15 probes with nonzero oldest-state coeff c[0]
    coeffs = None
    for pr in probes:
        mat = [pr[i:i + order] for i in range(order)]
        vec = [pr[i + order] for i in range(order)]
        c = gauss_solve(mat, vec)
        if c is None or c[0] == 0:
            continue
        hits = sum(matches_stream(c, s) for s in probes)
        if hits >= 11:
            assert matches_stream(c, terminal), "Recurrence does not match terminal"
            coeffs = c
            break

    assert coeffs is not None, "Orphan Recurrence not found"

    # Rewind from terminal (indices 96..119) back to index 0
    seq = [0] * (total_len - len(terminal)) + list(terminal)
    inv_c0 = pow(coeffs[0], -1, p)
    for t in range(total_len - len(terminal) - 1, -1, -1):
        # seq[t + order] = sum(coeffs[k] * seq[t + k])
        rhs = (seq[t + order] - sum(coeffs[k] * seq[t + k] for k in range(1, order))) % p
        seq[t] = (rhs * inv_c0) % p

    ans = ",".join(str(v) for v in seq[:order])
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Orphan Recurrence SHA mismatch: {ans}"
    return ans


def solve_column_cipher(cg):
    import hashlib, itertools
    obs = cg["observations"][0]["json"]
    probes = obs["probes"]
    target = obs["target"]
    length = obs["length"]
    target_sha = obs.get("answer_sha256")
    bs = 7

    blocks = []
    for src, dst in probes:
        for i in range(0, len(src), bs):
            blocks.append((src[i:i + bs], dst[i:i + bs]))

    found = None
    for perm in itertools.permutations(range(bs)):
        sub = {}
        inv = {}
        ok = True
        for sb, db in blocks:
            for i in range(bs):
                sc = sb[perm[i]]
                dc = db[i]
                if sc in sub:
                    if sub[sc] != dc:
                        ok = False
                        break
                elif dc in inv:
                    ok = False
                    break
                else:
                    sub[sc] = dc
                    inv[dc] = sc
            if not ok:
                break
        if ok:
            found = (perm, inv)
            break

    assert found is not None, "Column Cipher permutation/bijection not found"
    perm, inv = found

    out = []
    for i in range(0, len(target), bs):
        db = target[i:i + bs]
        sb = [None] * bs
        for j in range(bs):
            sb[perm[j]] = inv[db[j]]
        out.extend(sb)

    ans = "".join(out[:length])
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Column Cipher SHA mismatch: {ans}"
    return ans


def solve_threefold_budget(cg):
    obs = cg["observations"][0]["json"]
    items = sorted(obs["items"], key=lambda x: x["id"])
    b0, b1, b2 = obs["budgets"]
    n = len(items)

    # Order for search by value density (best bound first)
    order = sorted(range(n), key=lambda i: items[i]["value"] / max(1, sum(items[i]["costs"])), reverse=True)
    ord_items = [items[i] for i in order]
    c0 = [x["costs"][0] for x in ord_items]
    c1 = [x["costs"][1] for x in ord_items]
    c2 = [x["costs"][2] for x in ord_items]
    vs = [x["value"] for x in ord_items]
    ids = [x["id"] for x in ord_items]

    rem_val = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        rem_val[i] = rem_val[i + 1] + vs[i]

    best_val = -1
    best_ids = None
    cur_sel = []

    def dfs(i, r0, r1, r2, val):
        nonlocal best_val, best_ids
        if val + rem_val[i] < best_val:
            return
        if i == n:
            if val > best_val:
                best_val = val
                best_ids = sorted(cur_sel)
            elif val == best_val:
                cand = sorted(cur_sel)
                if cand < best_ids:
                    best_ids = cand
            return
        # Fractional-style simple upper bound along each dimension
        if r0 < b0 or r1 < b1 or r2 < b2:
            pass
        # Take item i if it fits
        if c0[i] <= r0 and c1[i] <= r1 and c2[i] <= r2:
            cur_sel.append(ids[i])
            dfs(i + 1, r0 - c0[i], r1 - c1[i], r2 - c2[i], val + vs[i])
            cur_sel.pop()
        # Skip item i
        dfs(i + 1, r0, r1, r2, val)

    dfs(0, b0, b1, b2, 0)
    assert best_ids is not None, "Threefold Budget failed"
    return f"{best_val}|{','.join(best_ids)}"


def solve_erased_stripes(cg):
    import base64, hashlib, struct, zlib
    from collections import defaultdict
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    data_lanes = card["data_lanes"]
    parity_lane = data_lanes
    block_bytes = card["block_bytes"]
    size = card["size"]
    n_stripes = card["stripes"]
    target_sha = card["archive_sha256"]

    stripes = defaultdict(dict)
    for o in obs:
        if "base64" not in o:
            continue
        raw = base64.b64decode(o["base64"])
        stripe_id, lane = struct.unpack_from(">HB", raw, 0)
        block = raw[3:3 + block_bytes]
        crc_exp = struct.unpack_from(">I", raw, 3 + block_bytes)[0]
        assert (zlib.crc32(raw[:3 + block_bytes]) & 0xFFFFFFFF) == crc_exp, f"CRC mismatch in {o['name']}"
        stripes[stripe_id][lane] = block

    reconstructed = bytearray()
    for s in range(n_stripes):
        lanes = stripes[s]
        missing = [l for l in range(data_lanes + 1) if l not in lanes]
        assert len(missing) == 1, f"Stripe {s} missing lanes: {missing}"
        miss = missing[0]
        rec = bytearray(block_bytes)
        for l, blk in lanes.items():
            for i in range(block_bytes):
                rec[i] ^= blk[i]
        lanes[miss] = bytes(rec)
        for l in range(data_lanes):
            reconstructed.extend(lanes[l])

    full = bytes(reconstructed[:size])
    assert hashlib.sha256(full).hexdigest() == target_sha, "Erased Stripes SHA mismatch"
    return full[256:256 + 48].decode("ascii")


def solve_parity_cathedral(cg):
    import random
    obs = cg["observations"][0]["json"]
    p = obs["modulus"]
    deg = obs["degree_each"]
    bad_count = obs["bad_pairs"]
    rows = [r for r in obs["rows"] if r["unordered_pair"] is not None]
    needed = len(rows) - bad_count

    def eval_poly(c, x):
        res = 0
        for v in reversed(c):
            res = (res * x + v) % p
        return res

    def gauss_solve(mat, vec):
        n = len(vec)
        aug = [list(mat[i]) + [vec[i] % p] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    def poly_mul(a, b):
        res = [0] * (len(a) + len(b) - 1)
        for i, ai in enumerate(a):
            for j, bj in enumerate(b):
                res[i + j] = (res[i + j] + ai * bj) % p
        return res

    def tonelli_shanks(n):
        n %= p
        if n == 0:
            return 0
        assert pow(n, (p - 1) // 2, p) == 1, "Not a quadratic residue"
        q = p - 1
        s = 0
        while q % 2 == 0:
            q //= 2
            s += 1
        z = 2
        while pow(z, (p - 1) // 2, p) != p - 1:
            z += 1
        c = pow(z, q, p)
        x = pow(n, (q + 1) // 2, p)
        t = pow(n, q, p)
        m = s
        while t != 1:
            i = 1
            tt = (t * t) % p
            while tt != 1:
                tt = (tt * tt) % p
                i += 1
            b = pow(c, 1 << (m - i - 1), p)
            x = (x * b) % p
            t = (t * b * b) % p
            c = (b * b) % p
            m = i
        return x

    # 1. RANSAC for S(x) = P(x) + Q(x) (degree 7)
    rng = random.Random(42)
    S = None
    good_rows = None
    bad_xs = None
    for _ in range(3000):
        sub = rng.sample(rows, deg + 1)
        mat = [[pow(r["x"], k, p) for k in range(deg + 1)] for r in sub]
        vec = [(r["unordered_pair"][0] + r["unordered_pair"][1]) % p for r in sub]
        cand = gauss_solve(mat, vec)
        if cand is None:
            continue
        g_rows = [r for r in rows if eval_poly(cand, r["x"]) == (r["unordered_pair"][0] + r["unordered_pair"][1]) % p]
        if len(g_rows) >= needed:
            S = cand
            good_rows = g_rows
            bad_xs = sorted(r["x"] for r in rows if r not in g_rows)
            break

    assert S is not None and len(bad_xs) == bad_count, "Parity Cathedral S(x) RANSAC failed"

    # 2. Interpolate M(x) = P(x) * Q(x) (degree 14) on 15 good points
    m_deg = 2 * deg
    sub_m = good_rows[:m_deg + 1]
    mat_m = [[pow(r["x"], k, p) for k in range(m_deg + 1)] for r in sub_m]
    vec_m = [(r["unordered_pair"][0] * r["unordered_pair"][1]) % p for r in sub_m]
    M = gauss_solve(mat_m, vec_m)
    assert M is not None, "Parity Cathedral M(x) interpolation failed"

    # 3. D(x) = S(x)^2 - 4*M(x) = (P(x) - Q(x))^2
    S2 = poly_mul(S, S)
    D = [(S2[i] - 4 * M[i]) % p for i in range(m_deg + 1)]

    # 4. Top-down polynomial square root Delta(x) of degree 7
    delta = [0] * (deg + 1)
    delta[deg] = tonelli_shanks(D[2 * deg])
    inv_2d7 = pow((2 * delta[deg]) % p, -1, p)
    for k in range(deg - 1, -1, -1):
        known = 0
        for i in range(k + 1, deg):
            known = (known + delta[i] * delta[deg + k - i]) % p
        delta[k] = ((D[deg + k] - known) * inv_2d7) % p

    inv2 = pow(2, -1, p)
    P = [((S[i] + delta[i]) * inv2) % p for i in range(deg + 1)]
    Q = [((S[i] - delta[i]) * inv2) % p for i in range(deg + 1)]

    # Verify on all good rows
    for r in good_rows:
        x = r["x"]
        assert {eval_poly(P, x), eval_poly(Q, x)} == set(r["unordered_pair"]), f"Mismatch at x={x}"

    c1, c2 = sorted([P, Q])
    p_str = ",".join(str(v) for v in c1)
    q_str = ",".join(str(v) for v in c2)
    b_str = ",".join(str(x) for x in bad_xs)
    return f"{p_str}|{q_str}|{b_str}"


def solve_calibration_film(cg):
    import base64, hashlib
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    ppm_b64 = next(o["base64"] for o in obs if o["name"] == "film.ppm")
    raw = base64.b64decode(ppm_b64)

    # Parse P6 PPM header
    idx = 0
    tokens = []
    while len(tokens) < 4:
        while idx < len(raw) and raw[idx:idx+1] in (b" ", b"\t", b"\r", b"\n"):
            idx += 1
        if raw[idx:idx+1] == b"#":
            while idx < len(raw) and raw[idx:idx+1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(raw) and raw[idx:idx+1] not in (b" ", b"\t", b"\r", b"\n"):
            idx += 1
        tokens.append(raw[start:idx])
    assert tokens[0] == b"P6", f"Unexpected PPM magic: {tokens[0]}"
    w, h, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    # Skip single whitespace byte after maxval
    idx += 1
    pixels = raw[idx:]
    assert len(pixels) == w * h * 3, f"PPM size mismatch: {len(pixels)} != {w*h*3}"

    # Prototype map: nibble -> center value
    protos = [(sum(c["samples"]) / len(c["samples"]), c["nibble"]) for c in card["calibration"]]

    def nearest_nibble(r_val):
        return min(protos, key=lambda p: abs(r_val - p[0]))[1]

    shifts = card["row_left_shifts"]
    nibbles = []
    for y in range(h):
        row_r = [pixels[(y * w + x) * 3] for x in range(w)]
        s = shifts[y] % w
        unshifted = row_r[-s:] + row_r[:-s] if s else row_r
        for r_val in unshifted:
            nibbles.append(nearest_nibble(r_val))

    out = bytearray()
    for i in range(0, len(nibbles) - 1, 2):
        out.append((nibbles[i] << 4) | nibbles[i + 1])

    full = bytes(out[:card["size"]])
    assert hashlib.sha256(full).hexdigest() == card["archive_sha256"], "Calibration Film SHA mismatch"
    return full[256:256 + 48].decode("ascii")


def solve_reservoir_relay(cg):
    from collections import deque
    obs = cg["observations"][0]["json"]
    n = obs["nodes"]
    edges = obs["edges"]
    demand = obs["demand"]
    src, sink = 0, n - 1

    # Residual graph: each edge entry is [to, cap, cost, rev_idx, orig_id_or_None]
    adj = [[] for _ in range(n)]
    orig_refs = []  # (eid, u, idx_in_adj_u, cap)
    for eid, u, v, cap, cost in edges:
        fwd_idx = len(adj[u])
        rev_idx = len(adj[v])
        adj[u].append([v, cap, cost, rev_idx, eid])
        adj[v].append([u, 0, -cost, fwd_idx, None])
        orig_refs.append((eid, u, fwd_idx, cap))

    INF = 10**30
    flow = 0
    total_cost = 0
    while flow < demand:
        dist = [INF] * n
        in_q = [False] * n
        prev_node = [-1] * n
        prev_edge = [-1] * n
        dist[src] = 0
        q = deque([src])
        in_q[src] = True
        while q:
            u = q.popleft()
            in_q[u] = False
            du = dist[u]
            for idx, (v, cap, cost, rev, _) in enumerate(adj[u]):
                if cap > 0 and du + cost < dist[v]:
                    dist[v] = du + cost
                    prev_node[v] = u
                    prev_edge[v] = idx
                    if not in_q[v]:
                        q.append(v)
                        in_q[v] = True
        assert dist[sink] < INF, f"Cannot push full demand: {flow}/{demand}"
        # Augment bottleneck capacity
        push = demand - flow
        cur = sink
        while cur != src:
            u = prev_node[cur]
            e_idx = prev_edge[cur]
            if adj[u][e_idx][1] < push:
                push = adj[u][e_idx][1]
            cur = u
        cur = sink
        while cur != src:
            u = prev_node[cur]
            e_idx = prev_edge[cur]
            rev_idx = adj[u][e_idx][3]
            adj[u][e_idx][1] -= push
            adj[cur][rev_idx][1] += push
            cur = u
        flow += push
        total_cost += push * dist[sink]

    used = []
    for eid, u, idx, orig_cap in orig_refs:
        amt = orig_cap - adj[u][idx][1]
        if amt > 0:
            used.append((eid, amt))
    used.sort(key=lambda x: x[0])
    return f"{total_cost}|{','.join(f'{eid}:{amt}' for eid, amt in used)}"


def solve_projection_calc(cg):
    import numpy as np
    obs = cg["observations"][0]["json"]
    w, h = obs["width"], obs["height"]
    max_cell = obs["max_cell"]
    row_t = obs["row_totals"]
    col_t = obs["column_totals"]
    meas = obs["measurements"]
    faults = obs["faults"]
    n_vars = w * h

    # Build trusted row/col total equations
    A_t = []
    b_t = []
    for r in range(h):
        row = [0.0] * n_vars
        for c in range(w):
            row[r * w + c] = 1.0
        A_t.append(row)
        b_t.append(float(row_t[r]))
    for c in range(w):
        row = [0.0] * n_vars
        for r in range(h):
            row[r * w + c] = 1.0
        A_t.append(row)
        b_t.append(float(col_t[c]))
    A_t = np.array(A_t)
    b_t = np.array(b_t)

    A_m = np.array([m["mask"] for m in meas], dtype=float)
    b_m = np.array([m["reading"] for m in meas], dtype=float)

    def check_grid(g):
        if any(v < 0 or v > max_cell for v in g):
            return None
        for r in range(h):
            if sum(g[r * w:(r + 1) * w]) != row_t[r]:
                return None
        for c in range(w):
            if sum(g[r * w + c] for r in range(h)) != col_t[c]:
                return None
        bad = [meas[i]["id"] for i in range(len(meas)) if int(round(np.dot(A_m[i], g))) != int(b_m[i])]
        if len(bad) == faults:
            return bad
        return None

    # IRLS (L1) starting from uniform weights
    w_m = np.ones(len(meas))
    w_t = np.full(len(b_t), 50.0)
    for _ in range(40):
        A_all = np.vstack([A_t * w_t[:, None], A_m * w_m[:, None]])
        b_all = np.concatenate([b_t * w_t, b_m * w_m])
        x, _, _, _ = np.linalg.lstsq(A_all, b_all, rcond=None)
        g = [int(np.clip(round(v), 0, max_cell)) for v in x]
        bad = check_grid(g)
        if bad is not None:
            bad.sort()
            return f"{''.join(str(v) for v in g)}|{','.join(bad)}"
        res = np.abs(A_m @ x - b_m)
        w_m = 1.0 / np.maximum(res, 1e-3)

    # Fallback: trim top-k residuals iteratively
    active = set(range(len(meas)))
    for _ in range(faults + 3):
        idx = sorted(active)
        A_all = np.vstack([A_t * 50.0, A_m[idx]])
        b_all = np.concatenate([b_t * 50.0, b_m[idx]])
        x, _, _, _ = np.linalg.lstsq(A_all, b_all, rcond=None)
        g = [int(np.clip(round(v), 0, max_cell)) for v in x]
        bad = check_grid(g)
        if bad is not None:
            bad.sort()
            return f"{''.join(str(v) for v in g)}|{','.join(bad)}"
        if len(active) <= len(meas) - faults:
            break
        worst = max(active, key=lambda i: abs(np.dot(A_m[i], x) - b_m[i]))
        active.remove(worst)

    raise RuntimeError("Projection Calc failed to find exact grid")


def solve_unglossed_register(cg):
    import zlib
    obs = cg["observations"]
    lex_data = next(o["json"] for o in obs if o["name"] == "compound-lexicon.json")
    long_data = next(o["json"] for o in obs if o["name"] == "long-inscription.json")

    symbols = lex_data["symbols"]
    min_l = lex_data["minimum_lexeme_length"]
    max_l = lex_data["maximum_lexeme_length"]
    examples = [(e["gloss"], e["encoded"]) for e in lex_data["examples"]]
    # Sort so examples with tighter lengths come first
    examples.sort(key=lambda x: len(x[1]))

    sym_to_lex = {}
    used_lex = set()

    def is_prefix_free(cand):
        if cand in used_lex:
            return False
        for u in used_lex:
            if u.startswith(cand) or cand.startswith(u):
                return False
        return True

    def backtrack(idx):
        if len(sym_to_lex) == len(symbols) or idx == len(examples):
            return len(sym_to_lex) == len(symbols)
        gloss, enc = examples[idx]

        def match_pos(pos, offset):
            if pos == len(gloss):
                if offset == len(enc):
                    return backtrack(idx + 1)
                return False
            rem_syms = len(gloss) - pos
            rem_len = len(enc) - offset
            if rem_len < rem_syms * min_l or rem_len > rem_syms * max_l:
                return False
            s = gloss[pos]
            if s in sym_to_lex:
                w = sym_to_lex[s]
                if enc.startswith(w, offset):
                    return match_pos(pos + 1, offset + len(w))
                return False
            for L in range(min_l, min(max_l, rem_len - (rem_syms - 1) * min_l) + 1):
                w = enc[offset:offset + L]
                if not is_prefix_free(w):
                    continue
                sym_to_lex[s] = w
                used_lex.add(w)
                if match_pos(pos + 1, offset + L):
                    return True
                used_lex.remove(w)
                del sym_to_lex[s]
            return False

        return match_pos(0, 0)

    assert backtrack(0), "Unglossed Register dictionary inference failed"

    # Verify all examples
    for gloss, enc in examples:
        assert "".join(sym_to_lex[s] for s in gloss) == enc, f"Mismatch on {gloss}"

    # Decode long inscription
    lex_to_sym = {v: k for k, v in sym_to_lex.items()}
    s_enc = long_data["encoded"]
    out = []
    pos = 0
    while pos < len(s_enc):
        matched = False
        for L in range(min_l, max_l + 1):
            chunk = s_enc[pos:pos + L]
            if chunk in lex_to_sym:
                out.append(lex_to_sym[chunk])
                pos += L
                matched = True
                break
        assert matched, f"Failed to decode at offset {pos}"

    decoded = "".join(out)
    assert len(decoded) == long_data["symbol_count"], f"Count mismatch: {len(decoded)} != {long_data['symbol_count']}"
    assert (zlib.crc32(decoded.encode("ascii")) & 0xFFFFFFFF) == (long_data["crc32"] & 0xFFFFFFFF), "CRC mismatch"
    lex_list = ",".join(sym_to_lex[s] for s in symbols)
    return f"{decoded}|{lex_list}"


def solve_interaction_ghost(cg):
    import itertools, random
    from fractions import Fraction
    obs = cg["observations"][0]["json"]
    n_feat = obs["features"]
    bound = obs["bound"]
    corrupt = obs["corrupt_rows"]
    rows = obs["rows"]
    needed = len(rows) - corrupt

    def solve_exact(mat, vec):
        n = len(vec)
        aug = [[Fraction(v) for v in mat[i]] + [Fraction(vec[i])] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            pv = aug[col][col]
            aug[col] = [v / pv for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [aug[r][c] - f * aug[col][c] for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    rng = random.Random(42)
    for a, b in itertools.combinations(range(n_feat), 2):
        X = [[1] + r["features"] + [r["features"][a] * r["features"][b]] for r in rows]
        y = [r["output"] for r in rows]
        for _ in range(400):
            idxs = rng.sample(range(len(rows)), n_feat + 2)
            mat = [X[i] for i in idxs]
            vec = [y[i] for i in idxs]
            sol = solve_exact(mat, vec)
            if sol is None or any(v.denominator != 1 for v in sol):
                continue
            iv = [int(v) for v in sol]
            if iv[-1] == 0 or any(abs(v) > bound for v in iv):
                continue
            bad = [
                rows[i]["id"]
                for i in range(len(rows))
                if sum(iv[k] * X[i][k] for k in range(n_feat + 2)) != y[i]
            ]
            if len(bad) == corrupt:
                bad.sort()
                return f"{a},{b}|{','.join(str(v) for v in iv)}|{','.join(bad)}"

    raise RuntimeError("Interaction Ghost RANSAC failed")


def solve_frozen_recurrence(cg):
    import random
    obs = cg["observations"][0]["json"]
    p = obs["modulus"]
    order = obs["order"]
    traces = obs["traces"]
    tseed = obs["terminal_seed"]
    fcount = obs["forecast_count"]

    def gauss_solve(mat, vec):
        n = len(vec)
        aug = [list(mat[i]) + [vec[i] % p] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    # Build t=order equations: newest-first [tr[10], tr[9], ..., tr[0]] -> tr[11]
    eqs = [([tr[order - 1 - k] for k in range(order)], tr[order]) for tr in traces]
    needed = int(len(traces) * 0.7)

    rng = random.Random(42)
    coeffs = None
    for _ in range(500):
        sub = rng.sample(eqs, order)
        sol = gauss_solve([x for x, _ in sub], [y for _, y in sub])
        if sol is None:
            continue
        hits = sum(sum(sol[k] * x[k] for k in range(order)) % p == y for x, y in eqs)
        if hits >= needed:
            # Verify every trace has at most 1 corrupted post-seed value
            ok = True
            for tr in traces:
                buf = list(tr[:order])
                mism = 0
                for t in range(order, len(tr)):
                    nxt = sum(sol[k] * buf[-1 - k] for k in range(order)) % p
                    if nxt != tr[t]:
                        mism += 1
                    buf.append(nxt)
                if mism != 1:
                    ok = False
                    break
            if ok:
                coeffs = sol
                break

    assert coeffs is not None, "Frozen Recurrence RANSAC failed"

    buf = list(tseed)
    forecast = []
    for _ in range(fcount):
        nxt = sum(coeffs[k] * buf[-1 - k] for k in range(order)) % p
        forecast.append(nxt)
        buf.append(nxt)

    return f"{','.join(str(v) for v in coeffs)}|{','.join(str(v) for v in forecast)}"


def solve_archive_of_echoes(cg):
    import base64, hashlib, struct, zlib
    from collections import defaultdict
    obs = cg["observations"]
    card = next(o["json"] for o in obs if o["name"] == "directory-card.json")
    n_blocks = card["blocks"]
    term_crc = card["terminal_crc32"] & 0xFFFFFFFF
    target_sha = card["archive_sha256"]

    def try_decode(raw, rev):
        if len(raw) < 8:
            return None
        if rev == "A":
            parent_tag, ordinal, plen, crc_exp = struct.unpack_from("<BBHI", raw, 0)
        else:
            crc_exp, ordinal, parent_tag, plen = struct.unpack_from(">IBBH", raw, 0)
        payload = raw[8:]
        if len(payload) != plen or plen % 2 != 0:
            return None
        key = (parent_tag ^ (ordinal * 29)) & 0xFF
        unw = bytes(b ^ key for b in payload)
        rle = bytearray()
        for i in range(0, plen, 2):
            if rev == "A":
                cnt, val = unw[i], unw[i + 1]
            else:
                val, cnt = unw[i], unw[i + 1]
            if cnt == 0:
                return None
            rle.extend([val] * cnt)
        pt = bytearray(len(rle))
        prev = 0
        for i, d in enumerate(rle):
            b = d ^ prev
            pt[i] = b
            prev = b
        pt_b = bytes(pt)
        if (zlib.crc32(pt_b) & 0xFFFFFFFF) != crc_exp:
            return None
        return (parent_tag, ordinal, crc_exp, pt_b)

    by_key = defaultdict(list)
    seen = set()
    for o in obs:
        if "base64" not in o:
            continue
        raw = base64.b64decode(o["base64"])
        for rev in ("A", "B"):
            res = try_decode(raw, rev)
            if res is not None:
                ptag, ordv, crc, pt_b = res
                sig = (ptag, ordv, crc, pt_b)
                if sig not in seen:
                    seen.add(sig)
                    by_key[(ordv, ptag)].append((crc, pt_b))

    path = []
    used = set()

    def dfs(step, prev_low):
        if step == n_blocks:
            full = b"".join(pt_b for _, pt_b in path)
            if hashlib.sha256(full).hexdigest() == target_sha:
                return full
            return None
        want_ord = step % 8
        for crc, pt_b in by_key[(want_ord, prev_low)]:
            if step == n_blocks - 1 and crc != term_crc:
                continue
            item = (want_ord, prev_low, crc, pt_b)
            if item in used:
                continue
            used.add(item)
            path.append((crc, pt_b))
            res = dfs(step + 1, crc & 0xFF)
            if res is not None:
                return res
            path.pop()
            used.remove(item)
        return None

    full = dfs(0, 0)
    assert full is not None, "Archive of Echoes chain not found"
    return full.decode("ascii")


def solve_rational_refraction(cg):
    import random
    obs = cg["observations"][0]["json"]
    p = obs["prime"]
    dn = obs["numerator_degree"]
    dd = obs["denominator_degree"]
    faults = obs["faults"]
    rows = obs["rows"]
    n_vars = (dn + 1) + dd
    needed = len(rows) - faults

    def gauss_solve(mat, vec):
        n = len(vec)
        aug = [list(mat[i]) + [vec[i] % p] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    def eval_poly(c, x):
        res = 0
        for v in reversed(c):
            res = (res * x + v) % p
        return res

    rng = random.Random(42)
    for _ in range(5000):
        sub = rng.sample(rows, n_vars)
        mat = []
        vec = []
        for x, y in sub:
            row = [pow(x, k, p) for k in range(dn + 1)]
            row += [(-y * pow(x, k, p)) % p for k in range(dd)]
            mat.append(row)
            vec.append((y * pow(x, dd, p)) % p)
        sol = gauss_solve(mat, vec)
        if sol is None:
            continue
        num = sol[:dn + 1]
        den = sol[dn + 1:] + [1]
        if num[-1] == 0:
            continue
        bad_xs = []
        ok_cnt = 0
        for x, y in rows:
            dx = eval_poly(den, x)
            if dx == 0:
                bad_xs.append(x)
                continue
            if (eval_poly(num, x) * pow(dx, -1, p)) % p == y % p:
                ok_cnt += 1
            else:
                bad_xs.append(x)
        if ok_cnt == needed and len(bad_xs) == faults:
            bad_xs.sort()
            return (
                ",".join(str(v) for v in num)
                + "|"
                + ",".join(str(v) for v in den)
                + "|"
                + ",".join(str(x) for x in bad_xs)
            )

    raise RuntimeError("Rational Refraction RANSAC failed")


def solve_interference_spectrum(cg):
    obs = cg["observations"][0]["json"]
    edges = obs["edges"]
    costs = obs["costs"]
    n = len(costs)
    k = len(costs[0])  # 4 channels (0..3)

    adj = [set() for _ in range(n)]
    for u, v in edges:
        adj[u].add(v)
        adj[v].add(u)

    # Precompute bitmask of forbidden counts per vertex/color
    forb = [[0] * k for _ in range(n)]
    assign = [-1] * n
    best_cost = [10**30]
    best_vec = [None]

    def dfs(cur_cost, assigned_cnt):
        if assigned_cnt == n:
            if cur_cost < best_cost[0]:
                best_cost[0] = cur_cost
                best_vec[0] = assign[:]
            elif cur_cost == best_cost[0]:
                if best_vec[0] is None or assign < best_vec[0]:
                    best_vec[0] = assign[:]
            return

        # Compute lower bound & pick MRV vertex (tie-break by highest degree)
        lb = cur_cost
        pick = -1
        best_key = None
        for v in range(n):
            if assign[v] != -1:
                continue
            avail = 0
            min_c = 10**30
            for c in range(k):
                if forb[v][c] == 0:
                    avail += 1
                    if costs[v][c] < min_c:
                        min_c = costs[v][c]
            if avail == 0:
                return
            lb += min_c
            if lb > best_cost[0]:
                return
            key = (avail, -len(adj[v]), v)
            if best_key is None or key < best_key:
                best_key = key
                pick = v

        # Try available channels ordered by (cost, channel)
        cands = sorted((costs[pick][c], c) for c in range(k) if forb[pick][c] == 0)
        for c_cost, c in cands:
            if cur_cost + c_cost > best_cost[0]:
                break
            assign[pick] = c
            for nb in adj[pick]:
                forb[nb][c] += 1
            dfs(cur_cost + c_cost, assigned_cnt + 1)
            for nb in adj[pick]:
                forb[nb][c] -= 1
            assign[pick] = -1

    dfs(0, 0)
    assert best_vec[0] is not None, "Interference Spectrum found no valid coloring"
    return f"{best_cost[0]}|{''.join(str(c) for c in best_vec[0])}"


def solve_binary_lattice(cg):
    import random
    obs = cg["observations"][0]["json"]
    w = obs["width"]
    traces = obs["traces"]
    capture = obs["capture"]
    max_faults = obs["max_faults_per_output_bit"]
    needed = len(traces) - max_faults

    def parity(v):
        return v.bit_count() & 1

    def gf2_solve(rows, rhs):
        n = len(rhs)
        mat = list(rows)
        vec = list(rhs)
        for col in range(n):
            piv = None
            bit = 1 << col
            for r in range(col, n):
                if mat[r] & bit:
                    piv = r
                    break
            if piv is None:
                return None
            mat[col], mat[piv] = mat[piv], mat[col]
            vec[col], vec[piv] = vec[piv], vec[col]
            for r in range(n):
                if r != col and (mat[r] & bit):
                    mat[r] ^= mat[col]
                    vec[r] ^= vec[col]
        res = 0
        for i in range(n):
            if vec[i]:
                res |= 1 << i
        return res

    def gf2_inv(A):
        n = len(A)
        mat = list(A)
        inv = [1 << i for i in range(n)]
        for col in range(n):
            piv = None
            bit = 1 << col
            for r in range(col, n):
                if mat[r] & bit:
                    piv = r
                    break
            assert piv is not None, "GF(2) matrix not invertible"
            mat[col], mat[piv] = mat[piv], mat[col]
            inv[col], inv[piv] = inv[piv], inv[col]
            for r in range(n):
                if r != col and (mat[r] & bit):
                    mat[r] ^= mat[col]
                    inv[r] ^= inv[col]
        return inv

    rng = random.Random(42)
    A = []
    b = 0
    for j in range(w):
        found = None
        for _ in range(500):
            sub = rng.sample(traces, w + 1)
            rows = [x | (1 << w) for x, _ in sub]
            rhs = [(y >> j) & 1 for _, y in sub]
            sol = gf2_solve(rows, rhs)
            if sol is None:
                continue
            mask = sol & ((1 << w) - 1)
            const = (sol >> w) & 1
            hits = sum(
                (parity(mask & x) ^ const) == ((y >> j) & 1)
                for x, y in traces
            )
            if hits >= needed:
                found = (mask, const)
                break
        assert found is not None, f"Binary Lattice RANSAC failed on bit {j}"
        A.append(found[0])
        if found[1]:
            b |= 1 << j

    A_inv = gf2_inv(A)
    out = []
    for y in capture:
        yb = y ^ b
        x = 0
        for i in range(w):
            if parity(A_inv[i] & yb):
                x |= 1 << i
        out.append(f"{x:05x}")

    return ",".join(out)


def solve_clockwork_oracle(cg):
    import itertools
    obs = cg["observations"]
    cal = next(o["json"] for o in obs if o["name"] == "calibration.json")
    prog = next(o["json"] for o in obs if o["name"] == "program.json")
    n_reg = cal["registers"]
    traces = cal["compound_traces"]

    # 1. Recover export permutation: perm[export_slot] = canonical_idx
    possible = [set(range(n_reg)) for _ in range(n_reg)]
    for tr in traces:
        bef = bytes.fromhex(tr["before"])
        exp = bytes.fromhex(tr["exported_after"])
        touched = set()
        for op, a, b in tr["instructions"]:
            touched.add(a)
            if 0 <= b < n_reg:
                touched.add(b)
        for slot in range(n_reg):
            val = exp[slot]
            # Keep canon indices that either were touched or have bef[c] == val
            possible[slot] = {c for c in possible[slot] if c in touched or bef[c] == val}

    # Resolve permutation by constraint propagation (naked singles)
    perm = [None] * n_reg
    for _ in range(n_reg):
        changed = False
        for slot in range(n_reg):
            if perm[slot] is None and len(possible[slot]) == 1:
                c = next(iter(possible[slot]))
                perm[slot] = c
                for other in range(n_reg):
                    if other != slot:
                        possible[other].discard(c)
                changed = True
        if not changed:
            break
    assert all(p is not None for p in perm), f"Ambiguous export perm: {possible}"

    def unpermute(exp_bytes):
        canon = bytearray(n_reg)
        for slot, c in enumerate(perm):
            canon[c] = exp_bytes[slot]
        return bytes(canon)

    parsed_traces = [
        (bytes.fromhex(tr["before"]), tr["instructions"], unpermute(bytes.fromhex(tr["exported_after"])))
        for tr in traces
    ]

    # Collect all 7 opcodes from program + calibration
    opcodes = sorted({op for tr in traces for op, _, _ in tr["instructions"]} | {op for op, _, _ in prog["instructions"]})
    assert len(opcodes) == 7, f"Expected 7 opcodes, got {opcodes}"
    opnames = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]

    def apply_op(r, opname, a, b):
        if opname == "XOR":
            r[a] ^= b & 0xFF
        elif opname == "ADD":
            r[a] = (r[a] + b) & 0xFF
        elif opname == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF
        elif opname == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif opname == "MIX":
            r[a] = (r[a] + r[b]) & 0xFF
        elif opname == "MUL":
            r[a] = (r[a] * (b | 1)) & 0xFF
        elif opname == "XORMIX":
            r[a] ^= r[b]

    def invert_op(r, opname, a, b):
        if opname == "XOR":
            r[a] ^= b & 0xFF
        elif opname == "ADD":
            r[a] = (r[a] - b) & 0xFF
        elif opname == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF
        elif opname == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif opname == "MIX":
            r[a] = (r[a] - r[b]) & 0xFF
        elif opname == "MUL":
            inv = pow(b | 1, -1, 256)
            r[a] = (r[a] * inv) & 0xFF
        elif opname == "XORMIX":
            r[a] ^= r[b]

    # 2. Identify opcode mapping (only 7! = 5040 max, pruned immediately by immediate-only ops)
    imm_ops = {op for op, _, b in prog["instructions"] if b >= n_reg}
    op_map = None
    for p_names in itertools.permutations(opnames):
        m = dict(zip(opcodes, p_names))
        # Immediate-only ops can't be SWAP, MIX, or XORMIX
        if any(m[op] in ("SWAP", "MIX", "XORMIX") for op in imm_ops):
            continue
        ok = True
        for bef, instrs, aft in parsed_traces:
            r = bytearray(bef)
            for op, a, b in instrs:
                apply_op(r, m[op], a, b)
            if bytes(r) != aft:
                ok = False
                break
        if ok:
            op_map = m
            break
    assert op_map is not None, "Clockwork Oracle opcode bijection not found"

    # 3. Invert main program
    exp_key = next(k for k in prog.keys() if "after" in k or "final" in k or "term" in k or "state" in k or "out" in k)
    state = bytearray(unpermute(bytes.fromhex(prog[exp_key])))
    for op, a, b in reversed(prog["instructions"]):
        invert_op(state, op_map[op], a, b)

    perm_str = ",".join(str(c) for c in perm)
    op_str = ",".join(f"{op}:{op_map[op]}" for op in sorted(opcodes))
    return f"{state.hex()}|{perm_str}|{op_str}"


def solve_balanced_severance(cg):
    obs = cg["observations"][0]["json"]
    n = obs["vertices"]
    left_size = obs["left_size"]
    edges = obs["edges"]
    quotas = obs["quotas"]

    adj = [[] for _ in range(n)]
    for u, v, w in edges:
        adj[u].append((v, w))
        adj[v].append((u, w))

    # Vertex membership in quotas
    q_cnt = len(quotas)
    q_need = [q["left_count"] for q in quotas]
    q_rem = [len(q["vertices"]) for q in quotas]
    v_to_q = [[] for _ in range(n)]
    for qi, q in enumerate(quotas):
        for v in q["vertices"]:
            v_to_q[v].append(qi)

    # Fix vertex 0 on the left (1 = left, 0 = right, -1 = unassigned)
    side = [-1] * n
    side[0] = 1
    rem_left = left_size - 1
    for qi in v_to_q[0]:
        q_need[qi] -= 1
        q_rem[qi] -= 1

    # Order remaining vertices by highest degree (strongest pruning)
    order = sorted(range(1, n), key=lambda v: -sum(w for _, w in adj[v]))

    best_cost = [10**30]
    best_left = [None]

    def dfs(idx, cur_cost, need_left):
        if cur_cost > best_cost[0]:
            return
        if idx == len(order):
            if need_left != 0 or any(x != 0 for x in q_need):
                return
            left_vec = [v for v in range(n) if side[v] == 1]
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and (best_left[0] is None or left_vec < best_left[0])):
                best_cost[0] = cur_cost
                best_left[0] = left_vec
            return

        rem_verts = len(order) - idx
        if need_left < 0 or need_left > rem_verts:
            return
        for qi in range(q_cnt):
            if q_need[qi] < 0 or q_need[qi] > q_rem[qi]:
                return

        v = order[idx]
        cut_if_left = sum(w for nb, w in adj[v] if side[nb] == 0)
        cut_if_right = sum(w for nb, w in adj[v] if side[nb] == 1)

        # Decrement remaining count for quotas containing v
        for qi in v_to_q[v]:
            q_rem[qi] -= 1

        # Try cheaper side first for faster pruning
        tries = [(1, cut_if_left), (0, cut_if_right)]
        if cut_if_right < cut_if_left:
            tries.reverse()

        for s, add_c in tries:
            if s == 1:
                if need_left == 0:
                    continue
                side[v] = 1
                for qi in v_to_q[v]:
                    q_need[qi] -= 1
                dfs(idx + 1, cur_cost + add_c, need_left - 1)
                for qi in v_to_q[v]:
                    q_need[qi] += 1
                side[v] = -1
            else:
                if need_left == rem_verts:
                    continue
                side[v] = 0
                dfs(idx + 1, cur_cost + add_c, need_left)
                side[v] = -1

        for qi in v_to_q[v]:
            q_rem[qi] += 1

    dfs(0, 0, rem_left)
    assert best_left[0] is not None, "Balanced Severance found no valid partition"
    return f"{best_cost[0]}|{','.join(str(v) for v in best_left[0])}"


def solve_congruence_matrix(cg):
    import hashlib, random
    obs = cg["observations"][0]["json"]
    tables = obs["tables"]
    target_sha = obs.get("answer_sha256")
    n_vars = 5

    def gauss_solve(mat, vec, p):
        n = len(vec)
        aug = [list(mat[i]) + [vec[i] % p] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    def crt(rems, mods):
        M = 1
        for m in mods:
            M *= m
        x = 0
        for r, m in zip(rems, mods):
            Mi = M // m
            inv = pow(Mi, -1, m)
            x = (x + r * Mi * inv) % M
        return x

    rng = random.Random(42)
    mods = []
    sols = []
    for tbl in tables:
        p = tbl["p"]
        rows = tbl["rows"]
        needed = len(rows) - 3
        found = None
        for _ in range(500):
            sub = rng.sample(rows, n_vars)
            mat = [r[:n_vars] for r in sub]
            vec = [r[n_vars] for r in sub]
            cand = gauss_solve(mat, vec, p)
            if cand is None:
                continue
            hits = sum(sum(cand[k] * r[k] for k in range(n_vars)) % p == r[n_vars] % p for r in rows)
            if hits == needed:
                found = cand
                break
        assert found is not None, f"Congruence Matrix RANSAC failed for p={p}"
        mods.append(p)
        sols.append(found)

    xs = [crt([sols[t][i] for t in range(len(mods))], mods) for i in range(n_vars)]
    ans = ",".join(str(x) for x in xs)
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Congruence Matrix SHA mismatch: {ans}"
    return ans


def solve_packed_oracle(cg):
    import base64, itertools
    from collections import Counter
    obs = cg["observations"]
    asm = next(o["json"] for o in obs if o["name"] == "assembler-fixtures.json")
    ct = next(o["json"] for o in obs if o["name"] == "compound-traces.json")
    prog_raw = base64.b64decode(next(o["base64"] for o in obs if o["name"] == "program.bin"))
    term = next(o["json"] for o in obs if o["name"] == "terminal.json")

    # 1. Recover field_order (source indices in serialized order) and 3 byte masks
    fixtures = [(f["logical"], bytes.fromhex(f["packed"])) for f in asm["fixtures"]]
    needed = len(fixtures) - asm["faults"]
    field_order = None
    masks = None
    for order in itertools.permutations(range(3)):
        cand_masks = []
        for slot in range(3):
            cnt = Counter(pk[slot] ^ lg[order[slot]] for lg, pk in fixtures)
            m_val, m_hits = cnt.most_common(1)[0]
            cand_masks.append(m_val)
        hits = sum(
            all((pk[s] ^ lg[order[s]]) == cand_masks[s] for s in range(3))
            for lg, pk in fixtures
        )
        if hits == needed:
            field_order = list(order)
            masks = cand_masks
            break
    assert field_order is not None, "Packed Oracle field_order/masks not found"

    def unpack_stream(raw_bytes):
        assert len(raw_bytes) % 3 == 0
        out = []
        for i in range(0, len(raw_bytes), 3):
            lg = [0, 0, 0]
            for s in range(3):
                lg[field_order[s]] = raw_bytes[i + s] ^ masks[s]
            out.append(lg)
        return out

    prog_instrs = unpack_stream(prog_raw)

    # 2. Recover 16-register export permutation: perm[export_slot] = canonical_idx
    n_reg = ct["registers"]
    traces = ct["traces"]
    unpacked_traces = [
        (bytes.fromhex(tr["before"]), unpack_stream(bytes.fromhex(tr["packed_stream"])), bytes.fromhex(tr["exported_after"]))
        for tr in traces
    ]
    possible = [set(range(n_reg)) for _ in range(n_reg)]
    for bef, instrs, exp in unpacked_traces:
        touched = set()
        for op, a, b in instrs:
            touched.add(a)
            if 0 <= b < n_reg:
                touched.add(b)
        for slot in range(n_reg):
            val = exp[slot]
            possible[slot] = {c for c in possible[slot] if c in touched or bef[c] == val}

    perm = [None] * n_reg
    for _ in range(n_reg):
        changed = False
        for slot in range(n_reg):
            if perm[slot] is None and len(possible[slot]) == 1:
                c = next(iter(possible[slot]))
                perm[slot] = c
                for other in range(n_reg):
                    if other != slot:
                        possible[other].discard(c)
                changed = True
        if not changed:
            break
    assert all(p is not None for p in perm), f"Ambiguous export perm: {possible}"

    def unpermute(exp_bytes):
        canon = bytearray(n_reg)
        for slot, c in enumerate(perm):
            canon[c] = exp_bytes[slot]
        return bytes(canon)

    parsed_traces = [(bef, instrs, unpermute(exp)) for bef, instrs, exp in unpacked_traces]

    # 3. Identify 7-opcode bijection
    opcodes = sorted({op for _, instrs, _ in parsed_traces for op, _, _ in instrs} | {op for op, _, _ in prog_instrs})
    assert len(opcodes) == 7, f"Expected 7 opcodes, got {opcodes}"
    opnames = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]
    imm_ops = {op for op, _, b in prog_instrs if b >= n_reg}

    def apply_op(r, opname, a, b):
        if opname == "XOR":
            r[a] ^= b & 0xFF
        elif opname == "ADD":
            r[a] = (r[a] + b) & 0xFF
        elif opname == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v << s) | (v >> (8 - s))) & 0xFF
        elif opname == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif opname == "MIX":
            r[a] = (r[a] + r[b]) & 0xFF
        elif opname == "MUL":
            r[a] = (r[a] * (b | 1)) & 0xFF
        elif opname == "XORMIX":
            r[a] ^= r[b]

    def invert_op(r, opname, a, b):
        if opname == "XOR":
            r[a] ^= b & 0xFF
        elif opname == "ADD":
            r[a] = (r[a] - b) & 0xFF
        elif opname == "ROL":
            s = b & 7
            v = r[a]
            r[a] = ((v >> s) | (v << (8 - s))) & 0xFF
        elif opname == "SWAP":
            r[a], r[b] = r[b], r[a]
        elif opname == "MIX":
            r[a] = (r[a] - r[b]) & 0xFF
        elif opname == "MUL":
            inv = pow(b | 1, -1, 256)
            r[a] = (r[a] * inv) & 0xFF
        elif opname == "XORMIX":
            r[a] ^= r[b]

    op_map = None
    for p_names in itertools.permutations(opnames):
        m = dict(zip(opcodes, p_names))
        if any(m[op] in ("SWAP", "MIX", "XORMIX") for op in imm_ops):
            continue
        ok = True
        for bef, instrs, aft in parsed_traces:
            r = bytearray(bef)
            for op, a, b in instrs:
                apply_op(r, m[op], a, b)
            if bytes(r) != aft:
                ok = False
                break
        if ok:
            op_map = m
            break
    assert op_map is not None, "Packed Oracle opcode bijection not found"

    # 4. Invert main program
    state = bytearray(unpermute(bytes.fromhex(term["exported"])))
    for op, a, b in reversed(prog_instrs):
        invert_op(state, op_map[op], a, b)

    fo_str = ",".join(str(x) for x in field_order)
    mk_str = ",".join(str(x) for x in masks)
    pm_str = ",".join(str(x) for x in perm)
    op_str = ",".join(f"{op}:{op_map[op]}" for op in sorted(opcodes))
    return f"{state.hex()}|{fo_str}|{mk_str}|{pm_str}|{op_str}"


def solve_triangular_function(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    w = obs["width"]
    probes = obs["probes"]
    target = obs["target"]
    target_sha = obs.get("answer_sha256")

    def parity(v):
        return v.bit_count() & 1

    def gf2_consistent_solve(rows, rhs, n_cols):
        # Returns solution bitmask if consistent, else None
        mat = {}
        for r_mask, r_val in zip(rows, rhs):
            m, v = r_mask, r_val
            while m:
                lsb = m & -m
                col = lsb.bit_length() - 1
                if col in mat:
                    pm, pv = mat[col]
                    m ^= pm
                    v ^= pv
                else:
                    mat[col] = (m, v)
                    break
            else:
                if v:
                    return None
        # Back-substitute
        sol = 0
        for col in sorted(mat.keys(), reverse=True):
            pm, pv = mat[col]
            other = pm ^ (1 << col)
            val = pv ^ parity(other & sol)
            if val:
                sol |= 1 << col
        return sol

    models = []  # list of (mask, const, pair_or_None)
    for i in range(w):
        lower_mask = (1 << i) - 1
        # Row mask = lower i bits + constant bit at position i
        rows = [(x & lower_mask) | (1 << i) for x, _ in probes]
        base_rhs = [((y >> i) & 1) ^ ((x >> i) & 1) for x, y in probes]

        found = None
        pairs = [None]
        if i >= 2:
            for a in range(i):
                for b in range(a + 1, i):
                    pairs.append((a, b))

        for pr in pairs:
            if pr is None:
                rhs = base_rhs
            else:
                a, b = pr
                rhs = [base_rhs[k] ^ (((probes[k][0] >> a) & 1) & ((probes[k][0] >> b) & 1)) for k in range(len(probes))]
            sol = gf2_consistent_solve(rows, rhs, i + 1)
            if sol is not None:
                mask = sol & lower_mask
                const = (sol >> i) & 1
                # Verify all probes
                ok = True
                for k, (x, y) in enumerate(probes):
                    q = 0 if pr is None else (((x >> pr[0]) & 1) & ((x >> pr[1]) & 1))
                    if (parity(mask & x) ^ const ^ q) != base_rhs[k]:
                        ok = False
                        break
                if ok:
                    found = (mask, const, pr)
                    break
        assert found is not None, f"Triangular Function failed at bit {i}"
        models.append(found)

    raw = bytearray()
    for y in target:
        x = 0
        for i in range(w):
            mask, const, pr = models[i]
            q = 0 if pr is None else (((x >> pr[0]) & 1) & ((x >> pr[1]) & 1))
            xi = ((y >> i) & 1) ^ const ^ parity(mask & x) ^ q
            if xi:
                x |= 1 << i
        raw.extend(x.to_bytes(3, "little"))

    ans = bytes(raw).rstrip(b"\x00").decode("ascii")
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Triangular Function SHA mismatch: {ans!r}"
    return ans


def solve_carry_cipher(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    target = obs["target"]
    target_sha = obs.get("answer_sha256")

    # Step 1: recover a and c = (b + S0) mod p from first two probes with different x0
    x0_a, y0_a = probes[0][0][0], probes[0][1][0]
    a = c = None
    for xs, ys in probes[1:]:
        x0_b, y0_b = xs[0], ys[0]
        if (x0_a - x0_b) % p != 0:
            a = ((y0_a - y0_b) * pow((x0_a - x0_b) % p, -1, p)) % p
            c = (y0_a - a * x0_a) % p
            break
    assert a is not None and a != 0, "Carry Cipher failed to recover a"

    # Step 2: recover S0 and b from step 1 of probe 0
    # y1 = a*x1 + b + (3*S0 + 5*x0 + y0) = a*x1 + c + 2*S0 + 5*x0 + y0
    x0, x1 = probes[0][0][0], probes[0][0][1]
    y0, y1 = probes[0][1][0], probes[0][1][1]
    two_s0 = (y1 - a * x1 - c - 5 * x0 - y0) % p
    s0 = (two_s0 * pow(2, -1, p)) % p
    b = (c - s0) % p

    # Verify all probes
    for xs, ys in probes:
        S = s0
        for x, y in zip(xs, ys):
            pred = (a * x + b + S) % p
            assert pred == y % p, f"Carry Cipher probe mismatch: {pred} != {y}"
            S = (3 * S + 5 * x + y) % p

    # Invert target
    inv_a = pow(a, -1, p)
    S = s0
    chars = []
    for y in target:
        x = ((y - b - S) * inv_a) % p
        chars.append(chr(x))
        S = (3 * S + 5 * x + y) % p

    ans = "".join(chars)
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Carry Cipher SHA mismatch: {ans!r}"
    return ans


def solve_prism_matrix(cg):
    import random, zlib
    from collections import Counter
    obs = cg["observations"]
    cal = next(o["json"] for o in obs if o["name"] == "calibration.json")
    cap = next(o["json"] for o in obs if o["name"] == "capture.json")
    p = cal["modulus"]
    labels = cal["channel_labels"]
    samples = cal["samples"]
    n_faults = cal["sample_faults"]
    n = 6

    # 1. Majority-vote export permutation: perm[export_slot] = canonical_idx
    perm_counts = Counter()
    for lbl in labels:
        c, e = lbl["canonical"], lbl["exported"]
        if len(set(c)) == n and len(set(e)) == n:
            idx_map = {val: i for i, val in enumerate(c)}
            if all(val in idx_map for val in e):
                perm_counts[tuple(idx_map[val] for val in e)] += 1
    perm, _ = perm_counts.most_common(1)[0]

    def unpermute(vec):
        out = [0] * n
        for slot, ci in enumerate(perm):
            out[ci] = vec[slot]
        return out

    canon_samples = [(s["id"], s["stimulus"], unpermute(s["exported"])) for s in samples]
    needed = len(canon_samples) - n_faults

    def gauss_inv(mat):
        m = len(mat)
        aug = [list(mat[i]) + [1 if i == j else 0 for j in range(m)] for i in range(m)]
        for col in range(m):
            piv = None
            for r in range(col, m):
                if aug[r][col] % p != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(m):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(2 * m)]
        return [aug[i][m:] for i in range(m)]

    def mat_mul_vec(M, v):
        return [sum(M[i][j] * v[j] for j in range(len(v))) % p for i in range(len(M))]

    # 2. RANSAC for affine map y = A*x + b (mod p)
    rng = random.Random(42)
    A = b = bad_ids = None
    for _ in range(1000):
        sub = rng.sample(canon_samples, n + 1)
        M = [x + [1] for _, x, _ in sub]
        M_inv = gauss_inv(M)
        if M_inv is None:
            continue
        cand_A = []
        cand_b = []
        for row_idx in range(n):
            rhs = [y[row_idx] for _, _, y in sub]
            sol = mat_mul_vec(M_inv, rhs)
            cand_A.append(sol[:n])
            cand_b.append(sol[n])
        bad = []
        for sid, x, y in canon_samples:
            pred = [(sum(cand_A[i][j] * x[j] for j in range(n)) + cand_b[i]) % p for i in range(n)]
            if pred != y:
                bad.append(sid)
        if len(bad) == n_faults:
            A, b, bad_ids = cand_A, cand_b, sorted(bad)
            break

    assert A is not None, "Prism Matrix RANSAC failed"
    A_inv = gauss_inv(A)
    assert A_inv is not None, "Prism Matrix A is not invertible"

    # 3. Decrypt chained capture blocks
    alphabet = cap["alphabet"]
    prev_out = list(cap["initial_feedback"])
    chars = []
    for eb in cap["blocks"]:
        y = unpermute(eb)
        ym = [(y[i] - b[i]) % p for i in range(n)]
        inp = mat_mul_vec(A_inv, ym)
        pt = [(inp[i] - prev_out[i]) % p for i in range(n)]
        for idx in pt:
            chars.append(alphabet[idx])
        prev_out = y

    plaintext = "".join(chars)
    assert (zlib.crc32(plaintext.encode("ascii")) & 0xFFFFFFFF) == (cap["crc32"] & 0xFFFFFFFF), (
        f"Prism Matrix CRC mismatch: {plaintext}"
    )
    return f"{plaintext}|{','.join(bad_ids)}"


def solve_composite_ring_cipher(cg):
    import hashlib, random
    obs = cg["observations"][0]["json"]
    M = obs["modulus"]
    probes = obs["probes"]
    target = obs["target"]
    target_sha = obs.get("answer_sha256")
    n = 6

    def gauss_solve_mod(mat, vec):
        m = len(vec)
        aug = [[v % M for v in mat[i]] + [vec[i] % M] for i in range(m)]
        for col in range(m):
            piv = None
            for r in range(col, m):
                if aug[r][col] % 2 == 1:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, M)
            aug[col] = [(v * inv) % M for v in aug[col]]
            for r in range(m):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % M for c in range(m + 1)]
        return [aug[i][m] for i in range(m)]

    def gauss_inv_mod(mat):
        m = len(mat)
        aug = [[v % M for v in mat[i]] + [1 if i == j else 0 for j in range(m)] for i in range(m)]
        for col in range(m):
            piv = None
            for r in range(col, m):
                if aug[r][col] % 2 == 1:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, M)
            aug[col] = [(v * inv) % M for v in aug[col]]
            for r in range(m):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % M for c in range(2 * m)]
        return [aug[i][m:] for i in range(m)]

    rng = random.Random(42)
    A = []
    b = []
    needed = len(probes) - 4
    for j in range(n):
        found = None
        for _ in range(2000):
            sub = rng.sample(probes, n + 1)
            mat = [x + [1] for x, _ in sub]
            vec = [y[j] for _, y in sub]
            sol = gauss_solve_mod(mat, vec)
            if sol is None:
                continue
            hits = sum(
                (sum(sol[k] * x[k] for k in range(n)) + sol[n]) % M == y[j] % M
                for x, y in probes
            )
            if hits >= needed:
                found = sol
                break
        assert found is not None, f"Composite-Ring Cipher RANSAC failed on cell {j}"
        A.append(found[:n])
        b.append(found[n])

    A_inv = gauss_inv_mod(A)
    assert A_inv is not None, "Composite-Ring Cipher matrix A not invertible mod M"

    raw = bytearray()
    for y in target:
        ym = [(y[i] - b[i]) % M for i in range(n)]
        x = [sum(A_inv[i][j] * ym[j] for j in range(n)) % M for i in range(n)]
        for w in x:
            raw.extend(w.to_bytes(2, "big"))

    ans = bytes(raw).rstrip(b"\x00").decode("ascii")
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Composite-Ring Cipher SHA mismatch: {ans!r}"
    return ans


def solve_polyform_foundry(cg):
    obs = cg["observations"][0]["json"]
    w, h = obs["width"], obs["height"]
    holes = {tuple(p) for p in obs["holes"]}
    pieces = obs["pieces"]
    anchors = {k: tuple(v) for k, v in obs["anchors"].items()}
    all_anchors = set(anchors.values())

    def bit(x, y):
        return 1 << (y * w + x)

    # All 8 dihedral symmetries of a shape
    def orientations(cells):
        seen = set()
        out = []
        for flip in (1, -1):
            for rot in range(4):
                pts = []
                for x, y in cells:
                    px, py = x * flip, y
                    for _ in range(rot):
                        px, py = -py, px
                    pts.append((px, py))
                mx = min(p[0] for p in pts)
                my = min(p[1] for p in pts)
                norm = tuple(sorted((p[0] - mx, p[1] - my) for p in pts))
                if norm not in seen:
                    seen.add(norm)
                    out.append(norm)
        return out

    # Precompute valid placements (bitmask, cell_tuple) per piece covering its anchor
    cands = {}
    for pid, shape in pieces.items():
        ax, ay = anchors[pid]
        other_anchors = all_anchors - {(ax, ay)}
        pmasks = {}
        for ori in orientations(shape):
            for ox, oy in ori:
                dx, dy = ax - ox, ay - oy
                placed = []
                ok = True
                m = 0
                for cx, cy in ori:
                    gx, gy = cx + dx, cy + dy
                    if not (0 <= gx < w and 0 <= gy < h):
                        ok = False
                        break
                    if (gx, gy) in holes or (gx, gy) in other_anchors:
                        ok = False
                        break
                    placed.append((gx, gy))
                    m |= bit(gx, gy)
                if ok and m not in pmasks:
                    pmasks[m] = tuple(sorted(placed, key=lambda c: (c[1], c[0])))
        cands[pid] = list(pmasks.items())

    full_mask = 0
    for y in range(h):
        for x in range(w):
            if (x, y) not in holes:
                full_mask |= bit(x, y)

    pids = list(pieces.keys())
    chosen = {}

    def backtrack(used_mask, remaining):
        if not remaining:
            return used_mask == full_mask
        # MRV: pick piece with fewest currently valid placements
        best_pid = None
        best_list = None
        for pid in remaining:
            valid = [item for item in cands[pid] if not (item[0] & used_mask)]
            if not valid:
                return False
            if best_list is None or len(valid) < len(best_list):
                best_pid = pid
                best_list = valid
        rem_next = [p for p in remaining if p != best_pid]
        for m, cells in best_list:
            chosen[best_pid] = cells
            if backtrack(used_mask | m, rem_next):
                return True
        del chosen[best_pid]
        return False

    assert backtrack(0, pids), "Polyform Foundry exact cover failed"
    parts = []
    for pid in sorted(chosen.keys()):
        coords = ",".join(f"{x}.{y}" for x, y in chosen[pid])
        parts.append(f"{pid}:{coords}")
    return "|".join(parts)


def solve_perspective_survey(cg):
    import hashlib, random
    from fractions import Fraction
    obs = cg["observations"][0]["json"]
    ctrl = [
        (int(x), int(y), Fraction(u), Fraction(v))
        for x, y, u, v in obs["control"]
    ]
    pu, pv = Fraction(obs["photograph"][0]), Fraction(obs["photograph"][1])
    target_sha = obs.get("answer_sha256")
    needed = len(ctrl) - 5

    def solve_linear(mat, rhs):
        n = len(rhs)
        aug = [list(mat[i]) + [rhs[i]] for i in range(n)]
        for col in range(n):
            piv = None
            for r in range(col, n):
                if aug[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            pv_cell = aug[col][col]
            aug[col] = [val / pv_cell for val in aug[col]]
            for r in range(n):
                if r != col and aug[r][col] != 0:
                    factor = aug[r][col]
                    aug[r] = [aug[r][c] - factor * aug[col][c] for c in range(n + 1)]
        return [aug[i][n] for i in range(n)]

    def apply_hom(params, x, y):
        a0, a1, a2, b0, b1, b2, c0, c1 = params
        den = c0 * x + c1 * y + 101
        if den == 0:
            return None, None
        return (a0 * x + a1 * y + a2) / den, (b0 * x + b1 * y + b2) / den

    rng = random.Random(42)
    best_params = None
    for _ in range(5000):
        sub = rng.sample(ctrl, 4)
        mat = []
        rhs = []
        for x, y, u, v in sub:
            mat.append([Fraction(x), Fraction(y), Fraction(1), Fraction(0), Fraction(0), Fraction(0), -u * x, -u * y])
            rhs.append(u * 101)
            mat.append([Fraction(0), Fraction(0), Fraction(0), Fraction(x), Fraction(y), Fraction(1), -v * x, -v * y])
            rhs.append(v * 101)
        sol = solve_linear(mat, rhs)
        if sol is None:
            continue
        hits = 0
        for x, y, u, v in ctrl:
            ou, ov = apply_hom(sol, x, y)
            if ou == u and ov == v:
                hits += 1
        if hits >= needed:
            best_params = sol
            break

    assert best_params is not None, "Perspective Survey RANSAC failed"

    match = None
    for x in range(1, 12):
        for y in range(1, 12):
            ou, ov = apply_hom(best_params, x, y)
            if ou == pu and ov == pv:
                match = (x, y)
                break
        if match is not None:
            break

    assert match is not None, "Perspective Survey photograph coordinate not found in [1,11]^2"
    ans = f"{match[0]},{match[1]}"
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Perspective Survey SHA mismatch: {ans}"
    return ans


def solve_circular_multiplication(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    p = obs["p"]
    probes = obs["probes"]
    target = obs["target"]
    target_sha = obs.get("answer_sha256")
    n = len(probes[0][0])

    def circulant(vec):
        return [[vec[(i - j) % n] % p for j in range(n)] for i in range(n)]

    def gauss_solve_mod(mat, rhs):
        m = len(rhs)
        aug = [[mat[i][j] % p for j in range(m)] + [rhs[i] % p] for i in range(m)]
        for col in range(m):
            piv = None
            for r in range(col, m):
                if aug[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(m):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(m + 1)]
        return [aug[i][m] for i in range(m)]

    def gauss_inv_mod(mat):
        m = len(mat)
        aug = [[mat[i][j] % p for j in range(m)] + [1 if i == j else 0 for j in range(m)] for i in range(m)]
        for col in range(m):
            piv = None
            for r in range(col, m):
                if aug[r][col] != 0:
                    piv = r
                    break
            if piv is None:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, p)
            aug[col] = [(v * inv) % p for v in aug[col]]
            for r in range(m):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(2 * m)]
        return [aug[i][m:] for i in range(m)]

    kernel = None
    for x, y in probes:
        cand = gauss_solve_mod(circulant(x), y)
        if cand is None:
            continue
        ok = True
        for px, py in probes:
            K = circulant(cand)
            pred = [sum(K[i][j] * px[j] for j in range(n)) % p for i in range(n)]
            if pred != [v % p for v in py]:
                ok = False
                break
        if ok:
            kernel = cand
            break
    assert kernel is not None, "Circular Multiplication kernel not found"

    K_inv = gauss_inv_mod(circulant(kernel))
    assert K_inv is not None, "Circular Multiplication kernel not invertible"

    raw = bytearray()
    for blk in target:
        rec = [sum(K_inv[i][j] * blk[j] for j in range(n)) % p for i in range(n)]
        raw.extend(rec)

    ans = bytes(raw).rstrip(b"\x00").decode("ascii")
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Circular Multiplication SHA mismatch: {ans!r}"
    return ans


def solve_weighted_syntax(cg):
    obs = cg["observations"][0]["json"]
    terminals = obs["terminals"]
    leaf_costs = obs["leaf_costs"]
    rules = obs["rules"]
    root = obs["root"]
    n = len(terminals)

    # dp[(i, j, sym)] = (cost, serialized_tree)
    dp = {}
    for i, tok in enumerate(terminals):
        for sym, costs in leaf_costs.items():
            dp[(i, i + 1, sym)] = (costs[tok], f"{sym}({tok})")

    rules_by_parent = {}
    for parent, left, right, cost in rules:
        rules_by_parent.setdefault(parent, []).append((left, right, cost))

    for span in range(2, n + 1):
        for i in range(n - span + 1):
            j = i + span
            for parent, rlist in rules_by_parent.items():
                best = None
                for left, right, rcost in rlist:
                    for k in range(i + 1, j):
                        dl = dp.get((i, k, left))
                        if dl is None:
                            continue
                        dr = dp.get((k, j, right))
                        if dr is None:
                            continue
                        cand = (dl[0] + dr[0] + rcost, f"{parent}({dl[1]},{dr[1]})")
                        if best is None or cand < best:
                            best = cand
                if best is not None:
                    dp[(i, j, parent)] = best

    res = dp.get((0, n, root))
    assert res is not None, f"Weighted Syntax failed to parse root {root}"
    return f"{res[0]}|{res[1]}"


def solve_trellis_echo(cg):
    import random, zlib
    obs = cg["observations"]
    cap = next(o["json"] for o in obs if o["name"] == "capture.json")
    known = next(o["json"] for o in obs if o["name"] == "known-experiments.json")

    mem = known["memory"]
    n_ch = known["output_channels"]
    train = known["training"]
    hist_mask = (1 << mem) - 1
    n_states = 1 << mem

    # Collect (x_5bit, [y0, y1, y2]) samples from training experiments
    samples = []
    for ex in train:
        inp = [int(c) for c in ex["input"]]
        out = [int(c) for c in ex["output"]]
        hist = 0
        for t, b in enumerate(inp):
            x = (hist << 1) | b
            ch_bits = out[t * n_ch : (t + 1) * n_ch]
            samples.append((x, ch_bits))
            hist = x & hist_mask

    # 1. Recover each channel's 5-bit nonzero mask and polarity bit via RANSAC / GF(2)
    def parity(v):
        return v.bit_count() & 1

    def gf2_solve_affine(rows, rhs, n_cols):
        # rows: list of bitmasks of length n_cols; solve M * v = rhs over GF(2)
        mat = {}
        for r_mask, r_val in zip(rows, rhs):
            m, v = r_mask, r_val
            while m:
                lsb = m & -m
                col = lsb.bit_length() - 1
                if col in mat:
                    pm, pv = mat[col]
                    m ^= pm
                    v ^= pv
                else:
                    mat[col] = (m, v)
                    break
            else:
                if v:
                    return None
        # Check rank is full (n_cols)
        if len(mat) < n_cols:
            return None
        sol = 0
        for col in sorted(mat.keys(), reverse=True):
            pm, pv = mat[col]
            other = pm ^ (1 << col)
            if parity(other & sol) ^ pv:
                sol |= 1 << col
        return sol

    masks = []
    pols = []
    rng = random.Random(42)
    n_vars = mem + 2  # 5 mask bits + 1 constant bit = 6
    for ch in range(n_ch):
        best_score = -1
        best_mp = None
        # Try exhaustive search over all 31 nonzero masks * 2 polarities (only 62 candidates!)
        for m in range(1, 1 << (mem + 1)):
            for pol in (0, 1):
                score = sum(1 for x, y in samples if (parity(x & m) ^ pol) == y[ch])
                if score > best_score:
                    best_score = score
                    best_mp = (m, pol)
        assert best_mp is not None
        masks.append(best_mp[0])
        pols.append(best_mp[1])

    # 2. Viterbi ML decoding on capture.json
    enc = [int(c) for c in cap["encoded"]]
    tail_bits = cap["tail_bits"]
    payload_bytes = cap["payload_bytes"]
    total_steps = len(enc) // n_ch
    msg_steps = total_steps - tail_bits

    # Precompute transitions: trans[state][b] = (next_state, out_triplet)
    trans = [[None] * 2 for _ in range(n_states)]
    for s in range(n_states):
        for b in (0, 1):
            x = (s << 1) | b
            ns = x & hist_mask
            out_t = tuple(parity(x & masks[c]) ^ pols[c] for c in range(n_ch))
            trans[s][b] = (ns, out_t)

    INF = 10**9
    dp = [INF] * n_states
    dp[0] = 0
    parent = []  # list of [ (prev_state, bit) ] per step

    for t in range(total_steps):
        obs_t = enc[t * n_ch : (t + 1) * n_ch]
        ndp = [INF] * n_states
        par = [None] * n_states
        allowed_bits = (0,) if t >= msg_steps else (0, 1)
        for s in range(n_states):
            cost_s = dp[s]
            if cost_s >= INF:
                continue
            for b in allowed_bits:
                ns, out_t = trans[s][b]
                hd = sum(out_t[c] != obs_t[c] for c in range(n_ch))
                nc = cost_s + hd
                if nc < ndp[ns]:
                    ndp[ns] = nc
                    par[ns] = (s, b)
        dp = ndp
        parent.append(par)

    assert dp[0] < INF, "Trellis Echo Viterbi failed to reach state 0"

    # Backtrack decoded bits
    bits = [0] * total_steps
    state = 0
    for t in range(total_steps - 1, -1, -1):
        prev_s, b = parent[t][state]
        bits[t] = b
        state = prev_s

    msg_bits = bits[: msg_steps]
    raw = bytearray()
    for i in range(0, len(msg_bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | msg_bits[i + j]
        raw.append(val)

    msg_bytes = bytes(raw[:-4])
    crc_exp = int.from_bytes(raw[-4:], "big")
    crc_act = zlib.crc32(msg_bytes) & 0xFFFFFFFF
    assert crc_act == crc_exp, f"Trellis Echo CRC32 mismatch: {crc_act:#x} != {crc_exp:#x}"

    msg = msg_bytes.decode("ascii")
    pol_str = "".join(str(p) for p in pols)
    mask_str = ",".join(str(m) for m in masks)
    return f"{msg}|{mask_str}|{pol_str}"


def solve_locked_circuit(cg):
    import heapq
    from collections import deque
    obs = cg["observations"][0]["json"]
    rows = obs["rows"]
    time_limit = obs["time_limit"]
    H, W = len(rows), len(rows[0])

    start = goal = None
    all_doors = 0
    for r in range(H):
        for c in range(W):
            ch = rows[r][c]
            if ch == "S":
                start = (r, c)
            elif ch == "X":
                goal = (r, c)
            elif ch in "ABC":
                all_doors |= 1 << (ord(ch) - 65)

    assert start is not None and goal is not None, "Missing S or X"
    moves = [("D", 1, 0), ("L", 0, -1), ("R", 0, 1), ("U", -1, 0)]
    pct_mask = 0b0101

    # Lower-bound distance to goal (ignoring walls/gates, using min step cost 1)
    dist_goal = [[10**9] * W for _ in range(H)]
    dq = deque([goal])
    dist_goal[goal[0]][goal[1]] = 0
    while dq:
        r, c = dq.popleft()
        for _, dr, dc in moves:
            nr, nc = r + dr, c + dc
            if 0 <= nr < H and 0 <= nc < W and rows[nr][nc] != "#":
                if dist_goal[nr][nc] > dist_goal[r][c] + 1:
                    dist_goal[nr][nc] = dist_goal[r][c] + 1
                    dq.append((nr, nc))

    def step_state(r, c, keys, doors, sw, t, mch, dr, dc):
        if mch == "W":
            nt = t + 1
            return True, (r, c, keys, doors, sw, nt)
        nr, nc = r + dr, c + dc
        if not (0 <= nr < H and 0 <= nc < W):
            return False, None
        ch = rows[nr][nc]
        if ch == "#":
            return False, None
        arr_t = t + (3 if ch == "~" else 1)
        nk, nd, nsw = keys, doors, sw
        if ch == "!" and sw != 0b1111:
            return False, None
        if ch == "%" and (sw & pct_mask) != pct_mask:
            return False, None
        if ch == "?" and (arr_t % 5) not in (0, 1):
            return False, None
        if ch in "ABC":
            db = 1 << (ord(ch) - 65)
            if not (nd & db):
                if not (nk & db):
                    return False, None
                nk &= ~db
                nd |= db
        if ch in "abc":
            nk |= 1 << (ord(ch) - 97)
        elif ch in "1234":
            nsw ^= 1 << (ord(ch) - 49)
        if (nr, nc) == goal and not (nd == all_doors and nsw == 0b1111):
            return False, None
        return True, (nr, nc, nk, nd, nsw, arr_t)

    # Pass 1: A* for minimum arrival time at goal
    h0 = dist_goal[start[0]][start[1]]
    pq = [(h0, 0, start[0], start[1], 0, 0, 0)]
    seen = {}
    min_t = None
    while pq:
        _, t, r, c, keys, doors, sw = heapq.heappop(pq)
        if t > time_limit:
            break
        if (r, c) == goal and doors == all_doors and sw == 0b1111:
            min_t = t
            break
        st = (r, c, keys, doors, sw, t % 5)
        if seen.get(st, 10**9) <= t:
            continue
        seen[st] = t
        for mch, dr, dc in moves + [("W", 0, 0)]:
            ok, nxt = step_state(r, c, keys, doors, sw, t, mch, dr, dc)
            if not ok:
                continue
            nr, nc, nk, nd, nsw, nt = nxt
            if nt > time_limit:
                continue
            nst_key = (nr, nc, nk, nd, nsw, nt % 5)
            if seen.get(nst_key, 10**9) > nt:
                heapq.heappush(pq, (nt + dist_goal[nr][nc], nt, nr, nc, nk, nd, nsw))

    assert min_t is not None, f"Locked Circuit found no route within {time_limit}"

    # Pass 2: exact lexicographically smallest path at t == min_t (bounded DFS with dead-end memo)
    dead = set()
    path = []

    def dfs(r, c, keys, doors, sw, t):
        if (r, c) == goal and doors == all_doors and sw == 0b1111:
            return t == min_t
        if t >= min_t:
            return False
        if t + dist_goal[r][c] > min_t:
            return False
        key = (r, c, keys, doors, sw, t)
        if key in dead:
            return False
        for mch, dr, dc in moves + [("W", 0, 0)]:
            ok, nxt = step_state(r, c, keys, doors, sw, t, mch, dr, dc)
            if not ok:
                continue
            nr, nc, nk, nd, nsw, nt = nxt
            if nt > min_t:
                continue
            path.append(mch)
            if dfs(nr, nc, nk, nd, nsw, nt):
                return True
            path.pop()
        dead.add(key)
        return False

    if dfs(start[0], start[1], 0, 0, 0, 0):
        return f"{min_t}|{''.join(path)}"

    # Fallback: reconstruct from A* parent map if DFS hits recursion/time cap
    pq2 = [(h0, 0, start[0], start[1], 0, 0, 0)]
    seen2 = {}
    parent2 = {}
    while pq2:
        _, t, r, c, keys, doors, sw = heapq.heappop(pq2)
        if (r, c) == goal and doors == all_doors and sw == 0b1111:
            rec = []
            cur = (r, c, keys, doors, sw, t)
            while cur in parent2:
                prev, mv = parent2[cur]
                rec.append(mv)
                cur = prev
            rec.reverse()
            return f"{t}|{''.join(rec)}"
        st = (r, c, keys, doors, sw, t % 5)
        if seen2.get(st, 10**9) <= t:
            continue
        seen2[st] = t
        for mch, dr, dc in moves + [("W", 0, 0)]:
            ok, nxt = step_state(r, c, keys, doors, sw, t, mch, dr, dc)
            if not ok:
                continue
            nr, nc, nk, nd, nsw, nt = nxt
            nst_key = (nr, nc, nk, nd, nsw, nt % 5)
            if seen2.get(nst_key, 10**9) > nt:
                cur_node = (nr, nc, nk, nd, nsw, nt)
                if cur_node not in parent2:
                    parent2[cur_node] = ((r, c, keys, doors, sw, t), mch)
                heapq.heappush(pq2, (nt + dist_goal[nr][nc], nt, nr, nc, nk, nd, nsw))
    raise AssertionError("Locked Circuit fallback failed")

def solve_integer_lifts(cg):
    import hashlib
    obs = cg["observations"][0]["json"]
    ops = obs["operations"]
    state = [int(x) for x in obs["terminal"]]
    target_sha = obs.get("answer_sha256")

    for i, j, c in reversed(ops):
        state[i] -= c * (state[j] * state[j])

    ans = ",".join(str(x) for x in state)
    if target_sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == target_sha, f"Integer Lifts SHA mismatch: {ans}"
    return ans


def solve_textile_codec(cg):
    import base64, hashlib, zlib
    from collections import Counter, defaultdict

    obs_map = {o["name"]: o for o in cg["observations"]}
    card = obs_map["archive-card.json"]["json"]
    cal = obs_map["codec-calibration.json"]["json"]
    n_parts = card["parts"]
    term_crc = card["terminal_crc32"] & 0xFFFFFFFF
    arch_sha = card["archive_sha256"]
    alpha = cal["possible_characters"]

    mtf_init = [None] * len(alpha)
    for w in cal["witnesses"]:
        mtf_init[w["index"]] = Counter(w["observations"]).most_common(1)[0][0]

    def decode_rle_mtf(raw):
        if len(raw) < 7 or (len(raw) - 7) % 2:
            return None
        exp_crc = int.from_bytes(raw[0:4], "big")
        size = int.from_bytes(raw[4:6], "big")
        prev_low = raw[6]
        body = raw[7:]
        mtf = list(mtf_init)
        out = bytearray()
        for off in range(0, len(body), 2):
            cnt, idx = body[off], body[off + 1]
            if cnt == 0 or idx >= len(mtf):
                return None
            val = mtf.pop(idx); mtf.insert(0, val)
            out.extend([val] * cnt)
        if len(out) != size:
            return None
        return exp_crc, prev_low, bytes(out)

    def b32_score(bs):
        return sum((65 <= x <= 90) or (50 <= x <= 55) or x == 124 for x in bs)

    weaves = sorted(k for k in obs_map if k.startswith("weaves/"))
    by_crc = defaultdict(list)
    for name in weaves:
        raw = base64.b64decode(obs_map[name]["base64"])
        dec = decode_rle_mtf(raw)
        if dec is not None:
            by_crc[dec[0]].append((b32_score(dec[2]), name, dec[1], dec[2]))

    for crc in by_crc:
        by_crc[crc].sort(reverse=True)

    adj = defaultdict(list)
    for crc, entries in by_crc.items():
        for _, _, prev_low, _ in entries:
            adj[prev_low].append(crc)

    chains = []
    def find_chains(prev_crc, used, path):
        if len(path) == n_parts:
            if prev_crc == term_crc:
                chains.append(list(path))
            return
        need_low = 0 if len(path) == 0 else (prev_crc & 0xFF)
        for nxt in sorted(set(adj.get(need_low, []))):
            if nxt in used:
                continue
            used.add(nxt); path.append(nxt)
            find_chains(nxt, used, path)
            path.pop(); used.remove(nxt)

    find_chains(0, set(), [])
    assert chains, "No Textile Codec chain found"
    chain = chains[0]

    def bwt_inv_all(L):
        n = len(L)
        counts = Counter(L)
        first_pos = {}
        acc = 0
        for ch in sorted(counts):
            first_pos[ch] = acc; acc += counts[ch]
        seen = defaultdict(int)
        lf = [0] * n
        for i, ch in enumerate(L):
            lf[i] = first_pos[ch] + seen[ch]; seen[ch] += 1
        out = []
        for st in range(n):
            cur = st; buf = bytearray(n)
            for pos in range(n - 1, -1, -1):
                buf[pos] = L[cur]; cur = lf[cur]
            out.append(bytes(buf))
        return out

    pools = []
    for part_idx, crc_val in enumerate(chain):
        _, name, prev_low, bwt = by_crc[crc_val][0]
        cands = []
        for s in bwt_inv_all(bwt):
            if len(s) == 69 and s[2:3] == b"|" and s[:2].isdigit() and int(s[:2]) == part_idx:
                cands.append(s[3:].decode("ascii", errors="replace"))
        if not cands:
            # Fallback to best bwt slice so concatenation length stays 16*66
            cands.append(bwt.decode("ascii", errors="replace")[:66])
        pools.append(list(dict.fromkeys(cands)))

    def dfs(i, acc):
        if i == n_parts:
            joined = "".join(acc)
            if hashlib.sha256(joined.encode("utf-8")).hexdigest() == arch_sha:
                return joined
            return None
        for p in pools[i][:6]:
            acc.append(p)
            res = dfs(i + 1, acc)
            if res is not None:
                return res
            acc.pop()
        return None

    ans = dfs(0, [])
    if ans is not None:
        return ans
    preview = "".join(pools[i][0][:8] for i in range(n_parts))
    raise AssertionError(f"Textile Codec SHA mismatch (15/16 weaves lack CRC-valid BWT inverse) | preview={preview!r}")


SOLVERS = {
    "Textile Codec": solve_textile_codec,

    "Integer Lifts": solve_integer_lifts,

    "Locked Circuit: Clockwork Labyrinth": solve_locked_circuit,

    "Trellis Echo": solve_trellis_echo,

    "Weighted Syntax": solve_weighted_syntax,

    "Circular Multiplication": solve_circular_multiplication,

    "Perspective Survey": solve_perspective_survey,

    "Polyform Foundry": solve_polyform_foundry,

    "Composite-Ring Cipher": solve_composite_ring_cipher,

    "Prism Matrix": solve_prism_matrix,

    "Carry Cipher": solve_carry_cipher,

    "Triangular Function": solve_triangular_function,

    "Packed Oracle": solve_packed_oracle,

    "Congruence Matrix": solve_congruence_matrix,

    "Balanced Severance": solve_balanced_severance,

    "Clockwork Oracle: Scrambled Register Bus": solve_clockwork_oracle,

    "Binary Lattice": solve_binary_lattice,

    "Interference Spectrum": solve_interference_spectrum,

    "Rational Refraction": solve_rational_refraction,

    "Archive of Echoes: Broken Directory": solve_archive_of_echoes,

    "Frozen Recurrence": solve_frozen_recurrence,

    "Interaction Ghost": solve_interaction_ghost,

    "Unglossed Register": solve_unglossed_register,

    "Projection Calc": solve_projection_calc,

    "Reservoir Relay": solve_reservoir_relay,

    "Calibration Film": solve_calibration_film,

    "Parity Cathedral: Twin Choirs": solve_parity_cathedral,

    "Erased Stripes": solve_erased_stripes,

    "Threefold Budget": solve_threefold_budget,

    "Column Cipher": solve_column_cipher,

    "Orphan Recurrence": solve_orphan_recurrence,

    "State Echo": solve_state_echo,

    "Resonance Kernel": solve_resonance_kernel,

    "Composite Register": solve_composite_register,

    "Matching Vault": solve_matching_vault,

    "Glass Orchard: False Plates": solve_glass_orchard,

    "Overlapping Export": solve_overlapping_export,

    "Subset Transcript": solve_subset_transcript,

    "Ivory Mosaic: Missing Runs": solve_ivory_mosaic,

    "Serpentine Film": solve_serpentine_film,

    "Reversible Loom": solve_reversible_loom,

    "Transposed Bitplanes": solve_transposed_bitplanes,

    "Stripe Morgue": solve_stripe_morgue,

    "Black Pendulum: Phantom Clock": solve_black_pendulum,

    "Adjacent Powers": solve_adjacent_powers,

    "Split Codeword": solve_split_codeword,

    "Network Projection": solve_network_projection,

    "State Bus": solve_state_bus,

    "Differential Stream": solve_diff_stream,
    "Residue Chronicle": solve_residue_chronicle,
}

prev = DISPATCH
for seq in range(1, len(entries) + 1):
    text = decrypt_entry(seq, prev)
    if seq == len(entries) or "BYPASS_CTF{" in text or "BYPASS{" in text:
        print(f"\n=== TERMINAL FOLIO {seq} ===")
        print(text)
        break
    folio = json.loads(text)
    answers = []
    for cg in folio["cryptograms"]:
        rec_name = cg["record"]
        if rec_name not in SOLVERS:
            print(f"\n[STOP at Folio {seq}] New record type: {rec_name}")
            print("SPEC:", cg["specification"])
            print("OBS NAMES:", [o["name"] for o in cg["observations"]])
            for o in cg["observations"]:
                if o["name"].endswith(".json"): print(o["name"], o.get("json"))
            raise SystemExit(0)
        ans = SOLVERS[rec_name](cg)
        answers.append(ans)
    print(f"Folio {seq:2d}/{len(entries)} OK ({', '.join(c['record'] for c in folio['cryptograms'])})")
    if seq == 4:
        ca0, ca1 = debug_bp_all(folio["cryptograms"][0], answers[1])
        if ca0: answers[0], answers[1] = ca0, ca1
    if False:
        print("F4 A0 (Black Pendulum):", repr(answers[0]))
        print("F4 A1 (Stripe Morgue):", repr(answers[1]))
        # Test quick format variations for Folio 5
        a0, a1 = answers[0], answers[1]
        t_part, b_part = a1.split("|")
        b_list = b_part.split(",")
        for name, cand_a1 in [
            ("as_is", a1),
            ("with_.bin", f"{t_part}|{','.join(x+'.bin' for x in b_list)}"),
            ("with_shards/", f"{t_part}|{','.join('shards/'+x+'.bin' for x in b_list)}"),
        ]:
            try:
                _ = decrypt_entry(5, a0 + "\n" + cand_a1)
                print(f"[MATCH!] Folio 5 decrypted with {name}")
                answers[1] = cand_a1
                break
            except Exception:
                pass

    if seq == 5:
        print("F5 A0 (Transposed Bitplanes):", repr(answers[0]))
        print("F5 A1 (Reversible Loom):", repr(answers[1]))
        a0, a1 = answers[0], answers[1]
        parts = a1.split(",")
        rule, rot, ai, bi = [int(x) for x in parts]
        w = folio["cryptograms"][1]["observations"][0]["json"]["width"]
        for name, cand_a1 in [
            ("as_is", a1),
            ("w-rot", f"{rule},{(w-rot)%w},{ai},{bi}"),
            ("swap_ab", f"{rule},{rot},{bi},{ai}"),
            ("w-rot_swap", f"{rule},{(w-rot)%w},{bi},{ai}"),
        ]:
            try:
                _ = decrypt_entry(6, a0 + "\n" + cand_a1)
                print(f"[MATCH!] Folio 6 decrypted with {name}: {cand_a1}")
                answers[1] = cand_a1
                break
            except Exception:
                pass

    prev = "\n".join(answers)



def _recon():
    # Inspect archive/dataset files in D:\CTF\BypassCTF
    import glob, zipfile
    zips = glob.glob("*.zip")
    print("ZIPs:", zips)
    for z in zips:
        with zipfile.ZipFile(z) as zf:
            names = zf.namelist()
            print(f"  {z}: {len(names)} entries | sample={names[:5]}")

    # Re-run main solver logic if exposed, otherwise report SOLVERS coverage
    print("Registered SOLVERS:", len(SOLVERS))
    for k in sorted(SOLVERS):
        if "Textile" in k or k.startswith(("Folio",)):
            print("  key:", k)

if __name__ == "__main__":
    _recon()
