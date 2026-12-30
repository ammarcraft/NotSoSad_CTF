import base64
import hashlib
import json
import struct
import zlib
from pathlib import Path

BASE_DIR = Path(__file__).parent
DATA_FILE = BASE_DIR / "Winter_Protocol.txt"
STATE_FILE = BASE_DIR / "state.json"
DISPATCH = "DISPATCH-F9079D285EC075D731C6DBD159CC7C484DFD95E70E09F47C"


def load_lines():
    raw = DATA_FILE.read_text(encoding="utf-8").splitlines()
    records = {}
    for line in raw[1:]:
        seq_s, ct_b85 = line.split("|", 1)
        records[int(seq_s)] = ct_b85
    return records


def decrypt_record(seq, ct_b85, prev_str):
    ct = base64.b85decode(ct_b85)
    seed = b"WP" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")


def solve_carry_cipher(case):
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")

    # y_i = a*x_i + b + S_i
    # S_{i+1} = 3*S_i + 5*x_i + y_i
    # => y_{i+1} - a*x_{i+1} - b = 3*(y_i - a*x_i - b) + 5*x_i + y_i
    # => (3*x_i - x_{i+1})*a + 2*b = 4*y_i + 5*x_i - y_{i+1} (mod p)
    eqs = []
    for xs, ys in probes:
        for i in range(len(xs) - 1):
            c_a = (3 * xs[i] - xs[i + 1]) % p
            c_b = 2 % p
            rhs = (4 * ys[i] + 5 * xs[i] - ys[i + 1]) % p
            eqs.append((c_a, c_b, rhs))

    # Find pair with non-zero det (and verify against all eqs)
    sol = None
    for i in range(len(eqs)):
        a1, b1, r1 = eqs[i]
        for k in range(i + 1, len(eqs)):
            a2, b2, r2 = eqs[k]
            det = (a1 * b2 - a2 * b1) % p
            if det != 0:
                inv = pow(det, -1, p)
                a = ((r1 * b2 - r2 * b1) * inv) % p
                b = ((a1 * r2 - a2 * r1) * inv) % p
                if a != 0 and b != 0:
                    # Check consistency with all probes
                    s_set = set()
                    ok = True
                    for xs, ys in probes:
                        s0 = (ys[0] - a * xs[0] - b) % p
                        s_set.add(s0)
                        s = s0
                        for x, y in zip(xs, ys):
                            if (a * x + b + s) % p != y:
                                ok = False
                                break
                            s = (3 * s + 5 * x + y) % p
                        if not ok:
                            break
                    if ok and len(s_set) == 1:
                        sol = (a, b, next(iter(s_set)))
                        break
        if sol:
            break

    if sol is None:
        # Maybe S_0 is NOT fixed? Or maybe there's a different equation?
        # Check pairwise with counts
        from collections import Counter
        cnt = Counter()
        for i in range(min(len(eqs), 30)):
            a1, b1, r1 = eqs[i]
            for k in range(i + 1, min(len(eqs), 30)):
                a2, b2, r2 = eqs[k]
                det = (a1 * b2 - a2 * b1) % p
                if det != 0:
                    inv = pow(det, -1, p)
                    a = ((r1 * b2 - r2 * b1) * inv) % p
                    b = ((a1 * r2 - a2 * r1) * inv) % p
                    cnt[(a, b)] += 1
        raise RuntimeError(f"Carry cipher failed; top candidates: {cnt.most_common(5)}")

    a, b, s = sol
    inv_a = pow(a, -1, p)
    out = []
    for y in target:
        x = ((y - b - s) * inv_a) % p
        out.append(x)
        s = (3 * s + 5 * x + y) % p
    msg = bytes(out).decode("ascii")
    if sha:
        assert hashlib.sha256(msg.encode("utf-8")).hexdigest() == sha, f"SHA mismatch for {msg!r}"
    return msg


def parse_ppm(obs):
    if "bytes_b64" in obs:
        data = base64.b64decode(obs["bytes_b64"])
    elif "data" in obs:
        data = obs["data"].encode("latin1") if isinstance(obs["data"], str) else bytes(obs["data"])
    elif "text" in obs:
        data = obs["text"].encode("latin1")
    elif "base64" in obs:
        data = base64.b64decode(obs["base64"])
    else:
        raise RuntimeError(f"Unknown PPM obs keys: {list(obs.keys())}")
    # Parse P3 or P6
    if data[:2] == b"P3":
        tokens = data.decode("ascii").split()
        # skip comments if any
        clean = []
        i = 0
        raw_lines = data.decode("ascii").splitlines()
        for ln in raw_lines:
            if "#" in ln:
                ln = ln[:ln.index("#")]
            clean.extend(ln.split())
        assert clean[0] == "P3"
        w, h, maxv = int(clean[1]), int(clean[2]), int(clean[3])
        vals = list(map(int, clean[4:4 + w * h * 3]))
    elif data[:2] == b"P6":
        i = 0
        tokens = []
        while len(tokens) < 4:
            while i < len(data) and data[i:i+1] in (b" ", b"\t", b"\r", b"\n"):
                i += 1
            if data[i:i+1] == b"#":
                while i < len(data) and data[i:i+1] != b"\n":
                    i += 1
                continue
            j = i
            while j < len(data) and data[j:j+1] not in (b" ", b"\t", b"\r", b"\n"):
                j += 1
            tokens.append(data[i:j])
            i = j
        # Skip single whitespace char after maxv
        i += 1
        w, h, maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
        vals = list(data[i:i + w * h * 3])
    else:
        raise RuntimeError(f"Unknown PPM header: {data[:16]!r}")
    # Return grid [y][x] = (r, g, b)
    grid = []
    idx = 0
    for y in range(h):
        row = []
        for x in range(w):
            row.append((vals[idx], vals[idx+1], vals[idx+2]))
            idx += 3
        grid.append(row)
    return w, h, grid


def solve_mosaic(case):
    card = None
    tiles = {}
    for obs in case["observations"]:
        if obs["name"] == "mural-card.json":
            card = obs["json"]
        elif obs["name"].endswith(".ppm"):
            tid = obs["name"].split("/")[-1].replace(".ppm", "")
            tiles[tid] = parse_ppm(obs)

    N = card["size"]
    anchor = card["anchor"]
    thresh = card["threshold"]
    tids = sorted(tiles.keys())

    # For each tile, extract 4 edges clockwise:
    # Edge 0 (top): (0, 1..w-2) left to right
    # Edge 1 (right): (1..h-2, w-1) top to bottom
    # Edge 2 (bottom): (h-1, w-2..1) right to left
    # Edge 3 (left): (h-2..1, 0) bottom to top
    # When rotated clockwise by k quarter turns:
    # new edge e (0=T,1=R,2=B,3=L) is old edge (e - k) % 4
    edges = {}
    is_dark = {}
    for tid, (w, h, g) in tiles.items():
        assert w == h
        e0 = [g[0][x] for x in range(1, w - 1)]
        e1 = [g[y][w - 1] for y in range(1, h - 1)]
        e2 = [g[h - 1][x] for x in range(w - 2, 0, -1)]
        e3 = [g[y][0] for y in range(h - 2, 0, -1)]
        el = [e0, e1, e2, e3]
        edges[tid] = el
        is_dark[tid] = [all(ch <= 6 for px in e for ch in px) for e in el]

    # Flatten edges to bytes/ints for speed
    def edge_dist(ea, eb):
        # reverse eb
        s = 0
        L = len(ea)
        for i in range(L):
            a0, a1, a2 = ea[i]
            b0, b1, b2 = eb[L - 1 - i]
            s += abs(a0 - b0) + abs(a1 - b1) + abs(a2 - b2)
            if s > thresh:
                return s
        return s

    # Precompute compatibility: for each (tid, rot) -> (top_e, right_e, bot_e, left_e)
    # Wait: anchor is upper-left, so its top (0) and left (3) must be dark!
    # Also its orientation is fixed by the dark edges!
    # Build edge-id list: 4*len(tids) original edges (tid_idx, orig_edge)
    tid_idx = {t: i for i, t in enumerate(tids)}
    M = len(tids)
    all_edges = []
    all_dark = []
    for t in tids:
        for e in range(4):
            all_edges.append(edges[t][e])
            all_dark.append(is_dark[t][e])

    # Precompute compatible directed edge pairs: compat[e1] = set of e2 that can face e1
    # Dark edges NEVER face another tile.
    compat = [set() for _ in range(4 * M)]
    for i in range(4 * M):
        if all_dark[i]:
            continue
        ti = i // 4
        for j in range(i + 1, 4 * M):
            if all_dark[j] or (j // 4) == ti:
                continue
            d = edge_dist(all_edges[i], all_edges[j])
            if d <= thresh:
                compat[i].add(j)
                compat[j].add(i)

    # For each (tid_idx, rot):
    # top_e = 4*ti + (0 - rot) % 4
    # right_e = 4*ti + (1 - rot) % 4
    # bot_e = 4*ti + (2 - rot) % 4
    # left_e = 4*ti + (3 - rot) % 4
    # Classify states by (top_dark, right_dark, bot_dark, left_dark)
    by_mask = {}
    for ti in range(M):
        for rot in range(4):
            es = [4 * ti + (d - rot) % 4 for d in range(4)]
            mask = tuple(all_dark[e] for e in es)
            by_mask.setdefault(mask, []).append((ti, rot, es[0], es[1], es[2], es[3]))

    # Index states for each cell (r, c) by required (top_mask, left_mask, right_mask, bot_mask)
    cell_cands = [[None] * N for _ in range(N)]
    for r in range(N):
        for c in range(N):
            mask = (r == 0, c == N - 1, r == N - 1, c == 0)
            cands = by_mask.get(mask, [])
            if r == 0 and c == 0:
                ai = tid_idx[anchor]
                cands = [x for x in cands if x[0] == ai]
            cell_cands[r][c] = cands

    # Index by left_e and top_e compatibility? Better: for each cell, store list of candidates.
    # For backtracking in row-major order, when placing (r, c):
    # - if c > 0, its left_e must be in compat[left_tile.right_e]
    # - if r > 0, its top_e must be in compat[up_tile.bot_e]
    # Precompute for fast intersection: by_left[cell_mask][left_e] and by_top[cell_mask][top_e]
    used = [False] * M
    grid_res = [[None] * N for _ in range(N)]
    solutions = []

    # Precompute lookup: compat_mask_cands[(r,c)] not needed, just index by mask
    # For each mask, dict mapping edge_id -> bitmask of candidates? Even simpler: dict of lists
    by_left_map = {}
    by_top_map = {}
    for r in range(N):
        for c in range(N):
            mask = (r == 0, c == N - 1, r == N - 1, c == 0)
            if mask not in by_left_map:
                bl = {}
                bt = {}
                for cand in by_mask.get(mask, []):
                    ti, rot, te, re, be, le = cand
                    bl.setdefault(le, []).append(cand)
                    bt.setdefault(te, []).append(cand)
                by_left_map[mask] = bl
                by_top_map[mask] = bt

    def backtrack(pos):
        if len(solutions) > 1:
            return
        if pos == N * N:
            solutions.append([grid_res[r][c] for r in range(N) for c in range(N)])
            return
        r, c = divmod(pos, N)
        mask = (r == 0, c == N - 1, r == N - 1, c == 0)
        if r == 0 and c == 0:
            cands = cell_cands[0][0]
        elif r == 0:
            le_req = compat[grid_res[r][c - 1][3]]  # right_e of left neighbor
            bl = by_left_map[mask]
            cands = []
            for e in le_req:
                if e in bl:
                    cands.extend(bl[e])
        elif c == 0:
            te_req = compat[grid_res[r - 1][c][4]]  # bot_e of top neighbor
            bt = by_top_map[mask]
            cands = []
            for e in te_req:
                if e in bt:
                    cands.extend(bt[e])
        else:
            le_req = compat[grid_res[r][c - 1][3]]
            te_req = compat[grid_res[r - 1][c][4]]
            bl = by_left_map[mask]
            cands = []
            for e in le_req:
                if e in bl:
                    for cand in bl[e]:
                        if cand[2] in te_req:
                            cands.append(cand)

        for cand in cands:
            ti = cand[0]
            if used[ti]:
                continue
            used[ti] = True
            grid_res[r][c] = cand
            backtrack(pos + 1)
            used[ti] = False
            if len(solutions) > 1:
                return

    backtrack(0)
    assert len(solutions) == 1, f"Expected 1 solution, found {len(solutions)}"
    sol = solutions[0]
    return ",".join(f"{tids[x[0]]}:{x[1]}" for x in sol)


def solve_road_time_audit(case):
    import numpy as np
    j = case["observations"][0]["json"]
    edges = [tuple(sorted(e)) for e in j["edges"]]
    e_idx = {e: i for i, e in enumerate(edges)}
    itins = j["itineraries"]
    sha = j.get("answer_sha256")
    m = len(edges)
    n = len(itins)

    A = np.zeros((n, m), dtype=np.float64)
    b = np.zeros(n, dtype=np.float64)
    for row, (path, total) in enumerate(itins):
        b[row] = total
        for k in range(len(path) - 1):
            e = tuple(sorted((path[k], path[k + 1])))
            A[row, e_idx[e]] += 1.0

    # Strategy 1: IRLS (L1 regression) then refit on inliers
    def check_sol(x):
        xr = np.rint(x).astype(np.int64)
        if np.any(xr < 2) or np.any(xr > 41):
            return None
        res = np.abs(A @ xr - b)
        inliers = np.sum(res == 0)
        return (inliers, xr)

    best_inliers = -1
    best_x = None
    # Try multiple IRLS eps / initializations
    for eps in (1e-1, 1e-2, 1e-4):
        w = np.ones(n, dtype=np.float64)
        for _ in range(30):
            sw = np.sqrt(w)
            Aw = A * sw[:, None]
            bw = b * sw
            x, *_ = np.linalg.lstsq(Aw, bw, rcond=None)
            r = np.abs(A @ x - b)
            w = 1.0 / np.maximum(r, eps)
            chk = check_sol(x)
            if chk and chk[0] > best_inliers:
                best_inliers, best_x = chk
                if best_inliers >= n - 25:
                    break
        # Refit on smallest residual subset
        if best_x is not None and best_inliers >= n - 25:
            break

    if best_x is None or best_inliers < n - 30:
        # RANSAC fallback
        rng = np.random.default_rng(42)
        for _ in range(2000):
            idx = rng.choice(n, size=m, replace=False)
            As = A[idx]
            if np.linalg.matrix_rank(As) < m:
                continue
            x = np.linalg.solve(As, b[idx])
            chk = check_sol(x)
            if chk and chk[0] > best_inliers:
                best_inliers, best_x = chk
                if best_inliers >= n - 22:
                    break

    ans = ",".join(str(int(v)) for v in best_x)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha, f"Road Time Audit SHA mismatch (inliers={best_inliers}/{n})"
    return ans


def solve_network_projection(case):
    import numpy as np
    j = case["observations"][0]["json"]
    nodes = j["nodes"]
    N = len(nodes)
    label_cal = j["label_calibration"]
    probes = j["probe_tests"]
    max_corrupt = j["max_corrupt_per_channel"]

    # 1. Recover export permutation: perm[exported_slot] = canonical_idx
    from collections import Counter
    perm = []
    for slot in range(N):
        cnt = Counter()
        for canon_vals, exp_vals in label_cal:
            val = exp_vals[slot]
            # Find which canonical index(es) have this value
            for ci, cv in enumerate(canon_vals):
                if cv == val:
                    cnt[ci] += 1
        top_ci, top_count = cnt.most_common(1)[0]
        assert top_count >= len(label_cal) - 3, f"Weak vote for slot {slot}: {cnt.most_common(3)}"
        perm.append(top_ci)
    assert len(set(perm)) == N, f"Permutation not bijective: {perm}"

    # Verify which order probe_tests.measured is in:
    # For each canonical node v, measured is in exported slot order (inv_perm[v])
    inv_perm = [0] * N
    for slot, ci in enumerate(perm):
        inv_perm[ci] = slot

    P = np.array([pt["probe"] for pt in probes], dtype=np.float64)  # (num_probes, N)
    M_exp = np.array([pt["measured"] for pt in probes], dtype=np.float64)  # (num_probes, N)
    num_probes = P.shape[0]

    def solve_channel(y, self_idx):
        cols = [c for c in range(N) if c != self_idx]
        A = P[:, cols]
        # IRLS first
        w = np.ones(num_probes, dtype=np.float64)
        for _ in range(30):
            sw = np.sqrt(w)
            x, *_ = np.linalg.lstsq(A * sw[:, None], y * sw, rcond=None)
            r = np.abs(A @ x - y)
            xr = np.rint(x)
            if np.all((xr == 0) | (xr == 1)):
                inliers = np.sum(np.abs(A @ xr - y) == 0)
                if inliers >= num_probes - max_corrupt:
                    return cols, xr.astype(np.int64)
            w = 1.0 / np.maximum(r, 1e-2)
        # RANSAC fallback
        rng = np.random.default_rng(123 + self_idx)
        for _ in range(500):
            idx = rng.choice(num_probes, size=N - 1, replace=False)
            As = A[idx]
            if np.linalg.matrix_rank(As) < N - 1:
                continue
            x = np.linalg.solve(As, y[idx])
            xr = np.rint(x)
            if np.all((xr == 0) | (xr == 1)):
                inliers = np.sum(np.abs(A @ xr - y) == 0)
                if inliers >= num_probes - max_corrupt:
                    return cols, xr.astype(np.int64)
        return None

    # Test exported order: canonical v -> column inv_perm[v]
    adj = np.zeros((N, N), dtype=np.int64)
    ok_exp = True
    for v in range(N):
        res = solve_channel(M_exp[:, inv_perm[v]], v)
        if res is None:
            ok_exp = False
            break
        cols, xr = res
        for c, val in zip(cols, xr):
            adj[v, c] = val

    assert ok_exp, "Failed to recover adjacency in exported order"
    assert np.array_equal(adj, adj.T), "Recovered adjacency is not symmetric!"

    edges = []
    for u in range(N):
        for v in range(u + 1, N):
            if adj[u, v]:
                edges.append(f"{nodes[u]}>{nodes[v]}")
    edges.sort()
    return ",".join(edges) + "|" + ",".join(str(x) for x in perm)


def solve_quiet_carrier(case):
    import numpy as np
    obs_map = {o["name"]: o for o in case["observations"]}
    rj = obs_map["receiver.json"]["json"]
    pilot = np.frombuffer(base64.b64decode(obs_map["pilot.i16"]["base64"]), dtype="<i2").astype(np.float64)
    cap = np.frombuffer(base64.b64decode(obs_map["capture.i16"]["base64"]), dtype="<i2").astype(np.float64)

    base_cands = rj["base_candidates"]
    p_cands = rj["extra_period_candidates"]
    chip_cands = [np.array(c, dtype=np.float64) for c in rj["chip_candidates"]]
    sync_str = rj["sync"]
    sync_bits = np.array([1 if ch == "1" else -1 for ch in sync_str], dtype=np.float64)
    s_lo, s_hi = rj["start_interval"]
    payload_bytes = rj["payload_bytes"]
    num_codewords = payload_bytes * 2  # nibbles
    total_payload_bits = num_codewords * 7
    total_bits = len(sync_bits) + total_payload_bits

    # 1. Recover (base, p) from pilot
    def chip_lengths(n_chips, base, p):
        # chip index 1..n_chips; extra sample on every p-th chip
        return [base + (1 if ((k + 1) % p == 0) else 0) for k in range(n_chips)]

    best_bp = None
    best_score = -1.0
    for base in base_cands:
        for p in p_cands:
            idx = 0
            chip_i = 1
            score = 0.0
            n = 0
            while idx < len(pilot):
                clen = base + (1 if (chip_i % p == 0) else 0)
                if idx + clen > len(pilot):
                    break
                sign = 1.0 if (chip_i % 2 == 1) else -1.0
                score += sign * np.sum(pilot[idx:idx + clen])
                idx += clen
                chip_i += 1
                n += clen
            if n > 0:
                norm_score = abs(score) / n
                if norm_score > best_score:
                    best_score = norm_score
                    best_bp = (base, p)
    base, p = best_bp

    # Precompute chip start/end offsets relative to frame start for total_bits * L chips
    L = len(chip_cands[0])
    n_chips_total = total_bits * L
    lens = np.array(chip_lengths(n_chips_total, base, p), dtype=np.int64)
    # Build chip-sum indices for a given start offset
    max_needed = int(np.sum(lens))
    ends = np.cumsum(lens)
    starts = np.empty_like(ends)
    starts[0] = 0
    starts[1:] = ends[:-1]

    def decode_hamming74(bits):
        # bits is 1D array of 0/1 of length num_codewords * 7, column-major interleaved
        mat = bits.reshape((7, num_codewords)).T  # (num_codewords, 7), cols are positions 1..7
        nibbles = []
        for cw in mat:
            c = cw.copy()
            # parity checks (1-indexed: p1=1,3,5,7; p2=2,3,6,7; p4=4,5,6,7)
            s1 = c[0] ^ c[2] ^ c[4] ^ c[6]
            s2 = c[1] ^ c[2] ^ c[5] ^ c[6]
            s4 = c[3] ^ c[4] ^ c[5] ^ c[6]
            syn = s1 + 2 * s2 + 4 * s4
            if syn != 0:
                c[syn - 1] ^= 1
            # data bits MSB-first at positions 3,5,6,7 -> indices 2,4,5,6
            val = (int(c[2]) << 3) | (int(c[4]) << 2) | (int(c[5]) << 1) | int(c[6])
            nibbles.append(val)
        out = bytearray()
        for i in range(0, len(nibbles), 2):
            out.append((nibbles[i] << 4) | nibbles[i + 1])
        return bytes(out)

    # Search (start, chip_code) for sync match
    # Use cumulative sum of cap for O(1) chip sums!
    csum = np.concatenate(([0.0], np.cumsum(cap)))
    sync_chips = len(sync_bits) * L
    sync_starts = starts[:sync_chips]
    sync_ends = ends[:sync_chips]

    # Precompute expected sync chip signs (polarity +1) for each code candidate
    sync_templates = []
    for ci, code in enumerate(chip_cands):
        # repeat code for each sync bit * sync_bit sign
        tmpl = (sync_bits[:, None] * code[None, :]).reshape(-1)
        sync_templates.append(tmpl)
    sync_templates = np.array(sync_templates)  # (num_codes, sync_chips)

    valid_msgs = []
    hi = min(s_hi, len(cap) - max_needed)
    for start in range(s_lo, hi + 1):
        chip_vals = csum[start + sync_ends] - csum[start + sync_starts]  # (sync_chips,)
        corrs = sync_templates @ chip_vals  # (num_codes,)
        # Check strong correlations (both + and - polarity)
        for ci, corr in enumerate(corrs):
            pol = 1.0 if corr > 0 else -1.0
            # Verify per-bit sync quickly: threshold loose to handle overlap
            code = chip_cands[ci] * pol
            bit_vals = (chip_vals.reshape((len(sync_bits), L)) @ code)
            bit_syms = np.where(bit_vals >= 0, 1.0, -1.0)
            if np.mean(bit_syms == sync_bits) >= 0.875:
                # Decode full frame!
                all_chip_vals = csum[start + ends] - csum[start + starts]
                all_bit_vals = all_chip_vals.reshape((total_bits, L)) @ code
                all_bits = (all_bit_vals >= 0).astype(np.int64)
                payload_bits = all_bits[len(sync_bits):]
                raw = decode_hamming74(payload_bits)
                msg = raw[:-4]
                crc_got = struct.unpack(">I", raw[-4:])[0]
                crc_exp = zlib.crc32(msg) & 0xFFFFFFFF
                if crc_got == crc_exp:
                    try:
                        s = msg.decode("ascii")
                        if all(32 <= b < 127 for b in msg):
                            valid_msgs.append((abs(corr), s))
                    except UnicodeDecodeError:
                        pass

    if not valid_msgs:
        raise RuntimeError("No valid Quiet Carrier frame found with matching CRC32!")
    valid_msgs.sort(reverse=True)
    return valid_msgs[0][1]


def solve_factory_interlock(case):
    j = case["observations"][0]["json"]
    num_m = j["machines"]
    jobs = j["jobs"]
    num_j = len(jobs)
    ops_per_j = len(jobs[0])
    total_ops = num_j * ops_per_j

    # Branch and bound to minimize makespan, then lexicographically smallest sequence
    best_ms = [10**9]
    best_seq = [None]
    # Precompute remaining duration per job from step k
    rem_j = []
    for jj in range(num_j):
        r = [0] * (ops_per_j + 1)
        for k in range(ops_per_j - 1, -1, -1):
            r[k] = r[k + 1] + jobs[jj][k][1]
        rem_j.append(r)

    # First do a quick greedy pass to tighten upper bound
    jr = [0] * num_j
    mr = [0] * num_m
    idx = [0] * num_j
    seq = []
    for _ in range(total_ops):
        # choose op with earliest completion time, tie by smallest job id
        best_c = None
        for jj in range(num_j):
            if idx[jj] < ops_per_j:
                m, d = jobs[jj][idx[jj]]
                c = max(jr[jj], mr[m]) + d
                if best_c is None or c < best_c[0]:
                    best_c = (c, jj, m)
        c, jj, m = best_c
        jr[jj] = c
        mr[m] = c
        idx[jj] += 1
        seq.append(jj)
    best_ms[0] = max(mr)
    best_seq[0] = tuple(seq)

    # Memo/pruning state: Wait — for lexicographic smallest with DFS in order jj=0..num_j-1:
    # We must NOT prune strictly on >= if another path reaches same (jr, mr, idx) with smaller seq?
    # Since we explore in lexicographic order, the FIRST time we visit a state (idx, jr, mr) is lex-smallest!
    # Wait: even stronger, a state (idx, jr, mr) visited earlier with same idx and lex-smaller prefix dominates any later visit with same or worse jr/mr!
    seen = {}

    def dfs(depth, idx_t, jr_t, mr_t, seq_list):
        if depth == total_ops:
            ms = max(mr_t)
            if ms < best_ms[0]:
                best_ms[0] = ms
                best_seq[0] = tuple(seq_list)
            return

        # Lower bound 1: per-job remaining
        # Lower bound 2: per-machine remaining work
        lb = max(mr_t)
        rem_m = [0] * num_m
        for jj in range(num_j):
            k = idx_t[jj]
            if k < ops_per_j:
                v = jr_t[jj] + rem_j[jj][k]
                if v > lb:
                    lb = v
                for kk in range(k, ops_per_j):
                    rem_m[jobs[jj][kk][0]] += jobs[jj][kk][1]
        for mm in range(num_m):
            v = mr_t[mm] + rem_m[mm]
            if v > lb:
                lb = v
        if lb >= best_ms[0]:
            return

        # Exact state memo: if we already saw this exact (idx_t, jr_t, mr_t) earlier in lex DFS,
        # any completion from here cannot improve best_ms OR lex order!
        state = (idx_t, jr_t, mr_t)
        if state in seen:
            return
        seen[state] = True

        for jj in range(num_j):
            k = idx_t[jj]
            if k >= ops_per_j:
                continue
            m, d = jobs[jj][k]
            c = max(jr_t[jj], mr_t[m]) + d
            if c >= best_ms[0]:
                continue
            new_idx = list(idx_t); new_idx[jj] = k + 1
            new_jr = list(jr_t); new_jr[jj] = c
            new_mr = list(mr_t); new_mr[m] = c
            seq_list.append(jj)
            dfs(depth + 1, tuple(new_idx), tuple(new_jr), tuple(new_mr), seq_list)
            seq_list.pop()

    # Wait: if greedy already hit optimal, we want lex-smallest WITH ms == best_ms[0]!
    # So we use lb > best_ms[0] instead of >=? No, if ms < best_ms[0] updates best_ms,
    # we might miss a lex-smaller solution with ms == initial greedy best_ms!
    # Easy fix: run DFS with target <= best_ms[0], track (ms, seq) tuple!
    seen.clear()
    best_ms[0] = best_ms[0] + 1  # allow matching greedy bound first

    def dfs2(depth, idx_t, jr_t, mr_t, seq_list):
        if depth == total_ops:
            ms = max(mr_t)
            t = tuple(seq_list)
            if ms < best_ms[0] or (ms == best_ms[0] and t < best_seq[0]):
                best_ms[0] = ms
                best_seq[0] = t
            return

        lb = max(mr_t)
        rem_m = [0] * num_m
        for jj in range(num_j):
            k = idx_t[jj]
            if k < ops_per_j:
                v = jr_t[jj] + rem_j[jj][k]
                if v > lb:
                    lb = v
                for kk in range(k, ops_per_j):
                    rem_m[jobs[jj][kk][0]] += jobs[jj][kk][1]
        for mm in range(num_m):
            v = mr_t[mm] + rem_m[mm]
            if v > lb:
                lb = v
        if lb > best_ms[0]:
            return

        state = (idx_t, jr_t, mr_t)
        if state in seen:
            return
        seen[state] = True

        for jj in range(num_j):
            k = idx_t[jj]
            if k >= ops_per_j:
                continue
            m, d = jobs[jj][k]
            c = max(jr_t[jj], mr_t[m]) + d
            if c > best_ms[0]:
                continue
            new_idx = list(idx_t); new_idx[jj] = k + 1
            new_jr = list(jr_t); new_jr[jj] = c
            new_mr = list(mr_t); new_mr[m] = c
            seq_list.append(jj)
            dfs2(depth + 1, tuple(new_idx), tuple(new_jr), tuple(new_mr), seq_list)
            seq_list.pop()

    # Wait: with `seen[state]` and `ms < best_ms[0]` changing, better to keep exact `seen[state] = best_ms`?
    # Actually, since DFS explores in strictly ascending lex order, the FIRST visit to ANY `state`
    # has a strictly lex-smaller prefix than ANY subsequent visit to the same `state`!
    # Therefore, skipping subsequent visits is 100% EXACT for both min makespan AND lex-smallest!
    # Let's just use target = greedy_ms directly (with <=).
    best_ms[0] = max(mr)
    seen.clear()
    dfs2(0, (0,) * num_j, (0,) * num_j, (0,) * num_m, [])
    return f"{best_ms[0]}|" + ",".join(str(x) for x in best_seq[0])


def solve_adjacent_powers(case):
    j = case["observations"][0]["json"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    # probes: [x, p^k(x), p^(k+1)(x)] -> p(p^k(x)) = p^(k+1)(x)
    p = {}
    pinv = {}
    for x, a, b in probes:
        if a in p:
            assert p[a] == b
        p[a] = b
        pinv[b] = a
    ans = ",".join(str(pinv[t]) for t in target)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha, f"Adjacent Powers SHA mismatch"
    return ans


def solve_mixed_radix(case):
    j = case["observations"][0]["json"]
    bases = j["bases"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    m = len(bases)

    def to_digits(val):
        d = []
        v = val
        for b in bases:
            d.append(v % b)
            v //= b
        return d

    # possible[exp_pos] = set of canon_pos such that exp_digits[exp_pos] == canon_digits[canon_pos]
    possible = [set(range(m)) for _ in range(m)]
    for num, exp_d in probes:
        cd = to_digits(num)
        for ep in range(m):
            possible[ep] &= {cp for cp in range(m) if cd[cp] == exp_d[ep]}

    # Resolve unique matching
    perm = [None] * m
    changed = True
    while changed:
        changed = False
        for ep in range(m):
            if perm[ep] is None and len(possible[ep]) == 1:
                cp = next(iter(possible[ep]))
                perm[ep] = cp
                for ep2 in range(m):
                    if ep2 != ep:
                        possible[ep2].discard(cp)
                changed = True
    assert all(x is not None for x in perm), f"Ambiguous perm: {possible}"

    # target is in exported order: canon_digits[perm[ep]] = target[ep]
    canon_t = [0] * m
    for ep, cp in enumerate(perm):
        canon_t[cp] = target[ep]

    val = 0
    mult = 1
    for d, b in zip(canon_t, bases):
        val += d * mult
        mult *= b
    ans = str(val)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha, f"Mixed Radix SHA mismatch"
    return ans


def solve_black_pendulum(case):
    j = case["observations"][0]["json"]
    impulses = j["impulses"]
    T = len(impulses)
    final_x = j["final_position"]
    fv_lo, fv_hi = j["final_velocity_bounds"]
    ix_lo, ix_hi = j["initial_x_bounds"]
    iv_lo, iv_hi = j["initial_v_bounds"]
    d_lo, d_hi = j["divisors"]
    k_lo, k_hi = j["clock_shifts"]
    gains = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    corrupt_count = j["corrupt_count"]
    readings = [(r["tick"], r["sensor"]) for r in j["readings"]]
    need_match = len(readings) - corrupt_count

    from collections import Counter
    matches = []
    for d in range(d_lo, d_hi + 1):
        for fv in range(fv_lo, fv_hi + 1):
            x = final_x
            v = fv
            xs = [0] * (T + 1)
            xs[T] = x
            ok = True
            for t in range(T - 1, -1, -1):
                x_prev = x - v
                v_prev = v - impulses[t] + (x_prev // d)
                x, v = x_prev, v_prev
                xs[t] = x
                if abs(x) > 10**7:
                    ok = False
                    break
            if not ok or not (ix_lo <= x <= ix_hi) or not (iv_lo <= v <= iv_hi):
                continue
            ix, iv = x, v
            for k in range(k_lo, k_hi + 1):
                # Position AFTER update of physical tick (tk + k) is xs[tk + k + 1]
                if any(not (0 <= tk + k + 1 <= T) for tk, _ in readings):
                    continue
                for g in gains:
                    cnt = Counter(sv - g * xs[tk + k + 1] for tk, sv in readings)
                    bias, mc = cnt.most_common(1)[0]
                    if mc >= need_match and b_lo <= bias <= b_hi:
                        corrupt = sorted(tk for tk, sv in readings if sv - g * xs[tk + k + 1] != bias)
                        if len(corrupt) == corrupt_count:
                            matches.append((ix, iv, d, fv, k, g, bias, corrupt))

    assert len(matches) == 1, f"Expected 1 pendulum match, got {len(matches)}: {matches[:3]}"
    ix, iv, d, fv, k, g, bias, corrupt = matches[0]
    return f"{ix},{iv},{d},{fv},{k},{g},{bias}|" + ",".join(str(c) for c in corrupt)


def solve_state_echo(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    ct = obs_map["compound-traces.json"]["json"]
    rec = obs_map["recording.json"]["json"]
    states = sorted(ct["states"])
    syms = ct["input_symbols"]
    traces = ct["traces"]

    from collections import Counter, defaultdict

    # 1. All first emissions are trusted: out[(s, a)] = byte
    out = {}
    for tr in traces:
        s = tr["start"]
        a = tr["inputs"][0]
        o = tr["outputs"][0]
        if (s, a) in out:
            assert out[(s, a)] == o
        out[(s, a)] = o

    # Also build reverse map: (s, output) -> input symbol (outputs distinct within each state)
    out_inv = {}
    for (s, a), o in out.items():
        out_inv[(s, o)] = a

    # Build possible next states from traces using known out[(s, a)]
    # First: for traces of length >= 2, second emission is out[(ns, b)] (some may be corrupted)
    # Use voting across traces sharing (s, a)
    ns_votes = defaultdict(Counter)
    for tr in traces:
        s = tr["start"]
        inps = tr["inputs"]
        outs = tr["outputs"]
        if len(inps) >= 2:
            a, b = inps[0], inps[1]
            o2 = outs[1]
            cands = [ns for ns in states if out.get((ns, b)) == o2]
            for ns in cands:
                ns_votes[(s, a)][ns] += 1

    nxt = {}
    for s in states:
        for a in syms:
            if (s, a) in ns_votes and len(ns_votes[(s, a)]) > 0:
                best_ns, cnt = ns_votes[(s, a)].most_common(1)[0]
                nxt[(s, a)] = best_ns

    # Iterative refinement using full traces (positions >= 2 and end state!)
    for _ in range(10):
        # Count mismatches on all known transitions
        votes = defaultdict(Counter)
        for tr in traces:
            s = tr["start"]
            inps = tr["inputs"]
            outs = tr["outputs"]
            # Forward propagate while known
            cur = s
            for i in range(len(inps)):
                a = inps[i]
                if i == 0:
                    # trusted first emission
                    pass
                # If we know (cur, a) and rest of trace:
                if i + 1 < len(inps) and (cur, a) in nxt:
                    cur = nxt[(cur, a)]
                else:
                    # If this is the last step, we know end state!
                    if i == len(inps) - 1:
                        votes[(cur, a)][tr["end"]] += 5
                    # If we can check which ns makes the remaining outputs match
                    elif i == len(inps) - 2:
                        b = inps[i + 1]
                        o_next = outs[i + 1]
                        for ns in states:
                            if out.get((ns, b)) == o_next and nxt.get((ns, b)) == tr["end"]:
                                votes[(cur, a)][ns] += 3
                            elif out.get((ns, b)) == o_next:
                                votes[(cur, a)][ns] += 1
                    else:
                        # Follow forward from candidate ns
                        for ns in states:
                            c2 = ns
                            ok = True
                            matches = 0
                            for j in range(i + 1, len(inps)):
                                if out.get((c2, inps[j])) == outs[j]:
                                    matches += 1
                                if (c2, inps[j]) not in nxt:
                                    ok = False
                                    break
                                c2 = nxt[(c2, inps[j])]
                            if ok and c2 == tr["end"] and matches >= len(inps) - i - 2:
                                votes[(cur, a)][ns] += 2 + matches
                    break
        changed = False
        for key, ctr in votes.items():
            best_ns, cnt = ctr.most_common(1)[0]
            if nxt.get(key) != best_ns:
                nxt[key] = best_ns
                changed = True
        if not changed:
            break

    # Verify all (s, a) in out and nxt
    assert len(out) == len(states) * len(syms), f"Missing out entries: {len(out)}"
    assert len(nxt) == len(states) * len(syms), f"Missing nxt entries: {len(nxt)}"

    # Verify traces
    bad_first = 0
    for tr in traces:
        cur = tr["start"]
        for i, a in enumerate(tr["inputs"]):
            if i == 0:
                assert out[(cur, a)] == tr["outputs"][i]
            cur = nxt[(cur, a)]
        assert cur == tr["end"], f"Trace end mismatch: {tr} got {cur}"

    # Decode recording
    cur = rec["initial"]
    decoded = []
    for byte in rec["encoded"]:
        a = out_inv[(cur, byte)]
        decoded.append(a)
        cur = nxt[(cur, a)]
    assert cur == rec["terminal"], f"Recording terminal mismatch: {cur} != {rec['terminal']}"
    inp_str = "".join(decoded)
    assert (zlib.crc32(inp_str.encode("ascii")) & 0xFFFFFFFF) == rec["crc32"], "Recording CRC32 mismatch"

    # Serialize transition table
    lines = []
    for s in states:
        for a in syms:
            lines.append(f"{s},{a},{out[(s, a)]},{nxt[(s, a)]}")
    table_sha = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    return f"{inp_str}|{table_sha}"


def solve_sealed_cargo(case):
    j = case["observations"][0]["json"]
    weights = j["weights"]
    cap = j["capacity"]
    incompat = j["incompatibilities"]
    n = len(weights)
    bad = [0] * n
    for u, v in incompat:
        bad[u] |= 1 << v
        bad[v] |= 1 << u

    # Lower bound on number of bins
    lb = max(1, (sum(weights) + cap - 1) // cap)
    # Try k = lb, lb+1, ..., n. Keep true lexicographically smallest tuple of tuples!
    for k in range(lb, n + 1):
        bin_w = [0] * k
        bin_m = [0] * k
        bins = [[] for _ in range(k)]
        best = [None]

        def bt(i, used):
            if i == n:
                cand = tuple(tuple(b) for b in bins)
                if best[0] is None or cand < best[0]:
                    best[0] = cand
                return
            if best[0] is not None:
                # Quick exact prefix pruning: compare existing bins against best[0]
                for b in range(used):
                    bb = bins[b]
                    bo = best[0][b]
                    # Since we only ever append items >= i > max(bb):
                    # If bb is a prefix of bo, it could still be <= bo (if we add nothing or smaller).
                    # Compare element-by-element up to min(len(bb), len(bo))
                    ln = min(len(bb), len(bo))
                    if bb[:ln] < list(bo[:ln]):
                        break
                    if bb[:ln] > list(bo[:ln]):
                        return
                    if len(bb) > len(bo):
                        return
                    # If len(bb) == len(bo) and equal, continue to next bin
                    # If len(bb) < len(bo) and equal, bb < bo already!
                    if len(bb) < len(bo):
                        break
            wi = weights[i]
            bi = bad[i]
            for b in range(used):
                if bin_w[b] + wi <= cap and (bin_m[b] & bi) == 0:
                    bin_w[b] += wi
                    bin_m[b] |= 1 << i
                    bins[b].append(i)
                    bt(i + 1, used)
                    bins[b].pop()
                    bin_m[b] ^= 1 << i
                    bin_w[b] -= wi
            if used < k:
                b = used
                if wi <= cap:
                    bin_w[b] = wi
                    bin_m[b] = 1 << i
                    bins[b].append(i)
                    bt(i + 1, used + 1)
                    bins[b].pop()
                    bin_m[b] = 0
                    bin_w[b] = 0

        bt(0, 0)
        if best[0] is not None:
            return f"{k}|" + ";".join(",".join(str(x) for x in b) for b in best[0])
    raise RuntimeError("No bin packing found")


def solve_violet_transit(case):
    import heapq
    j = case["observations"][0]["json"]
    nodes = j["nodes"]
    n_idx = {nm: i for i, nm in enumerate(nodes)}
    start = 0
    end = len(nodes) - 1
    cp1 = n_idx[j["checkpoints"][0]]
    cp2 = n_idx[j["checkpoints"][1]]
    max_e = j["energy"]
    max_r = j["risk"]
    deadline = j["deadline"]
    p_color = j["permit_color"]
    p_disc = j["permit_discount"]
    change_fee = j["change_fee"]

    adj = [[] for _ in range(len(nodes))]
    all_colors_mask = 0
    for eid, u_s, v_s, toll, dur, en, rk, col, per, ph, span in j["edges"]:
        u = n_idx[u_s]
        v = n_idx[v_s]
        adj[u].append((eid, v, toll, dur, en, rk, col, per, ph, span))
        all_colors_mask |= 1 << col

    # Dijkstra over (cost, time, path_tuple, voucher_eid, node, stage, vstate, cmask, last_col, energy, risk)
    # stage: 0 = before cp1, 1 = visited cp1 (not cp2), 2 = visited cp1 then cp2
    # vstate: 0 = no voucher yet, 1 = have voucher, 2 = voucher used
    def next_dep(t, per, ph, span):
        rem = (t - ph) % per
        if rem < span:
            return t
        return t + (per - rem)

    # Reverse lower bounds for simple cost pruning? We can also just use Pareto dominance!
    # dom[(node, stage, vstate, cmask, last_col)] = list of (t, e, r) of already-popped states
    # Actually track separately or filter: since states are popped in (cost, time, path, veid) order,
    # any popped state dominates any future state with t2 >= t and e2 >= e and r2 >= r.
    dom = {}
    start_stage = 1 if start == cp1 else 0
    start_vstate = 1 if start == cp1 else 0
    if start_stage == 1 and start == cp2:
        start_stage = 2

    pq = [(0, 0, (nodes[start],), "", start, start_stage, start_vstate, 0, -1, 0, 0)]
    while pq:
        cost, t, path, veid, u, stage, vstate, cmask, last_col, en, rk = heapq.heappop(pq)
        if u == end and stage == 2 and vstate == 2 and cmask == all_colors_mask:
            return f"{'>'.join(path)}|{veid}|{cost}|{t}"

        key = (u, stage, vstate, cmask, last_col)
        lst = dom.get(key)
        if lst is not None:
            dominated = False
            for pt, pe, pr in lst:
                if pt <= t and pe <= en and pr <= rk:
                    dominated = True
                    break
            if dominated:
                continue
            lst.append((t, en, rk))
        else:
            dom[key] = [(t, en, rk)]

        for eid, v, toll, dur, de, dr, col, per, ph, span in adj[u]:
            ne = en + de
            if ne > max_e:
                continue
            nr = rk + dr
            if nr > max_r:
                continue
            dep = next_dep(t, per, ph, span)
            nt = dep + dur
            if nt > deadline:
                continue
            fee = 0 if last_col == -1 or last_col == col else change_fee
            ncmask = cmask | (1 << col)

            # Update stage
            nstage = stage
            nvstate = vstate
            if nstage == 0 and v == cp1:
                nstage = 1
                nvstate = 1
            elif nstage == 1 and v == cp2:
                nstage = 2

            npath = path + (nodes[v],)
            # Option 1: don't use voucher on this edge
            ncost = cost + toll + fee
            heapq.heappush(pq, (ncost, nt, npath, veid, v, nstage, vstate if (stage == 1 or stage == 2 or v != cp1) else 1, ncmask, col, ne, nr))
            # Option 2: use voucher on this edge (must have voucher BEFORE entering this edge!)
            if vstate == 1 and col == p_color:
                disc_toll = max(0, toll - p_disc)
                ncost2 = cost + disc_toll + fee
                heapq.heappush(pq, (ncost2, nt, npath, eid, v, nstage, 2, ncmask, col, ne, nr))

    raise RuntimeError("No valid Violet Transit route found")


def solve_walking_survey(case):
    j = case["observations"][0]["json"]
    base = j["base"]
    H = len(base)
    W = len(base[0])
    moves = j["moves"]
    obs = j["observations"]
    sha = j.get("answer_sha256")

    # 8 dihedral mappings of (0,1,2,3) -> (dx, dy)
    import itertools
    dirs = [(1, 0), (-1, 0), (0, 1), (0, -1)]
    # Generate all 8 D4 orderings of cardinal directions: opposite pairs stay opposite
    d4_maps = []
    for p in itertools.permutations(dirs):
        # 0 and 2 opposite? or 0 and 1 opposite? Try all 24 permutations if sha is present, else D4 (8)
        d4_maps.append(p)

    # First check D4 (where (0,2) and (1,3) are opposite pairs, or (0,1) and (2,3))
    matches = []
    for mp in d4_maps:
        # Build relative path
        rel = [(0, 0)]
        cx, cy = 0, 0
        minx = maxx = miny = maxy = 0
        for mv in moves:
            dx, dy = mp[mv]
            cx += dx
            cy += dy
            rel.append((cx, cy))
            if cx < minx: minx = cx
            if cx > maxx: maxx = cx
            if cy < miny: miny = cy
            if cy > maxy: maxy = cy
        for sy in range(-miny, H - maxy):
            for sx in range(-minx, W - maxx):
                mm = 0
                for (rx, ry), o in zip(rel, obs):
                    if base[sy + ry][sx + rx] != o:
                        mm += 1
                        if mm > 7:
                            break
                if mm == 7:
                    ex, ey = sx + rel[-1][0], sy + rel[-1][1]
                    ans = f"{sx},{sy}|{ex},{ey}"
                    if sha:
                        if hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                            return ans
                    else:
                        matches.append(ans)
    if len(matches) == 1:
        return matches[0]
    raise RuntimeError(f"Walking Survey failed; matches={matches}")


def solve_differential_stream(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["card.json"]["json"]
    sha_exp = card["archive_sha256"]
    size_exp = card["size"]
    term_crc = card["terminal_crc"]

    valid_by_seq = {}
    for name, o in obs_map.items():
        if not name.endswith(".dat"):
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) < 12:
            continue
        seq, parent_crc, plen, pt_crc = struct.unpack(">HIHI", raw[:12])
        payload = raw[12:]
        if len(payload) != plen:
            continue
        mask = (parent_crc ^ (seq * 41)) & 0xFF
        pt = bytearray(plen)
        prev = 0
        for i, cb in enumerate(payload):
            b = cb ^ prev ^ mask
            pt[i] = b
            prev = b
        pt = bytes(pt)
        if (zlib.crc32(pt) & 0xFFFFFFFF) != pt_crc:
            continue
        valid_by_seq.setdefault(seq, set()).add((parent_crc, pt_crc, pt))

    # Chain from seq 0 (or 1), parent_crc=0
    start_seq = 0 if 0 in valid_by_seq else 1

    def dfs(seq, parent_crc, parts):
        if seq not in valid_by_seq:
            full = b"".join(parts)
            if len(full) == size_exp and parent_crc == term_crc:
                if hashlib.sha256(full).hexdigest() == sha_exp:
                    return full
            return None
        for pcrc, tcrc, pt in valid_by_seq[seq]:
            if pcrc == parent_crc:
                res = dfs(seq + 1, tcrc, parts + [pt])
                if res is not None:
                    return res
        return None

    full = dfs(start_seq, 0, [])
    assert full is not None, "Failed to reconstruct Differential Stream"
    return full[256:256 + 48].decode("ascii")


def solve_residue_chronicle(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    caps = obs_map["captures.json"]["json"]
    cal = obs_map["channel-calibration.json"]["json"]
    faults = caps["faults"]
    bit_limit = caps["bit_limit"]
    sha_exp = caps["sha256"]
    faults_per_ch = cal["faults_per_channel"]
    cap_map = {r["channel"]: r["captured"] for r in caps["records"]}
    limit = 1 << bit_limit
    nbytes = (bit_limit + 7) // 8

    items = []  # (channel_id, p, residue)
    for ch in cal["channels"]:
        cid = ch["channel"]
        p = ch["modulus"]
        vecs = ch["test_vectors"]
        need = len(vecs) - faults_per_ch
        found = None
        for i in range(len(vecs)):
            x1, y1 = vecs[i]
            for k in range(i + 1, len(vecs)):
                x2, y2 = vecs[k]
                dx = (x1 - x2) % p
                if dx == 0:
                    continue
                gain = ((y1 - y2) * pow(dx, -1, p)) % p
                if gain == 0:
                    continue
                bias = (y1 - gain * x1) % p
                if bias == 0:
                    continue
                ok = sum(1 for x, y in vecs if (gain * x + bias) % p == y)
                if ok >= need:
                    found = (gain, bias)
                    break
            if found:
                break
        assert found is not None, f"Calibration failed for {cid}"
        gain, bias = found
        r = ((cap_map[cid] - bias) * pow(gain, -1, p)) % p
        items.append((cid, p, r))

    n = len(items)
    # Pick smallest k such that product of smallest k moduli >= limit
    ps_sorted = sorted(it[1] for it in items)
    prod = 1
    k = 0
    for pv in ps_sorted:
        prod *= pv
        k += 1
        if prod >= limit:
            break

    def crt_list(subset):
        x = 0
        mod = 1
        for _, p, r in subset:
            t = ((r - x) % p) * pow(mod, -1, p) % p
            x += mod * t
            mod *= p
        return x, mod

    import random
    rng = random.Random(42)
    need_good = n - faults
    for _ in range(50000):
        idx = rng.sample(range(n), k)
        sub = [items[i] for i in idx]
        val, mod = crt_list(sub)
        if val < limit:
            good = [it[0] for it in items if val % it[1] == it[2]]
            if len(good) == need_good:
                if hashlib.sha256(val.to_bytes(nbytes, "big")).hexdigest() == sha_exp:
                    bad = sorted(it[0] for it in items if val % it[1] != it[2])
                    return f"{val}|" + ",".join(bad)

    raise RuntimeError("Residue Chronicle CRT search failed")


def solve_interference_spectrum(case):
    j = case["observations"][0]["json"]
    edges = j["edges"]
    costs = j["costs"]
    n = len(costs)
    K = len(costs[0])

    adj = [0] * n
    for u, v in edges:
        adj[u] |= 1 << v
        adj[v] |= 1 << u

    # Sort vertices by descending degree (for fast feasibility), no wait:
    # We need lex-smallest in VERTEX ORDER, so we can order by descending degree for search
    # and just keep (best_cost, best_vec)!
    deg = [adj[i].bit_count() for i in range(n)]
    order = sorted(range(n), key=lambda v: (-deg[v], v))
    pos_of = [0] * n
    for p, v in enumerate(order):
        pos_of[v] = p

    # Precompute min cost per vertex for remaining lower bound
    min_c = [min(costs[v]) for v in range(n)]
    rem_lb = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        rem_lb[i] = rem_lb[i + 1] + min_c[order[i]]

    # Precompute neighbors in order space (only earlier neighbors)
    prev_nbrs = [[] for _ in range(n)]
    for i in range(n):
        v = order[i]
        for k in range(i):
            u = order[k]
            if (adj[v] >> u) & 1:
                prev_nbrs[i].append(u)

    assign = [-1] * n
    best_cost = [10**18]
    best_vec = [None]

    # Sort channel choices by cost for quick tight upper bound
    ch_order = [sorted(range(K), key=lambda c: (costs[v][c], c)) for v in range(n)]

    def dfs(idx, cur_cost):
        if cur_cost + rem_lb[idx] > best_cost[0]:
            return
        if idx == n:
            vec = tuple(assign)
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
                best_cost[0] = cur_cost
                best_vec[0] = vec
            return
        v = order[idx]
        used_mask = 0
        for u in prev_nbrs[idx]:
            used_mask |= 1 << assign[u]
        for c in ch_order[v]:
            if (used_mask >> c) & 1:
                continue
            nc = cur_cost + costs[v][c]
            if nc + rem_lb[idx + 1] > best_cost[0]:
                break  # ch_order is sorted by cost!
            assign[v] = c
            dfs(idx + 1, nc)
        assign[v] = -1

    dfs(0, 0)
    assert best_vec[0] is not None
    return f"{best_cost[0]}|" + "".join(str(x) for x in best_vec[0])


def solve_glass_orchard(case):
    import io
    import numpy as np
    from PIL import Image

    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["plate-card.json"]["json"]
    fids = [tuple(x) for x in card["fiducial_bgr"]]  # BGR
    comb_crc = card["combined_crc32"]
    frame_bytes = card["frame_bytes"]

    def load_bgr(name):
        raw = base64.b64decode(obs_map[name]["base64"])
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        rgb = np.array(img, dtype=np.uint8)
        return rgb[:, :, ::-1]  # BGR

    # Collect valid frames per plate: list of (plate_idx, part_idx, msg_bytes)
    by_part = {0: set(), 1: set(), 2: set()}
    for pi in range(4):
        ref = load_bgr(f"plate-{pi}-reference.bmp")
        exp = load_bgr(f"plate-{pi}-exposed.bmp")
        H, W, _ = ref.shape
        pts = []
        for b, g, r in fids:
            ys, xs = np.where((ref[:, :, 0] == b) & (ref[:, :, 1] == g) & (ref[:, :, 2] == r))
            pts.append(list(zip(xs.tolist(), ys.tolist())))
        for x0, y0 in pts[0]:
            for x1, y1 in pts[1]:
                ux, uy = x1 - x0, y1 - y0
                if (ux == 0) == (uy == 0):
                    continue  # must be axis-aligned
                step = abs(ux) + abs(uy)
                for x2, y2 in pts[2]:
                    vx, vy = x2 - x0, y2 - y0
                    if abs(vx) + abs(vy) != step:
                        continue
                    if ux * vx + uy * vy != 0:
                        continue
                    # Bounds check for x=1..15, y=1..15
                    cx_list = [x0 + x * ux + y * vx for x in (1, 15) for y in (1, 15)]
                    cy_list = [y0 + x * uy + y * vy for x in (1, 15) for y in (1, 15)]
                    if min(cx_list) < 0 or max(cx_list) >= W or min(cy_list) < 0 or max(cy_list) >= H:
                        continue
                    for c in (0, 1, 2):
                        bits = []
                        for y in range(1, 16):
                            for x in range(1, 16):
                                px = x0 + x * ux + y * vx
                                py = y0 + x * uy + y * vy
                                ch = (x + 2 * y + c) % 3
                                bit = (int(exp[py, px, ch]) ^ int(ref[py, px, ch])) & 1
                                bits.append(bit)
                                if len(bits) == frame_bytes * 8:
                                    break
                            if len(bits) == frame_bytes * 8:
                                break
                        raw = bytearray()
                        for k in range(0, frame_bytes * 8, 8):
                            val = 0
                            for b in bits[k:k + 8]:
                                val = (val << 1) | b
                            raw.append(val)
                        raw = bytes(raw)
                        if raw[0] in (0, 1, 2) and raw[1] == 20:
                            crc_got = struct.unpack(">I", raw[22:26])[0]
                            if (zlib.crc32(raw[:22]) & 0xFFFFFFFF) == crc_got:
                                msg = raw[2:22]
                                if all(32 <= bb < 127 for bb in msg):
                                    by_part[raw[0]].add(msg)

    for m0 in by_part[0]:
        for m1 in by_part[1]:
            for m2 in by_part[2]:
                full = m0 + m1 + m2
                if (zlib.crc32(full) & 0xFFFFFFFF) == comb_crc:
                    return full.decode("ascii")
    raise RuntimeError(f"Glass Orchard failed; found parts: { {k: len(v) for k, v in by_part.items()} }")


def solve_weighted_syntax(case):
    j = case["observations"][0]["json"]
    syms = j["symbols"]
    terms = j["terminals"]
    leaf_costs = j["leaf_costs"]
    rules = j["rules"]
    root = j["root"]
    n = len(terms)

    # dp[i][ln][sym] = (cost, tree_str)
    # span [i, i + ln)
    INF = (10**18, "")
    dp = [[{s: INF for s in syms} for _ in range(n + 1)] for _ in range(n)]
    for i in range(n):
        t = terms[i]
        for s in syms:
            dp[i][1][s] = (leaf_costs[s][t], f"{s}({t})")

    for ln in range(2, n + 1):
        for i in range(0, n - ln + 1):
            cur = dp[i][ln]
            for mid in range(1, ln):
                left_tbl = dp[i][mid]
                right_tbl = dp[i + mid][ln - mid]
                for p, l, r, cost in rules:
                    lc, lt = left_tbl[l]
                    if lc >= 10**18:
                        continue
                    rc, rt = right_tbl[r]
                    if rc >= 10**18:
                        continue
                    nc = cost + lc + rc
                    if nc <= cur[p][0]:
                        nt = f"{p}({lt},{rt})"
                        if nc < cur[p][0] or nt < cur[p][1]:
                            cur[p] = (nc, nt)

    ans_c, ans_t = dp[0][n][root]
    assert ans_c < 10**18
    return f"{ans_c}|{ans_t}"


def solve_numbered_shares(case):
    import random
    j = case["observations"][0]["json"]
    p = j["p"]
    shares = j["shares"]
    sha = j.get("answer_sha256")

    x_lookup = {}
    for x in range(1, 101):
        a = (x * x + 17 * x + 9) % p
        b = (x * x * x + 3 * x) % p
        x_lookup[(a, b)] = x

    pts = [(x_lookup[(a, b)], y) for a, b, y in shares]
    n = len(pts)

    def gauss_mod(mat, rhs, mod):
        m = len(mat)
        A = [row[:] + [rhs[i]] for i, row in enumerate(mat)]
        for col in range(m):
            piv = None
            for r in range(col, m):
                if A[r][col] % mod != 0:
                    piv = r
                    break
            if piv is None:
                return None
            A[col], A[piv] = A[piv], A[col]
            inv = pow(A[col][col], -1, mod)
            for c in range(col, m + 1):
                A[col][c] = (A[col][c] * inv) % mod
            for r in range(m):
                if r != col and A[r][col] != 0:
                    f = A[r][col]
                    for c in range(col, m + 1):
                        A[r][c] = (A[r][c] - f * A[col][c]) % mod
        return [A[i][m] for i in range(m)]

    def eval_poly(coeffs, x, mod):
        v = 0
        for c in reversed(coeffs):
            v = (v * x + c) % mod
        return v

    rng = random.Random(42)
    deg = 11
    k = deg + 1
    for _ in range(1000):
        sub = rng.sample(pts, k)
        mat = [[pow(x, e, p) for e in range(k)] for x, _ in sub]
        rhs = [y for _, y in sub]
        coeffs = gauss_mod(mat, rhs, p)
        if coeffs is None:
            continue
        ok = sum(1 for x, y in pts if eval_poly(coeffs, x, p) == y)
        if ok >= n - 9:
            ans = ",".join(str(c) for c in coeffs)
            if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                return ans
    raise RuntimeError("Numbered Shares failed")


def solve_two_half_rounds(case):
    j = case["observations"][0]["json"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    F = {}
    G = {}
    for inp, out in probes:
        L, R = inp >> 4, inp & 0xF
        Lp, Rp = out >> 4, out & 0xF
        fval = L ^ Lp
        gval = R ^ Rp
        if R in F:
            assert F[R] == fval
        F[R] = fval
        if Lp in G:
            assert G[Lp] == gval
        G[Lp] = gval
    res = bytearray()
    for out in target:
        Lp, Rp = out >> 4, out & 0xF
        R = Rp ^ G[Lp]
        L = Lp ^ F[R]
        res.append((L << 4) | R)
    ans = res.decode("ascii")
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha, f"Two Half-Rounds SHA mismatch"
    return ans


def _gauss_mod(mat, rhs, mod):
    m = len(mat)
    A = [row[:] + [rhs[i]] for i, row in enumerate(mat)]
    for col in range(m):
        piv = None
        for r in range(col, m):
            if A[r][col] % mod != 0:
                piv = r
                break
        if piv is None:
            return None
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], -1, mod)
        for c in range(col, m + 1):
            A[col][c] = (A[col][c] * inv) % mod
        for r in range(m):
            if r != col and A[r][col] != 0:
                f = A[r][col]
                for c in range(col, m + 1):
                    A[r][c] = (A[r][c] - f * A[col][c]) % mod
    return [A[i][m] for i in range(m)]


def _inv_mat_mod(M, mod):
    n = len(M)
    A = [M[i][:] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if A[r][col] % mod != 0:
                piv = r
                break
        assert piv is not None, "Matrix not invertible"
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], -1, mod)
        for c in range(2 * n):
            A[col][c] = (A[col][c] * inv) % mod
        for r in range(n):
            if r != col and A[r][col] != 0:
                f = A[r][col]
                for c in range(2 * n):
                    A[r][c] = (A[r][c] - f * A[col][c]) % mod
    return [row[n:] for row in A]


def solve_prism_matrix(case):
    import random
    from collections import Counter
    obs_map = {o["name"]: o for o in case["observations"]}
    cal = obs_map["calibration.json"]["json"]
    cap = obs_map["capture.json"]["json"]
    mod = cal["modulus"]
    labels = cal["channel_labels"]
    samples = cal["samples"]
    s_faults = cal["sample_faults"]
    alpha = cap["alphabet"]
    N = len(labels[0]["canonical"])

    # 1. Recover export permutation: perm[exp_slot] = canon_idx
    perm = []
    for slot in range(N):
        cnt = Counter()
        for lb in labels:
            cv, ev = lb["canonical"], lb["exported"]
            for ci, v in enumerate(cv):
                if v == ev[slot]:
                    cnt[ci] += 1
        perm.append(cnt.most_common(1)[0][0])
    assert len(set(perm)) == N
    inv_perm = [0] * N
    for slot, ci in enumerate(perm):
        inv_perm[ci] = slot

    # Unpermute sample outputs to canonical order
    unp = []
    for s in samples:
        ev = s["exported"]
        cv = [0] * N
        for slot, ci in enumerate(perm):
            cv[ci] = ev[slot]
        unp.append((s["id"], s["stimulus"], cv))

    # 2. Recover affine map y = A*x + b mod `mod` via RANSAC on 7 samples
    need = len(unp) - s_faults
    rng = random.Random(42)
    sol_A = None
    sol_b = None
    bad_ids = None
    for _ in range(2000):
        sub = rng.sample(unp, N + 1)
        mat = [s[1] + [1] for s in sub]
        # Solve row 0 first as quick filter
        rhs0 = [s[2][0] for s in sub]
        r0 = _gauss_mod(mat, rhs0, mod)
        if r0 is None:
            continue
        ok0 = sum(1 for _, x, y in unp if (sum(r0[j] * x[j] for j in range(N)) + r0[N]) % mod == y[0])
        if ok0 < need:
            continue
        # Solve all rows
        rows = [r0]
        ok_all = True
        for ch in range(1, N):
            rc = _gauss_mod(mat, [s[2][ch] for s in sub], mod)
            if rc is None:
                ok_all = False
                break
            rows.append(rc)
        if not ok_all:
            continue
        A = [r[:N] for r in rows]
        b = [r[N] for r in rows]
        bad = [sid for sid, x, y in unp if any((sum(A[ch][j] * x[j] for j in range(N)) + b[ch]) % mod != y[ch] for ch in range(N))]
        if len(bad) == s_faults:
            sol_A, sol_b, bad_ids = A, b, sorted(bad)
            break
    assert sol_A is not None, "Prism Matrix affine recovery failed"

    Ainv = _inv_mat_mod(sol_A, mod)
    prev = cap["initial_feedback"][:]
    out_chars = []
    for blk in cap["blocks"]:
        y = [0] * N
        for slot, ci in enumerate(perm):
            y[ci] = blk[slot]
        # x_plus_prev = Ainv * (y - b) mod mod
        t = [(y[i] - sol_b[i]) % mod for i in range(N)]
        xp = [sum(Ainv[i][j] * t[j] for j in range(N)) % mod for i in range(N)]
        pt = [(xp[i] - prev[i]) % mod for i in range(N)]
        for v in pt:
            out_chars.append(alpha[v])
        prev = y
    msg = "".join(out_chars)
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == cap["crc32"], f"Prism Matrix CRC mismatch: {msg!r}"
    return f"{msg}|" + ",".join(bad_ids)


def solve_orphan_recurrence(case):
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    term = j["terminal"]
    sha = j.get("answer_sha256")
    order = 9

    def check_c(c):
        ok = 0
        for st in probes:
            good = True
            for i in range(len(st) - order):
                v = sum(c[k] * st[i + k] for k in range(order)) % p
                if v != st[i + order]:
                    good = False
                    break
            if good:
                ok += 1
        return ok

    best_c = None
    for st in probes:
        # Try first 9 equations
        if len(st) < 2 * order:
            continue
        mat = [st[i:i + order] for i in range(order)]
        rhs = [st[i + order] for i in range(order)]
        c = _gauss_mod(mat, rhs, p)
        if c is None or c[0] == 0:
            continue
        if check_c(c) >= 11:
            best_c = c
            break
    assert best_c is not None, "Orphan Recurrence failed to find recurrence"

    # Verify terminal satisfies recurrence forward
    for i in range(len(term) - order):
        assert sum(best_c[k] * term[i + k] for k in range(order)) % p == term[i + order]

    # Step backward from index 96 to 0
    inv_c0 = pow(best_c[0], -1, p)
    arr = [0] * 120
    arr[120 - len(term):] = term
    for i in range(120 - len(term) - 1, -1, -1):
        s = arr[i + order]
        for k in range(1, order):
            s = (s - best_c[k] * arr[i + k]) % p
        arr[i] = (s * inv_c0) % p
    ans = ",".join(str(x) for x in arr[:9])
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha, f"Orphan Recurrence SHA mismatch"
    return ans


def solve_matching_vault(case):
    from collections import Counter
    obs_map = {o["name"]: o for o in case["observations"]}
    left = obs_map["left-register.json"]["json"]["records"]
    right = obs_map["right-register.json"]["json"]["records"]
    rj = obs_map["right-register.json"]["json"]
    cal = rj["calibration"]
    cal_faults = rj["calibration_faults"]
    rec_faults = rj["record_faults_per_signature"]
    need_cal = len(cal) - cal_faults
    D = len(left[0]["signature"])

    # Recover (perm[j], sign[j], offset[j]) for each right channel j
    mapping = [None] * D
    for j in range(D):
        for c in range(D):
            for sgn in (1, -1):
                cnt = Counter(rv[j] - sgn * lv[c] for lv, rv in cal)
                off, mc = cnt.most_common(1)[0]
                if mc >= need_cal:
                    mapping[j] = (c, sgn, off)
                    break
            if mapping[j] is not None:
                break
    assert all(m is not None for m in mapping), f"Matching Vault transform failed: {mapping}"

    # Match each left record to right record agreeing on D - rec_faults channels
    need_ch = D - rec_faults
    pairs = []
    for lr in left:
        lv = lr["signature"]
        tv = [sgn * lv[c] + off for c, sgn, off in mapping]
        matches = []
        for rr in right:
            rv = rr["signature"]
            agree = sum(1 for a, b in zip(tv, rv) if a == b)
            if agree >= need_ch:
                matches.append((agree, rr["id"]))
        assert len(matches) == 1, f"Ambiguous match for {lr['id']}: {matches}"
        pairs.append((lr["id"], matches[0][1]))
    pairs.sort()
    assert len({r for _, r in pairs}) == len(right)
    return ",".join(f"{l}:{r}" for l, r in pairs)


def solve_oblique_datum(case):
    import itertools, random
    import numpy as np
    j = case["observations"][0]["json"]
    cal = j["calibration"]
    ranges = j["ranges"]
    sha = j.get("answer_sha256")

    # 1. Recover integral affine map per frame: gx = a*lx + b*ly + c, gy = d*lx + e*ly + f
    by_frame = {}
    for cid, fr, lx, ly, gx, gy in cal:
        by_frame.setdefault(fr, []).append((cid, lx, ly, gx, gy))

    maps = {}
    false_cal = []
    for fr, pts in sorted(by_frame.items()):
        found = None
        for p1, p2, p3 in itertools.combinations(pts, 3):
            A = np.array([[p1[1], p1[2], 1], [p2[1], p2[2], 1], [p3[1], p3[2], 1]], dtype=np.float64)
            det = round(np.linalg.det(A))
            if det == 0:
                continue
            gx_v = np.array([p1[3], p2[3], p3[3]], dtype=np.float64)
            gy_v = np.array([p1[4], p2[4], p3[4]], dtype=np.float64)
            cx = np.linalg.solve(A, gx_v)
            cy = np.linalg.solve(A, gy_v)
            cxi = [int(round(v)) for v in cx]
            cyi = [int(round(v)) for v in cy]
            if any(abs(cxi[k] - cx[k]) > 1e-6 or abs(cyi[k] - cy[k]) > 1e-6 for k in range(3)):
                continue
            a, b, c = cxi
            d, e, f = cyi
            inliers = 0
            bad = []
            for cid, lx, ly, gx, gy in pts:
                if a * lx + b * ly + c == gx and d * lx + e * ly + f == gy:
                    inliers += 1
                else:
                    bad.append(cid)
            if inliers == 13:
                found = (a, b, c, d, e, f, bad)
                break
        assert found is not None, f"Oblique Datum frame {fr} failed"
        maps[fr] = found[:6]
        false_cal.extend(found[6])
    false_cal.sort()

    # 2. Transform all ranges to global coords
    g_ranges = []
    for sid, fr, lx, ly, d2 in ranges:
        a, b, c, d, e, f = maps[fr]
        gx = a * lx + b * ly + c
        gy = d * lx + e * ly + f
        g_ranges.append((sid, gx, gy, d2))

    # 3. RANSAC trilateration for true beacon (24 inliers)
    rng = random.Random(42)
    n = len(g_ranges)
    for _ in range(20000):
        (_, x1, y1, d1), (_, x2, y2, d2), (_, x3, y3, d3) = rng.sample(g_ranges, 3)
        A11, A12 = 2 * (x2 - x1), 2 * (y2 - y1)
        A21, A22 = 2 * (x3 - x1), 2 * (y3 - y1)
        det = A11 * A22 - A12 * A21
        if det == 0:
            continue
        r1 = (d1 - d2) - (x1 * x1 + y1 * y1) + (x2 * x2 + y2 * y2)
        r2 = (d1 - d3) - (x1 * x1 + y1 * y1) + (x3 * x3 + y3 * y3)
        num_x = r1 * A22 - r2 * A12
        num_y = A11 * r2 - A21 * r1
        if num_x % det != 0 or num_y % det != 0:
            continue
        X = num_x // det
        Y = num_y // det
        inliers = sum(1 for _, gx, gy, dd in g_ranges if (X - gx) ** 2 + (Y - gy) ** 2 == dd)
        if inliers == 24:
            non_true = sorted(sid for sid, gx, gy, dd in g_ranges if (X - gx) ** 2 + (Y - gy) ** 2 != dd)
            ans = f"{X},{Y}|" + ",".join(false_cal) + "|" + ",".join(non_true)
            if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                return ans
    raise RuntimeError("Oblique Datum trilateration failed")


def solve_projection_calc(case):
    import numpy as np
    j = case["observations"][0]["json"]
    W = j["width"]
    H = j["height"]
    max_cell = j["max_cell"]
    row_t = j["row_totals"]
    col_t = j["column_totals"]
    meas = j["measurements"]
    faults = j["faults"]
    nv = W * H
    nm = len(meas)

    A_m = np.array([m["mask"] for m in meas], dtype=np.float64)
    b_m = np.array([m["reading"] for m in meas], dtype=np.float64)
    ids = [m["id"] for m in meas]

    # Build trusted row/col equations
    A_rc = []
    b_rc = []
    for r in range(H):
        row = [0.0] * nv
        for c in range(W):
            row[r * W + c] = 1.0
        A_rc.append(row)
        b_rc.append(float(row_t[r]))
    for c in range(W):
        row = [0.0] * nv
        for r in range(H):
            row[r * W + c] = 1.0
        A_rc.append(row)
        b_rc.append(float(col_t[c]))
    A_rc = np.array(A_rc, dtype=np.float64)
    b_rc = np.array(b_rc, dtype=np.float64)

    def check_x(x):
        xr = np.rint(x).astype(np.int64)
        if np.any(xr < 0) or np.any(xr > max_cell):
            return None
        if not np.all(A_rc @ xr == b_rc):
            return None
        bad = [ids[i] for i in range(nm) if int(A_m[i] @ xr) != int(b_m[i])]
        if len(bad) == faults:
            return (xr, sorted(bad))
        return None

    # IRLS with high weight on trusted row/col equations
    for eps in (1e-1, 1e-2, 1e-3, 1e-4):
        w_m = np.ones(nm, dtype=np.float64)
        for _ in range(50):
            sw_m = np.sqrt(w_m)
            A_all = np.vstack([A_rc * 100.0, A_m * sw_m[:, None]])
            b_all = np.concatenate([b_rc * 100.0, b_m * sw_m])
            x, *_ = np.linalg.lstsq(A_all, b_all, rcond=None)
            chk = check_x(x)
            if chk is not None:
                xr, bad = chk
                return "".join(str(int(v)) for v in xr) + "|" + ",".join(bad)
            r = np.abs(A_m @ x - b_m)
            w_m = 1.0 / np.maximum(r, eps)

    # RANSAC fallback
    rng = np.random.default_rng(42)
    for _ in range(5000):
        idx = rng.choice(nm, size=min(nm, nv), replace=False)
        A_all = np.vstack([A_rc * 100.0, A_m[idx]])
        b_all = np.concatenate([b_rc * 100.0, b_m[idx]])
        x, *_ = np.linalg.lstsq(A_all, b_all, rcond=None)
        chk = check_x(x)
        if chk is not None:
            xr, bad = chk
            return "".join(str(int(v)) for v in xr) + "|" + ",".join(bad)
    raise RuntimeError("Projection Calc failed")


def solve_sequence_alignment(case):
    j = case["observations"][0]["json"]
    s1 = j["first"]
    s2 = j["second"]
    sub = j["substitution"]
    dele = j["deletion"]
    ins = j["insertion"]
    n, m = len(s1), len(s2)

    INF = 10**18
    dp = [[INF] * (m + 1) for _ in range(n + 1)]
    dp[n][m] = 0
    for i in range(n - 1, -1, -1):
        dp[i][m] = dele[s1[i]] + dp[i + 1][m]
    for k in range(m - 1, -1, -1):
        dp[n][k] = ins[s2[k]] + dp[n][k + 1]

    for i in range(n - 1, -1, -1):
        a = s1[i]
        d_a = dele[a]
        sub_a = sub[a]
        row = dp[i]
        row1 = dp[i + 1]
        for k in range(m - 1, -1, -1):
            b = s2[k]
            v_d = d_a + row1[k]
            v_i = ins[b] + row[k + 1]
            v_m = sub_a[b] + row1[k + 1]
            best = v_d
            if v_i < best: best = v_i
            if v_m < best: best = v_m
            row[k] = best

    # Reconstruct lex-smallest op string: order D < I < M
    i = k = 0
    ops = []
    while i < n or k < m:
        cur = dp[i][k]
        if i < n and dele[s1[i]] + dp[i + 1][k] == cur:
            ops.append("D")
            i += 1
        elif k < m and ins[s2[k]] + dp[i][k + 1] == cur:
            ops.append("I")
            k += 1
        else:
            ops.append("M")
            i += 1
            k += 1
    return f"{dp[0][0]}|" + "".join(ops)


def solve_unglossed_register(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    lex = obs_map["compound-lexicon.json"]["json"]
    long_j = obs_map["long-inscription.json"]["json"]
    examples = [(e["gloss"], e["encoded"]) for e in lex["examples"]]
    min_l = lex["minimum_lexeme_length"]
    max_l = lex["maximum_lexeme_length"]
    syms = lex["symbols"]

    def is_prefix_free(mapping):
        vals = list(mapping.values())
        if len(set(vals)) != len(vals):
            return False
        for a in vals:
            for b in vals:
                if a != b and b.startswith(a):
                    return False
        return True

    def solve_bt(mapping):
        # Propagate forced constraints from examples with 2 known symbols
        mapping = dict(mapping)
        changed = True
        while changed:
            changed = False
            for g, enc in examples:
                g0, g1, g2 = g[0], g[1], g[2]
                k0, k1, k2 = g0 in mapping, g1 in mapping, g2 in mapping
                if k0 and k1 and k2:
                    if mapping[g0] + mapping[g1] + mapping[g2] != enc:
                        return None
                elif k0 and k1:
                    pref = mapping[g0] + mapping[g1]
                    if not enc.startswith(pref):
                        return None
                    rem = enc[len(pref):]
                    if not (min_l <= len(rem) <= max_l):
                        return None
                    mapping[g2] = rem
                    changed = True
                elif k1 and k2:
                    suff = mapping[g1] + mapping[g2]
                    if not enc.endswith(suff):
                        return None
                    rem = enc[:len(enc) - len(suff)]
                    if not (min_l <= len(rem) <= max_l):
                        return None
                    mapping[g0] = rem
                    changed = True
                elif k0 and k2:
                    p0, p2 = mapping[g0], mapping[g2]
                    if not enc.startswith(p0) or not enc.endswith(p2):
                        return None
                    rem = enc[len(p0):len(enc) - len(p2)]
                    if not (min_l <= len(rem) <= max_l):
                        return None
                    mapping[g1] = rem
                    changed = True
                else:
                    # Check length feasibility
                    lo = (len(mapping[g0]) if k0 else min_l) + (len(mapping[g1]) if k1 else min_l) + (len(mapping[g2]) if k2 else min_l)
                    hi = (len(mapping[g0]) if k0 else max_l) + (len(mapping[g1]) if k1 else max_l) + (len(mapping[g2]) if k2 else max_l)
                    if not (lo <= len(enc) <= hi):
                        return None
                    if k0 and not enc.startswith(mapping[g0]):
                        return None
                    if k2 and not enc.endswith(mapping[g2]):
                        return None
                    # Forced length if lo == len(enc) or hi == len(enc)
                    if lo == len(enc):
                        if not k0:
                            mapping[g0] = enc[:min_l]
                            changed = True
                        if not k2:
                            mapping[g2] = enc[-min_l:]
                            changed = True
                    elif hi == len(enc):
                        if not k0:
                            mapping[g0] = enc[:max_l]
                            changed = True
                        if not k2:
                            mapping[g2] = enc[-max_l:]
                            changed = True
            if changed and not is_prefix_free(mapping):
                return None

        if len(mapping) == len(syms):
            return mapping

        # Pick an example with fewest choices to branch on
        best_ex = None
        best_cands = None
        for g, enc in examples:
            g0, g1, g2 = g[0], g[1], g[2]
            if g0 in mapping and g1 in mapping and g2 in mapping:
                continue
            r0 = [mapping[g0]] if g0 in mapping else [enc[:l] for l in range(min_l, max_l + 1)]
            r2 = [mapping[g2]] if g2 in mapping else [enc[-l:] for l in range(min_l, max_l + 1)]
            cands = []
            for p0 in r0:
                if not enc.startswith(p0):
                    continue
                for p2 in r2:
                    if not enc.endswith(p2):
                        continue
                    mid = enc[len(p0):len(enc) - len(p2)]
                    if not (min_l <= len(mid) <= max_l):
                        continue
                    if g1 in mapping and mapping[g1] != mid:
                        continue
                    cands.append((p0, mid, p2))
            if not cands:
                return None
            if best_cands is None or len(cands) < len(best_cands):
                best_cands = cands
                best_ex = (g0, g1, g2)

        g0, g1, g2 = best_ex
        for p0, p1, p2 in best_cands:
            nm = dict(mapping)
            nm[g0] = p0
            nm[g1] = p1
            nm[g2] = p2
            if not is_prefix_free(nm):
                continue
            res = solve_bt(nm)
            if res is not None:
                return res
        return None

    mapping = solve_bt({})
    assert mapping is not None, "Unglossed Register failed to solve dictionary"

    # Decode long inscription
    inv = {v: k for k, v in mapping.items()}
    enc = long_j["encoded"]
    out = []
    i = 0
    while i < len(enc):
        matched = None
        for ln in range(min_l, max_l + 1):
            sub = enc[i:i + ln]
            if sub in inv:
                matched = (inv[sub], ln)
                break
        assert matched is not None, f"Decode failed at offset {i}: {enc[i:i+10]}"
        out.append(matched[0])
        i += matched[1]
    msg = "".join(out)
    assert len(msg) == long_j["symbol_count"], f"Symbol count mismatch: {len(msg)} != {long_j['symbol_count']}"
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == long_j["crc32"], "Unglossed Register CRC mismatch"
    return f"{msg}|" + ",".join(mapping[s] for s in syms)


def solve_phantom_choir(case):
    import io, wave
    import numpy as np
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["receiver-card.json"]["json"]
    alpha = card["alphabet"]
    low_nom = np.array(card["low_nominal_hz"], dtype=np.float64)
    high_nom = np.array(card["high_nominal_hz"], dtype=np.float64)
    nom_d0, nom_d1 = card["nominal_pilot_samples"]
    sync_str = card["sync"]
    s_lo, s_hi = card["start_interval"]
    payload_syms = card["payload_symbols"]
    total_syms = len(sync_str) + payload_syms + 7

    def load_diff(name):
        raw = base64.b64decode(obs_map[name]["base64"])
        with wave.open(io.BytesIO(raw), "rb") as w:
            sr = w.getframerate()
            nch = w.getnchannels()
            frames = w.readframes(w.getnframes())
        arr = np.frombuffer(frames, dtype="<i2").reshape(-1, nch).astype(np.float64)
        return sr, arr[:, 0] - arr[:, 1]

    sr, pilot = load_diff("pilot.wav")
    _, sig = load_diff("receiver.wav")

    # Find the two bursts in pilot
    nz = np.where(np.abs(pilot) > 10)[0]
    gaps = np.where(np.diff(nz) > 10)[0]
    starts = [nz[0]] + [nz[g + 1] for g in gaps]
    ends = [nz[g] for g in gaps] + [nz[-1]]
    assert len(starts) == 2, f"Expected 2 pilot bursts, got {len(starts)}"
    d0 = int(ends[0] - starts[0] + 1)
    d1 = int(ends[1] - starts[1] + 1)
    scale = d0 / nom_d0
    low_f = low_nom / scale
    high_f = high_nom / scale

    # Precompute cos/sin bases for each duration (d0, d1) and each freq
    def make_basis(dur, freqs):
        t = np.arange(dur, dtype=np.float64) / sr
        C = np.cos(2.0 * np.pi * freqs[:, None] * t[None, :])
        S = np.sin(2.0 * np.pi * freqs[:, None] * t[None, :])
        return C, S

    basis = {
        d0: (make_basis(d0, low_f), make_basis(d0, high_f)),
        d1: (make_basis(d1, low_f), make_basis(d1, high_f)),
    }

    def sym_power(seg, dur):
        (lc, ls), (hc, hs) = basis[dur]
        lp = (lc @ seg) ** 2 + (ls @ seg) ** 2
        hp = (hc @ seg) ** 2 + (hs @ seg) ** 2
        return lp, hp

    def decode_sym(seg, dur):
        lp, hp = sym_power(seg, dur)
        r = int(np.argmax(lp))
        c = int(np.argmax(hp))
        return alpha[r * len(high_f) + c]

    # Map sync symbols to (r, c)
    sync_rc = []
    for ch in sync_str:
        idx = alpha.index(ch)
        sync_rc.append(divmod(idx, len(high_f)))

    a_inv = {ch: i for i, ch in enumerate(alpha)}

    # Search both alternation orders and start in [s_lo, s_hi]
    for first_d, second_d in ((d0, d1), (d1, d0)):
        durs = [first_d if (i % 2 == 0) else second_d for i in range(total_syms)]
        total_len = sum(durs)
        sync_durs = durs[:len(sync_str)]
        sync_offs = [0]
        for dd in sync_durs[:-1]:
            sync_offs.append(sync_offs[-1] + dd)

        # Coarse scan every 8 samples using sync power score
        scores = []
        hi = min(s_hi, len(sig) - total_len)
        for st in range(s_lo, hi + 1, 8):
            sc = 0.0
            for (r, c), off, dur in zip(sync_rc, sync_offs, sync_durs):
                seg = sig[st + off:st + off + dur]
                lp, hp = sym_power(seg, dur)
                sc += lp[r] + hp[c]
            scores.append((sc, st))
        scores.sort(reverse=True)

        # Refine around top coarse peaks
        seen_st = set()
        for _, peak in scores[:10]:
            for st in range(max(s_lo, peak - 12), min(hi, peak + 12) + 1):
                if st in seen_st:
                    continue
                seen_st.add(st)
                # Decode sync
                ok = True
                pos = st
                for ch, dur in zip(sync_str, sync_durs):
                    if decode_sym(sig[pos:pos + dur], dur) != ch:
                        ok = False
                        break
                    pos += dur
                if not ok:
                    continue
                # Decode payload + 7-digit base32 CRC
                out = []
                for dur in durs[len(sync_str):]:
                    out.append(decode_sym(sig[pos:pos + dur], dur))
                    pos += dur
                msg = "".join(out[:payload_syms])
                crc_str = "".join(out[payload_syms:])
                crc_got = 0
                for ch in crc_str:
                    crc_got = (crc_got << 5) | a_inv[ch]
                if (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == crc_got:
                    return msg
    raise RuntimeError("Phantom Choir failed to find valid frame")


def solve_sable_grammar(case):
    from collections import Counter, defaultdict
    j = case["observations"][0]["json"]
    examples = j["examples"]
    queries = j["queries"]
    N = len(examples)

    # Identify the two noun prefixes (each appears exactly N times, in every utterance)
    all_words = [w for ex in examples for w in ex["utterance"].split()]
    p_cnt = Counter(w[:2] for w in all_words)
    noun_prefs = {p for p, c in p_cnt.most_common(4) if c == N}
    assert len(noun_prefs) == 2, f"Expected 2 noun prefixes, got {p_cnt.most_common(6)}"

    # Identify verb suffixes (sum to N) and noun suffixes (sum to 2*N)
    tense_cnt = Counter(ex["gloss"][5] for ex in examples)
    # Classify words as noun (starts with noun_pref) vs verb
    verbs_by_tense = defaultdict(list)
    noun_suffs = Counter()
    verb_suffs = defaultdict(Counter)
    for ex in examples:
        t = ex["gloss"][5]
        for w in ex["utterance"].split():
            if w[:2] in noun_prefs:
                noun_suffs[w[-2:]] += 1
            else:
                verbs_by_tense[t].append((w, ex["gloss"][2]))
                verb_suffs[t][w[-2:]] += 1

    tense_to_vsuff = {t: ctr.most_common(1)[0][0] for t, ctr in verb_suffs.items()}
    vsuff_to_tense = {v: k for k, v in tense_to_vsuff.items()}

    # Map verb stem -> gloss (skip '?')
    verb_stem_gloss = {}
    for t, lst in verbs_by_tense.items():
        vs = tense_to_vsuff[t]
        for w, g in lst:
            assert w.endswith(vs)
            stem = w[:-len(vs)]
            if g != "?":
                if stem in verb_stem_gloss:
                    assert verb_stem_gloss[stem] == g, f"Verb mismatch: {stem} {verb_stem_gloss[stem]} vs {g}"
                verb_stem_gloss[stem] = g

    # Determine which noun prefix is subject vs object, and which noun suffix is one vs many
    top_nsuffs = [s for s, _ in noun_suffs.most_common(2)]
    assert len(top_nsuffs) == 2
    role_votes = defaultdict(Counter)
    num_votes = defaultdict(Counter)
    for ex in examples:
        s_gloss, s_num, _, o_gloss, o_num, _ = ex["gloss"]
        nouns = [w for w in ex["utterance"].split() if w[:2] in noun_prefs]
        assert len(nouns) == 2
        if s_num != o_num:
            for w in nouns:
                ns = w[-2:]
                num_votes[(ns, s_num)][1] += 1  # just inspect after stem
    # Better: learn noun role from unique stem glosses!
    # First learn which suffix is one vs many by checking agreement with (s_num, o_num)
    ns_score = Counter()
    for ex in examples:
        _, s_num, _, _, o_num, _ = ex["gloss"]
        if s_num == o_num:
            continue
        # We don't know role yet, so check if both prefixes consistently align with one assignment
    # Use role assignment: try both (subj_pref, obj_pref) and both (one_suff, many_suff)
    best_cfg = None
    best_conflicts = 10**9
    for sp, op in ((p0, p1) for p0 in noun_prefs for p1 in noun_prefs if p0 != p1):
        for osuf, msuf in ((top_nsuffs[0], top_nsuffs[1]), (top_nsuffs[1], top_nsuffs[0])):
            # Check consistency of number for every utterance
            conflicts = 0
            sg_map = {}
            pl_map = {}
            for ex in examples:
                s_g, s_n, _, o_g, o_n, _ = ex["gloss"]
                for w in ex["utterance"].split():
                    if w.startswith(sp):
                        g, n = s_g, s_n
                    elif w.startswith(op):
                        g, n = o_g, o_n
                    else:
                        continue
                    suf = w[-2:]
                    expected_suf = osuf if n == "one" else msuf
                    if suf != expected_suf:
                        conflicts += 1
                    body = w[2:-2]
                    if g != "?":
                        mp = sg_map if n == "one" else pl_map
                        if body in mp and mp[body] != g:
                            conflicts += 1
                        mp[body] = g
                if conflicts > 0:
                    break
            if conflicts < best_conflicts:
                best_conflicts = conflicts
                best_cfg = (sp, op, osuf, msuf, sg_map, pl_map)
    assert best_conflicts == 0, f"Could not find zero-conflict noun mapping: conflicts={best_conflicts}"
    sp, op, osuf, msuf, sg_map, pl_map = best_cfg

    # Infer regular plural affix: check if most plural bodies are singular_body + X or X + singular_body
    # Also check exact mapping: sg_body -> gloss and pl_body -> gloss
    sg_to_gloss = dict(sg_map)
    pl_to_gloss = dict(pl_map)
    # Build gloss -> sg_body, gloss -> pl_body
    g_to_sg = {g: b for b, g in sg_to_gloss.items()}
    g_to_pl = {g: b for b, g in pl_to_gloss.items()}
    # Check common extra suffix on regular plurals (e.g. pl_body == sg_body + 'v')
    ext_cnt = Counter()
    for g in g_to_sg:
        if g in g_to_pl:
            sb, pb = g_to_sg[g], g_to_pl[g]
            if pb.startswith(sb) and len(pb) > len(sb):
                ext_cnt[pb[len(sb):]] += 1
    reg_pl_ext = ext_cnt.most_common(1)[0][0] if ext_cnt else ""

    def lookup_noun(body, num):
        if num == "one":
            if body in sg_to_gloss:
                return sg_to_gloss[body]
        else:
            if body in pl_to_gloss:
                return pl_to_gloss[body]
            if reg_pl_ext and body.endswith(reg_pl_ext):
                sb = body[:-len(reg_pl_ext)]
                if sb in sg_to_gloss:
                    return sg_to_gloss[sb]
        raise RuntimeError(f"Unknown noun body={body!r} num={num}")

    out_glosses = []
    for q in queries:
        subj = snum = verb = obj = onum = tense = None
        for w in q.split():
            if w.startswith(sp):
                suf = w[-2:]
                snum = "one" if suf == osuf else "many"
                subj = lookup_noun(w[2:-2], snum)
            elif w.startswith(op):
                suf = w[-2:]
                onum = "one" if suf == osuf else "many"
                obj = lookup_noun(w[2:-2], onum)
            else:
                suf = w[-2:]
                tense = vsuff_to_tense[suf]
                verb = verb_stem_gloss[w[:-2]]
        out_glosses.append(f"{subj}-{snum}-{verb}-{obj}-{onum}-{tense}".lower())
    return "|".join(out_glosses)


def solve_twofold_inventory(case):
    import itertools
    j = case["observations"][0]["json"]
    items = j["items"]
    t_mass = j["total_mass"]
    t_flux = j["total_flux"]
    cc = j["class_counts"]

    by_cls = {}
    for it in items:
        by_cls.setdefault(it["class"], []).append((it["id"], it["mass"], it["flux"]))

    classes = sorted(by_cls.keys())
    # Split classes into two halves with balanced product of binomial coefficients
    def comb_size(c):
        from math import comb
        return comb(len(by_cls[c]), cc[c])

    best_split = None
    best_max = 10**30
    for mask in range(1, (1 << len(classes)) - 1):
        left = [classes[i] for i in range(len(classes)) if (mask >> i) & 1]
        right = [classes[i] for i in range(len(classes)) if not ((mask >> i) & 1)]
        sl = 1
        for c in left: sl *= comb_size(c)
        sr = 1
        for c in right: sr *= comb_size(c)
        mx = max(sl, sr)
        if mx < best_max:
            best_max = mx
            best_split = (left, right)

    left_cls, right_cls = best_split

    def gen_half(cls_list):
        # Returns list of (sum_mass, sum_flux, tuple_of_ids)
        cur = [(0, 0, ())]
        for c in cls_list:
            k = cc[c]
            arr = by_cls[c]
            nxt = []
            for comb in itertools.combinations(arr, k):
                dm = sum(x[1] for x in comb)
                df = sum(x[2] for x in comb)
                dids = tuple(x[0] for x in comb)
                for m0, f0, ids0 in cur:
                    nxt.append((m0 + dm, f0 + df, ids0 + dids))
            cur = nxt
        return cur

    left_list = gen_half(left_cls)
    right_list = gen_half(right_cls)
    # Build lookup on smaller side
    if len(left_list) > len(right_list):
        left_list, right_list = right_list, left_list
    lmap = {}
    for m, f, ids in left_list:
        lmap.setdefault((m, f), []).append(ids)

    matches = []
    for m, f, ids in right_list:
        key = (t_mass - m, t_flux - f)
        if key in lmap:
            for lids in lmap[key]:
                matches.append(sorted(lids + ids))
    assert len(matches) == 1, f"Expected 1 inventory match, got {len(matches)}"
    return ",".join(matches[0])


def solve_rotated_bit_bus(case):
    j = case["observations"][0]["json"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    n = len(probes)

    # For each output bit j in 0..31, find (input_bit i, xor_bit m) with max agreement
    src_bit = [None] * 32
    xor_bit = [None] * 32
    for ob in range(32):
        best = (-1, -1, -1)
        for ib in range(32):
            same = 0
            for x, y in probes:
                if ((x >> ib) & 1) == ((y >> ob) & 1):
                    same += 1
            if same > best[0]:
                best = (same, ib, 0)
            if (n - same) > best[0]:
                best = (n - same, ib, 1)
        src_bit[ob] = best[1]
        xor_bit[ob] = best[2]

    assert len(set(src_bit)) == 32, f"Not a bijection: {src_bit}"
    # Invert on target cells (little-endian uint32 -> 4 ASCII bytes)
    out = bytearray()
    for y in target:
        x = 0
        for ob in range(32):
            bit = ((y >> ob) & 1) ^ xor_bit[ob]
            x |= bit << src_bit[ob]
        out.extend(struct.pack("<I", x))
    ans = out.decode("ascii")
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha, f"Rotated Bit Bus SHA mismatch: {ans!r}"
    return ans


def solve_causal_order(case):
    import itertools
    j = case["observations"][0]["json"]
    events = j["events"]
    prec = j["precedence"]
    groups = j["groups"]
    crc_exp = j["order_crc32"]

    # Build precedence sets
    before = set((a, b) for a, b in prec)

    # Sort groups by slot_sum ascending
    groups_sorted = sorted(groups, key=lambda g: g["slot_sum"])

    # Determine slot range for each group (supports contiguous blocks cleanly)
    # First check if slot_sums match contiguous blocks of size len(g['members'])
    offset = 0
    block_slots = []
    contiguous = True
    for g in groups_sorted:
        k = len(g["members"])
        slots = list(range(offset, offset + k))
        if sum(slots) != g["slot_sum"]:
            contiguous = False
            break
        block_slots.append(slots)
        offset += k

    if contiguous:
        group_cands = []
        for g, slots in zip(groups_sorted, block_slots):
            members_alpha = sorted(g["members"])
            rank = {m: r + 1 for r, m in enumerate(members_alpha)}
            target_w = g["weighted"]
            cands = []
            for perm in itertools.permutations(members_alpha):
                w = sum(rank[m] * pos for m, pos in zip(perm, slots))
                if w != target_w:
                    continue
                ok = True
                for i in range(len(perm)):
                    for k2 in range(i + 1, len(perm)):
                        if (perm[k2], perm[i]) in before:
                            ok = False
                            break
                    if not ok:
                        break
                if ok:
                    cands.append(perm)
            assert cands, f"No valid permutation for group {g}"
            group_cands.append(cands)

        def dfs(gi, chosen):
            if gi == len(group_cands):
                flat = [x for blk in chosen for x in blk]
                pos = {m: i for i, m in enumerate(flat)}
                for a, b in before:
                    if pos[a] >= pos[b]:
                        return None
                ans = ",".join(flat)
                if (zlib.crc32(ans.encode("ascii")) & 0xFFFFFFFF) == crc_exp:
                    return ans
                return None
            # Quick cross-group precedence pruning against already chosen
            prev_set = {x for blk in chosen for x in blk}
            for cand in group_cands[gi]:
                ok = True
                for m in cand:
                    for pm in prev_set:
                        if (m, pm) in before:
                            ok = False
                            break
                    if not ok:
                        break
                if not ok:
                    continue
                res = dfs(gi + 1, chosen + [cand])
                if res is not None:
                    return res
            return None

        ans = dfs(0, [])
        assert ans is not None, "Causal Order DFS failed"
        return ans

    raise RuntimeError("Causal Order non-contiguous groups not implemented")


def solve_reordered_alphabet(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["card.json"]["json"]
    records = obs_map["records.json"]["json"]
    canon = card["canonical_alphabet"]
    sha_exp = card["archive_sha256"]
    size_exp = card["size"]

    # Map custom char -> canonical char from examples
    cmap = {}
    for ex in card["examples"]:
        std = base64.b32encode(bytes.fromhex(ex["raw"])).decode("ascii").rstrip("=")
        enc = ex["encoded"]
        assert len(std) == len(enc)
        for s_ch, e_ch in zip(std, enc):
            if e_ch in cmap:
                assert cmap[e_ch] == s_ch
            cmap[e_ch] = s_ch
    assert len(cmap) == len(canon), f"Incomplete alphabet mapping: {len(cmap)}/{len(canon)}"

    # Keep CRC-valid records sorted by order
    by_order = {}
    for r in records:
        if (zlib.crc32(r["content"].encode("ascii")) & 0xFFFFFFFF) == r["crc32"]:
            by_order.setdefault(r["order"], set()).add(r["content"])
    orders = sorted(by_order.keys())

    # If unique per order, just join; else small product
    import itertools
    for combo in itertools.product(*(sorted(by_order[o]) for o in orders)):
        joined = "".join(combo)
        std_str = "".join(cmap[ch] for ch in joined)
        pad = (-len(std_str)) % 8
        raw = base64.b32decode(std_str + "=" * pad)
        if len(raw) == size_exp and hashlib.sha256(raw).hexdigest() == sha_exp:
            return raw[256:256 + 48].decode("ascii")
    raise RuntimeError("Reordered Alphabet failed")


def solve_reservoir_relay(case):
    import heapq
    j = case["observations"][0]["json"]
    N = j["nodes"]
    target_flow = j["demand"]
    edges_in = j["edges"]

    # Build residual graph: [to, rev_idx, cap, cost, eid_or_None]
    adj = [[] for _ in range(N)]
    orig = []
    for eid, u, v, cap, cost in edges_in:
        fwd_idx = len(adj[u])
        rev_idx = len(adj[v])
        adj[u].append([v, rev_idx, cap, cost, eid])
        adj[v].append([u, fwd_idx, 0, -cost, None])
        orig.append((eid, u, fwd_idx, cap, cost))

    src, snk = 0, N - 1
    INF = 10**30
    pot = [0] * N
    # Initial Bellman-Ford (in case of negative edges; costs are >=0 here so pot=0 works too)
    flow = 0
    total_cost = 0
    while flow < target_flow:
        dist = [INF] * N
        parent = [None] * N
        dist[src] = 0
        pq = [(0, src)]
        while pq:
            d, u = heapq.heappop(pq)
            if d != dist[u]:
                continue
            pu = pot[u]
            for ei, (v, rev, cap, cost, _) in enumerate(adj[u]):
                if cap > 0:
                    nd = d + cost + pu - pot[v]
                    if nd < dist[v]:
                        dist[v] = nd
                        parent[v] = (u, ei)
                        heapq.heappush(pq, (nd, v))
        assert dist[snk] < INF, f"Cannot push full flow: {flow}/{target_flow}"
        for i in range(N):
            if dist[i] < INF:
                pot[i] += dist[i]
        # Bottleneck
        push = target_flow - flow
        cur = snk
        while cur != src:
            u, ei = parent[cur]
            c = adj[u][ei][2]
            if c < push:
                push = c
            cur = u
        # Augment
        cur = snk
        while cur != src:
            u, ei = parent[cur]
            rev = adj[u][ei][1]
            adj[u][ei][2] -= push
            adj[cur][rev][2] += push
            cur = u
        flow += push
        total_cost += push * pot[snk]

    used = []
    for eid, u, fi, cap, cost in orig:
        sent = cap - adj[u][fi][2]
        if sent > 0:
            used.append((eid, sent))
    used.sort()
    return f"{total_cost}|" + ",".join(f"{eid}:{amt}" for eid, amt in used)


def solve_signed_road_register(case):
    import random
    from collections import Counter, defaultdict, deque
    j = case["observations"][0]["json"]
    constraints = j["constraints"]
    sha = j.get("answer_sha256")
    # Build adjacency: (u, v, d) means pos[v] - pos[u] = d
    adj = defaultdict(list)
    nodes = set()
    for u, v, d in constraints:
        adj[u].append((v, d))
        adj[v].append((u, -d))
        nodes.add(u)
        nodes.add(v)
    nodes = list(nodes)
    need_ok = len(constraints) - 6

    rng = random.Random(42)
    # Try iterative consensus from random spanning trees (or BFS)
    # First check if a quick voting pass from arbitrary root works:
    for attempt in range(200):
        root = nodes[attempt % len(nodes)]
        pos = {root: 0}
        # Pick random order of edges at each BFS/DFS step
        order = constraints[:]
        if attempt > 0:
            rng.shuffle(order)
        # Union-find / BFS over shuffled edges
        q = deque([root])
        visited = {root}
        if attempt > 0:
            for u in nodes:
                rng.shuffle(adj[u])
        while q:
            u = q.popleft()
            pu = pos[u]
            for v, d in adj[u]:
                if v not in visited:
                    visited.add(v)
                    pos[v] = pu + d
                    q.append(v)
        # Refine by majority vote per node
        for _ in range(5):
            changed = False
            for u in nodes:
                if u == root:
                    continue
                cnt = Counter(pos[v] - d for v, d in adj[u])
                best_p, _ = cnt.most_common(1)[0]
                if best_p != pos[u]:
                    pos[u] = best_p
                    changed = True
            if not changed:
                break
        ok = sum(1 for u, v, d in constraints if pos[v] - pos[u] == d)
        if ok == need_ok:
            ordered = sorted(nodes, key=lambda u: pos[u])
            ans = ",".join(ordered)
            if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                return ans
    raise RuntimeError("Signed Road Register failed")


def solve_phase_mesh(case):
    from collections import Counter
    j = case["observations"][0]["json"]
    p = j["modulus"]
    anchor_node, anchor_val = j["anchor"]
    nodes = j["nodes"]
    readings = j["readings"]
    faults = j["faults"]

    # Map (a, b) -> delta = phase[b] - phase[a] mod p
    delta = {}
    for r in readings:
        a, b, d = r["a"], r["b"], r["delta"] % p
        delta[(a, b)] = d
        delta[(b, a)] = (-d) % p

    # Step 1: initial estimate of phase[v] - phase[u] using triangle voting
    # Specifically, for each node v, vote for phase[v] - phase[anchor] using anchor->k->v
    phase = {anchor_node: anchor_val % p}
    for v in nodes:
        if v == anchor_node:
            continue
        cnt = Counter()
        if (anchor_node, v) in delta:
            cnt[delta[(anchor_node, v)]] += 1
        for k in nodes:
            if k != anchor_node and k != v and (anchor_node, k) in delta and (k, v) in delta:
                cnt[(delta[(anchor_node, k)] + delta[(k, v)]) % p] += 1
        diff, _ = cnt.most_common(1)[0]
        phase[v] = (anchor_val + diff) % p

    # Step 2: iterative refinement using ALL neighbors (direct majority vote)
    for _ in range(10):
        changed = False
        for v in nodes:
            if v == anchor_node:
                continue
            cnt = Counter()
            for u in nodes:
                if u != v and (u, v) in delta:
                    cnt[(phase[u] + delta[(u, v)]) % p] += 1
            best_pv, _ = cnt.most_common(1)[0]
            if best_pv != phase[v]:
                phase[v] = best_pv
                changed = True
        if not changed:
            break

    bad = []
    for r in readings:
        a, b, d = r["a"], r["b"], r["delta"] % p
        if (phase[b] - phase[a]) % p != d:
            bad.append(r["id"])
    assert len(bad) == faults, f"Phase Mesh fault count mismatch: {len(bad)} != {faults}"
    bad.sort()
    return ",".join(str(phase[n]) for n in nodes) + "|" + ",".join(bad)


def solve_spectrum_card(case):
    import io, wave
    import numpy as np
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["terminal-card.json"]["json"]
    train_syms = card["training_symbols"]
    nom_dur = card["nominal_training_samples"]
    nom_freqs = np.array(card["nominal_frequency_candidates"], dtype=np.float64)
    alpha = card["alphabet"]
    sync_str = card["sync"]
    deltas = card["actual_duration_delta_candidates"]
    s_lo, s_hi = card["start_interval"]
    payload_syms = card["payload_symbols"]
    total_syms = len(sync_str) + payload_syms + 7

    def load_mono(name):
        raw = base64.b64decode(obs_map[name]["base64"])
        with wave.open(io.BytesIO(raw), "rb") as w:
            sr = w.getframerate()
            frames = w.readframes(w.getnframes())
        return sr, np.frombuffer(frames, dtype="<i2").astype(np.float64)

    sr, tr = load_mono("training.wav")
    _, sig = load_mono("recording.wav")
    assert len(tr) % len(train_syms) == 0
    dur = len(tr) // len(train_syms)
    scale = dur / nom_dur
    cal_freqs = nom_freqs / scale

    def make_basis(d):
        t = np.arange(d, dtype=np.float64) / sr
        C = np.cos(2.0 * np.pi * cal_freqs[:, None] * t[None, :])
        S = np.sin(2.0 * np.pi * cal_freqs[:, None] * t[None, :])
        return C, S

    tr_c, tr_s = make_basis(dur)
    # Recover tone pair for each symbol in training
    sym_to_pair = {}
    for i, ch in enumerate(train_syms):
        seg = tr[i * dur:(i + 1) * dur]
        pwr = (tr_c @ seg) ** 2 + (tr_s @ seg) ** 2
        top2 = np.argsort(pwr)[-2:]
        f1, f2 = sorted(int(nom_freqs[k]) for k in top2)
        sym_to_pair[ch] = (f1, f2)
    pair_to_sym = {v: k for k, v in sym_to_pair.items()}
    assert len(pair_to_sym) == len(alpha), f"Duplicate tone pairs in training!"

    # Map pair -> index pair in nom_freqs for fast scoring
    freq_idx = {int(f): i for i, f in enumerate(nom_freqs)}
    sync_pairs = [(freq_idx[sym_to_pair[ch][0]], freq_idx[sym_to_pair[ch][1]]) for ch in sync_str]
    a_inv = {ch: i for i, ch in enumerate(alpha)}

    # Try duration patterns: (dur, dur+d), (dur+d, dur), (dur-d, dur), (dur, dur-d)
    patterns = []
    for d in deltas:
        patterns.append((dur, dur + d))
        patterns.append((dur + d, dur))
        if dur - d > 50:
            patterns.append((dur - d, dur))
            patterns.append((dur, dur - d))

    basis_cache = {dur: (tr_c, tr_s)}
    def get_basis(d):
        if d not in basis_cache:
            basis_cache[d] = make_basis(d)
        return basis_cache[d]

    def decode_sym(seg, d):
        c, s = get_basis(d)
        pwr = (c @ seg) ** 2 + (s @ seg) ** 2
        # Pick best valid pair in sym_to_pair
        best_sym = None
        best_p = -1.0
        for ch in alpha:
            i1, i2 = freq_idx[sym_to_pair[ch][0]], freq_idx[sym_to_pair[ch][1]]
            p = pwr[i1] + pwr[i2]
            if p > best_p:
                best_p = p
                best_sym = ch
        return best_sym

    for d_even, d_odd in patterns:
        durs = [d_even if i % 2 == 0 else d_odd for i in range(total_syms)]
        total_len = sum(durs)
        hi = min(s_hi, len(sig) - total_len)
        if hi < s_lo:
            continue
        sync_durs = durs[:len(sync_str)]
        sync_offs = [0]
        for dd in sync_durs[:-1]:
            sync_offs.append(sync_offs[-1] + dd)

        scores = []
        for st in range(s_lo, hi + 1, 8):
            sc = 0.0
            for (i1, i2), off, dd in zip(sync_pairs, sync_offs, sync_durs):
                seg = sig[st + off:st + off + dd]
                c, s = get_basis(dd)
                p1 = (c[i1] @ seg) ** 2 + (s[i1] @ seg) ** 2
                p2 = (c[i2] @ seg) ** 2 + (s[i2] @ seg) ** 2
                sc += p1 + p2
            scores.append((sc, st))
        scores.sort(reverse=True)
        seen = set()
        for _, peak in scores[:8]:
            for st in range(max(s_lo, peak - 12), min(hi, peak + 12) + 1):
                if st in seen:
                    continue
                seen.add(st)
                pos = st
                ok = True
                for ch, dd in zip(sync_str, sync_durs):
                    if decode_sym(sig[pos:pos + dd], dd) != ch:
                        ok = False
                        break
                    pos += dd
                if not ok:
                    continue
                out = []
                for dd in durs[len(sync_str):]:
                    out.append(decode_sym(sig[pos:pos + dd], dd))
                    pos += dd
                msg = "".join(out[:payload_syms])
                crc_str = "".join(out[payload_syms:])
                crc_got = 0
                for ch in crc_str:
                    crc_got = (crc_got << 5) | a_inv[ch]
                if (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == crc_got:
                    pairs_str = ",".join(f"{sym_to_pair[ch][0]}/{sym_to_pair[ch][1]}" for ch in alpha)
                    return f"{msg}|{pairs_str}"
    raise RuntimeError("Spectrum Card failed")


def solve_cold_constellation(case):
    import numpy as np
    obs_map = {o["name"]: o for o in case["observations"]}
    stars = obs_map["catalog.json"]["json"]["stars"]
    pj = obs_map["plate.json"]["json"]
    det = np.array(pj["detected_stars"], dtype=np.float64)  # (M, 2)
    fids = np.array(pj["fiducials"], dtype=np.float64)  # (5, 2)
    poss_ids = set(pj["possible_fiducial_ids"])
    need_stars = pj["genuine_stars"]
    s_lo, s_hi = pj["scale_bounds"]
    tol = pj["matching_tolerance"]
    tol2 = tol * tol

    star_ids = [s[0] for s in stars]
    cat_xy = np.array([[s[1], s[2]] for s in stars], dtype=np.float64)  # (N, 2)
    poss_idx = [i for i, sid in enumerate(star_ids) if sid in poss_ids]
    poss_xy = cat_xy[poss_idx]  # (P, 2)
    poss_names = [star_ids[i] for i in poss_idx]

    # Map fiducials[0] and fiducials[1] to all ordered pairs of possible fiducials
    f0 = fids[0]
    f1 = fids[1]
    fv = f1 - f0
    f_len = np.hypot(fv[0], fv[1])
    f_complex = fv[0] + 1j * fv[1]

    P = len(poss_idx)
    for refl in (1.0, -1.0):
        cxy = poss_xy.copy()
        cxy[:, 1] *= refl
        cc = cxy[:, 0] + 1j * cxy[:, 1]

        full_c = cat_xy.copy()
        full_c[:, 1] *= refl

        for i in range(P):
            d = cc - cc[i]
            lens = np.abs(d)
            # scale = f_len / lens
            valid = np.where((lens > 0) & (f_len >= s_lo * lens) & (f_len <= s_hi * lens))[0]
            for j in valid:
                if j == i:
                    continue
                # Complex similarity: z' = w * (z - cc[i]) + f0_c
                w = f_complex / d[j]
                f0_c = f0[0] + 1j * f0[1]
                # Transform all possible fiducials
                tp = w * (cc - cc[i]) + f0_c
                tp_x, tp_y = tp.real, tp.imag
                # Loose check on initial 2-point fit (rounding amplifies error!)
                coarse_tol2 = (tol * 3.0) ** 2
                matched_fids = []
                ok_f = True
                for k in range(2, len(fids)):
                    dx = tp_x - fids[k, 0]
                    dy = tp_y - fids[k, 1]
                    d2 = dx * dx + dy * dy
                    bi = int(np.argmin(d2))
                    if d2[bi] <= coarse_tol2:
                        matched_fids.append(bi)
                    else:
                        ok_f = False
                        break
                if not ok_f:
                    continue
                all_fid_idx = [i, j] + matched_fids
                if len(set(all_fid_idx)) != len(fids):
                    continue
                # Refine similarity transform w * z + b via least-squares on the 5 fiducials
                src_z = cc[all_fid_idx]
                dst_z = fids[:, 0] + 1j * fids[:, 1]
                src_m = np.mean(src_z)
                dst_m = np.mean(dst_z)
                ds = src_z - src_m
                dd = dst_z - dst_m
                w_ref = np.sum(np.conj(ds) * dd) / np.sum(np.conj(ds) * ds)
                b_ref = dst_m - w_ref * src_m
                # Check all 5 fiducials within exact tol
                if not np.all(np.abs(w_ref * src_z + b_ref - dst_z) <= tol):
                    continue
                # Transform entire catalog and match against det
                fc = full_c[:, 0] + 1j * full_c[:, 1]
                tf = w_ref * fc + b_ref
                tf_xy = np.column_stack([tf.real, tf.imag])
                matched_stars = set()
                for m in range(len(det)):
                    dx = tf_xy[:, 0] - det[m, 0]
                    dy = tf_xy[:, 1] - det[m, 1]
                    d2 = dx * dx + dy * dy
                    bi = int(np.argmin(d2))
                    if d2[bi] <= tol2:
                        matched_stars.add(star_ids[bi])
                if len(matched_stars) == need_stars:
                    fid_names = sorted(poss_names[k] for k in all_fid_idx)
                    return ",".join(sorted(matched_stars)) + "|" + ",".join(fid_names)
    raise RuntimeError("Cold Constellation failed")


def solve_fragmented_seating(case):
    j = case["observations"][0]["json"]
    names = j["names"]
    N = len(names)
    idx = {nm: i for i, nm in enumerate(names)}
    cons = [[] for _ in range(N)]
    for c in j["constraints"]:
        a, b, kind, val = idx[c["a"]], idx[c["b"]], c["kind"], c["value"]
        cons[a].append((b, kind, val, True))
        cons[b].append((a, kind, val, False))

    # Order variables by descending constraint count
    order = sorted(range(N), key=lambda i: (-len(cons[i]), i))
    pos = [-1] * N
    used = [False] * N
    sols = []

    def check(a, pa, b, pb, kind, val, is_fwd):
        if not is_fwd:
            pa, pb = pb, pa
        if kind == "distance":
            return abs(pa - pb) == val
        elif kind == "before":
            return pa < pb
        elif kind == "parity":
            return (abs(pa - pb) % 2) == val
        elif kind == "gap":
            return abs(pa - pb) >= val
        else:
            raise RuntimeError(f"Unknown seating constraint kind: {kind}")

    def bt(k):
        if len(sols) > 1:
            return
        if k == N:
            sols.append(pos[:])
            return
        v = order[k]
        for s in range(N):
            if used[s]:
                continue
            ok = True
            for u, kind, val, fwd in cons[v]:
                if pos[u] != -1 and not check(v, s, u, pos[u], kind, val, fwd):
                    ok = False
                    break
            if ok:
                pos[v] = s
                used[s] = True
                bt(k + 1)
                used[s] = False
                pos[v] = -1

    bt(0)
    assert len(sols) == 1, f"Expected 1 seating solution, got {len(sols)}"
    p = sols[0]
    arr = [""] * N
    for i in range(N):
        arr[p[i]] = names[i]
    return ",".join(arr)


def solve_mutual_preference(case):
    j = case["observations"][0]["json"]
    lp = j["left_preferences"]
    rp = j["right_preferences"]
    costs = j["costs"]
    N = len(lp)

    rank_l = [[0] * N for _ in range(N)]
    rank_r = [[0] * N for _ in range(N)]
    for l in range(N):
        for rk, r in enumerate(lp[l]):
            rank_l[l][r] = rk
    for r in range(N):
        for rk, l in enumerate(rp[r]):
            rank_r[r][l] = rk

    # Lower bound on remaining cost
    min_c = [min(costs[l]) for l in range(N)]
    rem_lb = [0] * (N + 1)
    for l in range(N - 1, -1, -1):
        rem_lb[l] = rem_lb[l + 1] + min_c[l]

    match_l = [-1] * N
    used_r = [False] * N
    best_cost = [10**18]
    best_vec = [None]

    def bt(l, cur_cost):
        if cur_cost + rem_lb[l] > best_cost[0]:
            return
        if l == N:
            vec = tuple(match_l)
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
                best_cost[0] = cur_cost
                best_vec[0] = vec
            return
        for r in range(N):
            if used_r[r]:
                continue
            nc = cur_cost + costs[l][r]
            if nc + rem_lb[l + 1] > best_cost[0]:
                continue
            # Check stability against all already-assigned l2 < l
            ok = True
            rl_lr = rank_l[l][r]
            rr_rl = rank_r[r][l]
            for l2 in range(l):
                r2 = match_l[l2]
                # Does (l, r2) block?
                if rank_l[l][r2] < rl_lr and rank_r[r2][l] < rank_r[r2][l2]:
                    ok = False
                    break
                # Does (l2, r) block?
                if rank_l[l2][r] < rank_l[l2][r2] and rank_r[r][l2] < rr_rl:
                    ok = False
                    break
            if not ok:
                continue
            match_l[l] = r
            used_r[r] = True
            bt(l + 1, nc)
            used_r[r] = False
            match_l[l] = -1

    bt(0, 0)
    assert best_vec[0] is not None, "No stable matching found"
    return f"{best_cost[0]}|" + ",".join(str(x) for x in best_vec[0])


def solve_archive_of_echoes(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["directory-card.json"]["json"]
    n_blocks = card["blocks"]
    term_crc = card["terminal_crc32"]
    sha_exp = card["archive_sha256"]

    def try_decode(raw, rev):
        if len(raw) < 8:
            return None
        if rev == "A":
            ptag, ordinal, plen, crc = struct.unpack("<BBHI", raw[:8])
        else:
            crc, ordinal, ptag, plen = struct.unpack(">IBBH", raw[:8])
        if len(raw) != 8 + plen or plen % 2 != 0:
            return None
        key = (ptag ^ (ordinal * 29)) & 0xFF
        wh = bytes(b ^ key for b in raw[8:])
        deltas = bytearray()
        for i in range(0, plen, 2):
            if rev == "A":
                cnt, val = wh[i], wh[i + 1]
            else:
                val, cnt = wh[i], wh[i + 1]
            if cnt == 0:
                return None
            deltas.extend([val] * cnt)
        pt = bytearray(len(deltas))
        prev = 0
        for i, db in enumerate(deltas):
            b = db ^ prev
            pt[i] = b
            prev = b
        pt = bytes(pt)
        if (zlib.crc32(pt) & 0xFFFFFFFF) != crc:
            return None
        return (ptag, ordinal, crc, pt)

    # Index valid blocks by (ptag, ordinal)
    by_key = {}
    seen = set()
    for name, o in obs_map.items():
        if not name.endswith(".bin"):
            continue
        raw = base64.b64decode(o["base64"])
        for rev in ("A", "B"):
            res = try_decode(raw, rev)
            if res is not None:
                ptag, ordinal, crc, pt = res
                tok = (ptag, ordinal, crc, pt)
                if tok not in seen:
                    seen.add(tok)
                    by_key.setdefault((ptag, ordinal), []).append((crc, pt))

    def dfs(depth, ptag, parts):
        if depth == n_blocks:
            return None
        cands = by_key.get((ptag, depth % 8), [])
        if depth == n_blocks - 1:
            for crc, pt in cands:
                if crc == term_crc:
                    full = b"".join(parts + [pt])
                    if hashlib.sha256(full).hexdigest() == sha_exp:
                        return full
            return None
        for crc, pt in cands:
            res = dfs(depth + 1, crc & 0xFF, parts + [pt])
            if res is not None:
                return res
        return None

    full = dfs(0, 0, [])
    assert full is not None, "Archive of Echoes failed"
    return full.decode("ascii")


def solve_sparse_quadratic(case):
    import random
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    sha = j.get("answer_sha256")
    n = len(probes)
    k = len(probes[0][0])  # 7
    pairs = [(i, j2) for i in range(k) for j2 in range(i + 1, k)]
    m = 1 + k + len(pairs)  # 29

    # Precompute feature vectors
    feats = []
    ys = []
    for xs, y in probes:
        row = [1] + list(xs) + [(xs[i] * xs[j2]) % p for i, j2 in pairs]
        feats.append(row)
        ys.append(y % p)

    rng = random.Random(42)
    need = n - 18
    for _ in range(50000):
        idx = rng.sample(range(n), m)
        mat = [feats[i] for i in idx]
        rhs = [ys[i] for i in idx]
        c = _gauss_mod(mat, rhs, p)
        if c is None:
            continue
        ok = sum(1 for i in range(n) if sum(c[t] * feats[i][t] for t in range(m)) % p == ys[i])
        if ok >= need:
            ans = ",".join(str(v) for v in c)
            if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                return ans
    raise RuntimeError(f"Sparse Quadratic failed (n={n}, m={m})")


def solve_perspective_survey(case):
    import random
    from fractions import Fraction
    import numpy as np
    j = case["observations"][0]["json"]
    ctrl = [(x, y, Fraction(us), Fraction(vs)) for x, y, us, vs in j["control"]]
    pu, pv = Fraction(j["photograph"][0]), Fraction(j["photograph"][1])
    sha = j.get("answer_sha256")
    n = len(ctrl)
    need = n - 5

    # Build float arrays for fast RANSAC, verify with exact Fraction
    rng = random.Random(42)
    sol = None
    for _ in range(5000):
        sub = rng.sample(ctrl, 4)
        A = []
        b = []
        for x, y, u, v in sub:
            uf, vf = float(u), float(v)
            A.append([x, y, 1.0, 0.0, 0.0, 0.0, -uf * x, -uf * y])
            b.append(101.0 * uf)
            A.append([0.0, 0.0, 0.0, x, y, 1.0, -vf * x, -vf * y])
            b.append(101.0 * vf)
        A = np.array(A, dtype=np.float64)
        if abs(np.linalg.det(A)) < 1e-8:
            continue
        vec = np.linalg.solve(A, np.array(b, dtype=np.float64))
        veci = [int(round(val)) for val in vec]
        if any(abs(veci[k] - vec[k]) > 1e-4 for k in range(8)):
            continue
        a, b0, c, d, e, f, g, h = veci
        ok = 0
        for x, y, u, v in ctrl:
            den = g * x + h * y + 101
            if den != 0 and Fraction(a * x + b0 * y + c, den) == u and Fraction(d * x + e * y + f, den) == v:
                ok += 1
        if ok >= need:
            sol = (a, b0, c, d, e, f, g, h)
            break
    assert sol is not None, "Perspective Survey homography failed"
    a, b0, c, d, e, f, g, h = sol
    for x in range(1, 12):
        for y in range(1, 12):
            den = g * x + h * y + 101
            if den != 0 and Fraction(a * x + b0 * y + c, den) == pu and Fraction(d * x + e * y + f, den) == pv:
                ans = f"{x},{y}"
                if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                    return ans
    raise RuntimeError("Perspective Survey source coordinate not found")


def solve_fracture_plane(case):
    j = case["observations"][0]["json"]
    N = j["vertices"]
    dc = j["diagonal_cost"]

    # dp[i][j] = (cost, sorted_tuple_of_internal_diagonals) for subpolygon i..j (inclusive, 0 <= i < j < N)
    # Note: edge (i, j) itself is NOT included in dp[i][j]; parent adds (i, k) if k-i>=2 and (k, j) if j-k>=2
    INF = 10**18
    dp_c = [[0] * N for _ in range(N)]
    dp_d = [[()] * N for _ in range(N)]

    for ln in range(2, N):
        for i in range(N - ln):
            j2 = i + ln
            best_c = INF
            best_d = None
            for k in range(i + 1, j2):
                c = dp_c[i][k] + dp_c[k][j2]
                if k - i >= 2:
                    c += dc[i][k]
                if j2 - k >= 2:
                    c += dc[k][j2]
                if c <= best_c:
                    diags = list(dp_d[i][k]) + list(dp_d[k][j2])
                    if k - i >= 2:
                        diags.append((i, k))
                    if j2 - k >= 2:
                        diags.append((k, j2))
                    diags.sort()
                    dt = tuple(diags)
                    if c < best_c or dt < best_d:
                        best_c = c
                        best_d = dt
            dp_c[i][j2] = best_c
            dp_d[i][j2] = best_d

    cost = dp_c[0][N - 1]
    diags = dp_d[0][N - 1]
    return f"{cost}|" + ",".join(f"{a}-{b}" for a, b in diags)


def solve_resonance_kernel(case):
    import numpy as np
    obs_map = {o["name"]: o for o in case["observations"]}
    cal = obs_map["impulse-calibration.json"]["json"]
    ring = obs_map["shuffled-ring.json"]["json"]
    K = cal["kernel_length"]
    c_lo, c_hi = cal["coefficient_range"]
    b_lo, b_hi = cal["bias_range"]
    faults = cal["faults"]
    trials = cal["trials"]
    need = len(trials) - faults

    # y = x[0] + sum_{k=1..K-1} c[k]*x[k] + bias
    A = np.array([list(xs[1:]) + [1.0] for xs, _ in trials], dtype=np.float64)
    b = np.array([y - xs[0] for xs, y in trials], dtype=np.float64)
    n = len(trials)

    sol = None
    for eps in (1e-1, 1e-2, 1e-3, 1e-4):
        w = np.ones(n, dtype=np.float64)
        for _ in range(50):
            sw = np.sqrt(w)
            x, *_ = np.linalg.lstsq(A * sw[:, None], b * sw, rcond=None)
            xr = np.rint(x).astype(np.int64)
            cs = xr[:-1]
            bias = int(xr[-1])
            if np.all(cs >= c_lo) and np.all(cs <= c_hi) and b_lo <= bias <= b_hi:
                ok = int(np.sum(A @ xr == b))
                if ok == need:
                    sol = ([1] + cs.tolist(), bias)
                    break
            r = np.abs(A @ x - b)
            w = 1.0 / np.maximum(r, eps)
        if sol is not None:
            break
    assert sol is not None, "Resonance Kernel IRLS failed"

    coeffs, bias = sol
    hist = ring["history_oldest_first"]
    samples = ring["samples"]
    crc_exp = ring["message_crc32"]
    L = len(samples)

    for rot in range(L):
        # Try circular shift starting at rot
        buf = list(hist)
        ok = True
        for i in range(L):
            y = samples[(rot + i) % L]
            val = y - bias
            for k in range(1, K):
                val -= coeffs[k] * buf[-k]
            if not (32 <= val < 127):
                ok = False
                break
            buf.append(val)
        if ok:
            msg = bytes(buf[len(hist):]).decode("ascii")
            if (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == crc_exp:
                return f"{msg}|" + ",".join(str(v) for v in coeffs + [bias])
    raise RuntimeError("Resonance Kernel rotation/CRC failed")


def solve_balanced_severance(case):
    j = case["observations"][0]["json"]
    N = j["vertices"]
    left_size = j["left_size"]
    edges = j["edges"]
    quotas = j["quotas"]

    # Adjacency matrix / list
    adj_w = [[0] * N for _ in range(N)]
    adj_list = [[] for _ in range(N)]
    for u, v, w in edges:
        adj_w[u][v] = w
        adj_w[v][u] = w
        adj_list[u].append((v, w))
        adj_list[v].append((u, w))

    # Quota bitmasks and counts
    q_masks = []
    q_need = []
    for q in quotas:
        m = 0
        for v in q["vertices"]:
            m |= 1 << v
        q_masks.append(m)
        q_need.append(q["left_count"])
    nq = len(quotas)

    # Precompute suffix masks for remaining vertices v..N-1
    rem_mask = [0] * (N + 1)
    for v in range(N - 1, -1, -1):
        rem_mask[v] = rem_mask[v + 1] | (1 << v)

    # Vertex 0 is fixed on left (1)
    side = [0] * N
    side[0] = 1
    q_cur = [1 if (q_masks[qi] & 1) else 0 for qi in range(nq)]

    # Precompute initial bounds for q_cur
    best_cut = [10**18]
    best_left = [None]

    # For incremental cut: when assigning vertex v to side s (0 or 1), add weight of edges to u < v with side[u] != s
    prev_adj = [[] for _ in range(N)]
    for v in range(1, N):
        for u, w in adj_list[v]:
            if u < v:
                prev_adj[v].append((u, w))

    # Order: 0 is fixed, explore v = 1..N-1 trying LEFT (1) first, then RIGHT (0)
    # Wait: lex-smallest ascending left vector means trying 1 BEFORE 0 at each v gives lex-smaller first!
    def dfs(v, left_cnt, cur_cut, left_mask):
        if cur_cut > best_cut[0]:
            return
        if left_cnt > left_size or left_cnt + (N - v) < left_size:
            return
        rm = rem_mask[v]
        for qi in range(nq):
            have = q_cur[qi]
            need = q_need[qi]
            if have > need:
                return
            if have + (q_masks[qi] & rm).bit_count() < need:
                return
        if v == N:
            vec = tuple(i for i in range(N) if (left_mask >> i) & 1)
            if cur_cut < best_cut[0] or (cur_cut == best_cut[0] and vec < best_left[0]):
                best_cut[0] = cur_cut
                best_left[0] = vec
            return

        # Compute cut increment for left (1) and right (0)
        add_l = 0
        add_r = 0
        for u, w in prev_adj[v]:
            if (left_mask >> u) & 1:
                add_r += w
            else:
                add_l += w

        bit = 1 << v
        # Try LEFT (1) first (lex-smaller!)
        if left_cnt < left_size and cur_cut + add_l <= best_cut[0]:
            ok = True
            for qi in range(nq):
                if q_masks[qi] & bit:
                    q_cur[qi] += 1
                    if q_cur[qi] > q_need[qi]:
                        ok = False
            if ok:
                dfs(v + 1, left_cnt + 1, cur_cut + add_l, left_mask | bit)
            for qi in range(nq):
                if q_masks[qi] & bit:
                    q_cur[qi] -= 1

        # Try RIGHT (0)
        if cur_cut + add_r <= best_cut[0]:
            dfs(v + 1, left_cnt, cur_cut + add_r, left_mask)

    dfs(1, 1, 0, 1)
    assert best_left[0] is not None, "Balanced Severance failed"
    return f"{best_cut[0]}|" + ",".join(str(x) for x in best_left[0])


def solve_ghost_instrument(case):
    import random
    from collections import Counter
    import numpy as np
    obs_map = {o["name"]: o for o in case["observations"]}
    cal = obs_map["calibration.json"]["json"]
    ia = obs_map["instrument-a.json"]["json"]
    ib = obs_map["instrument-b.json"]["json"]

    # 1. Recover B's feature permutation: perm[b_idx] = canon_idx
    fp = cal["feature_pairs"]
    F = len(fp[0]["canonical"])
    need_fp = len(fp) - cal["feature_pair_faults"]
    perm = []
    for bj in range(F):
        cnt = Counter()
        for pair in fp:
            cv, bv = pair["canonical"], pair["sensor_b"]
            for ci, v in enumerate(cv):
                if v == bv[bj]:
                    cnt[ci] += 1
        top_ci, mc = cnt.most_common(1)[0]
        assert mc >= need_fp, f"Weak vote for B feature {bj}: {cnt.most_common(3)}"
        perm.append(top_ci)
    assert len(set(perm)) == F

    # 2. Recover (gain, bias)
    gc = cal["gain_calibration"]
    q = cal["quantum"]
    b_lo, b_hi = cal["bias_bounds"]
    need_gc = len(gc) - cal["gain_faults"]
    gb_cands = []
    for g in cal["gain_options"]:
        for b in range(b_lo, b_hi + 1):
            ok = sum(1 for r in gc if ((g * r["level"] + b) // q) * q == r["reading"])
            if ok == need_gc:
                gb_cands.append((g, b))
    assert len(gb_cands) >= 1, "No (gain, bias) matched calibration"

    # 3. Prepare A and B arrays (unpermuting B's features to canonical order)
    a_rows = ia["rows"]
    a_bad_n = ia["bad_count"]
    b_rows = ib["rows"]
    b_bad_n = ib["bad_count"]

    Xa = np.array([[1] + r["features"] for r in a_rows], dtype=np.float64)
    ya = np.array([r["reading"] for r in a_rows], dtype=np.float64)
    a_ids = [r["id"] for r in a_rows]

    Xb_list = []
    yb_list = []
    b_ids = []
    for r in b_rows:
        cf = [0] * F
        for bj, ci in enumerate(perm):
            cf[ci] = r["features"][bj]
        Xb_list.append([1] + cf)
        yb_list.append(r["reading"])
        b_ids.append(r["id"])
    Xb = np.array(Xb_list, dtype=np.int64)
    yb = np.array(yb_list, dtype=np.int64)
    Xa_i = Xa.astype(np.int64)
    ya_i = ya.astype(np.int64)

    # 4. RANSAC on A (9 params), verify exact bad counts on A and B!
    rng = random.Random(42)
    na = len(a_rows)
    seen_w = set()
    for _ in range(10000):
        idx = rng.sample(range(na), F + 1)
        As = Xa[idx]
        if abs(np.linalg.det(As)) < 1e-6:
            continue
        w = np.linalg.solve(As, ya[idx])
        wi = np.rint(w).astype(np.int64)
        if np.any(wi < -27) or np.any(wi > 27):
            continue
        wt = tuple(wi.tolist())
        if wt in seen_w:
            continue
        seen_w.add(wt)
        pa = Xa_i @ wi
        bad_a_mask = (pa != ya_i)
        if int(np.sum(bad_a_mask)) != a_bad_n:
            continue
        pb = Xb @ wi
        for g, b in gb_cands:
            qb = ((g * pb + b) // q) * q
            bad_b_mask = (qb != yb)
            if int(np.sum(bad_b_mask)) == b_bad_n:
                rej = sorted([a_ids[i] for i in range(na) if bad_a_mask[i]] +
                             [b_ids[i] for i in range(len(b_rows)) if bad_b_mask[i]])
                return (
                    ",".join(str(x) for x in wt)
                    + "|" + ",".join(str(x) for x in perm)
                    + f"|{g},{b}|"
                    + ",".join(rej)
                )
    raise RuntimeError("Ghost Instrument failed")


def solve_line_of_sight(case):
    import random
    j = case["observations"][0]["json"]
    rays = j["rays"]
    sha = j.get("answer_sha256")
    n = len(rays)

    def on_ray_forward(X, Y, Z, p, d):
        # (X-px, Y-py, Z-pz) = t * (dx, dy, dz) with t >= 0 (or > 0)
        vx, vy, vz = X - p[0], Y - p[1], Z - p[2]
        dx, dy, dz = d
        # Cross product == 0
        if vy * dz - vz * dy != 0 or vz * dx - vx * dz != 0 or vx * dy - vy * dx != 0:
            return False
        # Dot product >= 0 (forward)
        return vx * dx + vy * dy + vz * dz >= 0

    def intersect_pair(r1, r2):
        _, p1, d1 = r1
        _, p2, d2 = r2
        # Solve p1 + t*d1 = p2 + s*d2 using 2x2 subdeterminant
        w0, w1, w2 = p2[0] - p1[0], p2[1] - p1[1], p2[2] - p1[2]
        for i, k in ((0, 1), (0, 2), (1, 2)):
            det = d1[i] * (-d2[k]) - d1[k] * (-d2[i])
            if det != 0:
                wi = (w0, w1, w2)[i]
                wk = (w0, w1, w2)[k]
                num_t = wi * (-d2[k]) - wk * (-d2[i])
                if num_t % det != 0:
                    return None
                t = num_t // det
                if t < 0:
                    return None
                X, Y, Z = p1[0] + t * d1[0], p1[1] + t * d1[1], p1[2] + t * d1[2]
                if on_ray_forward(X, Y, Z, p2, d2):
                    return (X, Y, Z)
                return None
        return None

    checked = set()
    for i in range(n):
        for k in range(i + 1, n):
            pt = intersect_pair(rays[i], rays[k])
            if pt is None or pt in checked:
                continue
            checked.add(pt)
            X, Y, Z = pt
            inl = sum(1 for _, p, d in rays if on_ray_forward(X, Y, Z, p, d))
            if inl == 18:
                bad = sorted(rid for rid, p, d in rays if not on_ray_forward(X, Y, Z, p, d))
                ans = f"{X},{Y},{Z}|" + ",".join(bad)
                if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                    return ans
    raise RuntimeError("Line of Sight failed")


def solve_circular_bloom(case):
    from collections import Counter, defaultdict
    obs_map = {o["name"]: o for o in case["observations"]}
    sr = obs_map["short-reads.json"]["json"]
    pr = obs_map["paired-reads.json"]["json"]
    L = sr["length"]
    k = sr["k"]
    depth = sr["nominal_depth"]
    anchor = sr["anchor"]
    reads = sr["reads"]
    bridges = pr["bridges"]

    comp = str.maketrans("ACGT", "TGCA")
    def rc(s):
        return s.translate(comp)[::-1]

    def canon(s):
        r = rc(s)
        return s if s < r else r

    # Count canonical k-mers and infer multiplicities
    cnt = Counter(canon(r) for r in reads)
    mult = {}
    for ck, c in cnt.items():
        m = int(round(c / depth))
        if m > 0:
            mult[ck] = m

    # Verify sum of multiplicities == L
    total_m = sum(mult.values())
    assert total_m == L, f"Circular Bloom total mult {total_m} != {L}"

    # Build directed adjacency from (k-1)-mer -> list of (next_kmer, canon_kmer)
    adj = defaultdict(set)
    for ck in mult:
        adj[ck[:-1]].add(ck)
        rck = rc(ck)
        adj[rck[:-1]].add(rck)

    # Index paired reads: for a given left k-mer, required (dist, right_kmer)
    # A bridge (l, r, d) means EITHER (l at i AND r at i+d) OR (rc(r) at i AND rc(l) at i+d)
    # We'll check both forward and backward constraints during backtracking!
    bridge_fwd = defaultdict(list)  # l -> list of (r, d)
    bridge_bwd = defaultdict(list)  # r -> list of (l, d)
    for br in bridges:
        l, r, d = br["left"], br["right"], br["start_distance"]
        rl, rr = rc(l), rc(r)
        # Either (l, r, d) or (rr, rl, d) is on our strand
        bridge_fwd[l].append((r, d, rr, rl))
        bridge_fwd[rr].append((rl, d, l, r))
        bridge_bwd[r].append((l, d, rl, rr))
        bridge_bwd[rl].append((rr, d, r, l))

    # Better: unitigs! Compress non-branching paths into maximal unitigs so branching only happens at repeats!
    # First place anchor at position 0.
    rem = dict(mult)
    ac = canon(anchor)
    assert rem.get(ac, 0) > 0
    rem[ac] -= 1

    seq_kmers = [anchor]
    sol = [None]

    def bt(pos):
        if sol[0] is not None:
            return
        if pos == L:
            # Check closing wrap-around: last k-mer suffix == anchor prefix
            if seq_kmers[-1][1:] != anchor[:-1]:
                return
            # Check EVERY bridge has at least one orientation satisfied!
            pos_map = defaultdict(list)
            for idx, km in enumerate(seq_kmers):
                pos_map[km].append(idx)
            for br in bridges:
                l, r, d = br["left"], br["right"], br["start_distance"]
                ok = False
                for i in pos_map.get(l, ()):
                    if seq_kmers[(i + d) % L] == r:
                        ok = True
                        break
                if not ok:
                    rl, rr = rc(l), rc(r)
                    for i in pos_map.get(rr, ()):
                        if seq_kmers[(i + d) % L] == rl:
                            ok = True
                            break
                if not ok:
                    return
            # Build circular sequence from first char of each k-mer
            sol[0] = "".join(km[0] for km in seq_kmers)
            return

        # Deterministic unitig extension
        pushed = []
        while pos < L:
            prev_suff = seq_kmers[-1][1:]
            cands = []
            for nk in adj[prev_suff]:
                cnk = canon(nk)
                if rem.get(cnk, 0) > 0:
                    cands.append((nk, cnk))
            if not cands:
                # Backtrack pushed
                for nk, cnk in reversed(pushed):
                    rem[cnk] += 1
                    seq_kmers.pop()
                return
            if len(cands) == 1:
                nk, cnk = cands[0]
                # Quick backward bridge consistency check at `pos`!
                # Check if we're wrapping around or already past d:
                rem[cnk] -= 1
                seq_kmers.append(nk)
                pushed.append((nk, cnk))
                pos += 1
            else:
                break

        if pos == L:
            bt(pos)
            for nk, cnk in reversed(pushed):
                rem[cnk] += 1
                seq_kmers.pop()
            return

        # Branch point: filter/order candidates using already-placed k-mers at (pos - d)!
        prev_suff = seq_kmers[-1][1:]
        cands = []
        for nk in adj[prev_suff]:
            cnk = canon(nk)
            if rem.get(cnk, 0) > 0:
                cands.append((nk, cnk))

        # Score candidates by how many bridges (left at pos-d, right == nk) match!
        scored = []
        for nk, cnk in cands:
            score = 0
            for l, d, rl, rr in bridge_bwd.get(nk, ()):
                if pos - d >= 0 and seq_kmers[pos - d] == l:
                    score += 1
            scored.append((-score, nk, cnk))
        scored.sort()

        for _, nk, cnk in scored:
            rem[cnk] -= 1
            seq_kmers.append(nk)
            bt(pos + 1)
            seq_kmers.pop()
            rem[cnk] += 1
            if sol[0] is not None:
                break

        for nk, cnk in reversed(pushed):
            rem[cnk] += 1
            seq_kmers.pop()

    bt(1)
    assert sol[0] is not None, "Circular Bloom failed"
    return sol[0]


def solve_feedback_alphabet(case):
    from collections import Counter
    j = case["observations"][0]["json"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    P = 251

    # c[i] = m[i] + k[i % period] + a * c[i-1] mod P
    for period in range(5, 11):
        # Vote for `a` from pairs (i, i + period) with i >= 1
        acnt = Counter()
        for ms, cs in probes:
            for i in range(1, len(ms) - period):
                dc = (cs[i - 1] - cs[i + period - 1]) % P
                if dc != 0:
                    lhs = ((cs[i] - ms[i]) - (cs[i + period] - ms[i + period])) % P
                    a_cand = (lhs * pow(dc, -1, P)) % P
                    acnt[a_cand] += 1
        if not acnt:
            continue
        a, _ = acnt.most_common(1)[0]
        # Vote for k[r] for each r in 0..period-1
        ks = [0] * period
        for r in range(period):
            kcnt = Counter()
            for ms, cs in probes:
                for i in range(period if r == 0 else r, len(ms), period):
                    if i % period == r:
                        kcnt[(cs[i] - ms[i] - a * cs[i - 1]) % P] += 1
            ks[r], _ = kcnt.most_common(1)[0]
        # Vote for IV from i = 0
        iv_cnt = Counter()
        for ms, cs in probes:
            iv_cnt[(cs[0] - ms[0] - ks[0]) % P] += 1
        a_iv, _ = iv_cnt.most_common(1)[0]
        # Check mismatch count across all probes (expect exactly 1 wrong calibration cell!)
        bad = 0
        for ms, cs in probes:
            prev_term = a_iv
            for i in range(len(ms)):
                exp = (ms[i] + ks[i % period] + prev_term) % P
                if exp != cs[i]:
                    bad += 1
                prev_term = (a * cs[i]) % P
        if bad <= 2:
            # Decrypt target!
            # m[i] = c[i] - k[i % period] - a * prev (mod P), where a_iv = a * IV
            out = []
            prev_term = a_iv
            for i, c in enumerate(target):
                m = (c - ks[i % period] - prev_term) % P
                out.append(m)
                prev_term = (a * c) % P
            try:
                ans = bytes(out).decode("ascii")
            except UnicodeDecodeError:
                continue
            if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                return ans
    raise RuntimeError("Feedback Alphabet failed")


def solve_locked_circuit(case):
    import heapq
    j = case["observations"][0]["json"]
    rows = j["rows"]
    t_lim = j["time_limit"]
    H = len(rows)
    W = len(rows[0])

    sr = sc = xr = xc = None
    all_keys = 0
    all_doors = 0
    all_sw = 0
    for r in range(H):
        for c in range(W):
            ch = rows[r][c]
            if ch == "S":
                sr, sc = r, c
            elif ch == "X":
                xr, xc = r, c
            elif ch in "abc":
                all_keys |= 1 << (ord(ch) - ord("a"))
            elif ch in "ABC":
                all_doors |= 1 << (ord(ch) - ord("A"))
            elif ch in "1234":
                all_sw |= 1 << (ord(ch) - ord("1"))

    # Lex order of moves: D, L, R, U, W
    moves = [("D", 1, 0), ("L", 0, -1), ("R", 0, 1), ("U", -1, 0), ("W", 0, 0)]

    # State: (r, c, col_mask, open_mask, sw_mask, t % 5)
    # Wait: inv_mask = col_mask & ~open_mask
    pq = [(0, "", sr, sc, 0, 0, 0)]
    seen = set()

    while pq:
        t, path, r, c, col, opn, sw = heapq.heappop(pq)
        if r == xr and c == xc and col == all_keys and opn == all_doors and sw == all_sw:
            return f"{t}|{path}"
        st = (r, c, col, opn, sw, t % 5)
        if st in seen:
            continue
        seen.add(st)

        # Manhattan lower bound to X
        if t + abs(r - xr) + abs(c - xc) > t_lim:
            continue

        for mch, dr, dc in moves:
            if mch == "W":
                nt = t + 1
                if nt <= t_lim:
                    nst = (r, c, col, opn, sw, nt % 5)
                    if nst not in seen:
                        heapq.heappush(pq, (nt, path + "W", r, c, col, opn, sw))
                continue
            nr, nc = r + dr, c + dc
            if not (0 <= nr < H and 0 <= nc < W):
                continue
            tile = rows[nr][nc]
            if tile == "#":
                continue
            cost = 3 if tile == "~" else 1
            nt = t + cost
            if nt > t_lim:
                continue
            ncol, nopn, nsw = col, opn, sw
            if tile in "abc":
                ncol |= 1 << (ord(tile) - ord("a"))
            elif tile in "ABC":
                bit = 1 << (ord(tile) - ord("A"))
                if not (nopn & bit):
                    if not (ncol & bit):
                        continue
                    nopn |= bit
            elif tile in "1234":
                nsw ^= 1 << (ord(tile) - ord("1"))
            elif tile == "!":
                if nsw != 0b1111:
                    continue
            elif tile == "%":
                # bits 1 and 3 (0-indexed: bits 0 and 2)
                if (nsw & 0b0101) != 0b0101:
                    continue
            elif tile == "?":
                if (nt % 5) not in (0, 1):
                    continue
            elif tile == "X":
                if not (ncol == all_keys and nopn == all_doors and nsw == all_sw):
                    continue
            nst = (nr, nc, ncol, nopn, nsw, nt % 5)
            if nst not in seen:
                heapq.heappush(pq, (nt, path + mch, nr, nc, ncol, nopn, nsw))

    raise RuntimeError("Locked Circuit failed")


def solve_ivory_mosaic(case):
    j = case["observations"][0]["json"]
    N = j["size"]
    row_clues = j["rows"]
    col_clues = j["columns"]
    quads = j["quadrants"]  # [TL, TR, BL, BR]
    diag_main, diag_anti = j["diagonals"]
    half = N // 2

    # For a single line of length N with runs (list of int or None) and exact total:
    # Given current must1 and must0 bitmasks, compute new (new_must1, new_must0) across all valid placements!
    def expand_runs(clue):
        runs = clue["runs"]
        tot = clue["total"]
        none_pos = [i for i, x in enumerate(runs) if x is None]
        if not none_pos:
            return [tuple(runs)]
        known_sum = sum(x for x in runs if x is not None)
        rem = tot - known_sum
        res = []
        if len(none_pos) == 1:
            r = list(runs)
            r[none_pos[0]] = rem
            if rem >= 1:
                res.append(tuple(r))
        elif len(none_pos) == 2:
            i0, i1 = none_pos
            for a in range(1, rem):
                b = rem - a
                r = list(runs)
                r[i0] = a
                r[i1] = b
                res.append(tuple(r))
        else:
            def gen(idx, left, cur):
                if idx == len(none_pos) - 1:
                    if left >= 1:
                        cur[none_pos[idx]] = left
                        res.append(tuple(cur))
                    return
                for a in range(1, left - (len(none_pos) - 1 - idx) + 1):
                    cur[none_pos[idx]] = a
                    gen(idx + 1, left - a, cur)
            gen(0, rem, list(runs))
        return res

    row_opts = [expand_runs(c) for c in row_clues]
    col_opts = [expand_runs(c) for c in col_clues]

    # Fast exact DP line solver: returns (valid, can_be_1_mask, can_be_0_mask)
    def solve_line_single(runs, must1, must0):
        k = len(runs)
        # Precompute min remaining length from run ri onwards
        min_rem = [0] * (k + 1)
        for ri in range(k - 1, -1, -1):
            min_rem[ri] = runs[ri] + (1 if ri < k - 1 else 0) + min_rem[ri + 1]

        # Memoize reachability from (pos, ri) -> bool (can complete)
        # Forward/backward DP: first determine reachable (pos, ri) that can reach end!
        # pos in 0..N, ri in 0..k
        # Instead of recursion overhead, simple iterative DP:
        # can[ri][pos] = can place runs[ri:] starting at >= pos
        can = [[False] * (N + 2) for _ in range(k + 1)]
        # Base: ri == k -> all remaining cells [pos..N-1] must allow 0 (no must1)
        for pos in range(N + 1):
            tail_mask = ((1 << (N - pos)) - 1) << pos
            if (must1 & tail_mask) == 0:
                can[k][pos] = True
        for ri in range(k - 1, -1, -1):
            ln = runs[ri]
            mr = min_rem[ri]
            run_full = (1 << ln) - 1
            for pos in range(N - mr, -1, -1):
                ok = False
                # Option 1: place 0 at pos (if not must1)
                if not ((must1 >> pos) & 1) and can[ri][pos + 1]:
                    ok = True
                # Option 2: place run[ri] starting at pos
                if not ok:
                    rmask = run_full << pos
                    if (must0 & rmask) == 0:
                        if ri == k - 1:
                            if can[k][pos + ln]:
                                ok = True
                        else:
                            sep = pos + ln
                            if sep < N and not ((must1 >> sep) & 1) and can[ri + 1][sep + 1]:
                                ok = True
                can[ri][pos] = ok

        if not can[0][0]:
            return False, 0, 0

        # Forward pass to collect all valid bit transitions
        reachable = [[False] * (N + 2) for _ in range(k + 1)]
        reachable[0][0] = True
        can1 = 0
        can0 = 0
        for ri in range(k + 1):
            ln = runs[ri] if ri < k else 0
            run_full = (1 << ln) - 1
            for pos in range(N + 1):
                if not reachable[ri][pos] or not can[ri][pos]:
                    continue
                if ri == k:
                    tail_mask = ((1 << (N - pos)) - 1) << pos
                    can0 |= tail_mask
                    continue
                # Option 1: 0 at pos
                if pos < N and not ((must1 >> pos) & 1) and can[ri][pos + 1]:
                    can0 |= 1 << pos
                    reachable[ri][pos + 1] = True
                # Option 2: run[ri] at pos
                if pos + ln <= N:
                    rmask = run_full << pos
                    if (must0 & rmask) == 0:
                        if ri == k - 1:
                            if can[k][pos + ln]:
                                can1 |= rmask
                                reachable[k][pos + ln] = True
                        else:
                            sep = pos + ln
                            if sep < N and not ((must1 >> sep) & 1) and can[ri + 1][sep + 1]:
                                can1 |= rmask
                                can0 |= 1 << sep
                                reachable[ri + 1][sep + 1] = True
        return True, can1, can0

    def solve_line_multi(opts, must1, must0):
        # Returns (new_must1, new_must0, alive_opts) or None if contradiction
        u1 = 0
        u0 = 0
        alive = []
        for runs in opts:
            ok, c1, c0 = solve_line_single(runs, must1, must0)
            if ok:
                alive.append(runs)
                u1 |= c1
                u0 |= c0
        if not alive:
            return None
        full = (1 << N) - 1
        new_m1 = full & ~u0
        new_m0 = full & ~u1
        return new_m1, new_m0, alive

    full_mask = (1 << N) - 1

    # Grid state: row_m1[r], row_m0[r], col_m1[c], col_m0[c]
    def propagate(row_m1, row_m0, col_m1, col_m0, ropts, copts):
        row_m1 = row_m1[:]
        row_m0 = row_m0[:]
        col_m1 = col_m1[:]
        col_m0 = col_m0[:]
        ropts = ropts[:]
        copts = copts[:]
        changed = True
        while changed:
            changed = False
            # Rows
            for r in range(N):
                res = solve_line_multi(ropts[r], row_m1[r], row_m0[r])
                if res is None:
                    return None
                nm1, nm0, alive = res
                ropts[r] = alive
                add1 = nm1 & ~row_m1[r]
                add0 = nm0 & ~row_m0[r]
                if add1 or add0:
                    if (nm1 & nm0) != 0:
                        return None
                    row_m1[r] = nm1
                    row_m0[r] = nm0
                    while add1:
                        b = add1 & -add1
                        c = b.bit_length() - 1
                        col_m1[c] |= 1 << r
                        if col_m1[c] & col_m0[c]:
                            return None
                        add1 ^= b
                    while add0:
                        b = add0 & -add0
                        c = b.bit_length() - 1
                        col_m0[c] |= 1 << r
                        if col_m1[c] & col_m0[c]:
                            return None
                        add0 ^= b
                    changed = True
            # Cols
            for c in range(N):
                res = solve_line_multi(copts[c], col_m1[c], col_m0[c])
                if res is None:
                    return None
                nm1, nm0, alive = res
                copts[c] = alive
                add1 = nm1 & ~col_m1[c]
                add0 = nm0 & ~col_m0[c]
                if add1 or add0:
                    if (nm1 & nm0) != 0:
                        return None
                    col_m1[c] = nm1
                    col_m0[c] = nm0
                    while add1:
                        b = add1 & -add1
                        r = b.bit_length() - 1
                        row_m1[r] |= 1 << c
                        if row_m1[r] & row_m0[r]:
                            return None
                        add1 ^= b
                    while add0:
                        b = add0 & -add0
                        r = b.bit_length() - 1
                        row_m0[r] |= 1 << c
                        if row_m1[r] & row_m0[r]:
                            return None
                        add0 ^= b
                    changed = True
            # Quadrant & diagonal constraints
            lo_mask = (1 << half) - 1
            hi_mask = lo_mask << half
            for qi, (r0, r1, cmask) in enumerate([
                (0, half, lo_mask),
                (0, half, hi_mask),
                (half, N, lo_mask),
                (half, N, hi_mask),
            ]):
                ones = 0
                unks = 0
                for r in range(r0, r1):
                    ones += (row_m1[r] & cmask).bit_count()
                    unks += ((full_mask & ~(row_m1[r] | row_m0[r])) & cmask).bit_count()
                if ones > quads[qi] or ones + unks < quads[qi]:
                    return None
                if unks > 0 and (ones == quads[qi] or ones + unks == quads[qi]):
                    fill1 = (ones + unks == quads[qi])
                    for r in range(r0, r1):
                        um = (full_mask & ~(row_m1[r] | row_m0[r])) & cmask
                        if um:
                            if fill1:
                                row_m1[r] |= um
                            else:
                                row_m0[r] |= um
                            mm = um
                            while mm:
                                b = mm & -mm
                                c = b.bit_length() - 1
                                if fill1: col_m1[c] |= 1 << r
                                else: col_m0[c] |= 1 << r
                                mm ^= b
                            changed = True
            # Diagonals
            for is_anti, target in ((False, diag_main), (True, diag_anti)):
                ones = 0
                unks = []
                for r in range(N):
                    c = (N - 1 - r) if is_anti else r
                    if (row_m1[r] >> c) & 1:
                        ones += 1
                    elif not ((row_m0[r] >> c) & 1):
                        unks.append((r, c))
                if ones > target or ones + len(unks) < target:
                    return None
                if unks and (ones == target or ones + len(unks) == target):
                    fill1 = (ones + len(unks) == target)
                    for r, c in unks:
                        if fill1:
                            row_m1[r] |= 1 << c
                            col_m1[c] |= 1 << r
                        else:
                            row_m0[r] |= 1 << c
                            col_m0[c] |= 1 << r
                    changed = True

        return row_m1, row_m0, col_m1, col_m0, ropts, copts

    def search(row_m1, row_m0, col_m1, col_m0, ropts, copts):
        res = propagate(row_m1, row_m0, col_m1, col_m0, ropts, copts)
        if res is None:
            return None
        row_m1, row_m0, col_m1, col_m0, ropts, copts = res
        # Find an unknown cell (prefer line with fewest remaining options/unknowns)
        pick = None
        best_score = 10**9
        for r in range(N):
            unk = full_mask & ~(row_m1[r] | row_m0[r])
            if unk:
                c = (unk & -unk).bit_length() - 1
                sc = len(ropts[r]) * 100 + unk.bit_count()
                if sc < best_score:
                    best_score = sc
                    pick = (r, c)
        if pick is None:
            # Solved!
            out = []
            for r in range(N):
                for c in range(N):
                    out.append("1" if (row_m1[r] >> c) & 1 else "0")
            return "".join(out)
        r, c = pick
        for val in (1, 0):
            rm1, rm0, cm1, cm0 = row_m1[:], row_m0[:], col_m1[:], col_m0[:]
            if val == 1:
                rm1[r] |= 1 << c
                cm1[c] |= 1 << r
            else:
                rm0[r] |= 1 << c
                cm0[c] |= 1 << r
            ans = search(rm1, rm0, cm1, cm0, ropts, copts)
            if ans is not None:
                return ans
        return None

    ans = search([0] * N, [0] * N, [0] * N, [0] * N, row_opts, col_opts)
    assert ans is not None, "Ivory Mosaic failed"
    return ans


def solve_erased_stripes(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["card.json"]["json"]
    sha_exp = card["archive_sha256"]
    size_exp = card["size"]
    dl = card["data_lanes"]
    bb = card["block_bytes"]
    n_stripes = card["stripes"]

    lanes = [{} for _ in range(n_stripes)]
    for name, o in obs_map.items():
        if not name.endswith(".bin"):
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) != 3 + bb + 4:
            continue
        crc_got = struct.unpack(">I", raw[-4:])[0]
        if (zlib.crc32(raw[:-4]) & 0xFFFFFFFF) != crc_got:
            continue
        stripe, lane = struct.unpack(">HB", raw[:3])
        lanes[stripe][lane] = raw[3:-4]

    out = bytearray()
    for s in range(n_stripes):
        have = lanes[s]
        missing = [ln for ln in range(dl + 1) if ln not in have]
        assert len(missing) == 1, f"Stripe {s} missing={missing}"
        m = missing[0]
        rec = bytearray(bb)
        for ln, blk in have.items():
            for i in range(bb):
                rec[i] ^= blk[i]
        have[m] = bytes(rec)
        for ln in range(dl):
            out.extend(have[ln])
    full = bytes(out[:size_exp])
    assert hashlib.sha256(full).hexdigest() == sha_exp, "Erased Stripes SHA mismatch"
    return full[256:256 + 48].decode("ascii")


def solve_projective_alphabet(case):
    import random
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    n = len(probes)
    need = n - 9

    def apply_mobius(a, b, c, d, x):
        if x == p:
            return p if c % p == 0 else (a * pow(c, -1, p)) % p
        den = (c * x + d) % p
        if den == 0:
            return p
        return ((a * x + b) * pow(den, -1, p)) % p

    def make_eq(x, y):
        if x == p and y == p:
            return [0, 0, 1, 0]  # c = 0
        if x == p:
            return [1, 0, (-y) % p, 0]  # a - c*y = 0
        if y == p:
            return [0, 0, x % p, 1]  # c*x + d = 0
        return [x % p, 1, (-x * y) % p, (-y) % p]

    rng = random.Random(42)
    for _ in range(2000):
        sub = rng.sample(probes, 3)
        eqs = [make_eq(x, y) for x, y in sub]
        # Try fixing d=1, else c=1
        for fix_idx in (3, 2):
            cols = [i for i in range(4) if i != fix_idx]
            mat = [[eq[i] for i in cols] for eq in eqs]
            rhs = [(-eq[fix_idx]) % p for eq in eqs]
            sol3 = _gauss_mod(mat, rhs, p)
            if sol3 is None:
                continue
            v = [0] * 4
            v[fix_idx] = 1
            for ci, val in zip(cols, sol3):
                v[ci] = val
            a, b, c, d = v
            if (a * d - b * c) % p == 0:
                continue
            ok = sum(1 for x, y in probes if apply_mobius(a, b, c, d, x) == y)
            if ok >= need:
                # Invert: (d, -b, -c, a)
                ia, ib, ic, id_ = d % p, (-b) % p, (-c) % p, a % p
                out = [apply_mobius(ia, ib, ic, id_, y) for y in target]
                if any(v >= 128 for v in out):
                    continue
                ans = bytes(out).decode("ascii")
                if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                    return ans
    raise RuntimeError("Projective Alphabet failed")


def solve_cipher_cages(case):
    j = case["observations"][0]["json"]
    N = j["size"]
    cages = j["cages"]
    givens = j["givens"]
    total_cells = N * N
    full_d = ((1 << N) - 1) << 1  # bits 1..N

    grid = [0] * total_cells
    row_used = [0] * N
    col_used = [0] * N
    cell_cage = [-1] * total_cells
    for ci, cg in enumerate(cages):
        for cell in cg["cells"]:
            cell_cage[cell] = ci

    cage_sum = [cg["sum"] for cg in cages]
    cage_rem_sum = cage_sum[:]
    cage_rem_cnt = [len(cg["cells"]) for cg in cages]

    for cell, val in givens:
        r, c = divmod(cell, N)
        grid[cell] = val
        row_used[r] |= 1 << val
        col_used[c] |= 1 << val
        ci = cell_cage[cell]
        if ci != -1:
            cage_rem_sum[ci] -= val
            cage_rem_cnt[ci] -= 1

    sols = []

    def bt():
        if len(sols) > 1:
            return
        # Pick unassigned cell with fewest valid digits (MRV), preferring smaller cage remaining count
        best = None
        best_mask = 0
        best_score = (10**9, 10**9)
        for cell in range(total_cells):
            if grid[cell] != 0:
                continue
            r, c = divmod(cell, N)
            m = full_d & ~(row_used[r] | col_used[c])
            ci = cell_cage[cell]
            if ci != -1:
                rs = cage_rem_sum[ci]
                rc = cage_rem_cnt[ci]
                lo = max(1, rs - N * (rc - 1))
                hi = min(N, rs - (rc - 1))
                if lo > hi:
                    return
                rmask = 0
                for d in range(lo, hi + 1):
                    rmask |= 1 << d
                m &= rmask
            cnt = m.bit_count()
            if cnt == 0:
                return
            sc = (cnt, cage_rem_cnt[ci] if ci != -1 else 99)
            if sc < best_score:
                best_score = sc
                best = cell
                best_mask = m
                if cnt == 1:
                    break
        if best is None:
            sols.append("".join(str(x) for x in grid))
            return
        r, c = divmod(best, N)
        ci = cell_cage[best]
        m = best_mask
        while m:
            bit = m & -m
            d = bit.bit_length() - 1
            m ^= bit
            grid[best] = d
            row_used[r] |= bit
            col_used[c] |= bit
            if ci != -1:
                cage_rem_sum[ci] -= d
                cage_rem_cnt[ci] -= 1
            bt()
            if ci != -1:
                cage_rem_sum[ci] += d
                cage_rem_cnt[ci] += 1
            row_used[r] ^= bit
            col_used[c] ^= bit
            grid[best] = 0

    bt()
    assert len(sols) == 1, f"Expected 1 Cipher Cages solution, got {len(sols)}"
    return sols[0]


def solve_lane_permutation(case):
    from collections import Counter
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["card.json"]["json"]
    sha_exp = card["archive_sha256"]
    size_exp = card["size"]
    W = card["width"]
    faults = card["faults"]
    cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card["calibration"]]
    need = len(cal) - faults

    mapping = [None] * W
    for ej in range(W):
        found = None
        for si in range(W):
            cnt = Counter(eb[ej] ^ sb[si] for sb, eb in cal)
            mask, mc = cnt.most_common(1)[0]
            if mc >= need:
                found = (si, mask)
                break
        assert found is not None, f"Lane Permutation failed for lane {ej}"
        mapping[ej] = found
    assert len({si for si, _ in mapping}) == W

    lane_data = [base64.b64decode(obs_map[f"lanes/{ej}.bin"]["base64"]) for ej in range(W)]
    n_words = len(lane_data[0])
    out = bytearray(n_words * W)
    for ej in range(W):
        si, mask = mapping[ej]
        ld = lane_data[ej]
        for w in range(n_words):
            out[w * W + si] = ld[w] ^ mask
    full = bytes(out[:size_exp])
    assert hashlib.sha256(full).hexdigest() == sha_exp, "Lane Permutation SHA mismatch"
    return full[256:256 + 48].decode("ascii")


def solve_feedback_cell(case):
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    inputs = j["inputs"]
    term = j["terminal"]
    sha = j.get("answer_sha256")
    a = b = None
    for i in range(len(probes)):
        s1, x1, n1 = probes[i]
        for k in range(i + 1, len(probes)):
            s2, x2, n2 = probes[k]
            det = (s1 * x2 - s2 * x1) % p
            if det != 0:
                inv = pow(det, -1, p)
                ca = ((n1 * x2 - n2 * x1) * inv) % p
                cb = ((s1 * n2 - s2 * n1) * inv) % p
                if all((ca * s + cb * x) % p == n for s, x, n in probes):
                    a, b = ca, cb
                    break
        if a is not None:
            break
    assert a is not None
    inv_a = pow(a, -1, p)
    s = term
    for x in reversed(inputs):
        s = ((s - b * x) * inv_a) % p
    ans = str(s)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_serpentine_film(case):
    j = case["observations"][0]["json"]
    rows = j["rows"]
    indices = j["indices"]
    alpha = j["alphabet"]
    sha = j.get("answer_sha256")
    W = j["width"]
    grid = {}
    for y, px, mx in rows:
        m = mx ^ 17
        vals = [v ^ m for v in px]
        if y % 2 == 1:
            vals.reverse()
        grid[y] = vals
    flat = []
    for y in sorted(grid.keys()):
        flat.extend(grid[y])
    ans = "".join(alpha[flat[i]] for i in indices)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_interaction_ghost(case):
    import random
    import numpy as np
    j = case["observations"][0]["json"]
    F = j["features"]
    bound = j["bound"]
    corrupt = j["corrupt_rows"]
    rows = j["rows"]
    n = len(rows)
    need = n - corrupt
    ids = [r["id"] for r in rows]
    feats = [r["features"] for r in rows]
    y = np.array([r["output"] for r in rows], dtype=np.float64)
    yi = y.astype(np.int64)

    for i in range(F):
        for k in range(i + 1, F):
            A = np.array([[1.0] + f + [float(f[i] * f[k])] for f in feats], dtype=np.float64)
            Ai = A.astype(np.int64)
            # IRLS
            for eps in (1e-1, 1e-2, 1e-4):
                w = np.ones(n, dtype=np.float64)
                for _ in range(40):
                    sw = np.sqrt(w)
                    x, *_ = np.linalg.lstsq(A * sw[:, None], y * sw, rcond=None)
                    xi = np.rint(x).astype(np.int64)
                    if xi[-1] != 0 and np.all(xi >= -bound) and np.all(xi <= bound):
                        bad = [ids[t] for t in range(n) if int(Ai[t] @ xi) != int(yi[t])]
                        if len(bad) == corrupt:
                            bad.sort()
                            return (
                                f"{i},{k}|"
                                + ",".join(str(int(v)) for v in xi)
                                + "|"
                                + ",".join(bad)
                            )
                    r = np.abs(A @ x - y)
                    w = 1.0 / np.maximum(r, eps)
            # RANSAC fallback
            rng = random.Random(42 + i * 10 + k)
            for _ in range(1000):
                idx = rng.sample(range(n), F + 2)
                As = A[idx]
                if abs(np.linalg.det(As)) < 1e-6:
                    continue
                x = np.linalg.solve(As, y[idx])
                xi = np.rint(x).astype(np.int64)
                if xi[-1] != 0 and np.all(xi >= -bound) and np.all(xi <= bound):
                    bad = [ids[t] for t in range(n) if int(Ai[t] @ xi) != int(yi[t])]
                    if len(bad) == corrupt:
                        bad.sort()
                        return (
                            f"{i},{k}|"
                            + ",".join(str(int(v)) for v in xi)
                            + "|"
                            + ",".join(bad)
                        )
    raise RuntimeError("Interaction Ghost failed")


def solve_congruence_matrix(case):
    import random
    j = case["observations"][0]["json"]
    tables = j["tables"]
    sha = j.get("answer_sha256")
    rng = random.Random(42)
    per_var = None
    mod_list = []

    for tbl in tables:
        p = tbl["p"]
        rows = tbl["rows"]
        m = len(rows[0]) - 1
        if per_var is None:
            per_var = [[] for _ in range(m)]
        need = len(rows) - 3
        sol = None
        for _ in range(5000):
            sub = rng.sample(rows, m)
            mat = [r[:m] for r in sub]
            rhs = [r[m] for r in sub]
            c = _gauss_mod(mat, rhs, p)
            if c is None:
                continue
            ok = sum(1 for r in rows if sum(r[i] * c[i] for i in range(m)) % p == r[m] % p)
            if ok == need:
                sol = c
                break
        assert sol is not None, f"Congruence Matrix failed for p={p}"
        mod_list.append(p)
        for i in range(m):
            per_var[i].append((p, sol[i]))

    vals = []
    for var_res in per_var:
        x = 0
        mod = 1
        for p, r in var_res:
            t = ((r - x) % p) * pow(mod, -1, p) % p
            x += mod * t
            mod *= p
        vals.append(str(x))
    ans = ",".join(vals)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_meridian_ash(case):
    import random
    from collections import Counter
    obs_map = {o["name"]: o for o in case["observations"]}
    cp = obs_map["control-points.json"]["json"]
    sv = obs_map["surveys.json"]["json"]
    scales = cp["scales"]
    need_pf = cp["valid_per_frame"]
    need_r = sv["valid_ranges"]
    lim = sv["limit"]

    # 8 signed axis permutations (x_src, x_sgn, y_src, y_sgn)
    d4 = [
        (0, 1, 1, 1), (0, 1, 1, -1), (0, -1, 1, 1), (0, -1, 1, -1),
        (1, 1, 0, 1), (1, 1, 0, -1), (1, -1, 0, 1), (1, -1, 0, -1),
    ]

    by_frame = {}
    for t in cp["ties"]:
        by_frame.setdefault(t["frame"], []).append(t)

    maps = {}
    bad_cp = []
    for fr, pts in sorted(by_frame.items()):
        found = None
        for xs, xg, ys, yg in d4:
            for sc in scales:
                cnt = Counter()
                for t in pts:
                    loc = t["local"]
                    glb = t["global"]
                    tx = glb[0] - sc * xg * loc[xs]
                    ty = glb[1] - sc * yg * loc[ys]
                    cnt[(tx, ty)] += 1
                (tx, ty), mc = cnt.most_common(1)[0]
                if mc == need_pf:
                    found = (xs, xg, ys, yg, sc, tx, ty)
                    break
            if found:
                break
        assert found is not None, f"Meridian Ash frame {fr} failed"
        xs, xg, ys, yg, sc, tx, ty = found
        maps[fr] = found
        for t in pts:
            loc, glb = t["local"], t["global"]
            gx = sc * xg * loc[xs] + tx
            gy = sc * yg * loc[ys] + ty
            if gx != glb[0] or gy != glb[1]:
                bad_cp.append(t["id"])
    bad_cp.sort()

    g_st = []
    for st in sv["stations"]:
        xs, xg, ys, yg, sc, tx, ty = maps[st["frame"]]
        loc = st["local"]
        gx = sc * xg * loc[xs] + tx
        gy = sc * yg * loc[ys] + ty
        g_st.append((st["id"], gx, gy, st["square_range"]))

    rng = random.Random(42)
    for _ in range(30000):
        (_, x1, y1, d1), (_, x2, y2, d2), (_, x3, y3, d3) = rng.sample(g_st, 3)
        A11, A12 = 2 * (x2 - x1), 2 * (y2 - y1)
        A21, A22 = 2 * (x3 - x1), 2 * (y3 - y1)
        det = A11 * A22 - A12 * A21
        if det == 0:
            continue
        r1 = (d1 - d2) - (x1 * x1 + y1 * y1) + (x2 * x2 + y2 * y2)
        r2 = (d1 - d3) - (x1 * x1 + y1 * y1) + (x3 * x3 + y3 * y3)
        nx = r1 * A22 - r2 * A12
        ny = A11 * r2 - A21 * r1
        if nx % det != 0 or ny % det != 0:
            continue
        X, Y = nx // det, ny // det
        if abs(X) > lim or abs(Y) > lim:
            continue
        inl = sum(1 for _, gx, gy, dd in g_st if (X - gx) ** 2 + (Y - gy) ** 2 == dd)
        if inl == need_r:
            bad_r = sorted(sid for sid, gx, gy, dd in g_st if (X - gx) ** 2 + (Y - gy) ** 2 != dd)
            return f"{X},{Y}|" + ",".join(bad_cp) + "|" + ",".join(bad_r)
    raise RuntimeError("Meridian Ash trilateration failed")


def solve_blackout_timetable(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    ge = obs_map["gate-experiments.json"]["json"]
    net = obs_map["network.json"]["json"]
    p_lo, p_hi = ge["period_range"]

    gate_map = {}
    for g in ge["gates"]:
        tag = g["gate"]
        obs = g["observations"]
        need = len(obs) - g["faults"]
        found = []
        for p in range(p_lo, p_hi + 1):
            for a in range(p):
                for s in range(1, p):
                    ok = sum(1 for t, v in obs if ((1 if ((t - a) % p < s) else 0) == v))
                    if ok == need:
                        found.append((p, a, s))
        assert len(found) == 1, f"Gate {tag} ambiguous: {found}"
        gate_map[tag] = found[0]

    # Convert to Violet Transit format and reuse solver!
    edges_vt = []
    for eid, u, v, toll, dur, en, rk, col, gtag in net["edges"]:
        p, a, s = gate_map[gtag]
        edges_vt.append([eid, u, v, toll, dur, en, rk, col, p, a, s])
    vt_case = {
        "observations": [{
            "name": "network.json",
            "json": {
                "nodes": net["nodes"],
                "edges": edges_vt,
                "checkpoints": net["checkpoints"],
                "energy": net["energy"],
                "risk": net["risk"],
                "deadline": net["deadline"],
                "permit_color": net["permit_color"],
                "permit_discount": net["permit_discount"],
                "change_fee": net["change_fee"],
            }
        }]
    }
    route_ans = solve_violet_transit(vt_case)
    sched_str = ";".join(f"{tag}:{gate_map[tag][0]},{gate_map[tag][1]},{gate_map[tag][2]}" for tag in sorted(gate_map))
    return f"{sched_str}|{route_ans}"


def solve_threefold_budget(case):
    j = case["observations"][0]["json"]
    items = j["items"]
    b0, b1, b2 = j["budgets"]
    # Sort by value/avg_cost ratio descending for tight upper bound
    items_s = sorted(items, key=lambda it: -it["value"] / max(1, sum(it["costs"])))
    n = len(items_s)
    ids = [it["id"] for it in items_s]
    vals = [it["value"] for it in items_s]
    c0s = [it["costs"][0] for it in items_s]
    c1s = [it["costs"][1] for it in items_s]
    c2s = [it["costs"][2] for it in items_s]

    # Precompute tight suffix upper bound using 1D fractional knapsack per dimension?
    # Even simpler: suffix sum of values + per-dimension fractional upper bound
    def ub(idx, r0, r1, r2):
        best_u = 10**18
        for rs, cs in ((r0, c0s), (r1, c1s), (r2, c2s)):
            # Simple ratio upper bound in this dimension (safe upper bound!)
            rem_c = rs
            u = 0.0
            for k in range(idx, n):
                ck = cs[k]
                if ck <= rem_c:
                    rem_c -= ck
                    u += vals[k]
                elif ck > 0:
                    u += vals[k] * (rem_c / ck)
                    rem_c = 0
                    break
            # Note: items_s isn't sorted strictly by vals/cs for single dim, so better use suffix sum
        return sum(vals[idx:])

    # Better: precompute per-dimension indices sorted by val/cost[d] descending!
    order_d = []
    for d, cs in enumerate((c0s, c1s, c2s)):
        order_d.append(sorted(range(n), key=lambda i: -vals[i] / max(1e-9, cs[i])))
    cost_d = (c0s, c1s, c2s)

    def tight_ub(idx, r0, r1, r2):
        best = 10**18
        for d, r in enumerate((r0, r1, r2)):
            cs = cost_d[d]
            u = 0.0
            rem = r
            for k in order_d[d]:
                if k < idx:
                    continue
                ck = cs[k]
                if ck <= rem:
                    rem -= ck
                    u += vals[k]
                else:
                    if ck > 0:
                        u += vals[k] * (rem / ck)
                    break
            if u < best:
                best = u
        return int(best)

    best_val = [-1]
    best_ids = [None]

    def dfs(i, r0, r1, r2, cur_v, chosen):
        if i == n:
            if cur_v >= best_val[0]:
                sid = tuple(sorted(chosen))
                if cur_v > best_val[0] or sid < best_ids[0]:
                    best_val[0] = cur_v
                    best_ids[0] = sid
            return
        if cur_v + tight_ub(i, r0, r1, r2) < best_val[0]:
            return
        # Try taking i
        if c0s[i] <= r0 and c1s[i] <= r1 and c2s[i] <= r2:
            chosen.append(ids[i])
            dfs(i + 1, r0 - c0s[i], r1 - c1s[i], r2 - c2s[i], cur_v + vals[i], chosen)
            chosen.pop()
        # Try skipping i
        dfs(i + 1, r0, r1, r2, cur_v, chosen)

    dfs(0, b0, b1, b2, 0, [])
    return f"{best_val[0]}|" + ",".join(best_ids[0])


def solve_unwritten_parities(case):
    j = case["observations"][0]["json"]
    W = j["width"]
    N = W * W
    known = {int(k): v for k, v in j["known"].items()}
    parities = j["parities"]
    crc_exp = j["checksum"]

    unks = sorted(i for i in range(N) if i not in known)
    u_idx = {cell: i for i, cell in enumerate(unks)}
    m = len(unks)

    # Build GF(2) rows as (mask, rhs)
    rows = []
    for p in parities:
        rhs = p["parity"]
        mask = 0
        for cell in p["cells"]:
            if cell in known:
                rhs ^= known[cell]
            else:
                mask |= 1 << u_idx[cell]
        if mask != 0 or rhs != 0:
            rows.append([mask, rhs])

    # Gaussian elimination over GF(2)
    piv_row = {}
    r_idx = 0
    for col in range(m):
        bit = 1 << col
        found = None
        for r in range(r_idx, len(rows)):
            if rows[r][0] & bit:
                found = r
                break
        if found is None:
            continue
        rows[r_idx], rows[found] = rows[found], rows[r_idx]
        pm, pr = rows[r_idx]
        for r in range(len(rows)):
            if r != r_idx and (rows[r][0] & bit):
                rows[r][0] ^= pm
                rows[r][1] ^= pr
        piv_row[col] = r_idx
        r_idx += 1

    # Check if unique (all cols pivoted)
    assert len(piv_row) == m, f"Underdetermined GF(2) system: {len(piv_row)}/{m}"
    sol = dict(known)
    for col, cell in enumerate(unks):
        sol[cell] = rows[piv_row[col]][1]
    ans = "".join(str(sol[i]) for i in range(N))
    assert (zlib.crc32(ans.encode("ascii")) & 0xFFFFFFFF) == crc_exp, "Unwritten Parities CRC mismatch"
    return ans


def solve_state_bus(case):
    j = case["observations"][0]["json"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    tbl = {}
    for s, inp, out, ns in probes:
        tbl[(s, out)] = (inp, ns)
    s = 0
    res = []
    for o in target:
        inp, s = tbl[(s, o)]
        res.append(str(inp))
    ans = "".join(res)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_stripe_morgue(case):
    import itertools
    obs_map = {o["name"]: o for o in case["observations"]}
    card = obs_map["rack-card.json"]["json"]
    P = card["field"]
    deg = card["degree"]
    k = deg + 1
    tag_len = card["classification_tag_bytes"]
    cols = card["value_columns"]
    corrupt_n = card["corrupt_per_group"]

    groups = {}
    for name, o in obs_map.items():
        if not name.endswith(".bin"):
            continue
        sid = name.split("/")[-1].replace(".bin", "")
        raw = base64.b64decode(o["base64"])
        tag = raw[:tag_len]
        x = raw[tag_len]
        vals = struct.unpack(f">{cols}H", raw[tag_len + 1:])
        groups.setdefault(tag, []).append((sid, x, vals))

    chunks = {}
    bad_ids = []
    for tag, grp in groups.items():
        need = len(grp) - corrupt_n
        found = None
        for sub in itertools.combinations(grp, k):
            mat = [[pow(x, e, P) for e in range(k)] for _, x, _ in sub]
            rhs0 = [vals[0] for _, _, vals in sub]
            c0 = _gauss_mod(mat, rhs0, P)
            if c0 is None:
                continue
            ok0 = 0
            for _, x, vals in grp:
                ev = 0
                for co in reversed(c0):
                    ev = (ev * x + co) % P
                if ev == vals[0]:
                    ok0 += 1
            if ok0 == need:
                # Solve all columns
                rows = [c0]
                for col in range(1, cols):
                    cc = _gauss_mod(mat, [vals[col] for _, _, vals in sub], P)
                    rows.append(cc)
                # Verify bad shards
                bads = []
                for sid, x, vals in grp:
                    good = True
                    for col in range(cols):
                        ev = 0
                        for co in reversed(rows[col]):
                            ev = (ev * x + co) % P
                        if ev != vals[col]:
                            good = False
                            break
                    if not good:
                        bads.append(sid)
                if len(bads) == corrupt_n:
                    found = (rows, bads)
                    break
        assert found is not None, f"Stripe Morgue group {tag!r} failed"
        rows, bads = found
        bad_ids.extend(bads)
        # Recovered polynomial coefficients: 8 rows of 20 bytes, constant first; concatenate rows
        buf = bytearray()
        for r in range(k):
            for col in range(cols):
                v = rows[col][r]
                assert 0 <= v < 256
                buf.append(v)
        buf = bytes(buf)
        idx = buf[0]
        ln = buf[1]
        text = buf[2:2 + ln]
        crc_got = struct.unpack(">I", buf[2 + ln:2 + ln + 4])[0]
        assert (zlib.crc32(buf[:2 + ln]) & 0xFFFFFFFF) == crc_got, f"Stripe Morgue CRC mismatch in group {tag!r}"
        chunks[idx] = text.decode("ascii")

    full_text = "".join(chunks[i] for i in sorted(chunks.keys()))
    bad_ids.sort()
    return f"{full_text}|" + ",".join(bad_ids)


def solve_trajectory_forge(case):
    j = case["observations"][0]["json"]
    frames = sorted(j["frames"], key=lambda f: f["tick"])
    x0, y0 = j["anchored_position"]
    v_lo, v_hi = j["velocity_bounds"]
    a_lo, a_hi = j["acceleration_bounds"]

    ticks = [f["tick"] for f in frames]
    pt_sets = [{(px, py) for px, py in f["points"]} for f in frames]
    xs_sets = [{px for px, _ in s} for s in pt_sets]
    ys_sets = [{py for _, py in s} for s in pt_sets]

    x_cands = []
    for vx in range(v_lo, v_hi + 1):
        for ax in range(a_lo, a_hi + 1):
            if all((x0 + vx * t + ax * t * (t - 1) // 2) in xs_sets[i] for i, t in enumerate(ticks)):
                x_cands.append((vx, ax))

    y_cands = []
    for vy in range(v_lo, v_hi + 1):
        for ay in range(a_lo, a_hi + 1):
            if all((y0 + vy * t + ay * t * (t - 1) // 2) in ys_sets[i] for i, t in enumerate(ticks)):
                y_cands.append((vy, ay))

    matches = []
    for vx, ax in x_cands:
        for vy, ay in y_cands:
            coords = [(x0 + vx * t + ax * t * (t - 1) // 2, y0 + vy * t + ay * t * (t - 1) // 2) for t in ticks]
            if all(coords[i] in pt_sets[i] for i in range(len(ticks))):
                matches.append((vx, vy, ax, ay, coords))
    assert len(matches) == 1, f"Expected 1 trajectory match, got {len(matches)}"
    vx, vy, ax, ay, coords = matches[0]
    return f"{x0},{y0},{vx},{vy},{ax},{ay}|" + ";".join(f"{x},{y}" for x, y in coords)


def solve_residue_mirror(case):
    j = case["observations"][0]["json"]
    rows = j["rows"]
    sha = j.get("answer_sha256")
    x = 0
    mod = 1
    for p, rsum, rprod, a, b, qtag, ctag in rows:
        roots = []
        for v in range(p):
            if (v * v - rsum * v + rprod) % p == 0:
                if (a * v * v + b * v) % p == qtag and (v * v * v + 3 * v + 5) % p == ctag:
                    roots.append(v)
        assert len(roots) == 1, f"Residue Mirror p={p} roots={roots}"
        r = roots[0]
        t = ((r - x) % p) * pow(mod, -1, p) % p
        x += mod * t
        mod *= p
    ans = str(x)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_relative_datum(case):
    import itertools, random
    from collections import Counter
    obs_map = {o["name"]: o for o in case["observations"]}
    br = obs_map["beacon-ranges.json"]["json"]
    rc = obs_map["relative-control.json"]["json"]
    frames = rc["frames"]
    gf = rc["global_frame"]
    scales = rc["scales"]
    need_pp = rc["genuine_per_pair"]
    ties = rc["ties"]

    # 48 signed 3D axis permutations: (p0, s0, p1, s1, p2, s2)
    o3 = []
    for p in itertools.permutations((0, 1, 2)):
        for s0 in (1, -1):
            for s1 in (1, -1):
                for s2 in (1, -1):
                    o3.append((p[0], s0, p[1], s1, p[2], s2))

    # BFS from gf using already-recovered global coordinates
    transforms = {}
    resolved = {gf}

    def to_global(fr, pt):
        if fr == gf:
            return tuple(pt)
        (p0, s0, p1, s1, p2, s2), sc, (tx, ty, tz) = transforms[fr]
        return (
            sc * s0 * pt[p0] + tx,
            sc * s1 * pt[p1] + ty,
            sc * s2 * pt[p2] + tz,
        )

    while len(resolved) < len(frames):
        progress = False
        for fr in frames:
            if fr in resolved:
                continue
            # Find any resolved frame connected to `fr`
            for kf in list(resolved):
                pair_ties = [t for t in ties if (t["a"] == kf and t["b"] == fr) or (t["a"] == fr and t["b"] == kf)]
                if not pair_ties:
                    continue
                found = None
                for r in o3:
                    p0, s0, p1, s1, p2, s2 = r
                    for sc in scales:
                        cnt = Counter()
                        for t in pair_ties:
                            if t["a"] == kf:
                                g_pt, l_pt = to_global(kf, t["a_local"]), t["b_local"]
                            else:
                                g_pt, l_pt = to_global(kf, t["b_local"]), t["a_local"]
                            tx = g_pt[0] - sc * s0 * l_pt[p0]
                            ty = g_pt[1] - sc * s1 * l_pt[p1]
                            tz = g_pt[2] - sc * s2 * l_pt[p2]
                            cnt[(tx, ty, tz)] += 1
                        (tx, ty, tz), mc = cnt.most_common(1)[0]
                        if mc == need_pp:
                            found = (r, sc, (tx, ty, tz))
                            break
                    if found:
                        break
                if found is not None:
                    transforms[fr] = found
                    resolved.add(fr)
                    progress = True
                    break
        assert progress, f"Relative Datum BFS stuck; resolved={resolved}"

    bad_ctrl = sorted(t["id"] for t in ties if to_global(t["a"], t["a_local"]) != to_global(t["b"], t["b_local"]))

    # Transform stations to global frame
    g_st = []
    for st in br["stations"]:
        gx, gy, gz = to_global(st["frame"], st["local"])
        g_st.append((st["id"], gx, gy, gz, st["squared_range"]))

    need_r = br["genuine_ranges"]
    lo, hi = br["bounds"]
    import numpy as np
    rng = random.Random(42)
    for _ in range(50000):
        sub = rng.sample(g_st, 4)
        _, x0, y0, z0, d0 = sub[0]
        A = []
        b = []
        for _, xi, yi, zi, di in sub[1:]:
            A.append([2 * (xi - x0), 2 * (yi - y0), 2 * (zi - z0)])
            b.append((d0 - di) - (x0*x0 + y0*y0 + z0*z0) + (xi*xi + yi*yi + zi*zi))
        A = np.array(A, dtype=np.float64)
        if abs(np.linalg.det(A)) < 1e-6:
            continue
        sol = np.linalg.solve(A, np.array(b, dtype=np.float64))
        X, Y, Z = int(round(sol[0])), int(round(sol[1])), int(round(sol[2]))
        if not (lo <= X <= hi and lo <= Y <= hi and lo <= Z <= hi):
            continue
        inl = sum(1 for _, gx, gy, gz, dd in g_st if (X - gx)**2 + (Y - gy)**2 + (Z - gz)**2 == dd)
        if inl == need_r:
            bad_r = sorted(sid for sid, gx, gy, gz, dd in g_st if (X - gx)**2 + (Y - gy)**2 + (Z - gz)**2 != dd)
            return f"{X},{Y},{Z}|" + ",".join(bad_ctrl) + "|" + ",".join(bad_r)
    raise RuntimeError("Relative Datum trilateration failed")


def solve_polyform_foundry(case):
    j = case["observations"][0]["json"]
    W = j["width"]
    H = j["height"]
    holes = {(x, y) for x, y in j["holes"]}
    pieces = j["pieces"]
    anchors = {k: tuple(v) for k, v in j["anchors"].items()}

    # All non-hole cells
    valid_cells = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]
    cell_idx = {c: i for i, c in enumerate(valid_cells)}
    full_board = (1 << len(valid_cells)) - 1

    # D4 transforms of 2D point list
    def orientations(pts):
        out = set()
        for refl in (1, -1):
            for rot in range(4):
                t = []
                for x, y in pts:
                    rx, ry = x, y * refl
                    for _ in range(rot):
                        rx, ry = -ry, rx
                    t.append((rx, ry))
                mx = min(p[0] for p in t)
                my = min(p[1] for p in t)
                out.add(tuple(sorted((p[0] - mx, p[1] - my) for p in t)))
        return list(out)

    # Precompute all valid placements for each piece (must cover its anchor cell!)
    pids = sorted(pieces.keys())
    placements = {}
    for pid in pids:
        ax, ay = anchors[pid]
        seen_m = set()
        pl = []
        for ori in orientations(pieces[pid]):
            for ox, oy in ori:
                dx, dy = ax - ox, ay - oy
                cells = []
                mask = 0
                ok = True
                for px, py in ori:
                    gx, gy = px + dx, py + dy
                    if (gx, gy) not in cell_idx:
                        ok = False
                        break
                    cells.append((gx, gy))
                    mask |= 1 << cell_idx[(gx, gy)]
                if ok and mask not in seen_m:
                    seen_m.add(mask)
                    pl.append((mask, tuple(sorted(cells, key=lambda c: (c[1], c[0])))))
        placements[pid] = pl

    # Order pieces by fewest valid placements (MRV)
    order = sorted(pids, key=lambda pid: (len(placements[pid]), pid))
    chosen = {}
    sols = []

    def bt(idx, used_mask):
        if len(sols) > 1:
            return
        if idx == len(order):
            if used_mask == full_board:
                sols.append(dict(chosen))
            return
        pid = order[idx]
        for mask, cells in placements[pid]:
            if (used_mask & mask) == 0:
                chosen[pid] = cells
                bt(idx + 1, used_mask | mask)
                del chosen[pid]

    bt(0, 0)
    assert len(sols) == 1, f"Expected 1 Polyform Foundry solution, got {len(sols)}"
    res = sols[0]
    parts = []
    for pid in pids:
        cs = ",".join(f"{x}.{y}" for x, y in res[pid])
        parts.append(f"{pid}:{cs}")
    return "|".join(parts)


def solve_fractional_press(case):
    j = case["observations"][0]["json"]
    alpha = j["alphabet"]
    weights = j["weights"]
    length = j["length"]
    num = int(j["tag_hex"], 16)
    den = 1 << j["denominator_power"]
    crc_exp = j["crc32"]

    cum = [0]
    for w in weights:
        cum.append(cum[-1] + w)
    W = cum[-1]

    out = []
    for _ in range(length):
        scaled = (num * W) // den
        # Find symbol i with cum[i] <= scaled < cum[i+1]
        lo, hi = 0, len(weights) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if cum[mid] <= scaled < cum[mid + 1]:
                idx = mid
                break
            elif scaled < cum[mid]:
                hi = mid - 1
            else:
                lo = mid + 1
        out.append(alpha[idx])
        num = num * W - cum[idx] * den
        den = weights[idx] * den
    msg = "".join(out)
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == crc_exp, f"Fractional Press CRC mismatch"
    return msg


def solve_root_register(case):
    import numpy as np
    j = case["observations"][0]["json"]
    p = j["p"]
    coeffs = j["coefficients"]
    sha = j.get("answer_sha256")
    # Vectorized Horner's method mod p
    x = np.arange(p, dtype=np.int64)
    val = np.full(p, coeffs[-1] % p, dtype=np.int64)
    for c in reversed(coeffs[:-1]):
        val = (val * x + c) % p
    roots = np.where(val == 0)[0].tolist()
    roots.sort()
    ans = ",".join(str(r) for r in roots)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_exponent_ledger(case):
    j = case["observations"][0]["json"]
    p = j["p"]
    cal = j["calibration"]
    target = j["target"]
    sha = j.get("answer_sha256")
    phi = p - 1

    # Map base^e -> e for odd e in [1, phi)
    inv_map = {}
    base = cal[0][0]
    val = base % p
    step = (base * base) % p
    for e in range(1, phi, 2):
        inv_map[val] = e
        val = (val * step) % p

    ds = []
    for b, r in cal:
        assert b == base
        e = inv_map[r]
        ds.append(pow(e, -1, phi))

    out = bytes(pow(y, ds[i % len(ds)], p) for i, y in enumerate(target))
    ans = out.decode("ascii")
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_drift_register(case):
    from collections import Counter
    j = case["observations"][0]["json"]
    cal = j["calibration"]
    events = j["events"]
    gains = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    p_lo, p_hi = j["step_period_bounds"]
    bad_n = j["bad_per_device"]

    by_dev = {}
    for c in cal:
        by_dev.setdefault(c["device"], []).append((c["reference"], c["raw"]))

    params = {}
    for dev in sorted(by_dev.keys()):
        obs = by_dev[dev]
        need = len(obs) - bad_n
        found = []
        for g in gains:
            for per in range(p_lo, p_hi + 1):
                cnt = Counter(raw - g * t - (t // per) for t, raw in obs)
                bias, mc = cnt.most_common(1)[0]
                if mc == need and b_lo <= bias <= b_hi:
                    found.append((g, bias, per))
        assert len(found) == 1, f"Drift Register {dev} ambiguous: {found}"
        params[dev] = found[0]

    def inv_clock(raw, g, bias, per):
        # f(t) = g*t + bias + t//per, strictly increasing
        lo = (raw - bias) // (g + 1) - 10
        hi = (raw - bias) // g + 10
        while lo <= hi:
            mid = (lo + hi) // 2
            v = g * mid + bias + (mid // per)
            if v == raw:
                return mid
            elif v < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise RuntimeError(f"Could not invert clock for raw={raw}, params={(g, bias, per)}")

    ev_times = []
    for ev in events:
        g, bias, per = params[ev["device"]]
        t = inv_clock(ev["raw"], g, bias, per)
        ev_times.append((t, ev["id"]))
    ev_times.sort()
    ev_str = ",".join(eid for _, eid in ev_times)
    cal_str = ";".join(f"{dev}:{params[dev][0]},{params[dev][1]},{params[dev][2]}" for dev in sorted(params))
    return f"{ev_str}|{cal_str}"


def solve_split_codeword(case):
    import random
    j = case["observations"][0]["json"]
    p = j["p"]
    obs = j["observations"]
    sha = j.get("answer_sha256")
    deg = 9
    n = len(obs)
    need = n - 5
    rng = random.Random(42)

    for _ in range(5000):
        sub = rng.sample(obs, deg)
        mat = [[pow(x, e, p) for e in range(deg)] for x, _ in sub]
        rhs = [(y - pow(x, deg, p)) % p for x, y in sub]
        c = _gauss_mod(mat, rhs, p)
        if c is None:
            continue
        coeffs = c + [1]
        ok = 0
        for x, y in obs:
            v = 0
            for co in reversed(coeffs):
                v = (v * x + co) % p
            if v == y % p:
                ok += 1
        if ok == need:
            roots = []
            for x in range(p):
                v = 0
                for co in reversed(coeffs):
                    v = (v * x + co) % p
                if v == 0:
                    roots.append(x)
            ans = ",".join(str(r) for r in roots)
            if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                return ans
    raise RuntimeError("Split Codeword failed")


def solve_hidden_dendrite(case):
    from collections import Counter, defaultdict
    j = case["observations"][0]["json"]
    leaves = j["leaves"]
    reps = j["replicates"]

    pair_votes = defaultdict(Counter)
    for a, b, h in reps:
        key = (a, b) if a < b else (b, a)
        pair_votes[key][h] += 1

    dist = {}
    for key, ctr in pair_votes.items():
        h, mc = ctr.most_common(1)[0]
        assert mc == 5, f"Unexpected replicate count for {key}: {ctr}"
        dist[key] = h

    # Union-find ordered by height ascending
    parent = {lf: lf for lf in leaves}
    members = {lf: {lf} for lf in leaves}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_h = defaultdict(list)
    for (a, b), h in dist.items():
        by_h[h].append((a, b))

    merges = []
    for h in sorted(by_h.keys()):
        merged_this = set()
        for a, b in by_h[h]:
            ra, rb = find(a), find(b)
            if ra != rb:
                if ra > rb:
                    ra, rb = rb, ra
                parent[rb] = ra
                members[ra] |= members[rb]
                merged_this.add(ra)
        # Keep only final root(s) merged at this height
        roots = {find(r) for r in merged_this}
        assert len(roots) == 1, f"Non-distinct merge height {h}: {roots}"
        r = next(iter(roots))
        merges.append(f"{h}:" + ",".join(sorted(members[r])))
    return ";".join(merges)


def solve_anonymous_scans(case):
    import itertools
    from collections import Counter
    j = case["observations"][0]["json"]
    glb = j["global"]
    scans = j["scans"]
    need = j["matching_points"]

    o3 = []
    for p in itertools.permutations((0, 1, 2)):
        for s0 in (1, -1):
            for s1 in (1, -1):
                for s2 in (1, -1):
                    o3.append((p[0], s0, p[1], s1, p[2], s2))

    out = []
    for sc in sorted(scans, key=lambda s: s["id"]):
        pts = sc["points"]
        found = []
        for p0, s0, p1, s1, p2, s2 in o3:
            cnt = Counter()
            for lp in pts:
                rx = s0 * lp[p0]
                ry = s1 * lp[p1]
                rz = s2 * lp[p2]
                for gx, gy, gz in glb:
                    cnt[(gx - rx, gy - ry, gz - rz)] += 1
            (tx, ty, tz), mc = cnt.most_common(1)[0]
            if mc == need:
                found.append((p0, p1, p2, s0, s1, s2, tx, ty, tz))
        assert len(found) == 1, f"Anonymous Scans {sc['id']} got {len(found)} matches"
        vals = ",".join(str(v) for v in found[0])
        out.append(f"{sc['id']}:{vals}")
    return ";".join(out)


def solve_scarred_inscription(case):
    from collections import Counter
    j = case["observations"][0]["json"]
    L = j["original_length"]
    alpha = j["alphabet"]
    records = sorted(j["records"], key=lambda r: r["index"])

    def edit_dist_le2(a, b):
        if abs(len(a) - len(b)) > 2:
            return False
        la, lb = len(a), len(b)
        prev = list(range(lb + 1))
        for i in range(1, la + 1):
            cur = [i] + [0] * lb
            ai = a[i - 1]
            for k in range(1, lb + 1):
                c = prev[k - 1] if ai == b[k - 1] else prev[k - 1] + 1
                if prev[k] + 1 < c: c = prev[k] + 1
                if cur[k - 1] + 1 < c: c = cur[k - 1] + 1
                cur[k] = c
            prev = cur
        return prev[lb] <= 2

    def align_copy(c, consensus):
        # Return aligned string of length len(consensus) using indel at optimal spot
        lc = len(c)
        L0 = len(consensus)
        if lc == L0 + 1:
            best_s = -1
            best_a = None
            for skip in range(lc):
                cand = c[:skip] + c[skip + 1:]
                sc = sum(1 for x, y in zip(cand, consensus) if x == y)
                if sc > best_s:
                    best_s = sc
                    best_a = cand
            return best_a
        elif lc == L0 - 1:
            best_s = -1
            best_a = None
            for ins in range(L0):
                cand = c[:ins] + "?" + c[ins:]
                sc = sum(1 for x, y in zip(cand, consensus) if x == y)
                if sc > best_s:
                    best_s = sc
                    best_a = cand
            return best_a
        return c

    def recover_one(rec):
        copies = rec["copies"]
        crc_exp = rec["crc32"]
        # Initial alignment: compare every copy against first length-(L+1) copy with each deletion?
        # Even faster: for every prefix len i, majority vote across all copies aligned greedily!
        # Start by picking a length-(L+1) copy if available, else length-(L-1)
        def try_seed(seed):
            # Iterative EM consensus alignment!
            cons = seed
            for _ in range(5):
                aligned = [align_copy(c, cons) for c in copies]
                new_cons = []
                for pos in range(L):
                    cnt = Counter(a[pos] for a in aligned if a[pos] != "?")
                    new_cons.append(cnt.most_common(1)[0][0])
                new_cons = "".join(new_cons)
                if new_cons == cons:
                    break
                cons = new_cons
            if (zlib.crc32(cons.encode("ascii")) & 0xFFFFFFFF) == crc_exp:
                if all(edit_dist_le2(cons, c) for c in copies):
                    return cons
            return None

        # Seed from deleting each index of copies[0] (if len == L+1) or copies[1]
        for c0 in copies[:3]:
            if len(c0) == L + 1:
                for skip in range(len(c0)):
                    res = try_seed(c0[:skip] + c0[skip + 1:])
                    if res is not None:
                        return res
            elif len(c0) == L - 1:
                for ins in range(L):
                    res = try_seed(c0[:ins] + alpha[0] + c0[ins:])
                    if res is not None:
                        return res
        # Fallback: try 1-char substitutions around best majority consensus
        c0 = next(c for c in copies if len(c) == L + 1)
        # Align using longest common prefix/suffix voting
        best_cons = None
        best_agree = -1
        for skip in range(len(c0)):
            cons = c0[:skip] + c0[skip + 1:]
            for _ in range(4):
                aligned = [align_copy(c, cons) for c in copies]
                cons = "".join(Counter(a[pos] for a in aligned if a[pos] != "?").most_common(1)[0][0] for pos in range(L))
            ag = sum(sum(1 for x, y in zip(align_copy(c, cons), cons) if x == y) for c in copies)
            if ag > best_agree:
                best_agree = ag
                best_cons = cons
        for pos in range(L):
            for ch in alpha:
                cand = best_cons[:pos] + ch + best_cons[pos + 1:]
                if (zlib.crc32(cand.encode("ascii")) & 0xFFFFFFFF) == crc_exp:
                    if all(edit_dist_le2(cand, c) for c in copies):
                        return cand
        raise RuntimeError(f"Scarred Inscription record {rec['index']} failed")

    return "".join(recover_one(r) for r in records)


def solve_trellis_echo(case):
    obs_map = {o["name"]: o for o in case["observations"]}
    cap = obs_map["capture.json"]["json"]
    ke = obs_map["known-experiments.json"]["json"]
    mem = ke["memory"]
    out_ch = ke["output_channels"]
    n_states = 1 << mem
    mask_state = n_states - 1

    # Collect (x_5bit, y_bits) from training
    pairs = []
    for tr in ke["training"]:
        inp = tr["input"]
        out = tr["output"]
        hist = 0
        for i, bch in enumerate(inp):
            b = 1 if bch == "1" else 0
            x = (hist << 1) | b
            ys = [1 if out[i * out_ch + c] == "1" else 0 for c in range(out_ch)]
            pairs.append((x, ys))
            hist = x & mask_state

    masks = []
    pols = []
    for c in range(out_ch):
        best = (-1, 0, 0)
        for m in range(1, 1 << (mem + 1)):
            same = sum(1 for x, ys in pairs if ((x & m).bit_count() & 1) == ys[c])
            if same > best[0]:
                best = (same, m, 0)
            if (len(pairs) - same) > best[0]:
                best = (len(pairs) - same, m, 1)
        masks.append(best[1])
        pols.append(best[2])

    # Precompute emit bits for each 5-bit x
    emit = [
        tuple(((x & masks[c]).bit_count() & 1) ^ pols[c] for c in range(out_ch))
        for x in range(1 << (mem + 1))
    ]

    enc = cap["encoded"]
    n_steps = len(enc) // out_ch
    tail = cap["tail_bits"]
    obs_steps = [
        tuple(1 if enc[i * out_ch + c] == "1" else 0 for c in range(out_ch))
        for i in range(n_steps)
    ]

    # Viterbi decoding starting at state 0, ending at state 0
    INF = 10**9
    dp = [INF] * n_states
    dp[0] = 0
    back = [[None] * n_states for _ in range(n_steps)]

    for i in range(n_steps):
        ob = obs_steps[i]
        ndp = [INF] * n_states
        brow = back[i]
        for s in range(n_states):
            ds = dp[s]
            if ds >= INF:
                continue
            for b in (0, 1):
                x = (s << 1) | b
                ns = x & mask_state
                em = emit[x]
                dist = (em[0] != ob[0]) + (em[1] != ob[1]) + (em[2] != ob[2])
                cand = ds + dist
                if cand < ndp[ns]:
                    ndp[ns] = cand
                    brow[ns] = (s, b)
        dp = ndp

    # Backtrack from state 0
    bits = []
    cur = 0
    for i in range(n_steps - 1, -1, -1):
        ps, b = back[i][cur]
        bits.append(b)
        cur = ps
    bits.reverse()
    msg_bits = bits[:-tail]
    raw = bytearray()
    for i in range(0, len(msg_bits), 8):
        v = 0
        for b in msg_bits[i:i + 8]:
            v = (v << 1) | b
        raw.append(v)
    raw = bytes(raw)
    msg = raw[:-4]
    crc_got = struct.unpack(">I", raw[-4:])[0]
    assert (zlib.crc32(msg) & 0xFFFFFFFF) == crc_got, "Trellis Echo CRC mismatch"
    ms = ",".join(str(m) for m in masks)
    ps = "".join(str(p) for p in pols)
    return f"{msg.decode('ascii')}|{ms}|{ps}"


def solve_circular_multiplication(case):
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    N = len(target[0])

    # y[i] = sum_k h[k] * x[(i - k) % N] mod p
    x0, y0 = probes[0]
    mat = [[x0[(i - k) % N] % p for k in range(N)] for i in range(N)]
    h = _gauss_mod(mat, [v % p for v in y0], p)
    assert h is not None, "Circular Multiplication kernel solve failed"
    # Verify on all probes
    for xp, yp in probes:
        for i in range(N):
            assert sum(h[k] * xp[(i - k) % N] for k in range(N)) % p == yp[i] % p

    H = [[h[(i - k) % N] % p for k in range(N)] for i in range(N)]
    Hinv = _inv_mat_mod(H, p)

    out = bytearray()
    for blk in target:
        for i in range(N):
            v = sum(Hinv[i][k] * blk[k] for k in range(N)) % p
            out.append(v)
    ans = bytes(out).rstrip(b"\x00").decode("ascii")
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_drifted_public_clocks(case):
    import itertools, math, random
    j = case["observations"][0]["json"]
    ties = j["tie_points"]
    targets = j["targets"]
    sha = j.get("answer_sha256")

    by_ch = {}
    for ch, t, loc in ties:
        by_ch.setdefault(ch, []).append((t, loc))

    quads = {}
    for ch, pts in by_ch.items():
        best = (-1, None)
        # Solve exact integer quadratic through 3 points using Cramer's rule
        for (t1, y1), (t2, y2), (t3, y3) in itertools.combinations(pts, 3):
            det = (t1 - t2) * (t1 - t3) * (t2 - t3)
            if det == 0:
                continue
            # Lagrange form: y = a*t^2 + b*t + c
            # Use exact integer arithmetic:
            # a = (y1*(t2-t3) + y2*(t3-t1) + y3*(t1-t2)) / ((t1-t2)*(t1-t3)*(t2-t3))
            #Wait check sign: d = (t1-t2)*(t1-t3)*(t2-t3)
            # a * d = y1*(t2-t3) - y2*(t1-t3) + y3*(t1-t2)  ?
            # Verify: t1=0,t2=1,t3=2, y=t^2 -> y1=0,y2=1,y3=4.
            # d = (-1)*(-2)*(-1) = -2.
            # y1*(t2-t3) + y2*(t3-t1) + y3*(t1-t2) = 0 + 1*(2) + 4*(-1) = -2. So a = (-2)/(-2) = 1! Exact!
            num_a = y1 * (t2 - t3) + y2 * (t3 - t1) + y3 * (t1 - t2)
            if num_a % det != 0:
                continue
            a = num_a // det
            if a <= 0:
                continue
            # Remaining linear eqs: b*t + c = y - a*t^2
            r1 = y1 - a * t1 * t1
            r2 = y2 - a * t2 * t2
            if (r1 - r2) % (t1 - t2) != 0:
                continue
            b = (r1 - r2) // (t1 - t2)
            c = r1 - b * t1
            if a * t3 * t3 + b * t3 + c != y3:
                continue
            ok = sum(1 for t, y in pts if a * t * t + b * t + c == y)
            if ok > best[0]:
                best = (ok, (a, b, c))
                if ok >= len(pts) - 2:
                    break
        assert best[1] is not None, f"Drifted Public Clocks failed for ch {ch}"
        quads[ch] = best[1]

    out = []
    for ch, loc in targets:
        a, b, c = quads[ch]
        cc = c - loc
        disc = b * b - 4 * a * cc
        assert disc >= 0
        sq = math.isqrt(disc)
        assert sq * sq == disc
        roots = []
        for num in (-b + sq, -b - sq):
            if num % (2 * a) == 0:
                r = num // (2 * a)
                if 0 <= r < 100000:
                    roots.append(r)
        assert len(roots) == 1, f"Ambiguous root for ch={ch}, loc={loc}: {roots}"
        out.append(str(roots[0]))
    ans = ",".join(out)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_composite_register(case):
    import random
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    N = len(target[0])
    n = len(probes)
    rng = random.Random(42)

    A = []
    b = []
    for ch in range(N):
        best = (-1, None)
        for _ in range(500):
            sub = rng.sample(probes, N + 1)
            mat = [list(xp) + [1] for xp, _ in sub]
            rhs = [yp[ch] % p for _, yp in sub]
            sol = _gauss_mod(mat, rhs, p)
            if sol is None:
                continue
            ok = sum(1 for xp, yp in probes if (sum(sol[k] * xp[k] for k in range(N)) + sol[N]) % p == yp[ch] % p)
            if ok > best[0]:
                best = (ok, sol)
                if ok >= n - 5:
                    break
        assert best[1] is not None
        A.append(best[1][:N])
        b.append(best[1][N])

    Ainv = _inv_mat_mod(A, p)
    out = bytearray()
    for blk in target:
        t = [(blk[i] - b[i]) % p for i in range(N)]
        for i in range(N):
            out.append(sum(Ainv[i][k] * t[k] for k in range(N)) % p)
    ans = bytes(out).rstrip(b"\x00").decode("ascii")
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_triangular_function(case):
    j = case["observations"][0]["json"]
    W = j["width"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")

    def solve_gf2(rows, ncols):
        # rows: list of [mask, rhs]
        # returns (ok, sol_mask)
        rs = [r[:] for r in rows]
        piv = {}
        ri = 0
        for col in range(ncols):
            bit = 1 << col
            found = None
            for r in range(ri, len(rs)):
                if rs[r][0] & bit:
                    found = r
                    break
            if found is None:
                continue
            rs[ri], rs[found] = rs[found], rs[ri]
            pm, pr = rs[ri]
            for r in range(len(rs)):
                if r != ri and (rs[r][0] & bit):
                    rs[r][0] ^= pm
                    rs[r][1] ^= pr
            piv[col] = ri
            ri += 1
        for r in range(ri, len(rs)):
            if rs[r][1] != 0:
                return False, 0
        sol = 0
        for col, rr in piv.items():
            if rs[rr][1]:
                sol |= 1 << col
        return True, sol

    # For each bit i, recover (lin_mask, pair_or_None)
    # lin_mask uses bit 0 = constant, bits 1..i = x_0..x_{i-1}
    funcs = []
    # Precompute base masks for each probe
    base_masks = [1 | ((x & ((1 << W) - 1)) << 1) for x, _ in probes]

    for i in range(W):
        m_low = (1 << (i + 1)) - 1
        rhs_base = [((y ^ x) >> i) & 1 for x, y in probes]
        if i < 2:
            rows = [[base_masks[t] & m_low, rhs_base[t]] for t in range(len(probes))]
            ok, sol = solve_gf2(rows, i + 1)
            assert ok, f"Triangular bit {i} failed"
            funcs.append((sol, None))
        else:
            found = None
            for a in range(i):
                for b in range(a + 1, i):
                    rows = [
                        [base_masks[t] & m_low, rhs_base[t] ^ (((probes[t][0] >> a) & 1) & ((probes[t][0] >> b) & 1))]
                        for t in range(len(probes))
                    ]
                    ok, sol = solve_gf2(rows, i + 1)
                    if ok:
                        # Double check no free vars ambiguity (or check all probes match - already guaranteed)
                        found = (sol, (a, b))
                        break
                if found is not None:
                    break
            assert found is not None, f"Triangular bit {i} failed"
            funcs.append(found)

    # Invert bit by bit from i=0..W-1
    out = bytearray()
    for y in target:
        x = 0
        for i in range(W):
            lin_m, pair = funcs[i]
            bm = 1 | (x << 1)
            val = ((bm & lin_m).bit_count() & 1)
            if pair is not None:
                a, b = pair
                val ^= ((x >> a) & 1) & ((x >> b) & 1)
            xi = ((y >> i) & 1) ^ val
            x |= xi << i
        out.extend(x.to_bytes(W // 8, "little"))
    ans = bytes(out).rstrip(b"\x00").decode("ascii")
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_serial_operators(case):
    j = case["observations"][0]["json"]
    p = j["p"]
    probes = j["probes"]
    prog = j["program"]
    term = j["terminal"]
    sha = j.get("answer_sha256")

    by_op = {}
    for op, x, y in probes:
        by_op.setdefault(op, []).append((x, y))

    ops = {}
    for op, pts in by_op.items():
        (x1, y1), (x2, y2) = pts[0], pts[1]
        a = ((y1 - y2) * pow((x1 - x2) % p, -1, p)) % p
        b = (y1 - a * x1) % p
        assert all((a * x + b) % p == y for x, y in pts)
        ops[op] = (pow(a, -1, p), b)

    s = term
    for op in reversed(prog):
        inv_a, b = ops[op]
        s = ((s - b) * inv_a) % p
    ans = str(s)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_anisotropic_survey(case):
    from collections import Counter
    j = case["observations"][0]["json"]
    base = j["base"]
    unl = j["unlabelled"]
    sha = j.get("answer_sha256")
    unl_set = {(x, y) for x, y in unl}

    for swap in (False, True):
        for s1 in range(2, 7):
            for s2 in range(2, 7):
                # Vote separately or jointly on (tx, ty)
                cnt = Counter()
                for _, bx, by in base:
                    lx = (by if swap else bx) * s1
                    ly = (bx if swap else by) * s2
                    for ux, uy in unl:
                        cnt[(ux - lx, uy - ly)] += 1
                (tx, ty), mc = cnt.most_common(1)[0]
                if mc == 23:
                    matched = sorted(
                        lbl for lbl, bx, by in base
                        if ((by if swap else bx) * s1 + tx, (bx if swap else by) * s2 + ty) in unl_set
                    )
                    ans = ",".join(matched)
                    if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                        return ans
    raise RuntimeError("Anisotropic Survey failed")


def solve_coupled_placement(case):
    j = case["observations"][0]["json"]
    dist = j["distance"]
    place = j["placement"]
    inter = j["interaction"]
    N = len(place)

    # Order instruments by fewest valid sites (MRV)
    valid_sites = [[s for s in range(N) if place[i][s] is not None] for i in range(N)]
    order = sorted(range(N), key=lambda i: (len(valid_sites[i]), i))

    min_p = [min(place[i][s] for s in valid_sites[i]) for i in range(N)]
    rem_lb = [0] * (N + 1)
    for k in range(N - 1, -1, -1):
        rem_lb[k] = rem_lb[k + 1] + min_p[order[k]]

    assign = [-1] * N
    used_s = [False] * N
    best_cost = [10**18]
    best_vec = [None]

    def bt(k, cur_cost):
        if cur_cost + rem_lb[k] >= best_cost[0]:
            return
        if k == N:
            best_cost[0] = cur_cost
            best_vec[0] = assign[:]
            return
        i = order[k]
        pi = place[i]
        ii = inter[i]
        # Sort candidate sites by immediate incremental cost
        cands = []
        for s in valid_sites[i]:
            if used_s[s]:
                continue
            add = pi[s]
            ds = dist[s]
            for pk in range(k):
                j2 = order[pk]
                w = ii[j2]
                if w:
                    add += w * ds[assign[j2]]
            if cur_cost + add + rem_lb[k + 1] < best_cost[0]:
                cands.append((add, s))
        cands.sort()
        for add, s in cands:
            assign[i] = s
            used_s[s] = True
            bt(k + 1, cur_cost + add)
            used_s[s] = False
            assign[i] = -1

    bt(0, 0)
    assert best_vec[0] is not None
    return ",".join(str(x) for x in best_vec[0]) + f"|{best_cost[0]}"


def solve_subset_transcript(case):
    j = case["observations"][0]["json"]
    w = j["weights"]
    t_sum = j["sum"]
    t_chk = j["check"]
    sha = j.get("answer_sha256")
    n = len(w)
    half = n // 2
    cubes = [(i + 1) ** 3 for i in range(n)]

    # Left half: map (sum, check, popcount) -> list of masks
    left = {}
    def gen_left(i, s, c, pc, mask):
        if pc > 15 or pc + (half - i) < 0:
            return
        if i == half:
            left.setdefault((pc, s, c), []).append(mask)
            return
        gen_left(i + 1, s, c, pc, mask)
        if pc < 15:
            gen_left(i + 1, s + w[i], c + cubes[i], pc + 1, mask | (1 << i))

    gen_left(0, 0, 0, 0, 0)

    sol = [None]
    def gen_right(i, s, c, pc, mask):
        if sol[0] is not None or pc > 15:
            return
        if i == n:
            key = (15 - pc, t_sum - s, t_chk - c)
            if key in left:
                for lmask in left[key]:
                    full = lmask | mask
                    idxs = [k for k in range(n) if (full >> k) & 1]
                    ans = ",".join(str(x) for x in idxs)
                    if not sha or hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha:
                        sol[0] = ans
                        return
            return
        gen_right(i + 1, s, c, pc, mask)
        if pc < 15:
            gen_right(i + 1, s + w[i], c + cubes[i], pc + 1, mask | (1 << i))

    gen_right(half, 0, 0, 0, 0)
    assert sol[0] is not None, "Subset Transcript failed"
    return sol[0]


def solve_latent_channel(case):
    j = case["observations"][0]["json"]
    states = j["states"]
    tc = j["transition_cost"]
    ec = j["emission_cost"]
    start = j["start"]
    term = j["terminal"]
    obs = j["observations"]
    S = len(states)
    N = len(obs)
    INF = 10**18

    # Backward DP: dp[i][prev_s] = min cost to assign obs[i..N-1] ending at `term`
    dp = [[INF] * S for _ in range(N + 1)]
    dp[N][term] = 0
    for i in range(N - 1, -1, -1):
        oi = obs[i]
        nxt = dp[i + 1]
        cur = dp[i]
        for ps in range(S):
            trow = tc[ps]
            best = INF
            for ns in range(S):
                v = trow[ns] + ec[ns][oi] + nxt[ns]
                if v < best:
                    best = v
            cur[ps] = best

    opt_cost = dp[0][start]
    assert opt_cost < INF
    # Reconstruct lex-smallest state path
    path = []
    ps = start
    for i in range(N):
        oi = obs[i]
        target = dp[i][ps]
        for ns in range(S):
            if tc[ps][ns] + ec[ns][oi] + dp[i + 1][ns] == target:
                path.append(states[ns])
                ps = ns
                break
    return f"{opt_cost}|" + "".join(path)


def solve_overlapping_export(case):
    j = case["observations"][0]["json"]
    records = j["records"]
    indices = j["indices"]
    sha = j.get("answer_sha256")
    N = 101
    arr = [None] * N
    for start, rot, frag in records:
        L = len(frag)
        r = rot % L
        unr = frag[L - r:] + frag[:L - r] if r else frag
        for i, val in enumerate(unr):
            pos = (start + i) % N
            if arr[pos] is not None:
                assert arr[pos] == val, f"Overlap mismatch at {pos}"
            arr[pos] = val
    ans = ",".join(str(arr[i]) for i in indices)
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_single_pass_itinerary(case):
    j = case["observations"][0]["json"]
    costs = j["costs"]
    prec = j["precedence"]
    N = len(costs)
    full = (1 << N) - 1
    end = N - 1

    # req[v] = bitmask of nodes that must be visited BEFORE v
    req = [0] * N
    for a, b in prec:
        req[b] |= 1 << a

    INF = 10**18
    # Backward Held-Karp DP: memo[(mask, u)] = min cost from u to end having visited `mask`
    # Use iterative by popcount descending or top-down memo (super sparse because of precedence!)
    memo = {}

    def solve(mask, u):
        if mask == full:
            return 0 if u == end else INF
        key = (mask, u)
        if key in memo:
            return memo[key]
        best = INF
        row = costs[u]
        unvisited = full ^ mask
        # Can only visit `end` when all other nodes are visited
        if unvisited != (1 << end):
            unvisited &= ~(1 << end)
        m = unvisited
        while m:
            bit = m & -m
            v = bit.bit_length() - 1
            m ^= bit
            c = row[v]
            if c is None:
                continue
            if (req[v] & mask) != req[v]:
                continue
            val = c + solve(mask | bit, v)
            if val < best:
                best = val
        memo[key] = best
        return best

    opt = solve(1, 0)
    assert opt < INF
    path = [0]
    mask = 1
    u = 0
    while mask != full:
        target = memo[(mask, u)]
        row = costs[u]
        for v in range(N):
            bit = 1 << v
            if mask & bit:
                continue
            if v == end and (mask | bit) != full:
                continue
            c = row[v]
            if c is None or (req[v] & mask) != req[v]:
                continue
            if c + solve(mask | bit, v) == target:
                path.append(v)
                mask |= bit
                u = v
                break
    return f"{opt}|" + ",".join(str(x) for x in path)


def solve_red_dispatch(case):
    j = case["observations"][0]["json"]
    jobs = j["jobs"]
    crews = j["crews"]
    fees = j["fees"]
    init_t = j["initial_travel"]
    tr_t = j["transfer_time"]
    tr_f = j["transfer_fee"]
    tc = j["travel_charge"]
    nc = len(crews)
    nj = len(jobs)

    # Precompute valid (cost, job_mask, rig_mask, j1, j2) per crew
    crew_opts = []
    for ci, cr in enumerate(crews):
        ready = cr["ready"]
        opts = []
        for j1 in range(nj):
            f1_fee = fees[ci][j1]
            if f1_fee is None:
                continue
            jb1 = jobs[j1]
            s1 = max(jb1["earliest"], ready + init_t[ci][j1])
            f1 = s1 + jb1["duration"]
            if f1 > jb1["latest_finish"]:
                continue
            rm1 = 0
            if jb1["equipment"]:
                rm1 = ((1 << jb1["duration"]) - 1) << s1
            for j2 in range(nj):
                if j2 == j1:
                    continue
                f2_fee = fees[ci][j2]
                if f2_fee is None:
                    continue
                jb2 = jobs[j2]
                s2 = max(jb2["earliest"], f1 + tr_t[j1][j2])
                f2 = s2 + jb2["duration"]
                if f2 > jb2["latest_finish"]:
                    continue
                rm2 = 0
                if jb2["equipment"]:
                    rm2 = ((1 << jb2["duration"]) - 1) << s2
                if rm1 & rm2:
                    continue
                cost = f1_fee + f2_fee + tr_f[j1][j2] + init_t[ci][j1] * tc
                opts.append((cost, (1 << j1) | (1 << j2), rm1 | rm2, j1, j2))
        opts.sort(key=lambda x: (x[0], x[3], x[4]))
        crew_opts.append(opts)

    rem_lb = [0] * (nc + 1)
    for ci in range(nc - 1, -1, -1):
        rem_lb[ci] = rem_lb[ci + 1] + crew_opts[ci][0][0]

    best_cost = [10**18]
    best_vec = [None]
    chosen = [None] * nc

    def bt(ci, used_j, used_r, cur_cost):
        if cur_cost + rem_lb[ci] > best_cost[0]:
            return
        if ci == nc:
            vec = tuple((chosen[k][0], chosen[k][1]) for k in range(nc))
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
                best_cost[0] = cur_cost
                best_vec[0] = vec
            return
        for cost, jm, rm, j1, j2 in crew_opts[ci]:
            if cur_cost + cost + rem_lb[ci + 1] > best_cost[0]:
                break
            if (used_j & jm) or (used_r & rm):
                continue
            chosen[ci] = (j1, j2)
            bt(ci + 1, used_j | jm, used_r | rm, cur_cost + cost)

    bt(0, 0, 0, 0)
    assert best_vec[0] is not None, "Red Dispatch failed"
    parts = [f"{crews[ci]['id']}:{jobs[j1]['id']}>{jobs[j2]['id']}" for ci, (j1, j2) in enumerate(best_vec[0])]
    parts.append(str(best_cost[0]))
    return "|".join(parts)


def solve_copper_ledger(case):
    from collections import Counter, defaultdict
    obs_map = {o["name"]: o for o in case["observations"]}
    bal_j = obs_map["balances.json"]["json"]
    clr_j = obs_map["clearing.json"]["json"]
    mer_j = obs_map["merchant.json"]["json"]

    rates = clr_j["rates"]
    def conv(amt, rid):
        n, d = rates[rid]
        return (2 * n * amt + d) // (2 * d)

    # Clock offset per terminal = raw - trusted
    off_votes = defaultdict(Counter)
    for c in clr_j["clock_calibration"]:
        off_votes[c["terminal"]][c["raw"] - c["trusted"]] += 1
    offsets = {term: ctr.most_common(1)[0][0] for term, ctr in off_votes.items()}

    # Deduplicate by event ID
    events = {e["id"]: e for e in mer_j["events"]}
    credits = {c["id"]: c for c in clr_j["credits"]}
    refunds = {r["id"]: r for r in mer_j["refunds"]}

    pay_groups = defaultdict(list)
    for e in events.values():
        amt = conv(e["minor"], e["rate"])
        key = (e["terminal"], e["auth"], e["rate"], amt)
        pay_groups[key].append((e["time"], e["id"], e, amt))

    crd_groups = defaultdict(list)
    for c in credits.values():
        key = (c["terminal"], c["auth"], c["rate"], c["settled_minor"])
        ct = c["raw_time"] - offsets[c["terminal"]]
        crd_groups[key].append((ct, c["id"], c))

    bal = dict(bal_j["opening"])
    pay_info = {}
    for key, plist in pay_groups.items():
        clist = crd_groups[key]
        assert len(plist) == len(clist), f"Group size mismatch for {key}: {len(plist)} vs {len(clist)}"
        plist.sort()
        clist.sort()
        for (pt, pid, e, amt), (ct, cid, c) in zip(plist, clist):
            assert ct - pt in (0, 1), f"Timestamp mismatch for {pid} vs {cid}: {ct} - {pt}"
            src = e["source"]
            dst = c["destination"]
            bal[src] -= e["minor"]
            bal[dst] += amt
            pay_info[pid] = (src, dst, e["rate"])

    for r in refunds.values():
        src, dst, rid = pay_info[r["payment"]]
        bal[src] += r["minor"]
        bal[dst] -= conv(r["minor"], rid)

    diffs = []
    for ac, rep in sorted(bal_j["reported_close"].items()):
        comp = bal[ac]
        if rep != comp:
            diffs.append(f"{ac}:{rep - comp}")
    assert len(diffs) == 11, f"Expected 11 bad balances, got {len(diffs)}"
    return ",".join(diffs)


def solve_column_cipher(case):
    import itertools
    j = case["observations"][0]["json"]
    probes = j["probes"]
    target = j["target"]
    length = j["length"]
    sha = j.get("answer_sha256")
    B = 7

    # Split probes into 7-char blocks
    blocks = []
    for p_in, p_out in probes:
        for i in range(0, len(p_in), B):
            blocks.append((p_in[i:i + B], p_out[i:i + B]))

    # Try all 7! = 5040 permutations: out[j] = S(in[perm[j]])
    found = None
    for perm in itertools.permutations(range(B)):
        s_map = {}
        ok = True
        for bi, bo in blocks:
            for k in range(B):
                c_in = bi[perm[k]]
                c_out = bo[k]
                if c_in in s_map:
                    if s_map[c_in] != c_out:
                        ok = False
                        break
                else:
                    s_map[c_in] = c_out
            if not ok:
                break
        if ok and len(set(s_map.values())) == len(s_map):
            found = (perm, {v: k for k, v in s_map.items()})
            break
    assert found is not None, "Column Cipher failed"
    perm, s_inv = found

    out = []
    for i in range(0, len(target), B):
        blk = target[i:i + B]
        dec = [""] * B
        for k in range(B):
            dec[perm[k]] = s_inv[blk[k]]
        out.append("".join(dec))
    ans = "".join(out)[:length]
    if sha:
        assert hashlib.sha256(ans.encode("utf-8")).hexdigest() == sha
    return ans


def solve_last_logbook(case):
    from collections import Counter, defaultdict
    obs_map = {o["name"]: o for o in case["observations"]}
    amb = obs_map["amber.json"]["json"]["fragments"]
    obs = obs_map["obsidian.json"]["json"]["fragments"]
    hdr_j = obs_map["headers.json"]["json"]
    headers = hdr_j["headers"]
    terminal = hdr_j["terminal"]
    genesis = hdr_j["genesis"]
    n_rec = hdr_j["records"]

    off_votes = defaultdict(Counter)
    for c in hdr_j["clock_calibration"]:
        off_votes[c["medium"]][c["raw"] - c["trusted"]] += 1
    offsets = {m: ctr.most_common(1)[0][0] for m, ctr in off_votes.items()}

    amb_by_t = defaultdict(list)
    for f in amb:
        amb_by_t[f["raw_time"] - offsets["amber"]].append(f["fragment"])
    obs_by_t = defaultdict(list)
    for f in obs:
        obs_by_t[f["raw_time"] - offsets["obsidian"]].append(f["fragment"])

    by_digest = defaultdict(list)
    for h in headers:
        by_digest[h["digest"]].append(h)

    def find_payload(h):
        ht = h["time"]
        hid = h["id"]
        hseq = h["sequence"]
        hpar = h["parent"]
        hdig = h["digest"]
        prefix = f"{hid}|{hseq}|{ht}|".encode("utf-8")
        suffix = f"|{hpar}".encode("utf-8")
        ac = []
        for dt in range(-2, 3):
            ac.extend(amb_by_t.get(ht + dt, ()))
        oc = []
        for dt in range(-2, 3):
            oc.extend(obs_by_t.get(ht + dt, ()))
        # Deduplicate while preserving
        ac = list(dict.fromkeys(ac))
        oc = list(dict.fromkeys(oc))
        for a in ac:
            pa = prefix + a.encode("utf-8")
            for o in oc:
                if hashlib.sha256(pa + o.encode("utf-8") + suffix).hexdigest() == hdig:
                    return a + o
        return None

    # Walk backward from terminal -> genesis
    def dfs(dig, seq_exp, acc):
        if seq_exp == -1:
            return acc if dig == genesis else None
        for h in by_digest.get(dig, ()):
            if h["sequence"] != seq_exp:
                continue
            pl = find_payload(h)
            if pl is not None:
                res = dfs(h["parent"], seq_exp - 1, acc + [(h["id"], pl)])
                if res is not None:
                    return res
        return None

    chain = dfs(terminal, n_rec - 1, [])
    assert chain is not None, "Last Logbook chain failed"
    chain.reverse()
    ids_str = ",".join(x[0] for x in chain)
    pl_sha = hashlib.sha256("".join(x[1] for x in chain).encode("utf-8")).hexdigest()
    return f"{ids_str}|{pl_sha}"


SOLVERS = {
    "Carry Cipher": solve_carry_cipher,
    "Mosaic of Salt: Damaged Tesserae": solve_mosaic,
    "Road Time Audit": solve_road_time_audit,
    "Network Projection": solve_network_projection,
    "Quiet Carrier: Overlapping Frames": solve_quiet_carrier,
    "Factory Interlock": solve_factory_interlock,
    "Adjacent Powers": solve_adjacent_powers,
    "Mixed Radix": solve_mixed_radix,
    "Black Pendulum: Phantom Clock": solve_black_pendulum,
    "State Echo": solve_state_echo,
    "Sealed Cargo": solve_sealed_cargo,
    "Violet Transit: Curfew Network": solve_violet_transit,
    "Walking Survey": solve_walking_survey,
    "Differential Stream": solve_differential_stream,
    "Residue Chronicle": solve_residue_chronicle,
    "Interference Spectrum": solve_interference_spectrum,
    "Glass Orchard: False Plates": solve_glass_orchard,
    "Weighted Syntax": solve_weighted_syntax,
    "Numbered Shares": solve_numbered_shares,
    "Two Half-Rounds": solve_two_half_rounds,
    "Prism Matrix": solve_prism_matrix,
    "Orphan Recurrence": solve_orphan_recurrence,
    "Matching Vault": solve_matching_vault,
    "Oblique Datum": solve_oblique_datum,
    "Projection Calc": solve_projection_calc,
    "Sequence Alignment": solve_sequence_alignment,
    "Unglossed Register": solve_unglossed_register,
    "Phantom Choir: Detuned Pilot": solve_phantom_choir,
    "Sable Grammar: Fractured Dialects": solve_sable_grammar,
    "Twofold Inventory": solve_twofold_inventory,
    "Rotated Bit Bus": solve_rotated_bit_bus,
    "Causal Order": solve_causal_order,
    "Reordered Alphabet": solve_reordered_alphabet,
    "Reservoir Relay": solve_reservoir_relay,
    "Signed Road Register": solve_signed_road_register,
    "Phase Mesh": solve_phase_mesh,
    "Spectrum Card": solve_spectrum_card,
    "Cold Constellation: Twin Plates": solve_cold_constellation,
    "Fragmented Seating": solve_fragmented_seating,
    "Mutual Preference": solve_mutual_preference,
    "Archive of Echoes: Broken Directory": solve_archive_of_echoes,
    "Sparse Quadratic Instrument": solve_sparse_quadratic,
    "Perspective Survey": solve_perspective_survey,
    "Fracture Plane": solve_fracture_plane,
    "Resonance Kernel": solve_resonance_kernel,
    "Balanced Severance": solve_balanced_severance,
    "Ghost Instrument: Coupled Sensors": solve_ghost_instrument,
    "Line of Sight": solve_line_of_sight,
    "Circular Bloom: Repeated Islands": solve_circular_bloom,
    "Feedback Alphabet": solve_feedback_alphabet,
    "Locked Circuit: Clockwork Labyrinth": solve_locked_circuit,
    "Ivory Mosaic: Missing Runs": solve_ivory_mosaic,
    "Erased Stripes": solve_erased_stripes,
    "Projective Alphabet": solve_projective_alphabet,
    "Cipher Cages": solve_cipher_cages,
    "Lane Permutation": solve_lane_permutation,
    "Feedback Cell": solve_feedback_cell,
    "Serpentine Film": solve_serpentine_film,
    "Interaction Ghost": solve_interaction_ghost,
    "Congruence Matrix": solve_congruence_matrix,
    "Meridian Ash: Broken Datum": solve_meridian_ash,
    "Blackout Timetable": solve_blackout_timetable,
    "Threefold Budget": solve_threefold_budget,
    "Unwritten Parities": solve_unwritten_parities,
    "State Bus": solve_state_bus,
    "Stripe Morgue": solve_stripe_morgue,
    "Trajectory Forge": solve_trajectory_forge,
    "Residue Mirror": solve_residue_mirror,
    "Relative Datum": solve_relative_datum,
    "Polyform Foundry": solve_polyform_foundry,
    "Fractional Press": solve_fractional_press,
    "Root Register": solve_root_register,
    "Exponent Ledger": solve_exponent_ledger,
    "Drift Register": solve_drift_register,
    "Split Codeword": solve_split_codeword,
    "Hidden Dendrite": solve_hidden_dendrite,
    "Anonymous Scans": solve_anonymous_scans,
    "Scarred Inscription": solve_scarred_inscription,
    "Trellis Echo": solve_trellis_echo,
    "Circular Multiplication": solve_circular_multiplication,
    "Drifted Public Clocks": solve_drifted_public_clocks,
    "Composite Register": solve_composite_register,
    "Triangular Function": solve_triangular_function,
    "Serial Operators": solve_serial_operators,
    "Anisotropic Survey": solve_anisotropic_survey,
    "Coupled Placement": solve_coupled_placement,
    "Subset Transcript": solve_subset_transcript,
    "Latent Channel": solve_latent_channel,
    "Overlapping Export": solve_overlapping_export,
    "Single-Pass Itinerary": solve_single_pass_itinerary,
    "Red Dispatch: Shared Rig": solve_red_dispatch,
    "Copper Ledger: Split Settlement": solve_copper_ledger,
    "Column Cipher": solve_column_cipher,
    "Last Logbook: Anonymous Media": solve_last_logbook,
}


def main():
    records = load_lines()
    state = {"prev": {0: DISPATCH}, "answers": {}}
    if STATE_FILE.exists():
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        state["prev"] = {int(k): v for k, v in state["prev"].items()}
        state["answers"] = {int(k): v for k, v in state["answers"].items()}

    for seq in range(1, max(records.keys()) + 1):
        if seq in state["answers"]:
            continue
        prev = state["prev"][seq - 1]
        raw = decrypt_record(seq, records[seq], prev)
        # Save raw decrypted record for inspection if needed
        if seq == max(records.keys()):
            print(f"\n=== TERMINAL RECORD {seq} ===")
            print(raw)
            return
        data = json.loads(raw)
        cases = data["cases"]
        # Check all solvers exist
        missing = [c["record"] for c in cases if c["record"] not in SOLVERS]
        if missing:
            print(f"\n[STOP at batch {seq}/{len(records)}] Unimplemented record types: {missing}")
            dump_path = BASE_DIR / f"batch_{seq:02d}.json"
            dump_path.write_text(raw, encoding="utf-8")
            print(f"Saved batch {seq} to {dump_path}")
            for idx, c in enumerate(cases):
                if c["record"] not in SOLVERS:
                    print(f"\n--- Case {idx}: {c['record']} ---")
                    print(c["specification"])
                    for obs in c["observations"]:
                        print(f"  obs: {obs['name']} keys={list(obs.keys())}")
                        if "json" in obs:
                            if isinstance(obs["json"], dict):
                                for k, v in obs["json"].items():
                                    sv = str(v)
                                    print(f"    {k}: {sv[:180]}{'...' if len(sv) > 180 else ''}")
                            else:
                                sv = str(obs["json"])
                                print(f"    list/val: {sv[:180]}{'...' if len(sv) > 180 else ''}")
                        elif "text" in obs:
                            print(f"    text[{len(obs['text'])}]: {obs['text'][:200]!r}")
            break

        ans_list = []
        for idx, c in enumerate(cases):
            a = SOLVERS[c["record"]](c)
            ans_list.append(a)
        joined = "\n".join(ans_list)
        state["answers"][seq] = ans_list
        state["prev"][seq] = joined
        STATE_FILE.write_text(json.dumps(state, indent=1), encoding="utf-8")
        print(f"[OK] Batch {seq:02d}/{len(records)}: {[c['record'] for c in cases]}")


if __name__ == "__main__":
    main()
