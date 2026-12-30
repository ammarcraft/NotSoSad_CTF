import base64
import csv
import hashlib
import itertools
import json
import math
import os
import random
import struct
import zlib
from collections import Counter, defaultdict
from fractions import Fraction

csv.field_size_limit(10**7)

DIR = os.path.dirname(os.path.abspath(__file__))
CSV_PATH = os.path.join(DIR, "Cordyceps_Census.csv")
CACHE_PATH = os.path.join(DIR, "cache.json")
SOLVED_PATH = os.path.join(DIR, "solved_36_55.json")


def triage_csv():
    raw = open(CSV_PATH, "rb").read()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    crlf = raw.count(b"\r\n")
    lf = raw.count(b"\n")
    text = raw.decode("utf-8")
    zw = [
        (c, hex(ord(c)))
        for c in set(text)
        if ord(c) in (0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x00A0) or ord(c) > 127
    ]
    trailing_nl = raw.endswith(b"\n")
    with open(CSV_PATH, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f))
    print(f"[Triage] Size: {len(raw)} bytes | BOM: {has_bom} | CRLF: {crlf} | LF: {lf} | trailing LF: {trailing_nl}")
    print(f"[Triage] Non-ASCII/zero-width chars: {zw}")
    print(f"[Triage] Total rows (incl header): {len(rows)} | Header: {rows[0]}")
    print(f"[Triage] Row types: {dict(Counter(r[0] for r in rows[1:]))}")
    null_counts = [sum(1 for r in rows[1:] if len(r) <= c or r[c] == "") for c in range(len(rows[0]))]
    print(f"[Triage] Null/empty counts per column: {null_counts}")
    print(f"[Triage] Trailing 120 raw bytes: {repr(raw[-120:])}")
    print("[Triage] Last 25 rows (repr, value truncated at 80 chars if long):")
    for idx in range(max(1, len(rows) - 25), len(rows)):
        r = rows[idx]
        val_disp = r[2] if len(r[2]) <= 80 else r[2][:40] + "..." + r[2][-30:] + f" (len={len(r[2])})"
        print(f"  row {idx}: {repr([r[0], r[1], val_disp])}")
    return rows


def load_census(rows):
    control = json.loads(rows[1][2])
    grid = [[0] * 9 for _ in range(9)]
    glyphs = {}
    archives = {}
    for t, idx, val in rows[1:]:
        if t == "grid":
            grid[int(idx)] = [int(c) for c in val]
        elif t == "glyph":
            glyphs[int(idx)] = json.loads(val)
        elif t == "archive":
            s, part, _tot = map(int, idx.split(":"))
            archives.setdefault(s, {})[part] = val
    return control, grid, glyphs, archives


def solve_initial_dispatch(grid, glyphs):
    g = [row[:] for row in grid]

    def bt():
        best = None
        best_cands = None
        for r in range(9):
            for c in range(9):
                if g[r][c] == 0:
                    used = (
                        set(g[r])
                        | {g[rr][c] for rr in range(9)}
                        | {
                            g[rr][cc]
                            for rr in range(r // 3 * 3, r // 3 * 3 + 3)
                            for cc in range(c // 3 * 3, c // 3 * 3 + 3)
                        }
                    )
                    cands = [d for d in range(1, 10) if d not in used]
                    if not cands:
                        return False
                    if best is None or len(cands) < len(best_cands):
                        best = (r, c)
                        best_cands = cands
        if best is None:
            return True
        r, c = best
        for d in best_cands:
            g[r][c] = d
            if bt():
                return True
            g[r][c] = 0
        return False

    assert bt(), "Sudoku has no solution"
    return "".join(glyphs[i][2][g[glyphs[i][0]][glyphs[i][1]] - 1] for i in sorted(glyphs))


def decrypt_archive(archives, domain, seq, prev_str):
    parts = archives[seq]
    b64 = "".join(parts[i] for i in range(len(parts)))
    ct = base64.b64decode(b64)
    seed = domain.encode("ascii") + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt).decode("utf-8")


def parse_records(dec_text):
    rows = list(csv.reader(dec_text.splitlines()))
    recs = []
    for row in rows[1:]:
        recs.append((int(row[0]), row[1], row[2], json.loads(row[3])))
    return recs


# ---------------- Solvers 36..55 ----------------

def solve_36(recs):
    # Record 0: Mosaic of Salt: Damaged Tesserae
    obs0 = recs[0][3]
    card = obs0[0]["json"]
    size, anchor, thresh = card["size"], card["anchor"], card["threshold"]
    tiles = {}
    for item in obs0[1:]:
        tid = item["name"].split("/")[-1].split(".")[0]
        raw = base64.b64decode(item["base64"])
        idx = 0
        nl = 0
        while nl < 3:
            if raw[idx : idx + 1] == b"\n":
                nl += 1
            idx += 1
        pix = raw[idx:]

        def px(rr, cc):
            o = (rr * 24 + cc) * 3
            return (pix[o], pix[o + 1], pix[o + 2])

        edges = [
            [px(0, c) for c in range(1, 23)],
            [px(rr, 23) for rr in range(1, 23)],
            [px(23, c) for c in range(22, 0, -1)],
            [px(rr, 0) for rr in range(22, 0, -1)],
        ]
        dark = [all(ch <= 6 for p3 in e for ch in p3) for e in edges]
        tiles[tid] = (edges, dark)

    def edge_dist(e1, e2):
        return sum(abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2]) for a, b in zip(e1, reversed(e2)))

    by_dark_mask = defaultdict(list)
    for tid, (_edges, dark) in tiles.items():
        for k in range(4):
            by_dark_mask[tuple(dark[(d - k) % 4] for d in range(4))].append((tid, k))

    grid = [[None] * size for _ in range(size)]
    used = set()
    anchor_ks = [k for tid, k in by_dark_mask[(True, False, False, True)] if tid == anchor]

    def bt(pos):
        if pos == size * size:
            return True
        row, col = divmod(pos, size)
        mask = (row == 0, col == size - 1, row == size - 1, col == 0)
        cands = [(anchor, anchor_ks[0])] if pos == 0 else by_dark_mask[mask]
        for tid, k in cands:
            if tid in used:
                continue
            edges = tiles[tid][0]
            if col > 0:
                ltid, lk = grid[row][col - 1]
                if edge_dist(tiles[ltid][0][(1 - lk) % 4], edges[(3 - k) % 4]) > thresh:
                    continue
            if row > 0:
                ttid, tk = grid[row - 1][col]
                if edge_dist(tiles[ttid][0][(2 - tk) % 4], edges[(0 - k) % 4]) > thresh:
                    continue
            grid[row][col] = (tid, k)
            used.add(tid)
            if bt(pos + 1):
                return True
            used.remove(tid)
            grid[row][col] = None
        return False

    assert bt(0)
    ans0 = ",".join(f"{tid}:{k}" for row in grid for tid, k in row)

    # Record 1: Sable Grammar: Fractured Dialects
    obs1 = recs[1][3][0]["json"]
    noun_map, verb_map = {}, {}
    for ex in obs1["examples"]:
        words = ex["utterance"].split()
        subj, snum, verb, obj, onum, _tense = ex["gloss"]
        for w in words:
            if w.startswith("qu") and subj != "?":
                noun_map[w[2:]] = (subj, snum)
            elif w.startswith("za") and obj != "?":
                noun_map[w[2:]] = (obj, onum)
            elif not w.startswith("qu") and not w.startswith("za") and verb != "?":
                verb_map[w[:-2]] = verb
    tmap = {"es": "future", "ak": "past", "um": "present"}
    out = []
    for q in obs1["queries"]:
        words = q.split()
        sw = [w[2:] for w in words if w.startswith("qu")][0]
        ow = [w[2:] for w in words if w.startswith("za")][0]
        vw = [w for w in words if not w.startswith("qu") and not w.startswith("za")][0]
        sn, snum = noun_map[sw]
        on, onum = noun_map[ow]
        v = verb_map[vw[:-2]]
        out.append(f"{sn}-{snum}-{v}-{on}-{onum}-{tmap[vw[-2:]]}".lower())
    ans1 = "|".join(out)
    return ans0 + "\n" + ans1


def solve_37(recs):
    # Record 0: Interference Spectrum
    sg = recs[0][3][0]["json"]
    costs = sg["costs"]
    n = len(costs)
    adj = [set() for _ in range(n)]
    for u, v in sg["edges"]:
        adj[u].add(v)
        adj[v].add(u)
    min_c = [min(c) for c in costs]
    rem_min = [sum(min_c[i:]) for i in range(n + 1)]
    best_cost = [10**18]
    best_vec = [None]
    assign = [-1] * n

    def bt(u, cur_cost):
        if cur_cost + rem_min[u] > best_cost[0]:
            return
        if u == n:
            vec = tuple(assign)
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
                best_cost[0] = cur_cost
                best_vec[0] = vec
            return
        used_cols = {assign[v] for v in adj[u] if v < u}
        for c in sorted(range(4), key=lambda cc: (costs[u][cc], cc)):
            if c in used_cols:
                continue
            nc = cur_cost + costs[u][c]
            if nc + rem_min[u + 1] > best_cost[0]:
                continue
            assign[u] = c
            bt(u + 1, nc)
            assign[u] = -1

    bt(0, 0)
    ans0 = f"{best_cost[0]}|" + "".join(map(str, best_vec[0]))

    # Record 1: Numbered Shares
    obs1 = recs[1][3][0]["json"]
    p = obs1["p"]
    shares = obs1["shares"]
    lookup = {((x * x + 17 * x + 9) % p, (x * x * x + 3 * x) % p): x for x in range(1, 101)}
    pts = [(lookup[(a, b)], y) for a, b, y in shares]

    def poly_interp_mod(points):
        k = len(points)
        res = [0] * k
        for i, (xi, yi) in enumerate(points):
            num = [1]
            den = 1
            for j, (xj, _) in enumerate(points):
                if i == j:
                    continue
                den = (den * (xi - xj)) % p
                nnum = [0] * (len(num) + 1)
                for idx, coef in enumerate(num):
                    nnum[idx] = (nnum[idx] - coef * xj) % p
                    nnum[idx + 1] = (nnum[idx + 1] + coef) % p
                num = nnum
            scale = (yi * pow(den, p - 2, p)) % p
            for idx, coef in enumerate(num):
                res[idx] = (res[idx] + coef * scale) % p
        return res

    def eval_poly(coefs, x):
        val = 0
        for c in reversed(coefs):
            val = (val * x + c) % p
        return val

    rng = random.Random(42)
    best_coefs = None
    for _ in range(1000):
        samp = rng.sample(pts, 12)
        coefs = poly_interp_mod(samp)
        matches = sum(1 for x, y in pts if eval_poly(coefs, x) == y)
        if matches >= len(pts) - 9:
            best_coefs = coefs
            break
    assert best_coefs is not None
    ans1 = ",".join(map(str, best_coefs))
    return ans0 + "\n" + ans1


def solve_38(recs):
    # Record 0: Signed Road Register
    j0 = recs[0][3][0]["json"]
    cons = j0["constraints"]
    nodes = sorted({u for u, v, _ in cons} | {v for u, v, _ in cons})
    adj = defaultdict(list)
    for idx, (u, v, d) in enumerate(cons):
        adj[u].append((v, d, idx))
        adj[v].append((u, -d, idx))
    rng = random.Random(0)
    ans0 = None
    for _ in range(5000):
        root = rng.choice(nodes)
        pos = {root: 0}
        q = [root]
        while q:
            u = q.pop(0)
            nbrs = adj[u][:]
            rng.shuffle(nbrs)
            for v, d, _ in nbrs:
                if v not in pos:
                    pos[v] = pos[u] + d
                    q.append(v)
        if len(pos) != len(nodes):
            continue
        if sum(1 for u, v, d in cons if pos[v] - pos[u] != d) == 6:
            order_we = sorted(nodes, key=lambda k: pos[k])
            for cand in (",".join(order_we), ",".join(reversed(order_we))):
                if hashlib.sha256(cand.encode()).hexdigest() == j0["answer_sha256"]:
                    ans0 = cand
                    break
            if ans0:
                break
    assert ans0 is not None

    # Record 1: Two Half-Rounds
    j1 = recs[1][3][0]["json"]
    F, G = {}, {}
    for x, y in j1["probes"]:
        L, R = x >> 4, x & 15
        L1, R1 = y >> 4, y & 15
        F[R] = L ^ L1
        G[L1] = R ^ R1
    pt = []
    for y in j1["target"]:
        L1, R1 = y >> 4, y & 15
        R = R1 ^ G[L1]
        L = L1 ^ F[R]
        pt.append((L << 4) | R)
    ans1 = bytes(pt).decode("ascii")
    assert hashlib.sha256(ans1.encode()).hexdigest() == j1["answer_sha256"]
    return ans0 + "\n" + ans1


def solve_39(recs):
    # Record 0: Hidden Dendrite
    j0 = recs[0][3][0]["json"]
    leaves = j0["leaves"]
    pair_vals = defaultdict(list)
    for u, v, d in j0["replicates"]:
        if u > v:
            u, v = v, u
        pair_vals[(u, v)].append(d)
    by_height = defaultdict(list)
    for pair, vals in pair_vals.items():
        h = Counter(vals).most_common(1)[0][0]
        by_height[h].append(pair)
    clusters = {l: frozenset([l]) for l in leaves}
    merges = []
    for h in sorted(by_height):
        adj = defaultdict(set)
        involved = set()
        for u, v in by_height[h]:
            cu, cv = clusters[u], clusters[v]
            adj[cu].add(cv)
            adj[cv].add(cu)
            involved.add(cu)
            involved.add(cv)
        seen = set()
        for c in involved:
            if c in seen:
                continue
            comp = set()
            stack = [c]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                comp.add(cur)
                stack.extend(adj[cur])
            assert len(comp) == 2
            merged = frozenset().union(*comp)
            for leaf in merged:
                clusters[leaf] = merged
            merges.append((h, sorted(merged)))
    ans0 = ";".join(f"{h}:{','.join(ls)}" for h, ls in merges)

    # Record 1: Carry Cipher
    ans1 = solve_carry_cipher(recs[1][3][0]["json"])
    return ans0 + "\n" + ans1


def solve_carry_cipher(j1):
    p = j1["p"]
    probes = j1["probes"]
    x0, y0 = probes[0][0][0], probes[0][1][0]
    x0b, y0b = probes[1][0][0], probes[1][1][0]
    a = ((y0 - y0b) * pow(x0 - x0b, p - 2, p)) % p
    b_plus_s0 = (y0 - a * x0) % p
    x1, y1 = probes[0][0][1], probes[0][1][1]
    b_plus_3s0 = (y1 - a * x1 - 5 * x0 - y0) % p
    S0 = ((b_plus_3s0 - b_plus_s0) * pow(2, p - 2, p)) % p
    b = (b_plus_s0 - S0) % p
    inv_a = pow(a, p - 2, p)
    S = S0
    out = []
    for y in j1["target"]:
        x = ((y - b - S) * inv_a) % p
        out.append(x)
        S = (3 * S + 5 * x + y) % p
    ans = bytes(out).decode("ascii")
    assert hashlib.sha256(ans.encode()).hexdigest() == j1["answer_sha256"]
    return ans


def solve_40(recs):
    # Record 0: Projective Alphabet
    j0 = recs[0][3][0]["json"]
    P = j0["p"]
    probes = j0["probes"]

    def solve_mobius(pts):
        M = []
        for x, y in pts:
            if x == P and y == P:
                M.append([0, 0, 1, 0])
            elif y == P:
                M.append([0, 0, x % P, 1])
            elif x == P:
                M.append([P - 1, 0, y % P, 0])
            else:
                M.append([(-x) % P, (-1) % P, (x * y) % P, y % P])
        r = 0
        pivots = []
        for col in range(4):
            piv = None
            for rr in range(r, 3):
                if M[rr][col] != 0:
                    piv = rr
                    break
            if piv is None:
                continue
            M[r], M[piv] = M[piv], M[r]
            inv = pow(M[r][col], P - 2, P)
            M[r] = [(v * inv) % P for v in M[r]]
            for rr in range(3):
                if rr != r and M[rr][col] != 0:
                    fac = M[rr][col]
                    M[rr] = [(M[rr][cc] - fac * M[r][cc]) % P for cc in range(4)]
            pivots.append(col)
            r += 1
        if len(pivots) != 3:
            return None
        free = [c for c in range(4) if c not in pivots][0]
        vec = [0, 0, 0, 0]
        vec[free] = 1
        for rr, pcol in enumerate(pivots):
            vec[pcol] = (-M[rr][free]) % P
        a, b, c, d = vec
        if (a * d - b * c) % P == 0:
            return None
        return a, b, c, d

    def eval_mobius(abcd, x):
        a, b, c, d = abcd
        if x == P:
            return P if c == 0 else (a * pow(c, P - 2, P)) % P
        den = (c * x + d) % P
        if den == 0:
            return P
        return ((a * x + b) * pow(den, P - 2, P)) % P

    rng = random.Random(1)
    ans0 = None
    for _ in range(5000):
        samp = rng.sample(probes, 3)
        abcd = solve_mobius(samp)
        if abcd is None:
            continue
        if sum(1 for x, y in probes if eval_mobius(abcd, x) == y) >= len(probes) - 9:
            a, b, c, d = abcd
            inv_abcd = (d, (-b) % P, (-c) % P, a)
            cand = bytes(eval_mobius(inv_abcd, y) for y in j0["target"]).decode("ascii")
            if hashlib.sha256(cand.encode()).hexdigest() == j0["answer_sha256"]:
                ans0 = cand
                break
    assert ans0 is not None

    # Record 1: Red Dispatch: Shared Rig
    j1 = recs[1][3][0]["json"]
    jobs, crews = j1["jobs"], j1["crews"]
    fees, init_t, tr_t, tr_f, tc = (
        j1["fees"],
        j1["initial_travel"],
        j1["transfer_time"],
        j1["transfer_fee"],
        j1["travel_charge"],
    )
    nc, nj = len(crews), len(jobs)
    cands = [[] for _ in range(nc)]
    for ci, crew in enumerate(crews):
        for i in range(nj):
            if fees[ci][i] is None:
                continue
            ji = jobs[i]
            s1 = max(ji["earliest"], crew["ready"] + init_t[ci][i])
            f1 = s1 + ji["duration"]
            if f1 > ji["latest_finish"]:
                continue
            m1 = 0
            if ji["equipment"]:
                for t in range(s1, f1):
                    m1 |= 1 << t
            for j in range(nj):
                if i == j or fees[ci][j] is None:
                    continue
                jj = jobs[j]
                s2 = max(jj["earliest"], f1 + tr_t[i][j])
                f2 = s2 + jj["duration"]
                if f2 > jj["latest_finish"]:
                    continue
                m2 = m1
                if jj["equipment"]:
                    for t in range(s2, f2):
                        m2 |= 1 << t
                cost = fees[ci][i] + fees[ci][j] + tr_f[i][j] + init_t[ci][i] * tc
                cands[ci].append((i, j, cost, m2))
        cands[ci].sort(key=lambda x: (x[2], x[0], x[1]))

    min_c = [min(x[2] for x in cands[ci]) for ci in range(nc)]
    rem_min = [sum(min_c[ci:]) for ci in range(nc + 1)]
    best_cost = [10**18]
    best_vec = [None]
    cur_vec = [None] * nc

    def bt(ci, used_jobs, rig_mask, cur_cost):
        if cur_cost + rem_min[ci] > best_cost[0]:
            return
        if ci == nc:
            vec = tuple(cur_vec)
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_vec[0]):
                best_cost[0] = cur_cost
                best_vec[0] = vec
            return
        for i, j, cost, m in cands[ci]:
            if (used_jobs & ((1 << i) | (1 << j))) != 0 or (rig_mask & m) != 0:
                continue
            nc_cost = cur_cost + cost
            if nc_cost + rem_min[ci + 1] > best_cost[0]:
                continue
            cur_vec[ci] = (i, j)
            bt(ci + 1, used_jobs | (1 << i) | (1 << j), rig_mask | m, nc_cost)

    bt(0, 0, 0, 0)
    ans1 = "|".join(f"{crews[ci]['id']}:{jobs[i]['id']}>{jobs[j]['id']}" for ci, (i, j) in enumerate(best_vec[0])) + f"|{best_cost[0]}"
    return ans0 + "\n" + ans1


def solve_41(recs):
    # Record 0: Balanced Severance
    j0 = recs[0][3][0]["json"]
    n, left_size, edges = j0["vertices"], j0["left_size"], j0["edges"]
    quotas = [(sum(1 << v for v in q["vertices"]), q["left_count"]) for q in j0["quotas"]]
    best_cut = 10**18
    best_vec = None
    for comb in itertools.combinations(range(1, n), left_size - 1):
        m = 1 | sum(1 << v for v in comb)
        if any((m & qm).bit_count() != qc for qm, qc in quotas):
            continue
        cut = sum(w for u, v, w in edges if ((m >> u) & 1) != ((m >> v) & 1))
        vec = (0,) + comb
        if cut < best_cut or (cut == best_cut and vec < best_vec):
            best_cut = cut
            best_vec = vec
    ans0 = f"{best_cut}|" + ",".join(map(str, best_vec))

    # Record 1: Triangular Function
    j1 = recs[1][3][0]["json"]
    w, probes = j1["width"], j1["probes"]

    def solve_gf2_exact(A, b, ncols):
        piv_row = {}
        for mask, rhs in zip(A, b):
            cur_m, cur_r = mask, rhs
            while cur_m:
                col = cur_m.bit_length() - 1
                if col in piv_row:
                    pm, pr = piv_row[col]
                    cur_m ^= pm
                    cur_r ^= pr
                else:
                    piv_row[col] = (cur_m, cur_r)
                    break
            else:
                if cur_r != 0:
                    return None
        sol = 0
        for col in range(ncols):
            if col in piv_row:
                pm, pr = piv_row[col]
                rest = (pm ^ (1 << col)) & sol
                if pr ^ (rest.bit_count() & 1):
                    sol |= 1 << col
        return sol

    p_masks = [(x << 1) | 1 for x, _ in probes]
    funcs = []
    for i in range(w):
        targets = [((y >> i) ^ (x >> i)) & 1 for x, y in probes]
        mi = [pm & ((1 << (i + 1)) - 1) for pm in p_masks]
        if i < 2:
            sol = solve_gf2_exact(mi, targets, i + 1)
            assert sol is not None
            funcs.append((sol, None, None))
        else:
            found = None
            for p in range(i):
                for q in range(p + 1, i):
                    t2 = [t ^ (((x >> p) & (x >> q)) & 1) for t, (x, _) in zip(targets, probes)]
                    sol = solve_gf2_exact(mi, t2, i + 1)
                    if sol is not None:
                        found = (sol, p, q)
                        break
                if found is not None:
                    break
            assert found is not None
            funcs.append(found)

    xs = []
    for y in j1["target"]:
        x = 0
        for i in range(w):
            sol, p, q = funcs[i]
            g = (sol & ((x << 1) | 1)).bit_count() & 1
            if p is not None:
                g ^= ((x >> p) & (x >> q)) & 1
            if ((y >> i) & 1) ^ g:
                x |= 1 << i
        xs.append(x)
    ans1 = b"".join(x.to_bytes(3, "little") for x in xs).rstrip(b"\x00").decode("ascii")
    assert hashlib.sha256(ans1.encode()).hexdigest() == j1["answer_sha256"]
    return ans0 + "\n" + ans1


def replay_directory_rollback(j0):
    state = {k: bytearray.fromhex(v) for k, v in j0["initial"].items()}
    snaps = {}
    for entry in sorted(j0["journal"], key=lambda x: x[0]):
        op = entry[1]
        if op == "checkpoint":
            snaps[entry[2]] = {k: bytearray(v) for k, v in state.items()}
        elif op == "rollback":
            state = {k: bytearray(v) for k, v in snaps[entry[2]].items()}
        elif op == "rename":
            state[entry[3]] = state.pop(entry[2])
        elif op == "xor":
            mask = bytes.fromhex(entry[4])
            buf = state[entry[2]]
            for i, b in enumerate(mask):
                buf[entry[3] + i] ^= b
        else:
            raise ValueError(f"Unknown op {op}")
    ans = state[j0["target"]].hex()
    assert hashlib.sha256(ans.encode()).hexdigest() == j0["answer_sha256"]
    return ans


def solve_42(recs):
    # Record 0: Directory Rollback
    ans0 = replay_directory_rollback(recs[0][3][0]["json"])

    # Record 1: State Bus
    j1 = recs[1][3][0]["json"]
    trans = {(s, out): (inp, nxt) for s, inp, out, nxt in j1["probes"]}
    s = 0
    inps = []
    for out in j1["target"]:
        inp, s = trans[(s, out)]
        inps.append(str(inp))
    ans1 = "".join(inps)
    assert hashlib.sha256(ans1.encode()).hexdigest() == j1["answer_sha256"]
    return ans0 + "\n" + ans1


def solve_43(recs):
    # Record 0: Copper Ledger: Split Settlement
    bal = recs[0][3][0]["json"]
    clr = recs[0][3][1]["json"]
    mer = recs[0][3][2]["json"]

    cal_by_t = defaultdict(list)
    for c in clr["clock_calibration"]:
        cal_by_t[c["terminal"]].append(c["raw"] - c["trusted"])
    offset = {t: Counter(vals).most_common(1)[0][0] for t, vals in cal_by_t.items()}

    def dedup(lst):
        seen, out = set(), []
        for item in lst:
            if item["id"] not in seen:
                seen.add(item["id"])
                out.append(item)
        return out

    credits = dedup(clr["credits"])
    payments = dedup(mer["events"])
    refunds = dedup(mer["refunds"])
    rates = clr["rates"]

    def convert(amt, rate_id):
        n, d = rates[rate_id]
        return (2 * n * amt + d) // (2 * d)

    pay_groups = defaultdict(list)
    for p in payments:
        pay_groups[(p["terminal"], p["auth"], p["rate"], convert(p["minor"], p["rate"]))].append(p)
    cred_groups = defaultdict(list)
    for c in credits:
        cc = dict(c)
        cc["corr_time"] = c["raw_time"] - offset[c["terminal"]]
        cred_groups[(c["terminal"], c["auth"], c["rate"], c["settled_minor"])].append(cc)

    p_dest, p_rate, p_src = {}, {}, {}
    for key in pay_groups:
        ps = sorted(pay_groups[key], key=lambda x: (x["time"], x["id"]))
        cs = sorted(cred_groups[key], key=lambda x: (x["corr_time"], x["id"]))
        assert len(ps) == len(cs)
        for p, c in zip(ps, cs):
            assert c["corr_time"] in (p["time"], p["time"] + 1)
            p_dest[p["id"]] = c["destination"]
            p_rate[p["id"]] = p["rate"]
            p_src[p["id"]] = p["source"]

    comp = dict(bal["opening"])
    for p in payments:
        comp[p["source"]] -= p["minor"]
        comp[p_dest[p["id"]]] += convert(p["minor"], p["rate"])
    for rf in refunds:
        pid = rf["payment"]
        comp[p_src[pid]] += rf["minor"]
        comp[p_dest[pid]] -= convert(rf["minor"], p_rate[pid])

    diffs = [f"{acc}:{bal['reported_close'][acc] - comp[acc]}" for acc in sorted(bal["reported_close"]) if bal["reported_close"][acc] != comp[acc]]
    assert len(diffs) == 11
    ans0 = ",".join(diffs)

    # Record 1: Reordered Alphabet
    card = recs[1][3][0]["json"]
    r1_recs = recs[1][3][1]["json"]
    char_map = {}
    for ex in card["examples"]:
        b32 = base64.b32encode(bytes.fromhex(ex["raw"])).decode("ascii").rstrip("=")
        for cs, ce in zip(b32, ex["encoded"]):
            char_map[ce] = cs
    valid_parts = {}
    for rec in r1_recs:
        txt = rec["content"]
        if (zlib.crc32(txt.encode("ascii")) & 0xFFFFFFFF) == rec["crc32"]:
            valid_parts[rec["order"]] = txt
    joined = "".join(valid_parts[i] for i in sorted(valid_parts))
    std_b32 = "".join(char_map[c] for c in joined)
    raw_stream = base64.b32decode(std_b32 + "=" * ((-len(std_b32)) % 8))
    assert hashlib.sha256(raw_stream).hexdigest() == card["archive_sha256"]
    ans1 = raw_stream[256 : 256 + 48].decode("ascii")
    return ans0 + "\n" + ans1


def solve_44(recs):
    # Record 0: Ghost Instrument: Coupled Sensors
    cal = recs[0][3][0]["json"]
    ia = recs[0][3][1]["json"]
    ib = recs[0][3][2]["json"]

    perm = []
    for bj in range(8):
        votes = Counter()
        for pair in cal["feature_pairs"]:
            c, b = pair["canonical"], pair["sensor_b"]
            for ci in range(8):
                if b[bj] == c[ci]:
                    votes[ci] += 1
        perm.append(votes.most_common(1)[0][0])
    assert sorted(perm) == list(range(8))

    q = cal["quantum"]
    gc = cal["gain_calibration"]
    g_lo, g_hi = cal["bias_bounds"]
    gain, bias = next(
        (g, b)
        for g in cal["gain_options"]
        for b in range(g_lo, g_hi + 1)
        if sum(1 for item in gc if ((g * item["level"] + b) // q) * q == item["reading"])
        == len(gc) - cal["gain_faults"]
    )

    P = 1000000007
    rows_a = ia["rows"]
    b_feats = []
    for r in ib["rows"]:
        cf = [0] * 8
        for bj, ci in enumerate(perm):
            cf[ci] = r["features"][bj]
        b_feats.append((r["id"], cf, r["reading"]))

    def solve_9x9_mod(sub):
        M = [[1] + r["features"] + [r["reading"] % P] for r in sub]
        for col in range(9):
            piv = next((rr for rr in range(col, 9) if M[rr][col] % P != 0), None)
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            inv = pow(M[col][col], P - 2, P)
            M[col] = [(v * inv) % P for v in M[col]]
            for rr in range(9):
                if rr != col and M[rr][col] != 0:
                    f = M[rr][col]
                    M[rr] = [(M[rr][cc] - f * M[col][cc]) % P for cc in range(10)]
        coeffs = []
        for col in range(9):
            v = M[col][9] % P
            if v > P // 2:
                v -= P
            if v < -27 or v > 27:
                return None
            coeffs.append(v)
        return tuple(coeffs)

    rng = random.Random(42)
    seen_models = set()
    ans0 = None
    for _ in range(30000):
        c = solve_9x9_mod(rng.sample(rows_a, 9))
        if c is None or c in seen_models:
            continue
        seen_models.add(c)
        bad_a = [r["id"] for r in rows_a if c[0] + sum(c[i + 1] * r["features"][i] for i in range(8)) != r["reading"]]
        if len(bad_a) == ia["bad_count"]:
            bad_b = [
                bid
                for bid, cf, rd in b_feats
                if ((gain * (c[0] + sum(c[i + 1] * cf[i] for i in range(8))) + bias) // q) * q != rd
            ]
            if len(bad_b) == ib["bad_count"]:
                rej = sorted(bad_a + bad_b)
                ans0 = ",".join(map(str, c)) + "|" + ",".join(map(str, perm)) + f"|{gain},{bias}|" + ",".join(rej)
                break
    assert ans0 is not None

    # Record 1: State Echo
    ct = recs[1][3][0]["json"]
    rec = recs[1][3][1]["json"]
    states, syms = ct["states"], ct["input_symbols"]
    out_tbl = {(tr["start"], tr["inputs"][0]): tr["outputs"][0] for tr in ct["traces"]}
    by_si = defaultdict(list)
    for tr in ct["traces"]:
        by_si[(tr["start"], tr["inputs"][0])].append(tr)
    nxt_tbl = {}
    for (s0, i0), trs in by_si.items():
        scores = sorted(
            ((sum(1 for tr in trs if out_tbl[(s1, tr["inputs"][1])] == tr["outputs"][1]), s1) for s1 in states),
            reverse=True,
        )
        assert scores[0][0] > scores[1][0]
        nxt_tbl[(s0, i0)] = scores[0][1]

    inv_out = {(s, out_tbl[(s, ch)]): (ch, nxt_tbl[(s, ch)]) for s in states for ch in syms}
    s = rec["initial"]
    decoded = []
    for b in rec["encoded"]:
        ch, s = inv_out[(s, b)]
        decoded.append(ch)
    msg = "".join(decoded)
    assert s == rec["terminal"]
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == rec["crc32"]
    lines = [f"{st},{ch},{out_tbl[(st, ch)]},{nxt_tbl[(st, ch)]}" for st in sorted(states) for ch in syms]
    tbl_sha = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    ans1 = f"{msg}|{tbl_sha}"
    return ans0 + "\n" + ans1


def solve_45(recs):
    # Record 0: Interaction Ghost
    j0 = recs[0][3][0]["json"]
    rlist, bound, corrupt = j0["rows"], j0["bound"], j0["corrupt_rows"]
    nf = j0["features"]
    P = 1000000007

    def solve_8x8_mod(M):
        M = [row[:] for row in M]
        for col in range(8):
            piv = next((rr for rr in range(col, 8) if M[rr][col] % P != 0), None)
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            inv = pow(M[col][col], P - 2, P)
            M[col] = [(v * inv) % P for v in M[col]]
            for rr in range(8):
                if rr != col and M[rr][col] != 0:
                    f = M[rr][col]
                    M[rr] = [(M[rr][cc] - f * M[col][cc]) % P for cc in range(9)]
        coeffs = []
        for col in range(8):
            v = M[col][8] % P
            if v > P // 2:
                v -= P
            if v < -bound or v > bound:
                return None
            coeffs.append(v)
        return tuple(coeffs)

    pairs = [(p, q) for p in range(nf) for q in range(p + 1, nf)]
    rng = random.Random(0)
    ans0 = None
    for _ in range(5000):
        samp = rng.sample(rlist, 8)
        for p, q in pairs:
            M = [[1] + r["features"] + [r["features"][p] * r["features"][q], r["output"] % P] for r in samp]
            c = solve_8x8_mod(M)
            if c is None or c[7] == 0:
                continue
            bad = [
                r["id"]
                for r in rlist
                if c[0] + sum(c[i + 1] * r["features"][i] for i in range(nf)) + c[7] * r["features"][p] * r["features"][q]
                != r["output"]
            ]
            if len(bad) == corrupt:
                ans0 = f"{p},{q}|" + ",".join(map(str, c)) + "|" + ",".join(sorted(bad))
                break
        if ans0 is not None:
            break
    assert ans0 is not None

    # Record 1: Sealed Cargo
    j1 = recs[1][3][0]["json"]
    weights, cap = j1["weights"], j1["capacity"]
    n = len(weights)
    incomp = [0] * n
    for u, v in j1["incompatibilities"]:
        incomp[u] |= 1 << v
        incomp[v] |= 1 << u

    bins_by_first = [[] for _ in range(n)]
    for mask in range(1, 1 << n):
        wsum = 0
        bad = False
        for i in range(n):
            if (mask >> i) & 1:
                wsum += weights[i]
                if wsum > cap or (mask & incomp[i]):
                    bad = True
                    break
        if not bad:
            first = (mask & -mask).bit_length() - 1
            tup = tuple(i for i in range(n) if (mask >> i) & 1)
            bins_by_first[first].append((mask, tup))
    for lst in bins_by_first:
        lst.sort(key=lambda x: x[1])

    min_k = (sum(weights) + cap - 1) // cap
    ans1 = None
    for max_k in range(min_k, n + 1):
        cur = []

        def bt(rem_mask, k_left):
            if rem_mask == 0:
                return True
            if k_left == 0:
                return False
            rem_w = sum(weights[i] for i in range(n) if (rem_mask >> i) & 1)
            if rem_w > k_left * cap:
                return False
            first = (rem_mask & -rem_mask).bit_length() - 1
            for bm, tup in bins_by_first[first]:
                if (bm & rem_mask) == bm:
                    cur.append(tup)
                    if bt(rem_mask ^ bm, k_left - 1):
                        return True
                    cur.pop()
            return False

        if bt((1 << n) - 1, max_k):
            ans1 = f"{len(cur)}|" + ";".join(",".join(map(str, b)) for b in cur)
            break
    assert ans1 is not None
    return ans0 + "\n" + ans1


def solve_46(recs):
    # Record 0: Serpentine Film
    j0 = recs[0][3][0]["json"]
    grid_p = [None] * len(j0["rows"])
    for y, pix, mx in j0["rows"]:
        m = mx ^ 17
        row = pix[::-1] if (y % 2 == 1) else pix[:]
        grid_p[y] = [v ^ m for v in row]
    flat = [v for row in grid_p for v in row]
    ans0 = "".join(j0["alphabet"][flat[idx]] for idx in j0["indices"])
    assert hashlib.sha256(ans0.encode()).hexdigest() == j0["answer_sha256"]

    # Record 1: Network Projection
    j1 = recs[1][3][0]["json"]
    n = len(j1["nodes"])
    perm = []
    for j in range(n):
        votes = Counter()
        for c_vec, e_vec in j1["label_calibration"]:
            for i in range(n):
                if e_vec[j] == c_vec[i]:
                    votes[i] += 1
        perm.append(votes.most_common(1)[0][0])
    assert sorted(perm) == list(range(n))
    slot_of = {u: j for j, u in enumerate(perm)}
    probes = j1["probe_tests"]
    max_bad = j1["max_corrupt_per_channel"]
    P = 1000000007

    def solve_linear_01(sub, u):
        cols = [v for v in range(n) if v != u]
        m = len(cols)
        M = [[pt["probe"][v] % P for v in cols] + [pt["measured"][slot_of[u]] % P] for pt in sub]
        for col in range(m):
            piv = next((rr for rr in range(col, m) if M[rr][col] % P != 0), None)
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            inv = pow(M[col][col], P - 2, P)
            M[col] = [(v * inv) % P for v in M[col]]
            for rr in range(m):
                if rr != col and M[rr][col] != 0:
                    f = M[rr][col]
                    M[rr] = [(M[rr][cc] - f * M[col][cc]) % P for cc in range(m + 1)]
        adj_u = [0] * n
        for idx, v in enumerate(cols):
            val = M[idx][m] % P
            if val not in (0, 1):
                return None
            adj_u[v] = val
        return adj_u

    rng = random.Random(0)
    adj = []
    for u in range(n):
        found = None
        for _ in range(500):
            vec = solve_linear_01(rng.sample(probes, n - 1), u)
            if vec is None:
                continue
            if sum(1 for pt in probes if sum(vec[v] * pt["probe"][v] for v in range(n)) != pt["measured"][slot_of[u]]) <= max_bad:
                found = vec
                break
        assert found is not None
        adj.append(found)
    for u in range(n):
        for v in range(n):
            assert adj[u][v] == adj[v][u]
    edges = [f"{j1['nodes'][u]}>{j1['nodes'][v]}" for u in range(n) for v in range(u + 1, n) if adj[u][v]]
    ans1 = ",".join(edges) + "|" + ",".join(map(str, perm))
    return ans0 + "\n" + ans1


def solve_47(recs):
    # Record 0: Anisotropic Survey
    j0 = recs[0][3][0]["json"]
    base = j0["base"]
    unlab = [tuple(p) for p in j0["unlabelled"]]
    unlab_set = set(unlab)
    ans0 = None
    for swap in (False, True):
        for sx in range(2, 7):
            for sy in range(2, 7):
                cnt = Counter()
                for _lbl, bx, by in base:
                    tx, ty = (by, bx) if swap else (bx, by)
                    px, py = sx * tx, sy * ty
                    for ux, uy in unlab:
                        cnt[(ux - px, uy - py)] += 1
                (ox, oy), c = cnt.most_common(1)[0]
                if c == 23:
                    matched = sorted(
                        lbl
                        for lbl, bx, by in base
                        if (sx * (by if swap else bx) + ox, sy * (bx if swap else by) + oy) in unlab_set
                    )
                    cand = ",".join(matched)
                    if hashlib.sha256(cand.encode()).hexdigest() == j0["answer_sha256"]:
                        ans0 = cand
                        break
            if ans0 is not None:
                break
        if ans0 is not None:
            break
    assert ans0 is not None

    # Record 1: Perspective Survey
    j1 = recs[1][3][0]["json"]
    ctrl = [(x, y, Fraction(u), Fraction(v)) for x, y, u, v in j1["control"]]
    photo = (Fraction(j1["photograph"][0]), Fraction(j1["photograph"][1]))

    def solve_8x8_frac(pts):
        M = []
        for x, y, u, v in pts:
            M.append([Fraction(x), Fraction(y), Fraction(1), Fraction(0), Fraction(0), Fraction(0), -u * x, -u * y, 101 * u])
            M.append([Fraction(0), Fraction(0), Fraction(0), Fraction(x), Fraction(y), Fraction(1), -v * x, -v * y, 101 * v])
        for col in range(8):
            piv = next((rr for rr in range(col, 8) if M[rr][col] != 0), None)
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            inv = 1 / M[col][col]
            M[col] = [val * inv for val in M[col]]
            for rr in range(8):
                if rr != col and M[rr][col] != 0:
                    f = M[rr][col]
                    M[rr] = [M[rr][cc] - f * M[col][cc] for cc in range(9)]
        return [M[col][8] for col in range(8)]

    def eval_hom(hvec, x, y):
        a1, b1, c1, a2, b2, c2, g, h = hvec
        den = g * x + h * y + 101
        if den == 0:
            return None
        return ((a1 * x + b1 * y + c1) / den, (a2 * x + b2 * y + c2) / den)

    rng = random.Random(0)
    ans1 = None
    for _ in range(500):
        hvec = solve_8x8_frac(rng.sample(ctrl, 4))
        if hvec is None:
            continue
        if sum(1 for x, y, u, v in ctrl if eval_hom(hvec, x, y) == (u, v)) >= len(ctrl) - 5:
            for x in range(1, 12):
                for y in range(1, 12):
                    if eval_hom(hvec, x, y) == photo:
                        cand = f"{x},{y}"
                        if hashlib.sha256(cand.encode()).hexdigest() == j1["answer_sha256"]:
                            ans1 = cand
                            break
                if ans1 is not None:
                    break
        if ans1 is not None:
            break
    assert ans1 is not None
    return ans0 + "\n" + ans1


def solve_48(recs):
    # Record 0: Spectrum Card
    def read_wav(b64):
        raw = base64.b64decode(b64)
        pos = raw.find(b"data")
        sr = struct.unpack_from("<I", raw, 24)[0]
        sz = struct.unpack_from("<I", raw, pos + 4)[0]
        return sr, struct.unpack_from(f"<{sz // 2}h", raw, pos + 8)

    items = {item["name"]: item for item in recs[0][3]}
    card = items["terminal-card.json"]["json"]
    sr_t, samp_t = read_wav(items["training.wav"]["base64"])
    sr_r, samp_r = read_wav(items["recording.wav"]["base64"])

    sym_len = len(samp_t) // len(card["training_symbols"])
    factor = sym_len / card["nominal_training_samples"]
    cands = card["nominal_frequency_candidates"]

    def goertzel_mag(seg, freq, sr):
        w = 2 * math.pi * freq / sr
        c = 2 * math.cos(w)
        s1 = s2 = 0.0
        for x in seg:
            s0 = x + c * s1 - s2
            s2 = s1
            s1 = s0
        return s1 * s1 + s2 * s2 - c * s1 * s2

    codebook = {}
    rev_book = {}
    for i, ch in enumerate(card["training_symbols"]):
        seg = samp_t[i * sym_len : (i + 1) * sym_len]
        mags = sorted(((goertzel_mag(seg, f / factor, sr_t), f) for f in cands), reverse=True)
        pair = tuple(sorted((mags[0][1], mags[1][1])))
        codebook[ch] = pair
        rev_book[pair] = ch
    assert len(rev_book) == len(card["alphabet"])

    start = next(i for i in range(card["start_interval"][0], card["start_interval"][1]) if abs(samp_r[i]) > 100)
    sync_len = len(card["sync"])
    pay_len = card["payload_symbols"]
    total_syms = sync_len + pay_len + 7
    alpha = card["alphabet"]
    msg = None
    for delta in card["actual_duration_delta_candidates"]:
        for short_first in (True, False):
            pos = start
            syms = []
            ok = True
            for i in range(total_syms):
                d = sym_len if ((i % 2 == 0) == short_first) else (sym_len + delta)
                if pos + d > len(samp_r):
                    ok = False
                    break
                seg = samp_r[pos : pos + d]
                mags = sorted(((goertzel_mag(seg, f / factor, sr_r), f) for f in cands), reverse=True)
                pair = tuple(sorted((mags[0][1], mags[1][1])))
                if pair not in rev_book:
                    ok = False
                    break
                syms.append(rev_book[pair])
                pos += d
            if ok and "".join(syms[:sync_len]) == card["sync"]:
                s = "".join(syms)
                cand_msg = s[sync_len : sync_len + pay_len]
                crc_val = 0
                for ch in s[sync_len + pay_len :]:
                    crc_val = crc_val * 32 + alpha.index(ch)
                if crc_val == (zlib.crc32(cand_msg.encode("ascii")) & 0xFFFFFFFF):
                    msg = cand_msg
                    break
        if msg is not None:
            break
    assert msg is not None
    ans0 = msg + "|" + ",".join(f"{codebook[ch][0]}/{codebook[ch][1]}" for ch in alpha)

    # Record 1: Phase Mesh
    j1 = recs[1][3][0]["json"]
    mod = j1["modulus"]
    nodes = j1["nodes"]
    n = len(nodes)
    idx_of = {name: i for i, name in enumerate(nodes)}
    edge_delta = {}
    for rd in j1["readings"]:
        u, v, d = idx_of[rd["a"]], idx_of[rd["b"]], rd["delta"]
        edge_delta[(u, v)] = d
        edge_delta[(v, u)] = (-d) % mod

    anc_idx = idx_of[j1["anchor"][0]]
    anc_val = j1["anchor"][1]
    phases = [0] * n
    phases[anc_idx] = anc_val
    for v in range(n):
        if v == anc_idx:
            continue
        votes = Counter()
        if (anc_idx, v) in edge_delta:
            votes[(anc_val + edge_delta[(anc_idx, v)]) % mod] += 1
        for w in range(n):
            if w != anc_idx and w != v and (anc_idx, w) in edge_delta and (w, v) in edge_delta:
                votes[(anc_val + edge_delta[(anc_idx, w)] + edge_delta[(w, v)]) % mod] += 1
        phases[v] = votes.most_common(1)[0][0]
    bad_ids = sorted(
        rd["id"]
        for rd in j1["readings"]
        if (phases[idx_of[rd["b"]]] - phases[idx_of[rd["a"]]]) % mod != rd["delta"]
    )
    assert len(bad_ids) == j1["faults"]
    ans1 = ",".join(map(str, phases)) + "|" + ",".join(bad_ids)
    return ans0 + "\n" + ans1


def solve_49(recs):
    # Record 0: Factory Interlock
    j0 = recs[0][3][0]["json"]
    nm, jobs = j0["machines"], j0["jobs"]
    nj = len(jobs)
    rem_job = [[sum(op[1] for op in job[k:]) for k in range(len(job) + 1)] for job in jobs]
    mach_rem = [sum(d for job in jobs for m, d in job if m == mm) for mm in range(nm)]
    total_ops = sum(len(j) for j in jobs)

    # Greedy upper bound
    jr, mr, idx, gseq = [0] * nj, [0] * nm, [0] * nj, []
    for _ in range(total_ops):
        cands = []
        for j in range(nj):
            if idx[j] < len(jobs[j]):
                m, d = jobs[j][idx[j]]
                st = max(jr[j], mr[m])
                cands.append((st + d, st, j))
        cands.sort()
        _, st, j = cands[0]
        m, d = jobs[j][idx[j]]
        jr[j] = mr[m] = st + d
        idx[j] += 1
        gseq.append(j)
    best_ms = [max(jr)]
    best_seq = [tuple(gseq)]

    jr, mr, idx, seq = [0] * nj, [0] * nm, [0] * nj, []

    def bt(step):
        if step == total_ops:
            ms = max(jr)
            tseq = tuple(seq)
            if ms < best_ms[0] or (ms == best_ms[0] and tseq < best_seq[0]):
                best_ms[0] = ms
                best_seq[0] = tseq
            return
        lb = 0
        for j in range(nj):
            v = jr[j] + rem_job[j][idx[j]]
            if v > lb:
                lb = v
        for m in range(nm):
            v = mr[m] + mach_rem[m]
            if v > lb:
                lb = v
        if lb > best_ms[0]:
            return
        if lb == best_ms[0] and tuple(seq) > best_seq[0][:step]:
            return
        for j in range(nj):
            k = idx[j]
            if k == len(jobs[j]):
                continue
            m, d = jobs[j][k]
            old_j, old_m = jr[j], mr[m]
            fin = max(old_j, old_m) + d
            if fin + rem_job[j][k + 1] > best_ms[0]:
                continue
            jr[j] = mr[m] = fin
            idx[j] = k + 1
            mach_rem[m] -= d
            seq.append(j)
            bt(step + 1)
            seq.pop()
            mach_rem[m] += d
            idx[j] = k
            jr[j], mr[m] = old_j, old_m

    bt(0)
    ans0 = f"{best_ms[0]}|" + ",".join(map(str, best_seq[0]))

    # Record 1: Mixed Radix
    j1 = recs[1][3][0]["json"]
    bases = j1["bases"]
    k_len = len(bases)

    def to_mr(val):
        ds = []
        for b in bases:
            ds.append(val % b)
            val //= b
        return ds

    cands = [set(range(k_len)) for _ in range(k_len)]
    for val, exp in j1["probes"]:
        canon = to_mr(val)
        for j in range(k_len):
            cands[j] &= {i for i in range(k_len) if canon[i] == exp[j]}
    perm = [next(iter(s)) for s in cands]
    t_canon = [0] * k_len
    for j, i in enumerate(perm):
        t_canon[i] = j1["target"][j]
    ans_val = 0
    mult = 1
    for d, b in zip(t_canon, bases):
        ans_val += d * mult
        mult *= b
    ans1 = str(ans_val)
    assert hashlib.sha256(ans1.encode()).hexdigest() == j1["answer_sha256"]
    return ans0 + "\n" + ans1


def solve_50(recs):
    # Record 0: Latent Channel
    j0 = recs[0][3][0]["json"]
    states, tc, ec, obs = j0["states"], j0["transition_cost"], j0["emission_cost"], j0["observations"]
    S, T = len(states), len(obs)
    INF = 10**15
    dp = [[INF] * S for _ in range(T)]
    dp[T - 1][j0["terminal"]] = 0
    for t in range(T - 2, -1, -1):
        o_nxt = obs[t + 1]
        nxt_row = dp[t + 1]
        for s in range(S):
            tcs = tc[s]
            dp[t][s] = min(tcs[sn] + ec[sn][o_nxt] + nxt_row[sn] for sn in range(S))
    prev_s = j0["start"]
    total_cost = 0
    path = []
    for t in range(T):
        o = obs[t]
        best = INF
        best_s = -1
        for s in range(S):
            v = tc[prev_s][s] + ec[s][o] + dp[t][s]
            if v < best:
                best = v
                best_s = s
        if t == 0:
            total_cost = best
        path.append(states[best_s])
        prev_s = best_s
    assert prev_s == j0["terminal"]
    ans0 = f"{total_cost}|" + "".join(path)

    # Record 1: Prism Matrix
    cal = recs[1][3][0]["json"]
    cap = recs[1][3][1]["json"]
    P = cal["modulus"]
    perm = []
    for j in range(6):
        votes = Counter()
        for cl in cal["channel_labels"]:
            for i in range(6):
                if cl["exported"][j] == cl["canonical"][i]:
                    votes[i] += 1
        perm.append(votes.most_common(1)[0][0])
    assert sorted(perm) == list(range(6))

    samples = []
    for s in cal["samples"]:
        y = [0] * 6
        for j, i in enumerate(perm):
            y[i] = s["exported"][j]
        samples.append((s["id"], s["stimulus"], y))

    def solve_7x7_mod(samp, col_out):
        M = [x[:] + [1, y[col_out]] for _, x, y in samp]
        for col in range(7):
            piv = next((rr for rr in range(col, 7) if M[rr][col] % P != 0), None)
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            inv = pow(M[col][col], P - 2, P)
            M[col] = [(v * inv) % P for v in M[col]]
            for rr in range(7):
                if rr != col and M[rr][col] != 0:
                    f = M[rr][col]
                    M[rr] = [(M[rr][cc] - f * M[col][cc]) % P for cc in range(8)]
        return [M[col][7] % P for col in range(7)]

    rng = random.Random(0)
    A, b, bad_sets = [], [], []
    for row_i in range(6):
        found = None
        for _ in range(500):
            sol = solve_7x7_mod(rng.sample(samples, 7), row_i)
            if sol is None:
                continue
            a_row, bi = sol[:6], sol[6]
            bad = {sid for sid, x, y in samples if (sum(a_row[k] * x[k] for k in range(6)) + bi) % P != y[row_i]}
            if len(bad) <= cal["sample_faults"]:
                found = (a_row, bi, bad)
                break
        assert found is not None
        A.append(found[0])
        b.append(found[1])
        bad_sets.append(found[2])
    all_bad = sorted(set().union(*bad_sets))
    assert len(all_bad) == cal["sample_faults"]

    aug = [A[r][:] + [1 if r == c else 0 for c in range(6)] for r in range(6)]
    for col in range(6):
        piv = next(rr for rr in range(col, 6) if aug[rr][col] % P != 0)
        aug[col], aug[piv] = aug[piv], aug[col]
        inv = pow(aug[col][col], P - 2, P)
        aug[col] = [(v * inv) % P for v in aug[col]]
        for rr in range(6):
            if rr != col and aug[rr][col] != 0:
                f = aug[rr][col]
                aug[rr] = [(aug[rr][cc] - f * aug[col][cc]) % P for cc in range(12)]
    A_inv = [row[6:] for row in aug]

    fb = cap["initial_feedback"]
    alpha = cap["alphabet"]
    pt_chars = []
    for blk in cap["blocks"]:
        y_canon = [0] * 6
        for j, i in enumerate(perm):
            y_canon[i] = blk[j]
        diff = [(y_canon[i] - b[i]) % P for i in range(6)]
        s_in = [sum(A_inv[i][k] * diff[k] for k in range(6)) % P for i in range(6)]
        pt_chars.extend(alpha[(s_in[i] - fb[i]) % P] for i in range(6))
        fb = y_canon
    msg = "".join(pt_chars)
    assert (zlib.crc32(msg.encode("ascii")) & 0xFFFFFFFF) == cap["crc32"]
    ans1 = msg + "|" + ",".join(all_bad)
    return ans0 + "\n" + ans1


def solve_51(recs):
    # Record 0: Directory Rollback
    ans0 = replay_directory_rollback(recs[0][3][0]["json"])

    # Record 1: Erased Stripes
    card = recs[1][3][0]["json"]
    dl = card["data_lanes"]
    bl = card["block_bytes"]
    stripes = {}
    for item in recs[1][3][1:]:
        raw = base64.b64decode(item["base64"])
        stripe, lane = struct.unpack(">HB", raw[:3])
        block = raw[3 : 3 + bl]
        crc = struct.unpack(">I", raw[3 + bl :])[0]
        assert (zlib.crc32(raw[: 3 + bl]) & 0xFFFFFFFF) == crc
        stripes.setdefault(stripe, {})[lane] = block

    stream = bytearray()
    for s in range(card["stripes"]):
        lanes = stripes[s]
        missing = [l for l in range(dl + 1) if l not in lanes]
        assert len(missing) == 1
        ml = missing[0]
        if ml < dl:
            rec_blk = bytearray(bl)
            for l, blk in lanes.items():
                for i in range(bl):
                    rec_blk[i] ^= blk[i]
            lanes[ml] = bytes(rec_blk)
        for l in range(dl):
            stream.extend(lanes[l])

    out = bytes(stream[: card["size"]])
    assert hashlib.sha256(out).hexdigest() == card["archive_sha256"]
    ans1 = out[256 : 256 + 48].decode("ascii")
    return ans0 + "\n" + ans1


def solve_52(recs):
    # Record 0: Composite Register
    j0 = recs[0][3][0]["json"]
    P = j0["p"]
    probes = j0["probes"]

    def solve_7x7_mod(samp, col_out):
        M = [x[:] + [1, y[col_out]] for x, y in samp]
        for col in range(7):
            piv = next((rr for rr in range(col, 7) if M[rr][col] % P != 0), None)
            if piv is None:
                return None
            M[col], M[piv] = M[piv], M[col]
            inv = pow(M[col][col], P - 2, P)
            M[col] = [(v * inv) % P for v in M[col]]
            for rr in range(7):
                if rr != col and M[rr][col] != 0:
                    f = M[rr][col]
                    M[rr] = [(M[rr][cc] - f * M[col][cc]) % P for cc in range(8)]
        return [M[col][7] % P for col in range(7)]

    rng = random.Random(0)
    A, b = [], []
    for row_i in range(6):
        found = None
        for _ in range(500):
            sol = solve_7x7_mod(rng.sample(probes, 7), row_i)
            if sol is None:
                continue
            a_row, bi = sol[:6], sol[6]
            if sum(1 for x, y in probes if (sum(a_row[k] * x[k] for k in range(6)) + bi) % P != y[row_i]) <= 5:
                found = (a_row, bi)
                break
        assert found is not None
        A.append(found[0])
        b.append(found[1])

    aug = [A[r][:] + [1 if r == c else 0 for c in range(6)] for r in range(6)]
    for col in range(6):
        piv = next(rr for rr in range(col, 6) if aug[rr][col] % P != 0)
        aug[col], aug[piv] = aug[piv], aug[col]
        inv = pow(aug[col][col], P - 2, P)
        aug[col] = [(v * inv) % P for v in aug[col]]
        for rr in range(6):
            if rr != col and aug[rr][col] != 0:
                f = aug[rr][col]
                aug[rr] = [(aug[rr][cc] - f * aug[col][cc]) % P for cc in range(12)]
    A_inv = [row[6:] for row in aug]
    out_bytes = []
    for y in j0["target"]:
        diff = [(y[i] - b[i]) % P for i in range(6)]
        out_bytes.extend(sum(A_inv[i][k] * diff[k] for k in range(6)) % P for i in range(6))
    ans0 = bytes(out_bytes).rstrip(b"\x00").decode("ascii")
    assert hashlib.sha256(ans0.encode()).hexdigest() == j0["answer_sha256"]

    # Record 1: Cold Constellation: Twin Plates
    cat = recs[1][3][0]["json"]["stars"]
    plate = recs[1][3][1]["json"]
    star_pos = {sid: (x, y) for sid, x, y in cat}
    poss_ids = plate["possible_fiducial_ids"]
    fids = [complex(x, y) for x, y in plate["fiducials"]]
    dets = [complex(x, y) for x, y in plate["detected_stars"]]
    tol = plate["matching_tolerance"]
    s_lo, s_hi = plate["scale_bounds"]

    _, i0, i1 = max((abs(fids[a] - fids[b]), a, b) for a in range(5) for b in range(a + 1, 5))
    others = [k for k in range(5) if k not in (i0, i1)]
    f0, f1 = fids[i0], fids[i1]
    poss_c_no = {sid: complex(star_pos[sid][0], star_pos[sid][1]) for sid in poss_ids}
    poss_c_ref = {sid: complex(star_pos[sid][0], -star_pos[sid][1]) for sid in poss_ids}

    ans1 = None
    for reflect in (False, True):
        pc = poss_c_ref if reflect else poss_c_no
        for sid0 in poss_ids:
            z0 = pc[sid0]
            for sid1 in poss_ids:
                if sid1 == sid0:
                    continue
                dz = pc[sid1] - z0
                if abs(dz) < 1e-6:
                    continue
                w = (f1 - f0) / dz
                sc_val = abs(w)
                if not (s_lo * 0.95 <= sc_val <= s_hi * 1.05):
                    continue
                t = f0 - w * z0
                inv_w = 1 / w
                mfids = [sid0, sid1]
                ok = True
                for k in others:
                    fk_cat = (fids[k] - t) * inv_w
                    best_sid = None
                    best_d = (tol + 4.0) / sc_val
                    for sid in poss_ids:
                        if sid in mfids:
                            continue
                        d = abs(pc[sid] - fk_cat)
                        if d < best_d:
                            best_d = d
                            best_sid = sid
                    if best_sid is None:
                        ok = False
                        break
                    mfids.append(best_sid)
                if not ok:
                    continue
                zs = [pc[mfids[0]], pc[mfids[1]]] + [pc[mfids[2 + idx]] for idx in range(3)]
                fs = [f0, f1] + [fids[k] for k in others]
                mz, mf = sum(zs) / 5, sum(fs) / 5
                w_ref = sum((f - mf) * (z - mz).conjugate() for f, z in zip(fs, zs)) / sum(abs(z - mz) ** 2 for z in zs)
                t_ref = mf - w_ref * mz
                matched_stars = []
                for sid, sx, sy in cat:
                    if sid in mfids:
                        continue
                    z = complex(sx, -sy if reflect else sy)
                    pred = w_ref * z + t_ref
                    best_det = min(dets, key=lambda d: abs(pred - d))
                    if abs(pred - best_det) <= tol:
                        matched_stars.append((sid, z, best_det))
                if len(matched_stars) == plate["genuine_stars"]:
                    ans1 = ",".join(sorted(m[0] for m in matched_stars)) + "|" + ",".join(sorted(mfids))
                    break
            if ans1 is not None:
                break
        if ans1 is not None:
            break
    assert ans1 is not None
    return ans0 + "\n" + ans1


def solve_53(recs):
    # Record 0: Fragmented Seating
    j0 = recs[0][3][0]["json"]
    names = j0["names"]
    n = len(names)
    idx_of = {name: i for i, name in enumerate(names)}
    cons = [[] for _ in range(n)]
    for c in j0["constraints"]:
        ia, ib = idx_of[c["a"]], idx_of[c["b"]]
        kind, val = c["kind"], c["value"]
        if kind == "before":
            cons[ia].append((ib, "before", 0))
            cons[ib].append((ia, "after", 0))
        else:
            cons[ia].append((ib, kind, val))
            cons[ib].append((ia, kind, val))

    # Order variables by most constrained first
    order = sorted(range(n), key=lambda i: -len(cons[i]))
    pos = [-1] * n
    used = [False] * n

    def bt(step):
        if step == n:
            return True
        u = order[step]
        for s in range(n):
            if used[s]:
                continue
            ok = True
            for v, kind, val in cons[u]:
                pv = pos[v]
                if pv == -1:
                    continue
                if kind == "before" and not (s < pv):
                    ok = False
                    break
                elif kind == "after" and not (s > pv):
                    ok = False
                    break
                elif kind == "distance" and abs(s - pv) != val:
                    ok = False
                    break
                elif kind == "parity" and (abs(s - pv) % 2) != val:
                    ok = False
                    break
                elif kind == "gap" and abs(s - pv) < val:
                    ok = False
                    break
            if ok:
                pos[u] = s
                used[s] = True
                if bt(step + 1):
                    return True
                used[s] = False
                pos[u] = -1
        return False

    assert bt(0)
    slots = [None] * n
    for i, s in enumerate(pos):
        slots[s] = names[i]
    ans0 = ",".join(slots)

    # Record 1: Carry Cipher
    ans1 = solve_carry_cipher(recs[1][3][0]["json"])
    return ans0 + "\n" + ans1


def solve_54(recs):
    # Record 0: Twofold Inventory
    j0 = recs[0][3][0]["json"]
    by_c = defaultdict(list)
    for it in j0["items"]:
        by_c[it["class"]].append(it)
    cc = j0["class_counts"]
    tm, tf = j0["total_mass"], j0["total_flux"]

    left_map = {}
    for c0 in itertools.combinations(by_c[0], cc[0]):
        m0 = sum(x["mass"] for x in c0)
        f0 = sum(x["flux"] for x in c0)
        for c1 in itertools.combinations(by_c[1], cc[1]):
            m = m0 + sum(x["mass"] for x in c1)
            f = f0 + sum(x["flux"] for x in c1)
            left_map[(tm - m, tf - f)] = [x["id"] for x in c0] + [x["id"] for x in c1]

    ans0 = None
    for c2 in itertools.combinations(by_c[2], cc[2]):
        m2 = sum(x["mass"] for x in c2)
        f2 = sum(x["flux"] for x in c2)
        for c3 in itertools.combinations(by_c[3], cc[3]):
            m3 = m2 + sum(x["mass"] for x in c3)
            f3 = f2 + sum(x["flux"] for x in c3)
            for c4 in itertools.combinations(by_c[4], cc[4]):
                m = m3 + sum(x["mass"] for x in c4)
                f = f3 + sum(x["flux"] for x in c4)
                if (m, f) in left_map:
                    ids = sorted(
                        left_map[(m, f)] + [x["id"] for x in c2] + [x["id"] for x in c3] + [x["id"] for x in c4]
                    )
                    ans0 = ",".join(ids)
                    break
            if ans0 is not None:
                break
        if ans0 is not None:
            break
    assert ans0 is not None

    # Record 1: Drift Register
    j1 = recs[1][3][0]["json"]
    cal_by_d = defaultdict(list)
    for c in j1["calibration"]:
        cal_by_d[c["device"]].append((c["reference"], c["raw"]))
    p_lo, p_hi = j1["step_period_bounds"]
    b_lo, b_hi = j1["bias_bounds"]
    params = {}
    for dev in sorted(cal_by_d):
        pts = cal_by_d[dev]
        found = []
        for g in j1["gain_options"]:
            for per in range(p_lo, p_hi + 1):
                cnt = Counter(rw - g * t - (t // per) for t, rw in pts)
                bias, c = cnt.most_common(1)[0]
                if b_lo <= bias <= b_hi and c == len(pts) - j1["bad_per_device"]:
                    found.append((g, bias, per))
        assert len(found) == 1
        params[dev] = found[0]

    ev_times = []
    for ev in j1["events"]:
        g, bias, per = params[ev["device"]]
        rw = ev["raw"]
        lo, hi = -10**6, 10**6
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + bias + (mid // per)
            if val == rw:
                ev_times.append((mid, ev["id"]))
                break
            elif val < rw:
                lo = mid + 1
            else:
                hi = mid - 1
        else:
            raise ValueError(f"Could not invert {ev}")

    ev_times.sort()
    ans1 = ",".join(eid for _, eid in ev_times) + "|" + ";".join(
        f"{d}:{params[d][0]},{params[d][1]},{params[d][2]}" for d in sorted(params)
    )
    return ans0 + "\n" + ans1


SOLVERS = {
    36: solve_36,
    37: solve_37,
    38: solve_38,
    39: solve_39,
    40: solve_40,
    41: solve_41,
    42: solve_42,
    43: solve_43,
    44: solve_44,
    45: solve_45,
    46: solve_46,
    47: solve_47,
    48: solve_48,
    49: solve_49,
    50: solve_50,
    51: solve_51,
    52: solve_52,
    53: solve_53,
    54: solve_54,
}


def main():
    rows = triage_csv()
    control, grid, glyphs, archives = load_census(rows)
    domain = control["domain"]
    dispatch = solve_initial_dispatch(grid, glyphs)
    print(f"[Dispatch] {dispatch}")

    cache = {}
    if os.path.exists(CACHE_PATH):
        cache = json.load(open(CACHE_PATH, "r", encoding="utf-8"))
    if os.path.exists(SOLVED_PATH):
        cache.update(json.load(open(SOLVED_PATH, "r", encoding="utf-8")))

    prev = dispatch
    for seq in range(1, control["count"] + 1):
        dec = decrypt_archive(archives, domain, seq, prev)
        if seq == control["count"]:
            print(f"\n[FINAL SEQUENCE {seq}]:\n{dec}")
            break
        recs = parse_records(dec)
        if seq in SOLVERS:
            ans = SOLVERS[seq](recs)
            cache[str(seq)] = ans
            print(f"[Seq {seq}] Solved ({len(ans)} chars): {[r[1] for r in recs]}")
            prev = ans
        elif str(seq) in cache:
            prev = cache[str(seq)]
            print(f"[Seq {seq}] Verified from cache ({len(prev)} chars): {[r[1] for r in recs]}")
        else:
            print(f"\n[Seq {seq}] NEEDS SOLVER! Records:")
            for rid, rname, rspec, robs in recs:
                print(f"--- Record {rid}: {rname} ---")
                print("SPEC:", rspec)
                print("OBS type:", type(robs), "len:", len(robs))
                if isinstance(robs, list) and robs:
                    s = json.dumps(robs[0])
                    print("OBS[0]:", s[:800] + ("..." if len(s) > 800 else ""))
            break

    solved_only = {k: v for k, v in cache.items() if int(k) >= 36}
    if solved_only:
        with open(SOLVED_PATH, "w", encoding="utf-8") as f:
            json.dump(solved_only, f, indent=2)


if __name__ == "__main__":
    main()
