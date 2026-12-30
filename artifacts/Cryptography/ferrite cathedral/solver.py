import json, hashlib, struct, zlib, random, sys

with open("Ferrite_Cathedral/Ferrite_Cathedral.json") as f:
    DATA = json.load(f)

ENTRIES = DATA["archive"]["entries"]
DISPATCH = "DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2"

def decrypt_entry(seq, prev):
    ct = bytes.fromhex(ENTRIES[seq - 1])
    ks = hashlib.shake_256(b"FC" + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return json.loads(zlib.decompress(pt).decode("utf-8"))

def gauss_mod_p(A, b, p):
    m = len(A)
    n = len(A[0])
    M = [[v % p for v in A[i]] + [b[i] % p] for i in range(m)]
    r = 0
    piv_cols = []
    for c in range(n):
        piv = None
        for i in range(r, m):
            if M[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        M[r], M[piv] = M[piv], M[r]
        inv = pow(M[r][c], p - 2, p)
        M[r] = [(v * inv) % p for v in M[r]]
        for i in range(m):
            if i != r and M[i][c] != 0:
                fac = M[i][c]
                M[i] = [(M[i][j] - fac * M[r][j]) % p for j in range(n + 1)]
        piv_cols.append(c)
        r += 1
    if len(piv_cols) < n:
        return None
    for i in range(r, m):
        if M[i][n] != 0:
            return None
    return [M[i][n] for i in range(n)]

def poly_eval(coeffs, x, p):
    res = 0
    for c in reversed(coeffs):
        res = (res * x + c) % p
    return res

def solve_rational_refraction(obs):
    j = obs[0]["json"]
    p = j["prime"]
    dN = j["numerator_degree"]
    dD = j["denominator_degree"]
    faults = j["faults"]
    rows = j["rows"]
    k = (dN + 1) + dD
    rng = random.Random(12345)
    for trial in range(10000):
        sample = rng.sample(rows, k)
        A = []
        b = []
        for x, y in sample:
            row = [pow(x, i, p) for i in range(dN + 1)] + [(-y * pow(x, i, p)) % p for i in range(dD)]
            A.append(row)
            b.append((y * pow(x, dD, p)) % p)
        sol = gauss_mod_p(A, b, p)
        if sol is None:
            continue
        N = sol[:dN + 1]
        D = sol[dN + 1:] + [1]
        bad = []
        for x, y in rows:
            num = poly_eval(N, x, p)
            den = poly_eval(D, x, p)
            if den == 0 or (num * pow(den, p - 2, p)) % p != y:
                bad.append(x)
        if len(bad) == faults:
            bad.sort()
            return "|".join([
                ",".join(map(str, N)),
                ",".join(map(str, D)),
                ",".join(map(str, bad)),
            ])
    raise RuntimeError(f"Failed to solve Rational Refraction (k={k}, rows={len(rows)}, faults={faults})")

def circ_conv(a, b, p):
    n = len(a)
    out = [0] * n
    for i in range(n):
        for j in range(n):
            out[(i + j) % n] = (out[(i + j) % n] + a[i] * b[j]) % p
    return out

def solve_circular_multiplication(obs):
    j = obs[0]["json"]
    p = j.get("p", j.get("prime", 257))
    pairs = j.get("probes", j.get("rows"))
    target = j["target"]
    n = len(target[0])
    A, b = [], []
    for x, y in pairs:
        for i in range(n):
            row = [y[(i - k) % n] for k in range(n)]
            A.append(row)
            b.append(x[i])
    h = gauss_mod_p(A, b, p)
    if h is None:
        A, b = [], []
        for x, y in pairs:
            for i in range(n):
                row = [x[(i - k) % n] for k in range(n)]
                A.append(row)
                b.append(y[i])
        h = gauss_mod_p(A, b, p)
    if h is None:
        raise RuntimeError("Could not recover circular convolution kernel")
    raw = []
    for block in target:
        dec = circ_conv(h, block, p)
        raw.extend(dec)
    while raw and raw[-1] == 0:
        raw.pop()
    msg = bytes(raw).decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch for Circular Multiplication: {msg!r}")
    return msg

def solve_field_of_mirrors(obs):
    import math
    from collections import Counter
    bench = next(o["json"] for o in obs if o["name"] == "bench.json")
    mirrors = next(o["json"] for o in obs if o["name"] == "mirrors.json")

    reg = bench["register_tests"]
    reg_faults = bench["register_faults"]
    lo, hi = bench["prime_interval"]
    diffs = [a * b + c - r for a, b, c, r in reg]
    cands = Counter()
    for i in range(len(diffs)):
        for j in range(i + 1, len(diffs)):
            g = math.gcd(abs(diffs[i]), abs(diffs[j]))
            if lo <= g <= hi:
                cands[g] += 1
    p = None
    for cand, _ in cands.most_common():
        ok = sum(1 for a, b, c, r in reg if (a * b + c) % cand == r)
        if ok == len(reg) - reg_faults:
            p = cand
            break
    if p is None:
        # Factor larger gcds if needed
        for i in range(len(diffs)):
            for j in range(i + 1, len(diffs)):
                g = math.gcd(abs(diffs[i]), abs(diffs[j]))
                if g > hi:
                    for d in range(2, 200):
                        if g % d == 0:
                            q = g // d
                            if lo <= q <= hi:
                                ok = sum(1 for a, b, c, r in reg if (a * b + c) % q == r)
                                if ok == len(reg) - reg_faults:
                                    p = q
                                    break
                if p is not None:
                    break
            if p is not None:
                break
    if p is None:
        raise RuntimeError("Could not find prime in Field of Mirrors")

    tcal = bench["tag_calibration"]
    tfaults = bench["tag_faults"]
    gain = bias = None
    for i in range(len(tcal)):
        for j in range(i + 1, len(tcal)):
            x1, t1 = tcal[i]
            x2, t2 = tcal[j]
            if (x2 - x1) % p == 0:
                continue
            g = ((t2 - t1) * pow((x2 - x1) % p, p - 2, p)) % p
            b = (t1 - g * x1) % p
            ok = sum(1 for x, t in tcal if (g * x + b) % p == t)
            if ok == len(tcal) - tfaults:
                gain, bias = g, b
                break
        if gain is not None:
            break
    if gain is None:
        raise RuntimeError("Could not find gain/bias in Field of Mirrors")

    inv_gain = pow(gain, p - 2, p)
    deg = mirrors["degree"]
    corrupted = mirrors["corrupted_pairs"]
    pts = []
    for row in mirrors["rows"]:
        x = ((row["tag"] - bias) * inv_gain) % p
        y1, y2 = row["pair"]
        pts.append((x, y1 % p, y2 % p))

    rng = random.Random(12345)
    k = deg + 1
    S = None
    good_pts = None
    bad_xs = None
    for _ in range(10000):
        samp = rng.sample(pts, k)
        A = [[pow(x, i, p) for i in range(k)] for x, y1, y2 in samp]
        bvec = [(y1 + y2) % p for x, y1, y2 in samp]
        sol = gauss_mod_p(A, bvec, p)
        if sol is None:
            continue
        gp, bx = [], []
        for pt in pts:
            x, y1, y2 = pt
            if poly_eval(sol, x, p) == (y1 + y2) % p:
                gp.append(pt)
            else:
                bx.append(x)
        if len(bx) == corrupted:
            S = sol
            good_pts = gp
            bad_xs = sorted(bx)
            break
    if S is None:
        raise RuntimeError("Could not find sum poly in Field of Mirrors")

    f = None
    for _ in range(50000):
        samp = rng.sample(good_pts, k)
        A = [[pow(x, i, p) for i in range(k)] for x, y1, y2 in samp]
        bvec = [y1 if rng.random() < 0.5 else y2 for x, y1, y2 in samp]
        sol = gauss_mod_p(A, bvec, p)
        if sol is None:
            continue
        if all(poly_eval(sol, x, p) in (y1, y2) for x, y1, y2 in good_pts):
            f = sol
            break
    if f is None:
        raise RuntimeError("Could not find factor poly in Field of Mirrors")

    g = [(S[i] - f[i]) % p for i in range(k)]
    v1, v2 = sorted([f, g])
    return "|".join([
        f"{p},{gain},{bias}",
        ",".join(map(str, v1)),
        ",".join(map(str, v2)),
        ",".join(map(str, bad_xs)),
    ])

def solve_fractional_press(obs):
    j = obs[0]["json"]
    alpha = j["alphabet"]
    weights = j["weights"]
    length = j["length"]
    num = int(j["tag_hex"], 16)
    den = 1 << j["denominator_power"]
    total = sum(weights)
    cum = [0]
    for w in weights:
        cum.append(cum[-1] + w)
    out = []
    cur = num
    scale = den
    for _ in range(length):
        cur *= total
        # find i such that cum[i] * scale <= cur < cum[i+1] * scale
        lo, hi = 0, len(weights) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if cur < cum[mid] * scale:
                hi = mid - 1
            elif cur >= cum[mid + 1] * scale:
                lo = mid + 1
            else:
                idx = mid
                break
        out.append(alpha[idx])
        cur -= cum[idx] * scale
        scale *= weights[idx]
    msg = "".join(out)
    crc = zlib.crc32(msg.encode("utf-8")) & 0xffffffff
    if "crc32" in j and crc != j["crc32"]:
        raise RuntimeError(f"CRC32 mismatch in Fractional Press: got {crc}, expected {j['crc32']}")
    return msg

def vm_apply(op, a, b, r):
    if op == "XOR":
        r[a] ^= b
    elif op == "ADD":
        r[a] = (r[a] + b) & 0xff
    elif op == "ROL":
        s = b & 7
        v = r[a]
        r[a] = ((v << s) | (v >> (8 - s))) & 0xff if s else v
    elif op == "SWAP":
        r[a], r[b] = r[b], r[a]
    elif op == "MIX":
        r[a] = (r[a] + r[b]) & 0xff
    elif op == "MUL":
        m = (b | 1) & 0xff
        r[a] = (r[a] * m) & 0xff
    elif op == "XORMIX":
        r[a] ^= r[b]

def vm_inv(op, a, b, r):
    if op == "XOR":
        r[a] ^= b
    elif op == "ADD":
        r[a] = (r[a] - b) & 0xff
    elif op == "ROL":
        s = b & 7
        v = r[a]
        r[a] = ((v >> s) | (v << (8 - s))) & 0xff if s else v
    elif op == "SWAP":
        r[a], r[b] = r[b], r[a]
    elif op == "MIX":
        r[a] = (r[a] - r[b]) & 0xff
    elif op == "MUL":
        m = (b | 1) & 0xff
        inv_m = pow(m, -1, 256)
        r[a] = (r[a] * inv_m) & 0xff
    elif op == "XORMIX":
        r[a] ^= r[b]

def solve_clockwork_oracle(obs):
    import itertools
    cal = next(o["json"] for o in obs if o["name"] == "calibration.json")
    prog = next(o["json"] for o in obs if o["name"] == "program.json")
    nreg = cal.get("registers", 20)
    traces = cal["compound_traces"]
    parsed_traces = []
    opcodes_set = set()
    for t in traces:
        bef = list(bytes.fromhex(t["before"]))
        aft = list(bytes.fromhex(t["exported_after"]))
        ins = t["instructions"]
        for op, a, b in ins:
            opcodes_set.add(op)
        parsed_traces.append((bef, ins, aft))
    opcodes = sorted(opcodes_set)

    # Infer perm: exported[s] == canon[perm[s]]
    # For each canonical index i, find candidate slots s where whenever i is untouched, aft[s] == bef[i]
    cand_slots = [set(range(nreg)) for _ in range(nreg)]
    for bef, ins, aft in parsed_traces:
        touched = set()
        for op, a, b in ins:
            touched.add(a)
            if 0 <= b < nreg:
                touched.add(b)
        for i in range(nreg):
            if i not in touched:
                cand_slots[i] &= {s for s in range(nreg) if aft[s] == bef[i]}

    # Propagate singleton constraints
    perm_inv = [None] * nreg  # canonical i -> export slot s
    changed = True
    while changed:
        changed = False
        for i in range(nreg):
            if perm_inv[i] is None and len(cand_slots[i]) == 1:
                s = next(iter(cand_slots[i]))
                perm_inv[i] = s
                changed = True
                for j in range(nreg):
                    if j != i:
                        cand_slots[j].discard(s)
    if any(x is None for x in perm_inv):
        raise RuntimeError(f"Could not uniquely determine register permutation: {cand_slots}")
    perm = [0] * nreg
    for i, s in enumerate(perm_inv):
        perm[s] = i

    # Precompute canonical after for each trace
    canon_traces = []
    for bef, ins, aft in parsed_traces:
        caft = [0] * nreg
        for s, i in enumerate(perm):
            caft[i] = aft[s]
        canon_traces.append((bef, ins, caft))

    # Infer opcode mapping
    OPS = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]
    # Quick filter: reg-to-reg ops never have b >= nreg
    can_be_r2r = {}
    for op in opcodes:
        can_be_r2r[op] = all(0 <= b < nreg and b != a for _, ins, _ in canon_traces for o, a, b in ins if o == op)

    opmap = None
    for p_ops in itertools.permutations(OPS):
        mapping = dict(zip(opcodes, p_ops))
        # quick reject
        bad = False
        for op, name in mapping.items():
            if name in ("SWAP", "MIX", "XORMIX") and not can_be_r2r[op]:
                bad = True
                break
        if bad:
            continue
        ok = True
        for bef, ins, caft in canon_traces:
            r = bef[:]
            for op, a, b in ins:
                vm_apply(mapping[op], a, b, r)
            if r != caft:
                ok = False
                break
        if ok:
            opmap = mapping
            break
    if opmap is None:
        raise RuntimeError("Could not infer opcode mapping in Clockwork Oracle")

    # Invert program
    term = list(bytes.fromhex(prog["exported_terminal"]))
    r = [0] * nreg
    for s, i in enumerate(perm):
        r[i] = term[s]
    for op, a, b in reversed(prog["instructions"]):
        vm_inv(opmap[op], a, b, r)
    init_hex = bytes(r).hex()
    perm_str = ",".join(map(str, perm))
    op_str = ",".join(f"{op}:{opmap[op]}" for op in opcodes)
    return f"{init_hex}|{perm_str}|{op_str}"

def solve_interference_spectrum(obs):
    j = obs[0]["json"]
    edges = j["edges"]
    costs = j["costs"]
    n = len(costs)
    k = len(costs[0])
    adj = [set() for _ in range(n)]
    for u, v in edges:
        adj[u].add(v)
        adj[v].add(u)

    assign = [-1] * n
    best_cost = [10**18]
    best_vec = [None]
    # Precompute forbidden counts per vertex/color
    forb = [[0] * k for _ in range(n)]
    # Static min cost per vertex for fast lower bound
    min_c = [min(costs[v]) for v in range(n)]

    def bt(assigned_cnt, cur_cost, rem_lb):
        if cur_cost + rem_lb > best_cost[0]:
            return
        if assigned_cnt == n:
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and (best_vec[0] is None or assign < best_vec[0])):
                best_cost[0] = cur_cost
                best_vec[0] = assign[:]
            return
        # Pick unassigned vertex with fewest available colors (MRV), tie-break by highest degree then smallest index
        best_v = -1
        best_avail = k + 1
        best_deg = -1
        for v in range(n):
            if assign[v] != -1:
                continue
            avail = 0
            for c in range(k):
                if forb[v][c] == 0:
                    avail += 1
            if avail == 0:
                return
            if avail < best_avail or (avail == best_avail and len(adj[v]) > best_deg):
                best_avail = avail
                best_deg = len(adj[v])
                best_v = v
        # Order colors by cost ascending
        v = best_v
        new_rem = rem_lb - min_c[v]
        cols = [c for c in range(k) if forb[v][c] == 0]
        cols.sort(key=lambda c: (costs[v][c], c))
        for c in cols:
            nc = cur_cost + costs[v][c]
            if nc + new_rem > best_cost[0]:
                continue
            assign[v] = c
            for u in adj[v]:
                forb[u][c] += 1
            bt(assigned_cnt + 1, nc, new_rem)
            for u in adj[v]:
                forb[u][c] -= 1
            assign[v] = -1

    bt(0, 0, sum(min_c))
    if best_vec[0] is None:
        raise RuntimeError("No valid coloring found in Interference Spectrum")
    return f"{best_cost[0]}|{''.join(map(str, best_vec[0]))}"

def solve_unwritten_parities(obs):
    j = obs[0]["json"]
    w = j["width"]
    n = w * w
    known = {int(k): int(v) for k, v in j["known"].items()}
    unknown = [i for i in range(n) if i not in known]
    u_idx = {cell: idx for idx, cell in enumerate(unknown)}
    m = len(unknown)
    rows = []  # (bitmask, rhs)
    for par in j["parities"]:
        mask = 0
        rhs = par["parity"] & 1
        for cell in par["cells"]:
            if cell in known:
                rhs ^= known[cell]
            else:
                mask |= (1 << u_idx[cell])
        rows.append([mask, rhs])
    # GF(2) elimination
    piv_row = {}
    r = 0
    for c in range(m):
        bit = 1 << c
        piv = None
        for i in range(r, len(rows)):
            if rows[i][0] & bit:
                piv = i
                break
        if piv is None:
            continue
        rows[r], rows[piv] = rows[piv], rows[r]
        pm, pr = rows[r]
        for i in range(len(rows)):
            if i != r and (rows[i][0] & bit):
                rows[i][0] ^= pm
                rows[i][1] ^= pr
        piv_row[c] = r
        r += 1
    if len(piv_row) != m:
        raise RuntimeError(f"Underdetermined GF(2) system in Unwritten Parities: {len(piv_row)}/{m}")
    for i in range(r, len(rows)):
        if rows[i][1] != 0:
            raise RuntimeError("Inconsistent GF(2) system in Unwritten Parities")
    vals = dict(known)
    for c in range(m):
        vals[unknown[c]] = rows[piv_row[c]][1]
    ans = "".join(str(vals[i]) for i in range(n))
    crc = zlib.crc32(ans.encode("ascii")) & 0xffffffff
    if "checksum" in j and crc != j["checksum"]:
        raise RuntimeError(f"CRC32 mismatch in Unwritten Parities: {crc} != {j['checksum']}")
    return ans

def solve_affine_transport(obs, spec=""):
    import base64, re
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    cap = next(o for o in obs if o["name"] == "capture.bin")
    ct = base64.b64decode(cap["base64"])
    cal = card["calibration"]
    faults = card["faults"]
    target_ok = len(cal) - faults
    fb0 = card["initial_feedback"]
    found = None
    for a in range(1, 256, 2):
        # Compute b = (y - a*x) % 256 histogram
        from collections import Counter
        cnt = Counter((y - a * x) & 0xff for x, y in cal)
        b, n_ok = cnt.most_common(1)[0]
        if n_ok == target_ok:
            found = (a, b)
            break
    if found is None:
        raise RuntimeError("Could not recover affine params in Affine Transport")
    a, b = found
    inv_a = pow(a, -1, 256)
    pt = bytearray()
    prev_c = fb0
    for c in ct:
        inp = ((c - b) * inv_a) & 0xff
        pt.append(inp ^ prev_c)
        prev_c = c
    sha = hashlib.sha256(bytes(pt)).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Affine Transport: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return pt[offset:offset + length].decode("ascii")

def solve_stripe_morgue(obs):
    import base64, itertools
    from collections import defaultdict
    card = next(o["json"] for o in obs if o["name"] == "rack-card.json")
    p = card["field"]
    deg = card["degree"]
    tag_len = card["classification_tag_bytes"]
    ncols = card["value_columns"]
    corrupt_n = card["corrupt_per_group"]
    k = deg + 1

    groups = defaultdict(list)
    for o in obs:
        if not o["name"].startswith("shards/"):
            continue
        sid = o["name"].split("/")[-1].removesuffix(".bin")
        raw = base64.b64decode(o["base64"])
        tag = raw[:tag_len]
        x = raw[tag_len]
        vals = struct.unpack(f">{ncols}H", raw[tag_len + 1:])
        groups[tag].append((sid, x, vals))

    chunks = {}
    bad_ids = []
    for tag, items in groups.items():
        # Find the corrupt_n bad shards via column 0
        # Number of subsets of size k from len(items) (e.g. C(12, 8) = 495) is tiny!
        good_items = None
        for comb in itertools.combinations(items, k):
            A = [[pow(it[1], i, p) for i in range(k)] for it in comb]
            bvec = [it[2][0] for it in comb]
            poly = gauss_mod_p(A, bvec, p)
            if poly is None:
                continue
            bad = [it for it in items if poly_eval(poly, it[1], p) != it[2][0]]
            if len(bad) == corrupt_n:
                good_items = [it for it in items if poly_eval(poly, it[1], p) == it[2][0]]
                bad_ids.extend(it[0] for it in bad)
                break
        if good_items is None:
            raise RuntimeError(f"Could not recover stripe group {tag!r}")
        # Recover all columns' coefficients (8 rows of 20 bytes)
        rows = [bytearray(ncols) for _ in range(k)]
        A = [[pow(it[1], i, p) for i in range(k)] for it in good_items[:k]]
        for col in range(ncols):
            bvec = [it[2][col] for it in good_items[:k]]
            poly = gauss_mod_p(A, bvec, p)
            for row_i in range(k):
                rows[row_i][col] = poly[row_i]
        frame = b"".join(rows)
        idx = frame[0]
        length = frame[1]
        data = frame[2:2 + length]
        crc = struct.unpack(">I", frame[2 + length:6 + length])[0]
        calc = zlib.crc32(frame[:2 + length]) & 0xffffffff
        if crc != calc:
            raise RuntimeError(f"CRC32 mismatch in Stripe Morgue group {tag!r}: {crc} != {calc}")
        chunks[idx] = data.decode("ascii")

    text = "".join(chunks[i] for i in sorted(chunks))
    bad_ids.sort()
    return f"{text}|{','.join(bad_ids)}"

def solve_coupled_placement(obs):
    j = obs[0]["json"]
    dist = j["distance"]
    place = j["placement"]
    inter = j["interaction"]
    n = len(place)
    # Order instruments by descending sum of interaction weights (for strong pruning)
    order = sorted(range(n), key=lambda i: (-sum(inter[i]), i))
    # Precompute allowed sites per instrument
    allowed = [[s for s in range(n) if place[i][s] is not None] for i in range(n)]
    # Quick local-search seed to get a tight initial upper bound
    best_cost = [10**18]
    best_assign = [None]
    # Simple greedy start from a few random seeds
    rng = random.Random(42)
    for _ in range(50):
        used = [False] * n
        cur = [0] * n
        ok = True
        for i in order:
            cands = [s for s in allowed[i] if not used[s]]
            if not cands:
                ok = False
                break
            s = rng.choice(cands)
            cur[i] = s
            used[s] = True
        if not ok:
            continue
        def full_cost(a):
            c = sum(place[i][a[i]] for i in range(n))
            for i in range(n):
                for jj in range(i + 1, n):
                    c += inter[i][jj] * dist[a[i]][a[jj]]
            return c
        c0 = full_cost(cur)
        improved = True
        while improved:
            improved = False
            for i in range(n):
                for jj in range(i + 1, n):
                    if place[i][cur[jj]] is None or place[jj][cur[i]] is None:
                        continue
                    cur[i], cur[jj] = cur[jj], cur[i]
                    nc = full_cost(cur)
                    if nc < c0:
                        c0 = nc
                        improved = True
                    else:
                        cur[i], cur[jj] = cur[jj], cur[i]
        if c0 < best_cost[0]:
            best_cost[0] = c0
            best_assign[0] = cur[:]

    # Exact branch-and-bound
    # Precompute min pairwise distance > 0 (or min over all distinct pairs)
    all_dists = sorted(dist[a][b] for a in range(n) for b in range(n) if a != b)
    min_d = all_dists[0]
    rem_pair_lb = [0] * (n + 1)
    for idx in range(n - 1, -1, -1):
        rem_items = order[idx:]
        s = 0
        for a in range(len(rem_items)):
            ia = rem_items[a]
            for b in range(a + 1, len(rem_items)):
                ib = rem_items[b]
                s += inter[ia][ib]
        rem_pair_lb[idx] = s * min_d

    # Precompute min placement cost per ordered instrument
    min_p = [min(place[order[idx]][s] for s in allowed[order[idx]]) for idx in range(n)]
    rem_p_lb = [0] * (n + 1)
    for idx in range(n - 1, -1, -1):
        rem_p_lb[idx] = rem_p_lb[idx + 1] + min_p[idx]

    # For each ordered instrument idx, precompute sorted list of (inter[i][prev], prev_pos)
    prev_deps = []
    for idx in range(n):
        i = order[idx]
        deps = [(inter[i][order[p]], p) for p in range(idx) if inter[i][order[p]] != 0]
        prev_deps.append(deps)
    # Also sorted list of nonzero future interaction weights (descending)
    future_weights = []
    for idx in range(n):
        i = order[idx]
        fw = sorted((inter[i][order[p]] for p in range(idx + 1, n) if inter[i][order[p]] != 0), reverse=True)
        future_weights.append(fw)
    # Sorted non-zero distance row for each site
    site_sorted_dists = [sorted(dist[s][t] for t in range(n) if t != s) for s in range(n)]

    assign_ord = [-1] * n
    used = [False] * n

    def bt(idx, cur_cost):
        if idx == n:
            if cur_cost < best_cost[0]:
                best_cost[0] = cur_cost
                # Convert back to instrument order
                sol = [0] * n
                for p, s in enumerate(assign_ord):
                    sol[order[p]] = s
                best_assign[0] = sol
            return
        if cur_cost + rem_p_lb[idx] + rem_pair_lb[idx] >= best_cost[0]:
            return
        i = order[idx]
        deps = prev_deps[idx]
        fw = future_weights[idx]
        # Dynamic min placement cost lb for remaining unassigned instruments
        base_lb = rem_p_lb[idx + 1]
        # Score each available site by incremental cost + min coupling to future instruments
        cands = []
        for s in allowed[i]:
            if used[s]:
                continue
            inc = place[i][s]
            for w, p in deps:
                inc += w * dist[s][assign_ord[p]]
            # Lower bound on future couplings touching i (at least dot product of fw desc with available dists asc)
            cands.append((inc, s))
        cands.sort()
        rem_unassigned_pair = rem_pair_lb[idx + 1]
        for inc, s in cands:
            nc = cur_cost + inc
            if nc + base_lb + rem_unassigned_pair >= best_cost[0]:
                continue
            # Tighter bound using future_weights[idx] and smallest remaining distances from s
            if fw:
                avail_d = sorted(dist[s][t] for t in range(n) if not used[t] and t != s)
                f_lb = sum(fw[k] * avail_d[k] for k in range(len(fw)))
                if nc + base_lb + rem_unassigned_pair + f_lb >= best_cost[0]:
                    continue
            assign_ord[idx] = s
            used[s] = True
            bt(idx + 1, nc)
            used[s] = False
            assign_ord[idx] = -1

    bt(0, 0)
    return f"{','.join(map(str, best_assign[0]))}|{best_cost[0]}"

def solve_reversible_loom(obs):
    j = obs[0]["json"]
    w = j["width"]
    mask = (1 << w) - 1
    cal = j["calibration"]
    main_steps = j["main_steps"]
    exp_term = j["exported_terminal"]

    def rot_l(x, r):
        r %= w
        return ((x >> r) | (x << (w - r))) & mask if r else x

    def rot_r(x, r):
        r %= w
        return ((x << r) | (x >> (w - r))) & mask if r else x

    def apply_rule(rule, b):
        out = 0
        for i in range(w):
            left = (b >> ((i - 1) % w)) & 1
            ctr = (b >> i) & 1
            right = (b >> ((i + 1) % w)) & 1
            if (rule >> (4 * left + 2 * ctr + right)) & 1:
                out |= (1 << i)
        return out

    def step_fwd(rule, a, b, steps):
        for _ in range(steps):
            a, b = b, a ^ apply_rule(rule, b)
        return a, b

    def step_inv(rule, a, b, steps):
        for _ in range(steps):
            a, b = b ^ apply_rule(rule, a), a
        return a, b

    # Check both bit-order conventions for rot_left
    found = None
    c0 = cal[0]
    for rule in range(256):
        a, b = step_fwd(rule, c0["initial"][0], c0["initial"][1], c0["steps"])
        ea, eb = c0["exported"]
        for r in range(w):
            if rot_l(a, r) == ea and rot_l(b, r) == eb:
                if all(
                    (lambda aa, bb: rot_l(aa, r) == c["exported"][0] and rot_l(bb, r) == c["exported"][1])(
                        *step_fwd(rule, c["initial"][0], c["initial"][1], c["steps"])
                    )
                    for c in cal
                ):
                    found = (rule, r, "l")
                    break
        if found is not None:
            break
    if found is None:
        raise RuntimeError("Could not infer rule/rotation in Reversible Loom")
    rule, r, kind = found
    ta, tb = rot_r(exp_term[0], r), rot_r(exp_term[1], r)
    ia, ib = step_inv(rule, ta, tb, main_steps)
    return f"{rule},{(w - r) % w},{ia},{ib}"

def solve_serial_operators(obs):
    from collections import defaultdict
    j = obs[0]["json"]
    p = j["p"]
    by_op = defaultdict(list)
    for op, x, y in j["probes"]:
        by_op[op].append((x, y))
    ops = {}
    for op, pts in by_op.items():
        best = None
        for i in range(len(pts)):
            for jj in range(i + 1, len(pts)):
                x1, y1 = pts[i]
                x2, y2 = pts[jj]
                dx = (x2 - x1) % p
                if dx == 0:
                    continue
                a = ((y2 - y1) * pow(dx, p - 2, p)) % p
                b = (y1 - a * x1) % p
                ok = sum(1 for x, y in pts if (a * x + b) % p == y)
                if best is None or ok > best[0]:
                    best = (ok, a, b)
                if ok == len(pts):
                    break
            if best and best[0] == len(pts):
                break
        _, a, b = best
        ops[op] = (a, b)
    val = j["terminal"]
    for ch in reversed(j["program"]):
        a, b = ops[ch]
        val = ((val - b) * pow(a, p - 2, p)) % p
    ans = str(val)
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Serial Operators: {ans}")
    return ans

def solve_residue_mirror(obs):
    j = obs[0]["json"]
    val = 0
    mod = 1
    for p, s, pr, a, b, qt, ct in j["rows"]:
        found = None
        for v in range(p):
            if (v * v - s * v + pr) % p == 0 and (a * v * v + b * v) % p == qt and (v * v * v + 3 * v + 5) % p == ct:
                found = v
                break
        if found is None:
            raise RuntimeError(f"No root found in Residue Mirror for p={p}")
        # CRT merge (val mod mod) and (found mod p)
        inv = pow(mod, -1, p)
        k = ((found - val) * inv) % p
        val = val + mod * k
        mod *= p
    ans = str(val)
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Residue Mirror: {ans}")
    return ans

def solve_unglossed_register(obs):
    lex = next(o["json"] for o in obs if o["name"] == "compound-lexicon.json")
    long_ins = next(o["json"] for o in obs if o["name"] == "long-inscription.json")
    examples = [(e["gloss"], e["encoded"]) for e in lex["examples"]]
    minl = lex["minimum_lexeme_length"]
    maxl = lex["maximum_lexeme_length"]
    symbols = lex["symbols"]

    # Build initial candidate sets per symbol from all examples it appears in
    cands = {}
    for sym in symbols:
        cands[sym] = None
    for gloss, enc in examples:
        n = len(enc)
        opts = {0: set(), 1: set(), 2: set()}
        for l0 in range(minl, maxl + 1):
            for l1 in range(minl, maxl + 1):
                l2 = n - l0 - l1
                if minl <= l2 <= maxl:
                    s0, s1, s2 = enc[:l0], enc[l0:l0 + l1], enc[l0 + l1:]
                    if gloss[0] == gloss[1] and s0 != s1:
                        continue
                    if gloss[0] == gloss[2] and s0 != s2:
                        continue
                    if gloss[1] == gloss[2] and s1 != s2:
                        continue
                    opts[0].add(s0)
                    opts[1].add(s1)
                    opts[2].add(s2)
        for idx, sym in enumerate(gloss):
            if cands[sym] is None:
                cands[sym] = opts[idx]
            else:
                cands[sym] &= opts[idx]

    def is_prefix_free_add(existing, w):
        for e in existing:
            if e == w or e.startswith(w) or w.startswith(e):
                return False
        return True

    # Iterative constraint propagation
    assigned = {}
    used = set()

    def propagate():
        changed = True
        while changed:
            changed = False
            for sym in symbols:
                if sym in assigned:
                    continue
                # Filter by prefix-free against used
                cands[sym] = {w for w in cands[sym] if is_prefix_free_add(used, w)}
                if not cands[sym]:
                    return False
                if len(cands[sym]) == 1:
                    w = next(iter(cands[sym]))
                    assigned[sym] = w
                    used.add(w)
                    changed = True
            # Propagate through examples
            for gloss, enc in examples:
                g0, g1, g2 = gloss
                n = len(enc)
                # Filter candidate sets to those that participate in at least one valid decomposition
                valid0, valid1, valid2 = set(), set(), set()
                s0_set = {assigned[g0]} if g0 in assigned else cands[g0]
                s1_set = {assigned[g1]} if g1 in assigned else cands[g1]
                s2_set = {assigned[g2]} if g2 in assigned else cands[g2]
                for w0 in s0_set:
                    if not enc.startswith(w0):
                        continue
                    l0 = len(w0)
                    for w1 in s1_set:
                        if g0 == g1 and w0 != w1:
                            continue
                        if not enc.startswith(w1, l0):
                            continue
                        w2 = enc[l0 + len(w1):]
                        if g0 == g2 and w0 != w2:
                            continue
                        if g1 == g2 and w1 != w2:
                            continue
                        if w2 in s2_set:
                            valid0.add(w0)
                            valid1.add(w1)
                            valid2.add(w2)
                if not valid0:
                    return False
                for g, vset in ((g0, valid0), (g1, valid1), (g2, valid2)):
                    if g not in assigned and len(vset) < len(cands[g]):
                        cands[g] = vset
                        changed = True
        return True

    if not propagate():
        raise RuntimeError("Propagation failed in Unglossed Register")

    # Backtrack if any remain
    def solve_bt():
        if len(assigned) == len(symbols):
            return True
        rem = [s for s in symbols if s not in assigned]
        rem.sort(key=lambda s: len(cands[s]))
        sym = rem[0]
        saved_cands = {s: set(cands[s]) for s in symbols if s not in assigned}
        saved_assigned = dict(assigned)
        saved_used = set(used)
        for w in list(saved_cands[sym]):
            if not is_prefix_free_add(used, w):
                continue
            assigned[sym] = w
            used.add(w)
            if propagate() and solve_bt():
                return True
            assigned.clear()
            assigned.update(saved_assigned)
            used.clear()
            used.update(saved_used)
            for s, cs in saved_cands.items():
                cands[s] = set(cs)
        return False

    if not solve_bt():
        raise RuntimeError("Backtracking failed in Unglossed Register")

    # Decode long inscription
    rev = {w: sym for sym, w in assigned.items()}
    enc = long_ins["encoded"]
    pos = 0
    out = []
    while pos < len(enc):
        matched = False
        for l in range(minl, maxl + 1):
            sub = enc[pos:pos + l]
            if sub in rev:
                out.append(rev[sub])
                pos += l
                matched = True
                break
        if not matched:
            raise RuntimeError(f"Decode stuck at pos {pos} in Unglossed Register")
    msg = "".join(out)
    if len(msg) != long_ins["symbol_count"]:
        raise RuntimeError(f"Symbol count mismatch: {len(msg)} != {long_ins['symbol_count']}")
    crc = zlib.crc32(msg.encode("utf-8")) & 0xffffffff
    if crc != long_ins["crc32"]:
        raise RuntimeError(f"CRC32 mismatch in Unglossed Register: {crc} != {long_ins['crc32']}")
    lexemes = ",".join(assigned[sym] for sym in symbols)
    return f"{msg}|{lexemes}"

def solve_feedback_alphabet(obs):
    from collections import Counter
    j = obs[0]["json"]
    p = 251
    probes = j["probes"]
    target = j["target"]
    found = None
    for period in range(5, 11):
        for a in range(p):
            buckets = [Counter() for _ in range(period)]
            for m, c in probes:
                for i in range(1, len(m)):
                    v = (c[i] - m[i] - a * c[i - 1]) % p
                    buckets[i % period][v] += 1
            k = []
            mismatches = 0
            for r in range(period):
                val, cnt = buckets[r].most_common(1)[0]
                k.append(val)
                mismatches += sum(buckets[r].values()) - cnt
            if mismatches <= 2:
                # Check i=0 to recover a*IV mod p
                c0 = Counter((c[0] - m[0] - k[0]) % p for m, c in probes)
                aiv, cnt0 = c0.most_common(1)[0]
                if mismatches + (len(probes) - cnt0) <= 2:
                    found = (a, period, k, aiv)
                    break
        if found is not None:
            break
    if found is None:
        raise RuntimeError("Could not recover parameters in Feedback Alphabet")
    a, period, k, aiv = found
    out = []
    for i in range(len(target)):
        prev_term = aiv if i == 0 else (a * target[i - 1]) % p
        out.append((target[i] - k[i % period] - prev_term) % p)
    msg = bytes(out).decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Feedback Alphabet: {msg!r}")
    return msg

def solve_reordered_alphabet(obs, spec=""):
    import base64, re
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    recs = next(o["json"] for o in obs if o["name"] == "records.json")
    mapping = {}
    for ex in card["examples"]:
        raw = bytes.fromhex(ex["raw"])
        std = base64.b32encode(raw).decode("ascii").rstrip("=")
        enc = ex["encoded"]
        for s_ch, e_ch in zip(std, enc):
            mapping[e_ch] = s_ch
    good = {}
    for r in recs:
        crc = zlib.crc32(r["content"].encode("utf-8")) & 0xffffffff
        if crc == r["crc32"]:
            good[r["order"]] = r["content"]
    joined = "".join(good[i] for i in sorted(good))
    b32 = "".join(mapping[ch] for ch in joined)
    pad = (-len(b32)) % 8
    pt = base64.b32decode(b32 + "=" * pad)
    sha = hashlib.sha256(pt).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Reordered Alphabet: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return pt[offset:offset + length].decode("ascii")

def solve_carry_cipher(obs):
    j = obs[0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    # Step 0: y0 = a*x0 + (b + S0) mod p
    x1, y1 = probes[0][0][0], probes[0][1][0]
    x2, y2 = probes[1][0][0], probes[1][1][0]
    a = ((y2 - y1) * pow((x2 - x1) % p, p - 2, p)) % p
    c0 = (y1 - a * x1) % p  # b + S0
    # Step 1: y[1] = a*x[1] + 5*x[0] + y[0] + (b + 3*S0) mod p
    from collections import Counter
    c1_cnt = Counter((pr[1][1] - a * pr[0][1] - 5 * pr[0][0] - pr[1][0]) % p for pr in probes)
    c1 = c1_cnt.most_common(1)[0][0]  # b + 3*S0
    s0 = ((c1 - c0) * pow(2, p - 2, p)) % p
    b = (c0 - s0) % p
    inv_a = pow(a, p - 2, p)
    S = s0
    out = []
    for y in target:
        x = ((y - b - S) * inv_a) % p
        out.append(x)
        S = (3 * S + 5 * x + y) % p
    msg = bytes(out).decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Carry Cipher: {msg!r}")
    return msg

def solve_state_echo(obs):
    from collections import Counter
    ct = next(o["json"] for o in obs if o["name"] == "compound-traces.json")
    rec = next(o["json"] for o in obs if o["name"] == "recording.json")
    states = sorted(ct["states"])
    alpha = ct["input_symbols"]
    traces = ct["traces"]

    # Step 1: exact outputs from first emission (trusted!)
    out = {}
    for tr in traces:
        s = tr["start"]
        ch = tr["inputs"][0]
        y = tr["outputs"][0]
        out[(s, ch)] = y

    # Step 2: infer next_state for each (s, ch) using position 1 matches
    nxt = {}
    cand_map = {}
    for s in states:
        for ch in alpha:
            rel = [tr for tr in traces if tr["start"] == s and tr["inputs"][0] == ch and len(tr["inputs"]) >= 2]
            best_score = -1
            cands = []
            for ns in states:
                score = sum(1 for tr in rel if out.get((ns, tr["inputs"][1])) == tr["outputs"][1])
                if score > best_score:
                    best_score = score
                    cands = [ns]
                elif score == best_score:
                    cands.append(ns)
            cand_map[(s, ch)] = cands
            if len(cands) == 1:
                nxt[(s, ch)] = cands[0]

    # Step 3: resolve any ties using trace end states and later emissions
    for _ in range(10):
        changed = False
        for s in states:
            for ch in alpha:
                if (s, ch) in nxt:
                    continue
                rel = [tr for tr in traces if tr["start"] == s and tr["inputs"][0] == ch]
                best_sc = -1
                best_ns = []
                for ns in cand_map[(s, ch)]:
                    sc = 0
                    for tr in rel:
                        cur = ns
                        ok = True
                        for idx in range(1, len(tr["inputs"])):
                            if out.get((cur, tr["inputs"][idx])) == tr["outputs"][idx]:
                                sc += 1
                            if (cur, tr["inputs"][idx]) not in nxt:
                                break
                            cur = nxt[(cur, tr["inputs"][idx])]
                        else:
                            if cur == tr["end"]:
                                sc += 5
                    if sc > best_sc:
                        best_sc = sc
                        best_ns = [ns]
                    elif sc == best_sc:
                        best_ns.append(ns)
                if len(best_ns) == 1:
                    nxt[(s, ch)] = best_ns[0]
                    changed = True
                else:
                    cand_map[(s, ch)] = best_ns
        if not changed:
            break

    # If any still tied, backtrack using all traces' endpoints
    rem = [(s, ch) for s in states for ch in alpha if (s, ch) not in nxt]
    if rem:
        def bt(idx):
            if idx == len(rem):
                # verify all endpoints
                for tr in traces:
                    cur = tr["start"]
                    for ch in tr["inputs"]:
                        cur = nxt[(cur, ch)]
                    if cur != tr["end"]:
                        return False
                return True
            key = rem[idx]
            for ns in cand_map[key]:
                nxt[key] = ns
                if bt(idx + 1):
                    return True
                del nxt[key]
            return False
        if not bt(0):
            raise RuntimeError(f"Could not uniquely resolve Mealy table in State Echo; rem={rem}")

    # Decode recording
    rev = {(s, out[(s, ch)]): (ch, nxt[(s, ch)]) for s in states for ch in alpha}
    cur = rec["initial"]
    decoded = []
    for y in rec["encoded"]:
        ch, ns = rev[(cur, y)]
        decoded.append(ch)
        cur = ns
    if cur != rec["terminal"]:
        raise RuntimeError(f"Terminal state mismatch in State Echo: {cur} != {rec['terminal']}")
    msg = "".join(decoded)
    crc = zlib.crc32(msg.encode("utf-8")) & 0xffffffff
    if crc != rec["crc32"]:
        raise RuntimeError(f"CRC32 mismatch in State Echo: {crc} != {rec['crc32']}")

    table_lines = [f"{s},{ch},{out[(s, ch)]},{nxt[(s, ch)]}" for s in states for ch in alpha]
    table_sha = hashlib.sha256("\n".join(table_lines).encode("utf-8")).hexdigest()
    return f"{msg}|{table_sha}"

def solve_serpentine_film(obs):
    j = obs[0]["json"]
    w = j["width"]
    alpha = j["alphabet"]
    grid = {}
    for y, pixels, mx in j["rows"]:
        m = mx ^ 17
        row = [px ^ m for px in pixels]
        if y % 2 == 1:
            row.reverse()
        grid[y] = row
    idx = j["indices"]
    chars = []
    for item in idx:
        if isinstance(item, list):
            x, y = item
            chars.append(alpha[grid[y][x]])
        else:
            chars.append(alpha[grid[item // w][item % w]])
    msg = "".join(chars)
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Serpentine Film: {msg!r}")
    return msg

def solve_two_half_rounds(obs):
    j = obs[0]["json"]
    F = {}
    G = {}
    for x, y in j["probes"]:
        l, r = x >> 4, x & 0xf
        l2, r2 = y >> 4, y & 0xf
        F[r] = l ^ l2
        G[l2] = r ^ r2
    out = []
    for b in j["target"]:
        l2, r2 = b >> 4, b & 0xf
        r = r2 ^ G[l2]
        l = l2 ^ F[r]
        out.append((l << 4) | r)
    msg = bytes(out).decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Two Half-Rounds: {msg!r}")
    return msg

def solve_lane_permutation(obs, spec=""):
    import base64, re
    from collections import Counter
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    w = card["width"]
    faults = card["faults"]
    cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card["calibration"]]
    target_ok = len(cal) - faults
    col_map = []
    for c in range(w):
        found = None
        for p in range(w):
            cnt = Counter(b[c] ^ a[p] for a, b in cal)
            m, ok = cnt.most_common(1)[0]
            if ok == target_ok:
                found = (p, m)
                break
        if found is None:
            raise RuntimeError(f"Could not recover lane {c} in Lane Permutation")
        col_map.append(found)
    lanes = []
    for c in range(w):
        o = next(x for x in obs if x["name"] == f"lanes/{c}.bin")
        lanes.append(base64.b64decode(o["base64"]))
    nwords = len(lanes[0])
    out = bytearray()
    for wi in range(nwords):
        word = [0] * w
        for c in range(w):
            p, m = col_map[c]
            word[p] = lanes[c][wi] ^ m
        out.extend(word)
    pt = bytes(out[:card["size"]])
    sha = hashlib.sha256(pt).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Lane Permutation: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return pt[offset:offset + length].decode("ascii")

def solve_numbered_shares(obs):
    j = obs[0]["json"]
    p = j["p"]
    lookup = {}
    for x in range(1, 101):
        lookup[((x * x + 17 * x + 9) % p, (x * x * x + 3 * x) % p)] = x
    pts = []
    for qtag, ctag, y in j["shares"]:
        x = lookup[(qtag, ctag)]
        pts.append((x, y))
    k = 12
    rng = random.Random(42)
    for _ in range(5000):
        samp = rng.sample(pts, k)
        A = [[pow(x, i, p) for i in range(k)] for x, y in samp]
        bvec = [y for x, y in samp]
        poly = gauss_mod_p(A, bvec, p)
        if poly is None:
            continue
        ok = sum(1 for x, y in pts if poly_eval(poly, x, p) == y)
        if ok >= len(pts) - 10:
            ans = ",".join(map(str, poly))
            if "answer_sha256" not in j or hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"]:
                return ans
    raise RuntimeError("Could not solve Numbered Shares")

def solve_resonance_kernel(obs):
    cal = next(o["json"] for o in obs if o["name"] == "impulse-calibration.json")
    ring = next(o["json"] for o in obs if o["name"] == "shuffled-ring.json")
    klen = cal["kernel_length"]
    c_lo, c_hi = cal["coefficient_range"]
    b_lo, b_hi = cal["bias_range"]
    faults = cal["faults"]
    trials = cal["trials"]
    # Newest coeff = 1; solve for older (klen-1) coeffs and bias mod big prime
    P = 1000000007
    rng = random.Random(42)
    n_unk = klen  # (klen-1) older coeffs + bias
    found = None
    for _ in range(10000):
        samp = rng.sample(trials, n_unk)
        A = [s[0][1:] + [1] for s in samp]
        bvec = [(s[1] - s[0][0]) % P for s in samp]
        sol = gauss_mod_p(A, bvec, P)
        if sol is None:
            continue
        # Convert mod P to signed small ints
        signed = [v - P if v > P // 2 else v for v in sol]
        coeffs_rest = signed[:-1]
        bias = signed[-1]
        if not (all(c_lo <= v <= c_hi for v in coeffs_rest) and b_lo <= bias <= b_hi):
            continue
        coeffs = [1] + coeffs_rest
        ok = sum(1 for xs, y in trials if sum(c * x for c, x in zip(coeffs, xs)) + bias == y)
        if ok == len(trials) - faults:
            found = (coeffs, bias)
            break
    if found is None:
        raise RuntimeError("Could not recover kernel/bias in Resonance Kernel")
    coeffs, bias = found
    samples = ring["samples"]
    hist0 = ring["history_oldest_first"]
    target_crc = ring["message_crc32"]
    n = len(samples)
    for rot in range(n):
        hist = hist0[:]
        msg_bytes = []
        valid = True
        for i in range(n):
            y = samples[(rot + i) % n]
            # y = 1*x_new + sum_{j=1}^{klen-1} coeffs[j] * hist[-j] + bias
            acc = bias
            for j in range(1, klen):
                acc += coeffs[j] * hist[-j]
            x = y - acc
            if not (32 <= x <= 126):
                valid = False
                break
            msg_bytes.append(x)
            hist.append(x)
        if valid:
            msg = bytes(msg_bytes).decode("ascii")
            if (zlib.crc32(msg.encode("utf-8")) & 0xffffffff) == target_crc:
                return f"{msg}|{','.join(map(str, coeffs + [bias]))}"
    raise RuntimeError("Could not recover message rotation in Resonance Kernel")

def solve_quiet_carrier(obs):
    import base64
    cap_b64 = next(o["base64"] for o in obs if o["name"] == "capture.i16")
    pil_b64 = next(o["base64"] for o in obs if o["name"] == "pilot.i16")
    rx = next(o["json"] for o in obs if o["name"] == "receiver.json")

    cap_raw = base64.b64decode(cap_b64)
    pil_raw = base64.b64decode(pil_b64)
    cap = struct.unpack(f"<{len(cap_raw)//2}h", cap_raw)
    pil = struct.unpack(f"<{len(pil_raw)//2}h", pil_raw)

    # Infer (base, extra_period) from pilot (alternating signs chip by chip)
    best_timing = None
    best_score = -1
    for base in rx["base_candidates"]:
        for ep in rx["extra_period_candidates"]:
            pos = 0
            chip_idx = 1
            score = 0
            total = 0
            sign_ref = None
            while pos < len(pil):
                dur = base + (1 if chip_idx % ep == 0 else 0)
                if pos + dur > len(pil):
                    break
                segs = pil[pos:pos + dur]
                all_same = all(x == segs[0] for x in segs)
                s = 1 if segs[0] >= 0 else -1
                if sign_ref is None:
                    sign_ref = s
                expected = sign_ref if (chip_idx % 2 == 1) else -sign_ref
                if all_same and s == expected:
                    score += 1
                total += 1
                pos += dur
                chip_idx += 1
            if total > 0 and score == total and pos == len(pil):
                best_timing = (base, ep)
                best_score = 1.0
                break
            if total > 0 and score / total > best_score:
                best_score = score / total
                best_timing = (base, ep)
        if best_score == 1.0:
            break
    base, ep = best_timing

    sync_str = rx["sync"]
    sync_len = len(sync_str)
    sync_bits = [int(c) for c in sync_str]
    payload_bytes = rx["payload_bytes"]
    n_cw = payload_bytes * 2
    n_payload_bits = n_cw * 7
    total_bits = sync_len + n_payload_bits
    lo, hi = rx["start_interval"]
    codes = rx["chip_candidates"]
    code_len = len(codes[0])

    # Precompute sample offsets for each bit's chips (relative to frame start)
    # chip_idx is 1-indexed, reset at frame start
    chip_offsets = []
    pos = 0
    for cidx in range(1, total_bits * code_len + 1):
        dur = base + (1 if cidx % ep == 0 else 0)
        chip_offsets.append((pos, pos + dur))
        pos += dur
    frame_samp_len = pos

    def decode_hamming74(bits7):
        # 1-indexed: p1=1, p2=2, d1=3, p4=4, d2=5, d3=6, d4=7
        b = [0] + bits7[:]
        s1 = b[1] ^ b[3] ^ b[5] ^ b[7]
        s2 = b[2] ^ b[3] ^ b[6] ^ b[7]
        s4 = b[4] ^ b[5] ^ b[6] ^ b[7]
        syn = s1 | (s2 << 1) | (s4 << 2)
        if syn != 0:
            b[syn] ^= 1
        return (b[3] << 3) | (b[5] << 2) | (b[6] << 1) | b[7]

    # Prefix sums of capture for O(1) chip correlation
    pref = [0] * (len(cap) + 1)
    for i, v in enumerate(cap):
        pref[i + 1] = pref[i] + v

    for start in range(lo, hi + 1):
        if start + frame_samp_len > len(cap):
            break
        # Precompute chip sums for the sync region
        sync_chip_sums = []
        for cidx in range(sync_len * code_len):
            a, b = chip_offsets[cidx]
            sync_chip_sums.append(pref[start + b] - pref[start + a])
        for code in codes:
            # Compute correlations for first sync_len bits
            corrs = []
            for bi in range(sync_len):
                off = bi * code_len
                val = 0
                for j in range(code_len):
                    val += sync_chip_sums[off + j] * code[j]
                corrs.append(val)
            for pol in (1, -1):
                ok = True
                for bi in range(sync_len):
                    bit = 1 if (corrs[bi] * pol) > 0 else 0
                    if bit != sync_bits[bi]:
                        ok = False
                        break
                if not ok:
                    continue
                # Extract payload bits
                pbits = []
                for bi in range(sync_len, total_bits):
                    off = bi * code_len
                    val = 0
                    for j in range(code_len):
                        a, b = chip_offsets[off + j]
                        val += (pref[start + b] - pref[start + a]) * code[j]
                    pbits.append(1 if (val * pol) > 0 else 0)
                # Deinterleave column-major: all 1st bits, then all 2nd bits, ...
                nibbles = []
                for ci in range(n_cw):
                    cw = [pbits[bi * n_cw + ci] for bi in range(7)]
                    nibbles.append(decode_hamming74(cw))
                data = bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(payload_bytes))
                msg = data[:-4]
                crc = struct.unpack(">I", data[-4:])[0]
                if (zlib.crc32(msg) & 0xffffffff) == crc and all(32 <= ch <= 126 for ch in msg):
                    return msg.decode("ascii")
    raise RuntimeError("Could not find valid frame in Quiet Carrier")

def solve_differential_stream(obs, spec=""):
    import base64, re
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    valid = {}
    for o in obs:
        if not o["name"].startswith("blocks/"):
            continue
        raw = base64.b64decode(o["base64"])
        seq, parent_crc, plen, crc = struct.unpack(">HIHI", raw[:12])
        payload = raw[12:]
        if len(payload) != plen:
            continue
        k = (parent_crc ^ (seq * 41)) & 0xff
        pt = bytearray(plen)
        prev_p = 0
        for i, b in enumerate(payload):
            p = b ^ prev_p ^ k
            pt[i] = p
            prev_p = p
        if (zlib.crc32(pt) & 0xffffffff) == crc:
            valid[(seq, parent_crc)] = (bytes(pt), crc)
    out = bytearray()
    seq = 0
    parent_crc = 0
    while (seq, parent_crc) in valid:
        pt, crc = valid[(seq, parent_crc)]
        out.extend(pt)
        parent_crc = crc
        seq += 1
    if parent_crc != card["terminal_crc"]:
        raise RuntimeError(f"Terminal CRC mismatch in Differential Stream: {parent_crc} != {card['terminal_crc']}")
    pt_all = bytes(out)
    sha = hashlib.sha256(pt_all).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Differential Stream: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return pt_all[offset:offset + length].decode("ascii")

def solve_erased_stripes(obs, spec=""):
    import base64, re
    from collections import defaultdict
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    dl = card["data_lanes"]
    bsize = card["block_bytes"]
    stripes = defaultdict(dict)
    for o in obs:
        if not o["name"].startswith("shards/"):
            continue
        raw = base64.b64decode(o["base64"])
        stripe_no, lane = struct.unpack(">HB", raw[:3])
        block = raw[3:3 + bsize]
        crc = struct.unpack(">I", raw[3 + bsize:7 + bsize])[0]
        if (zlib.crc32(raw[:3 + bsize]) & 0xffffffff) != crc:
            continue
        stripes[stripe_no][lane] = block
    out = bytearray()
    for si in range(card["stripes"]):
        lanes = stripes[si]
        missing = [l for l in range(dl + 1) if l not in lanes]
        if len(missing) == 1:
            ml = missing[0]
            rec = bytearray(bsize)
            for l, blk in lanes.items():
                for i in range(bsize):
                    rec[i] ^= blk[i]
            lanes[ml] = bytes(rec)
        for l in range(dl):
            out.extend(lanes[l])
    pt = bytes(out[:card["size"]])
    sha = hashlib.sha256(pt).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Erased Stripes: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return pt[offset:offset + length].decode("ascii")

def solve_split_codeword(obs):
    j = obs[0]["json"]
    p = j["p"]
    pts = j["observations"]
    deg = 9
    rng = random.Random(42)
    for _ in range(5000):
        samp = rng.sample(pts, deg)
        A = [[pow(x, i, p) for i in range(deg)] for x, y in samp]
        bvec = [(y - pow(x, deg, p)) % p for x, y in samp]
        sol = gauss_mod_p(A, bvec, p)
        if sol is None:
            continue
        poly = sol + [1]
        ok = sum(1 for x, y in pts if poly_eval(poly, x, p) == y)
        if ok >= len(pts) - 6:
            roots = [x for x in range(p) if poly_eval(poly, x, p) == 0]
            if len(roots) == deg:
                ans = ",".join(map(str, sorted(roots)))
                if "answer_sha256" not in j or hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"]:
                    return ans
    raise RuntimeError("Could not solve Split Codeword")

def solve_nonlinear_parity(obs):
    j = obs[0]["json"]
    w = j["width"]
    examples = j["examples"]
    # Monomials of degree <= algebraic_degree_bound (2)
    # Represent each monomial as a bitmask of variables
    monos = [0]
    for i in range(w):
        monos.append(1 << i)
    for i in range(w):
        for jj in range(i + 1, w):
            monos.append((1 << i) | (1 << jj))
    m = len(monos)

    def feat_mask(x):
        f = 0
        for idx, mon in enumerate(monos):
            if (x & mon) == mon:
                f |= (1 << idx)
        return f

    ex_feats = [(feat_mask(x), y) for x, y in examples]

    def gf2_solve_square(rows):
        # rows: list of [mask, rhs] of length >= m
        piv_row = {}
        r = 0
        rows = [row[:] for row in rows]
        for c in range(m):
            bit = 1 << c
            piv = None
            for i in range(r, len(rows)):
                if rows[i][0] & bit:
                    piv = i
                    break
            if piv is None:
                return None
            rows[r], rows[piv] = rows[piv], rows[r]
            pm, pr = rows[r]
            for i in range(len(rows)):
                if i != r and (rows[i][0] & bit):
                    rows[i][0] ^= pm
                    rows[i][1] ^= pr
            piv_row[c] = r
            r += 1
        coeff = 0
        for c in range(m):
            if rows[piv_row[c]][1]:
                coeff |= (1 << c)
        return coeff

    rng = random.Random(42)
    bit_coeffs = []
    for b in range(w):
        best_c = None
        best_ok = -1
        for trial in range(2000):
            samp = rng.sample(ex_feats, m)
            rows = [[fm, (y >> b) & 1] for fm, y in samp]
            c = gf2_solve_square(rows)
            if c is None:
                continue
            ok = sum(1 for fm, y in ex_feats if ((fm & c).bit_count() & 1) == ((y >> b) & 1))
            if ok > best_ok:
                best_ok = ok
                best_c = c
            if ok >= len(ex_feats) - 20 and trial >= 80:
                break
        if best_c is None:
            raise RuntimeError(f"Could not recover bit {b} in Nonlinear Parity")
        bit_coeffs.append(best_c)

    # Build full permutation 0..255
    perm = []
    for x in range(1 << w):
        fm = feat_mask(x)
        y = 0
        for b in range(w):
            if (fm & bit_coeffs[b]).bit_count() & 1:
                y |= (1 << b)
        perm.append(y)
    if len(set(perm)) != (1 << w):
        raise RuntimeError(f"Recovered map is not a bijection in Nonlinear Parity ({len(set(perm))}/{1 << w})")
    inv = {y: x for x, y in enumerate(perm)}
    pt = bytes(inv[c] for c in j["ciphertext"])
    crc = zlib.crc32(pt) & 0xffffffff
    if crc != j["crc32"]:
        raise RuntimeError(f"CRC32 mismatch in Nonlinear Parity: {crc} != {j['crc32']}")
    return f"{pt.decode('ascii')}|{bytes(perm).hex()}"

def solve_feedback_cell(obs):
    j = obs[0]["json"]
    p = j["p"]
    probes = j["probes"]
    found = None
    for i in range(len(probes)):
        for k in range(i + 1, len(probes)):
            s1, i1, n1 = probes[i]
            s2, i2, n2 = probes[k]
            sol = gauss_mod_p([[s1, i1], [s2, i2]], [n1, n2], p)
            if sol is None:
                continue
            a, b = sol
            ok = sum(1 for s, inp, nxt in probes if (a * s + b * inp) % p == nxt)
            if ok >= len(probes) - 2:
                found = (a, b)
                break
        if found is not None:
            break
    if found is None:
        raise RuntimeError("Could not solve Feedback Cell")
    a, b = found
    inv_a = pow(a, p - 2, p)
    S = j["terminal"]
    for inp in reversed(j["inputs"]):
        S = ((S - b * inp) * inv_a) % p
    ans = str(S)
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Feedback Cell: {ans}")
    return ans

def solve_adjacent_powers(obs):
    j = obs[0]["json"]
    inv = {}
    for x, pk, pk1 in j["probes"]:
        inv[pk1] = pk
    ans = ",".join(str(inv[t]) for t in j["target"])
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Adjacent Powers: {ans}")
    return ans

def solve_integer_lifts(obs):
    j = obs[0]["json"]
    v = [int(x) for x in j["terminal"]]
    for i, jj, c in reversed(j["operations"]):
        v[i] -= c * v[jj] * v[jj]
    ans = ",".join(str(x) for x in v)
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Integer Lifts: {ans}")
    return ans

def solve_trellis_echo(obs):
    cap = next(o["json"] for o in obs if o["name"] == "capture.json")
    exp = next(o["json"] for o in obs if o["name"] == "known-experiments.json")
    mem = exp["memory"]
    n_ch = exp["output_channels"]
    mask_all = (1 << mem) - 1
    # Infer (mask, polarity) for each channel
    masks = []
    pols = []
    # Precompute all (x, out_bits) across training
    pairs = []
    for tr in exp["training"]:
        inp = tr["input"]
        out = tr["output"]
        h = 0
        for i, ch in enumerate(inp):
            b = int(ch)
            x = (h << 1) | b
            pairs.append((x, [int(out[i * n_ch + c]) for c in range(n_ch)]))
            h = x & mask_all
    for c in range(n_ch):
        best = (-1, 0, 0)
        for m in range(1, 1 << (mem + 1)):
            for pol in (0, 1):
                ok = sum(1 for x, ob in pairs if (((x & m).bit_count() & 1) ^ pol) == ob[c])
                if ok > best[0]:
                    best = (ok, m, pol)
        masks.append(best[1])
        pols.append(best[2])

    # Precompute transition emissions
    n_states = 1 << mem
    emit = {}
    for h in range(n_states):
        for b in (0, 1):
            x = (h << 1) | b
            emit[(h, b)] = tuple(((x & masks[c]).bit_count() & 1) ^ pols[c] for c in range(n_ch))

    enc = cap["encoded"]
    n_steps = len(enc) // n_ch
    INF = 10**9
    dp = [INF] * n_states
    dp[0] = 0
    bp = []
    for t in range(n_steps):
        sym = tuple(int(enc[t * n_ch + c]) for c in range(n_ch))
        ndp = [INF] * n_states
        nbp = [None] * n_states
        for h in range(n_states):
            if dp[h] >= INF:
                continue
            for b in (0, 1):
                nh = ((h << 1) | b) & mask_all
                em = emit[(h, b)]
                dist = sum(1 for c in range(n_ch) if em[c] != sym[c])
                cost = dp[h] + dist
                if cost < ndp[nh]:
                    ndp[nh] = cost
                    nbp[nh] = (h, b)
        dp = ndp
        bp.append(nbp)

    # Backtrack from state 0
    bits = []
    cur = 0
    for t in range(n_steps - 1, -1, -1):
        ph, b = bp[t][cur]
        bits.append(b)
        cur = ph
    bits.reverse()
    payload_bytes = cap["payload_bytes"]
    pbits = bits[:payload_bytes * 8]
    data = bytearray()
    for i in range(payload_bytes):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | pbits[i * 8 + j]
        data.append(byte)
    msg = bytes(data[:-4])
    crc = struct.unpack(">I", data[-4:])[0]
    if (zlib.crc32(msg) & 0xffffffff) != crc:
        raise RuntimeError(f"CRC32 mismatch in Trellis Echo: {zlib.crc32(msg) & 0xffffffff} != {crc}")
    return f"{msg.decode('ascii')}|{','.join(map(str, masks))}|{''.join(map(str, pols))}"

def solve_column_cipher(obs):
    import itertools
    j = obs[0]["json"]
    probes = j["probes"]
    target = j["target"]
    length = j["length"]
    bs = 7
    # Split probes into blocks
    p_blocks = []
    for p_str, c_str in probes:
        for i in range(0, len(p_str) - bs + 1, bs):
            p_blocks.append((p_str[i:i + bs], c_str[i:i + bs]))
    found = None
    for perm in itertools.permutations(range(bs)):
        fwd = {}
        rev = {}
        ok = True
        for pb, cb in p_blocks:
            for i in range(bs):
                pc = pb[perm[i]]
                cc = cb[i]
                if pc in fwd:
                    if fwd[pc] != cc:
                        ok = False
                        break
                elif cc in rev:
                    ok = False
                    break
                else:
                    fwd[pc] = cc
                    rev[cc] = pc
            if not ok:
                break
        if ok:
            found = (perm, rev)
            break
    if found is None:
        raise RuntimeError("Could not solve Column Cipher")
    perm, rev = found
    out = []
    for i in range(0, len(target), bs):
        blk = target[i:i + bs]
        dec = [""] * bs
        for j_i in range(bs):
            dec[perm[j_i]] = rev[blk[j_i]]
        out.extend(dec)
    msg = "".join(out[:length])
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Column Cipher: {msg!r}")
    return msg

def solve_clockwork_labyrinth(obs):
    import heapq
    j = obs[0]["json"]
    grid = j["rows"]
    H = len(grid)
    W = len(grid[0])
    tlim = j["time_limit"]
    start = None
    goal = None
    all_keys = 0
    all_doors = 0
    all_sw = 0
    for r in range(H):
        for c in range(W):
            ch = grid[r][c]
            if ch == "S":
                start = (r, c)
            elif ch == "X":
                goal = (r, c)
            elif ch in "abc":
                all_keys |= (1 << (ord(ch) - ord("a")))
            elif ch in "ABC":
                all_doors |= (1 << (ord(ch) - ord("A")))
            elif ch in "1234":
                all_sw |= (1 << (ord(ch) - ord("1")))

    # State: (r, c, picked, open_d, sw, t%5)
    init_state = (start[0], start[1], 0, 0, 0, 0)
    # Priority queue: (t, path, state)
    # Note: heapq pops smallest (t, path) first!
    # So the FIRST time a state is popped at its minimum time, it has the lex-smallest path!
    # Wait: if we reach state S at time t1 via path P1 and time t2 > t1 via path P2,
    # P1 beats P2 for all continuations ONLY if t1 % 5 == t2 % 5 (which is in the state!)
    pq = [(0, "", init_state)]
    seen = set()
    MOVES = [("D", 1, 0), ("L", 0, -1), ("R", 0, 1), ("U", -1, 0)]
    best_goal_t = None
    best_goal_path = None
    while pq:
        t, path, st = heapq.heappop(pq)
        if best_goal_t is not None and t > best_goal_t:
            break
        if st in seen:
            continue
        seen.add(st)
        r, c, picked, open_d, sw, _ = st
        if (r, c) == goal:
            best_goal_t = t
            best_goal_path = path
            break
        # Orthogonal moves
        for mv, dr, dc in MOVES:
            nr, nc = r + dr, c + dc
            if not (0 <= nr < H and 0 <= nc < W):
                continue
            ch = grid[nr][nc]
            if ch == "#":
                continue
            dt = 3 if ch == "~" else 1
            nt = t + dt
            if nt > tlim:
                continue
            np = picked
            no = open_d
            ns = sw
            if ch in "abc":
                bit = 1 << (ord(ch) - ord("a"))
                np |= bit
            elif ch in "ABC":
                bit = 1 << (ord(ch) - ord("A"))
                if not (no & bit):
                    if not (np & bit):
                        continue
                    no |= bit
            elif ch in "1234":
                bit = 1 << (ord(ch) - ord("1"))
                ns ^= bit
            elif ch == "!":
                if ns != all_sw:
                    continue
            elif ch == "%":
                if (ns & 0b0101) != 0b0101:
                    continue
            elif ch == "?":
                if nt % 5 not in (0, 1):
                    continue
            elif ch == "X":
                if np != all_keys or no != all_doors or ns != all_sw:
                    continue
            nst = (nr, nc, np, no, ns, nt % 5)
            if nst not in seen:
                heapq.heappush(pq, (nt, path + mv, nst))
        # Wait move W (allowed even on a gate)
        nt = t + 1
        if nt <= tlim:
            nst = (r, c, picked, open_d, sw, nt % 5)
            if nst not in seen:
                heapq.heappush(pq, (nt, path + "W", nst))

    if best_goal_path is None:
        raise RuntimeError("No path found in Clockwork Labyrinth")
    return f"{best_goal_t}|{best_goal_path}"

def solve_phase_mesh(obs):
    from collections import Counter, defaultdict
    j = obs[0]["json"]
    p = j["modulus"]
    nodes = j["nodes"]
    n = len(nodes)
    nidx = {name: i for i, name in enumerate(nodes)}
    anchor_name, anchor_val = j["anchor"]
    ai = nidx[anchor_name]

    # Store directed difference d[u][v] = phase[v] - phase[u] mod p
    adj = [{} for _ in range(n)]
    edges = []
    for r in j["readings"]:
        u = nidx[r["a"]]
        v = nidx[r["b"]]
        d = r["delta"] % p
        adj[u][v] = d
        adj[v][u] = (-d) % p
        edges.append((r["id"], u, v, d))

    # Estimate phase[v] relative to anchor using 2-hop paths (a -> w -> v)
    phase = [0] * n
    phase[ai] = anchor_val % p
    for v in range(n):
        if v == ai:
            continue
        cnt = Counter()
        if v in adj[ai]:
            cnt[(anchor_val + adj[ai][v]) % p] += 1
        for w, daw in adj[ai].items():
            if v in adj[w]:
                cnt[(anchor_val + daw + adj[w][v]) % p] += 1
        phase[v] = cnt.most_common(1)[0][0]

    # Iterative mode refinement
    for _ in range(10):
        changed = False
        for v in range(n):
            if v == ai:
                continue
            cnt = Counter((phase[w] - dwv) % p for w, dwv in adj[v].items())
            best_val = cnt.most_common(1)[0][0]
            if best_val != phase[v]:
                phase[v] = best_val
                changed = True
        if not changed:
            break

    bad_ids = sorted(eid for eid, u, v, d in edges if (phase[v] - phase[u]) % p != d)
    # Sanity check: majority of edges should be good
    if len(bad_ids) > len(edges) // 2:
        raise RuntimeError(f"Phase Mesh solution looks wrong: {len(bad_ids)}/{len(edges)} bad")
    return f"{','.join(map(str, phase))}|{','.join(bad_ids)}"

def solve_subset_transcript(obs):
    j = obs[0]["json"]
    weights = j["weights"]
    target_sum = j["sum"]
    target_chk = j["check"]
    n = len(weights)
    # Infer popcount from spec or try common? Usually 15 for 34-bit, check exact match with sha256
    target_k = 15
    cubes = [(i + 1) ** 3 for i in range(n)]
    half = n // 2
    # Build left half map: (cnt, s, c) -> mask
    left = {}
    def gen_left(idx, cnt, s, c, mask):
        if cnt > target_k or s > target_sum or c > target_chk:
            return
        if idx == half:
            left[(cnt, s, c)] = mask
            return
        gen_left(idx + 1, cnt, s, c, mask)
        gen_left(idx + 1, cnt + 1, s + weights[idx], c + cubes[idx], mask | (1 << idx))
    gen_left(0, 0, 0, 0, 0)

    found = []
    def gen_right(idx, cnt, s, c, mask):
        if found:
            return
        if cnt > target_k or s > target_sum or c > target_chk:
            return
        if idx == n:
            need = (target_k - cnt, target_sum - s, target_chk - c)
            if need in left:
                full = left[need] | mask
                idxs = [i for i in range(n) if (full >> i) & 1]
                ans = ",".join(map(str, idxs))
                if "answer_sha256" not in j or hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"]:
                    found.append(ans)
            return
        gen_right(idx + 1, cnt, s, c, mask)
        gen_right(idx + 1, cnt + 1, s + weights[idx], c + cubes[idx], mask | (1 << idx))
    gen_right(half, 0, 0, 0, 0)
    if not found:
        raise RuntimeError("No subset found in Subset Transcript")
    return found[0]

def solve_exponent_ledger(obs):
    j = obs[0]["json"]
    p = j["p"]
    exps = []
    for base, out in j["calibration"]:
        found = None
        for e in range(1, p, 2):
            if pow(base, e, p) == out:
                found = e
                break
        if found is None:
            raise RuntimeError(f"Could not find exponent for ({base}, {out}) mod {p}")
        exps.append(found)
    inv_exps = [pow(e, -1, p - 1) for e in exps]
    nch = len(exps)
    msg = "".join(chr(pow(y, inv_exps[i % nch], p)) for i, y in enumerate(j["target"]))
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Exponent Ledger: {msg!r}")
    return msg

def solve_transposed_bitplanes(obs, spec=""):
    import base64, re
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    samples = card["samples"]
    nplanes = card["planes"]
    size = card["size"]
    mapping = []
    for ob in range(nplanes):
        best = (-1, 0, 0)
        for ib in range(nplanes):
            for pol in (0, 1):
                ok = sum(1 for x, y in samples if (((x >> ib) & 1) ^ pol) == ((y >> ob) & 1))
                if ok > best[0]:
                    best = (ok, ib, pol)
        mapping.append((best[1], best[2]))
    out = bytearray(size)
    for ob in range(nplanes):
        o = next(x for x in obs if x["name"] == f"planes/{ob}.rle")
        raw = base64.b64decode(o["base64"])
        bits = []
        for pos in range(0, len(raw), 5):
            bit = raw[pos]
            cnt = struct.unpack("<I", raw[pos + 1:pos + 5])[0]
            bits.extend([bit] * cnt)
        ib, pol = mapping[ob]
        for i in range(size):
            if bits[i] ^ pol:
                out[i] |= (1 << ib)
    pt = bytes(out)
    sha = hashlib.sha256(pt).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Transposed Bitplanes: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return pt[offset:offset + length].decode("ascii")

def solve_scarred_inscription(obs):
    from collections import Counter
    j = obs[0]["json"]
    L = j["original_length"]

    def edit_dist(a, b):
        # Fast bounded DP
        m, n = len(a), len(b)
        prev = list(range(n + 1))
        for i in range(1, m + 1):
            cur = [i] + [0] * n
            ai = a[i - 1]
            for jj in range(1, n + 1):
                cur[jj] = min(prev[jj] + 1, cur[jj - 1] + 1, prev[jj - 1] + (0 if ai == b[jj - 1] else 1))
            prev = cur
        return prev[n]

    def recover_one(copies, target_crc):
        # Prefix/suffix consensus + local repair
        # First, for each copy compute its length delta (L-1 -> del, L+1 -> ins)
        # Try aligning left-to-right with majority vote using pointer offset
        def build_consensus(cs):
            # Maintain a list of possible cursors? Simpler: for each copy, one cursor ptr initialized to 0
            # At step pos, vote on char at cs[k][ptr[k]] (when in bounds).
            # Then for each copy: if char == best, ptr += 1;
            # elif delta_k == +1 (ins) and not used_ins and ptr+1 < len and cs[k][ptr+1] == best: ptr += 2 (skip ins)
            # elif delta_k == -1 (del) and not used_del: keep ptr (gap)
            # else: ptr += 1 (sub)
            ptrs = [0] * len(cs)
            # First pass using simple majority
            out = []
            for pos in range(L):
                cnt = Counter()
                for k, s in enumerate(cs):
                    if 0 <= ptrs[k] < len(s):
                        cnt[s[ptrs[k]]] += 1
                ch = cnt.most_common(1)[0][0]
                out.append(ch)
                for k, s in enumerate(cs):
                    p = ptrs[k]
                    if p >= len(s):
                        continue
                    if s[p] == ch:
                        ptrs[k] += 1
                    elif len(s) == L + 1 and p + 1 < len(s) and s[p + 1] == ch:
                        ptrs[k] += 2
                    elif len(s) == L - 1 and (L - pos) > (len(s) - p):
                        pass  # deletion here
                    else:
                        ptrs[k] += 1
            return "".join(out)

        def vote_from_alignment(ref, cs):
            # Align each copy to ref via simple DP (Needleman-Wunsch) and vote on each ref pos
            cols = [Counter() for _ in range(L)]
            for s in cs:
                m, n = len(ref), len(s)
                dp = [[0] * (n + 1) for _ in range(m + 1)]
                for i in range(m + 1):
                    dp[i][0] = i
                for jj in range(n + 1):
                    dp[0][jj] = jj
                for i in range(1, m + 1):
                    for jj in range(1, n + 1):
                        dp[i][jj] = min(
                            dp[i - 1][jj] + 1,
                            dp[i][jj - 1] + 1,
                            dp[i - 1][jj - 1] + (0 if ref[i - 1] == s[jj - 1] else 1),
                        )
                i, jj = m, n
                while i > 0 or jj > 0:
                    if i > 0 and jj > 0 and dp[i][jj] == dp[i - 1][jj - 1] + (0 if ref[i - 1] == s[jj - 1] else 1):
                        cols[i - 1][s[jj - 1]] += 1
                        i -= 1
                        jj -= 1
                    elif i > 0 and dp[i][jj] == dp[i - 1][jj] + 1:
                        i -= 1
                    else:
                        jj -= 1
            return "".join(c.most_common(1)[0][0] for c in cols)

        # Also try building right-to-left
        cand = build_consensus(copies)
        for _ in range(5):
            if (zlib.crc32(cand.encode()) & 0xffffffff) == target_crc:
                if all(edit_dist(cand, s) <= 2 for s in copies):
                    return cand
            cand = vote_from_alignment(cand, copies)
        if (zlib.crc32(cand.encode()) & 0xffffffff) == target_crc:
            return cand
        # Fallback: build from reversed copies
        rev_cand = build_consensus([s[::-1] for s in copies])[::-1]
        for _ in range(5):
            if (zlib.crc32(rev_cand.encode()) & 0xffffffff) == target_crc:
                if all(edit_dist(rev_cand, s) <= 2 for s in copies):
                    return rev_cand
            rev_cand = vote_from_alignment(rev_cand, copies)
        # Fallback: try single-char replacements from second-most-common in cols
        cols = [Counter() for _ in range(L)]
        for s in copies:
            m, n = len(cand), len(s)
            dp = [[0] * (n + 1) for _ in range(m + 1)]
            for i in range(m + 1): dp[i][0] = i
            for jj in range(n + 1): dp[0][jj] = jj
            for i in range(1, m + 1):
                for jj in range(1, n + 1):
                    dp[i][jj] = min(dp[i-1][jj]+1, dp[i][jj-1]+1, dp[i-1][jj-1]+(0 if cand[i-1]==s[jj-1] else 1))
            i, jj = m, n
            while i > 0 or jj > 0:
                if i > 0 and jj > 0 and dp[i][jj] == dp[i-1][jj-1]+(0 if cand[i-1]==s[jj-1] else 1):
                    cols[i-1][s[jj-1]] += 1
                    i -= 1; jj -= 1
                elif i > 0 and dp[i][jj] == dp[i-1][jj]+1:
                    i -= 1
                else:
                    jj -= 1
        base = list(cand)
        for i in range(L):
            for ch, _ in cols[i].most_common(3):
                old = base[i]
                base[i] = ch
                s_try = "".join(base)
                if (zlib.crc32(s_try.encode()) & 0xffffffff) == target_crc and all(edit_dist(s_try, s) <= 2 for s in copies):
                    return s_try
                base[i] = old
        raise RuntimeError(f"Could not recover inscription (cand={cand})")

    recs = sorted(j["records"], key=lambda r: r["index"])
    return "".join(recover_one(r["copies"], r["crc32"]) for r in recs)

def solve_broken_telegraph(obs):
    j = obs[0]["json"]
    partial = j["partial_lengths"]
    erased_vals = sorted(j["erased_length_multiset"])
    missing_chars = sorted(ch for ch, l in partial.items() if l is None)
    lanes = j["lanes"]
    tx = j["transmitted_bits"]
    n = len(tx)
    lane_len = n // lanes
    w0, w1 = j["burst_windows"]
    blens = j["burst_lengths"]
    plen = j["plaintext_length"]
    target_crc = j["crc32"]

    def build_trie(lengths_map):
        items = sorted(lengths_map.items(), key=lambda kv: (kv[1], kv[0]))
        code = 0
        prev_len = items[0][1]
        # Binary trie represented as flat list of [left, right, sym_or_None]
        trie = [[None, None, None]]
        for ch, l in items:
            if l > prev_len:
                code <<= (l - prev_len)
                prev_len = l
            node = 0
            for shift in range(l - 1, -1, -1):
                bit = (code >> shift) & 1
                if trie[node][bit] is None:
                    trie[node][bit] = len(trie)
                    trie.append([None, None, None])
                node = trie[node][bit]
            trie[node][2] = ch
            code += 1
        return trie

    # Distinct permutations of erased_vals
    def unique_perms(seq):
        seen = set()
        res = []
        import itertools
        for p in itertools.permutations(seq):
            if p not in seen:
                seen.add(p)
                res.append(p)
        return res

    base_bits = [int(c) for c in tx]
    # Lane l holds positions l, l+lanes, l+2*lanes, ... (handles uneven lane lengths)
    stream = [0] * n
    tx_to_stream = [0] * n
    off = 0
    for l in range(lanes):
        ll = (n - l + lanes - 1) // lanes
        for i in range(ll):
            sidx = i * lanes + l
            stream[sidx] = base_bits[off + i]
            tx_to_stream[off + i] = sidx
        off += ll

    b0_cands = [(s, bl) for s in range(w0[0], w0[1]) for bl in blens if s + bl <= w0[1]]
    b1_cands = [(s, bl) for s in range(w1[0], w1[1]) for bl in blens if s + bl <= w1[1]]

    for perm in unique_perms(erased_vals):
        lmap = dict(partial)
        for ch, l in zip(missing_chars, perm):
            lmap[ch] = l
        trie = build_trie(lmap)
        for s0, bl0 in b0_cands:
            for j0 in range(bl0):
                stream[tx_to_stream[s0 + j0]] ^= 1
            for s1, bl1 in b1_cands:
                for j1 in range(bl1):
                    stream[tx_to_stream[s1 + j1]] ^= 1
                # Try decoding plen symbols consuming all n bits
                node = 0
                out = []
                idx = 0
                ok = True
                while idx < n and len(out) < plen:
                    node = trie[node][stream[idx]]
                    if node is None:
                        ok = False
                        break
                    idx += 1
                    sym = trie[node][2]
                    if sym is not None:
                        out.append(sym)
                        node = 0
                if ok and idx == n and len(out) == plen and node == 0:
                    msg = "".join(out)
                    if (zlib.crc32(msg.encode("utf-8")) & 0xffffffff) == target_crc:
                        miss_str = ",".join(f"{ch}:{l}" for ch, l in zip(missing_chars, perm))
                        return f"{msg}|{s0}:{bl0},{s1}:{bl1}|{miss_str}"
                for j1 in range(bl1):
                    stream[tx_to_stream[s1 + j1]] ^= 1
            for j0 in range(bl0):
                stream[tx_to_stream[s0 + j0]] ^= 1
    raise RuntimeError("Could not solve Broken Telegraph")

def solve_composite_register(obs):
    j = obs[0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    d = len(target[0])
    rng = random.Random(42)
    A_mat = []
    b_vec = []
    for row_i in range(d):
        found = None
        for _ in range(5000):
            samp = rng.sample(probes, d + 1)
            M = [x[:] + [1] for x, y in samp]
            rhs = [y[row_i] for x, y in samp]
            sol = gauss_mod_p(M, rhs, p)
            if sol is None:
                continue
            ok = sum(1 for x, y in probes if (sum(sol[k] * x[k] for k in range(d)) + sol[d]) % p == y[row_i])
            if ok >= len(probes) - 6:
                found = sol
                break
        if found is None:
            raise RuntimeError(f"Could not recover row {row_i} in Composite Register")
        A_mat.append(found[:d])
        b_vec.append(found[d])

    # Invert A_mat mod p
    def mat_inv_mod_p(M, p):
        n = len(M)
        aug = [M[i][:] + [1 if i == jj else 0 for jj in range(n)] for i in range(n)]
        for c in range(n):
            piv = next(i for i in range(c, n) if aug[i][c] % p != 0)
            aug[c], aug[piv] = aug[piv], aug[c]
            inv = pow(aug[c][c], p - 2, p)
            aug[c] = [(v * inv) % p for v in aug[c]]
            for i in range(n):
                if i != c and aug[i][c] != 0:
                    fac = aug[i][c]
                    aug[i] = [(aug[i][k] - fac * aug[c][k]) % p for k in range(2 * n)]
        return [aug[i][n:] for i in range(n)]

    A_inv = mat_inv_mod_p(A_mat, p)
    raw = []
    for blk in target:
        diff = [(blk[i] - b_vec[i]) % p for i in range(d)]
        for i in range(d):
            raw.append(sum(A_inv[i][k] * diff[k] for k in range(d)) % p)
    while raw and raw[-1] == 0:
        raw.pop()
    msg = bytes(raw).decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Composite Register: {msg!r}")
    return msg

def solve_sheared_codebook(obs):
    cap = next(o["json"] for o in obs if o["name"] == "capture.json")
    cal = next(o["json"] for o in obs if o["name"] == "codebook-calibration.json")

    def ham74_encode(nib):
        d1 = (nib >> 3) & 1
        d2 = (nib >> 2) & 1
        d3 = (nib >> 1) & 1
        d4 = nib & 1
        p1 = d1 ^ d2 ^ d4
        p2 = d1 ^ d3 ^ d4
        p4 = d2 ^ d3 ^ d4
        return [p1, p2, d1, p4, d2, d3, d4]

    def ham74_decode(bits7):
        b = [0] + bits7[:]
        s1 = b[1] ^ b[3] ^ b[5] ^ b[7]
        s2 = b[2] ^ b[3] ^ b[6] ^ b[7]
        s4 = b[4] ^ b[5] ^ b[6] ^ b[7]
        syn = s1 | (s2 << 1) | (s4 << 2)
        if syn != 0:
            b[syn] ^= 1
        return (b[3] << 3) | (b[5] << 2) | (b[6] << 1) | b[7]

    training = [(ham74_encode(nib), obs_bits) for nib, obs_bits in cal["training"]]
    perm = []
    pols = []
    for ob in range(7):
        best = (-1, 0, 0)
        for ib in range(7):
            for pol in (0, 1):
                ok = sum(1 for enc, obs_b in training if (enc[ib] ^ pol) == obs_b[ob])
                if ok > best[0]:
                    best = (ok, ib, pol)
        perm.append(best[1])
        pols.append(best[2])

    tag_to_actual = {item["tag"]: item["actual_plane"] for item in cal["plane_tags"]}
    wc = cap["word_count"]
    bits_str = cap["bits"]
    # actual_planes[actual_idx] = list of wc bits
    actual_planes = {}
    for slice_i, tag in enumerate(cap["planes"]):
        act = tag_to_actual[tag]
        actual_planes[act] = [int(c) for c in bits_str[slice_i * wc:(slice_i + 1) * wc]]

    nibbles = []
    for wi in range(wc):
        cw = [0] * 7
        for ob in range(7):
            cw[perm[ob]] = actual_planes[ob][wi] ^ pols[ob]
        nibbles.append(ham74_decode(cw))

    data = bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(wc // 2))
    msg = data[:-4]
    crc = struct.unpack(">I", data[-4:])[0]
    if (zlib.crc32(msg) & 0xffffffff) != crc:
        raise RuntimeError(f"CRC32 mismatch in Sheared Codebook: {zlib.crc32(msg) & 0xffffffff} != {crc}")
    return f"{msg.decode('ascii')}|{','.join(map(str, perm))}|{''.join(map(str, pols))}"

def solve_packed_oracle(obs):
    import base64, itertools
    from collections import Counter
    fix_j = next(o["json"] for o in obs if o["name"] == "assembler-fixtures.json")
    cal_j = next(o["json"] for o in obs if o["name"] == "compound-traces.json")
    prog_b64 = next(o["base64"] for o in obs if o["name"] == "program.bin")
    term_j = next(o["json"] for o in obs if o["name"] == "terminal.json")

    fixtures = [(f["logical"], bytes.fromhex(f["packed"])) for f in fix_j["fixtures"]]
    # Each output byte out_i = logical[src_i] ^ mask_i
    src_idx = []
    masks = []
    for oi in range(3):
        best = (-1, 0, 0)
        for li in range(3):
            cnt = Counter(pk[oi] ^ lg[li] for lg, pk in fixtures)
            m, ok = cnt.most_common(1)[0]
            if ok > best[0]:
                best = (ok, li, m)
        src_idx.append(best[1])
        masks.append(best[2])

    def unpack_stream(raw_bytes):
        ins = []
        for pos in range(0, len(raw_bytes), 3):
            lg = [0, 0, 0]
            for oi in range(3):
                lg[src_idx[oi]] = raw_bytes[pos + oi] ^ masks[oi]
            ins.append(tuple(lg))
        return ins

    nreg = cal_j["registers"]
    parsed_traces = []
    opcodes_set = set()
    for t in cal_j["traces"]:
        bef = list(bytes.fromhex(t["before"]))
        aft = list(bytes.fromhex(t["exported_after"]))
        ins = unpack_stream(bytes.fromhex(t["packed_stream"]))
        for op, a, b in ins:
            opcodes_set.add(op)
        parsed_traces.append((bef, ins, aft))
    opcodes = sorted(opcodes_set)

    cand_slots = [set(range(nreg)) for _ in range(nreg)]
    for bef, ins, aft in parsed_traces:
        touched = set()
        for op, a, b in ins:
            touched.add(a)
            if 0 <= b < nreg:
                touched.add(b)
        for i in range(nreg):
            if i not in touched:
                cand_slots[i] &= {s for s in range(nreg) if aft[s] == bef[i]}

    perm_inv = [None] * nreg
    changed = True
    while changed:
        changed = False
        for i in range(nreg):
            if perm_inv[i] is None and len(cand_slots[i]) == 1:
                s = next(iter(cand_slots[i]))
                perm_inv[i] = s
                changed = True
                for jj in range(nreg):
                    if jj != i:
                        cand_slots[jj].discard(s)
    if any(x is None for x in perm_inv):
        raise RuntimeError(f"Could not resolve register permutation in Packed Oracle: {cand_slots}")
    perm = [0] * nreg
    for i, s in enumerate(perm_inv):
        perm[s] = i

    canon_traces = []
    for bef, ins, aft in parsed_traces:
        caft = [0] * nreg
        for s, i in enumerate(perm):
            caft[i] = aft[s]
        canon_traces.append((bef, ins, caft))

    OPS = ["XOR", "ADD", "ROL", "SWAP", "MIX", "MUL", "XORMIX"]
    can_be_r2r = {
        op: all(0 <= b < nreg and b != a for _, ins, _ in canon_traces for o, a, b in ins if o == op)
        for op in opcodes
    }
    opmap = None
    for p_ops in itertools.permutations(OPS):
        mapping = dict(zip(opcodes, p_ops))
        if any(name in ("SWAP", "MIX", "XORMIX") and not can_be_r2r[op] for op, name in mapping.items()):
            continue
        ok = True
        for bef, ins, caft in canon_traces:
            r = bef[:]
            for op, a, b in ins:
                vm_apply(mapping[op], a, b, r)
            if r != caft:
                ok = False
                break
        if ok:
            opmap = mapping
            break
    if opmap is None:
        raise RuntimeError("Could not infer opcode map in Packed Oracle")

    term = list(bytes.fromhex(term_j["exported"]))
    r = [0] * nreg
    for s, i in enumerate(perm):
        r[i] = term[s]
    prog_ins = unpack_stream(base64.b64decode(prog_b64))
    for op, a, b in reversed(prog_ins):
        vm_inv(opmap[op], a, b, r)

    init_hex = bytes(r).hex()
    src_str = ",".join(map(str, src_idx))
    mask_str = ",".join(map(str, masks))
    perm_str = ",".join(map(str, perm))
    op_str = ",".join(f"{op}:{opmap[op]}" for op in opcodes)
    return f"{init_hex}|{src_str}|{mask_str}|{perm_str}|{op_str}"

def solve_rotated_bit_bus(obs):
    j = obs[0]["json"]
    probes = j["probes"]
    mapping = []
    for ob in range(32):
        best = (-1, 0, 0)
        for ib in range(32):
            for pol in (0, 1):
                ok = sum(1 for x, y in probes if (((x >> ib) & 1) ^ pol) == ((y >> ob) & 1))
                if ok > best[0]:
                    best = (ok, ib, pol)
        mapping.append((best[1], best[2]))
    out = bytearray()
    for y in j["target"]:
        x = 0
        for ob in range(32):
            ib, pol = mapping[ob]
            if ((y >> ob) & 1) ^ pol:
                x |= (1 << ib)
        out.extend(struct.pack("<I", x))
    msg = out.decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Rotated Bit Bus: {msg!r}")
    return msg

def solve_ghost_instrument(obs):
    from collections import Counter
    cal = next(o["json"] for o in obs if o["name"] == "calibration.json")
    inst_a = next(o["json"] for o in obs if o["name"] == "instrument-a.json")
    inst_b = next(o["json"] for o in obs if o["name"] == "instrument-b.json")

    # 1. Recover B permutation: sensor_b[bi] == canonical[perm[bi]]
    fpairs = cal["feature_pairs"]
    d = len(fpairs[0]["canonical"])
    perm = []
    for bi in range(d):
        cnt = Counter()
        for pair in fpairs:
            c = pair["canonical"]
            sb = pair["sensor_b"][bi]
            for ci in range(d):
                if c[ci] == sb:
                    cnt[ci] += 1
        perm.append(cnt.most_common(1)[0][0])

    # 2. Recover gain, bias
    q = cal["quantum"]
    blo, bhi = cal["bias_bounds"]
    gf = cal["gain_faults"]
    gcal = cal["gain_calibration"]
    gain = bias = None
    for g in cal["gain_options"]:
        for b in range(blo, bhi + 1):
            ok = sum(1 for row in gcal if ((g * row["level"] + b) // q) * q == row["reading"])
            if ok == len(gcal) - gf:
                gain, bias = g, b
                break
        if gain is not None:
            break
    if gain is None:
        raise RuntimeError("Could not recover gain/bias in Ghost Instrument")

    # 3. Unpermute B rows
    rows_a = inst_a["rows"]
    bad_a_n = inst_a["bad_count"]
    target_a_ok = len(rows_a) - bad_a_n
    rows_b = []
    for r in inst_b["rows"]:
        canon_f = [0] * d
        for bi, ci in enumerate(perm):
            canon_f[ci] = r["features"][bi]
        rows_b.append((r["id"], canon_f, r["reading"]))
    bad_b_n = inst_b["bad_count"]
    target_b_ok = len(rows_b) - bad_b_n

    # 4. RANSAC on A (using mod big prime)
    P = 1000000007
    rng = random.Random(42)
    found = None
    k = d + 1
    for _ in range(50000):
        samp = rng.sample(rows_a, k)
        M = [[1] + r["features"] for r in samp]
        rhs = [r["reading"] % P for r in samp]
        sol = gauss_mod_p(M, rhs, P)
        if sol is None:
            continue
        coeffs = [v - P if v > P // 2 else v for v in sol]
        if any(abs(c) > 27 for c in coeffs):
            continue
        ok_a = 0
        for r in rows_a:
            val = coeffs[0] + sum(coeffs[i + 1] * r["features"][i] for i in range(d))
            if val == r["reading"]:
                ok_a += 1
        if ok_a != target_a_ok:
            continue
        ok_b = 0
        for rid, f, rd in rows_b:
            val = coeffs[0] + sum(coeffs[i + 1] * f[i] for i in range(d))
            if ((gain * val + bias) // q) * q == rd:
                ok_b += 1
        if ok_b == target_b_ok:
            found = coeffs
            break
    if found is None:
        raise RuntimeError("Could not recover genuine model in Ghost Instrument")
    coeffs = found
    bad_ids = []
    for r in rows_a:
        val = coeffs[0] + sum(coeffs[i + 1] * r["features"][i] for i in range(d))
        if val != r["reading"]:
            bad_ids.append(r["id"])
    for rid, f, rd in rows_b:
        val = coeffs[0] + sum(coeffs[i + 1] * f[i] for i in range(d))
        if ((gain * val + bias) // q) * q != rd:
            bad_ids.append(rid)
    bad_ids.sort()
    return "|".join([
        ",".join(map(str, coeffs)),
        ",".join(map(str, perm)),
        f"{gain},{bias}",
        ",".join(bad_ids),
    ])

def solve_mixed_radix(obs):
    j = obs[0]["json"]
    bases = j["bases"]
    n = len(bases)
    def to_digits(num):
        digs = []
        for b in bases:
            digs.append(num % b)
            num //= b
        return digs
    probes = [(to_digits(num), exp) for num, exp in j["probes"]]
    # For each canonical index ci, find exported index ei that always matches
    c_to_e = []
    for ci in range(n):
        cands = [ei for ei in range(n) if all(cd[ci] == ed[ei] for cd, ed in probes)]
        if len(cands) != 1:
            raise RuntimeError(f"Ambiguous mapping for canonical index {ci} in Mixed Radix: {cands}")
        c_to_e.append(cands[0])
    target = j["target"]
    canon = [target[c_to_e[ci]] for ci in range(n)]
    val = 0
    mult = 1
    for d, b in zip(canon, bases):
        val += d * mult
        mult *= b
    ans = str(val)
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Mixed Radix: {ans}")
    return ans

def solve_state_bus(obs):
    j = obs[0]["json"]
    rev = {}
    for st, inp, out, nst in j["probes"]:
        rev[(st, out)] = (inp, nst)
    cur = 0
    res = []
    for y in j["target"]:
        inp, nst = rev[(cur, y)]
        res.append(str(inp))
        cur = nst
    ans = "".join(res)
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in State Bus: {ans!r}")
    return ans

def solve_binary_lattice(obs):
    j = obs[0]["json"]
    w = j["width"]
    traces = j["traces"]
    max_f = j["max_faults_per_output_bit"]
    m = w + 1  # w input bits + constant 1

    def gf2_solve(rows):
        rows = [r[:] for r in rows]
        piv_row = {}
        r = 0
        for c in range(m):
            bit = 1 << c
            piv = None
            for i in range(r, len(rows)):
                if rows[i][0] & bit:
                    piv = i
                    break
            if piv is None:
                return None
            rows[r], rows[piv] = rows[piv], rows[r]
            pm, pr = rows[r]
            for i in range(len(rows)):
                if i != r and (rows[i][0] & bit):
                    rows[i][0] ^= pm
                    rows[i][1] ^= pr
            piv_row[c] = r
            r += 1
        val = 0
        for c in range(m):
            if rows[piv_row[c]][1]:
                val |= (1 << c)
        return val

    feats = [(x | (1 << w), y) for x, y in traces]
    rng = random.Random(42)
    masks = []
    consts = []
    for b in range(w):
        found = None
        for _ in range(5000):
            samp = rng.sample(feats, m)
            rows = [[fm, (y >> b) & 1] for fm, y in samp]
            sol = gf2_solve(rows)
            if sol is None:
                continue
            ok = sum(1 for fm, y in feats if ((fm & sol).bit_count() & 1) == ((y >> b) & 1))
            if ok >= len(feats) - max_f:
                found = sol
                break
        if found is None:
            raise RuntimeError(f"Could not recover bit {b} in Binary Lattice")
        masks.append(found & ((1 << w) - 1))
        consts.append((found >> w) & 1)

    # Invert w x w GF(2) matrix
    aug = [(masks[i], 1 << i) for i in range(w)]
    piv_row = {}
    r = 0
    for c in range(w):
        bit = 1 << c
        piv = next((i for i in range(r, w) if aug[i][0] & bit), None)
        if piv is None:
            raise RuntimeError("Singular GF(2) matrix in Binary Lattice")
        aug[r], aug[piv] = aug[piv], aug[r]
        am, bm = aug[r]
        for i in range(w):
            if i != r and (aug[i][0] & bit):
                aug[i] = (aug[i][0] ^ am, aug[i][1] ^ bm)
        piv_row[c] = r
        r += 1
    inv_rows = [aug[piv_row[i]][1] for i in range(w)]
    c_mask = sum(consts[i] << i for i in range(w))

    out = []
    for y in j["capture"]:
        yc = y ^ c_mask
        x = 0
        for i in range(w):
            if (yc & inv_rows[i]).bit_count() & 1:
                x |= (1 << i)
        out.append(f"{x:05x}")
    return ",".join(out)

def solve_prism_matrix(obs):
    from collections import Counter
    cal = next(o["json"] for o in obs if o["name"] == "calibration.json")
    cap = next(o["json"] for o in obs if o["name"] == "capture.json")
    p = cal["modulus"]
    d = len(cap["initial_feedback"])

    # 1. Recover export permutation: exported[ei] == canonical[perm[ei]]
    perm = []
    for ei in range(d):
        cnt = Counter()
        for row in cal["channel_labels"]:
            for ci in range(d):
                if row["canonical"][ci] == row["exported"][ei]:
                    cnt[ci] += 1
        perm.append(cnt.most_common(1)[0][0])

    def unperm(vec):
        out = [0] * d
        for ei, ci in enumerate(perm):
            out[ci] = vec[ei]
        return out

    # 2. Unpermute calibration samples
    samples = [(s["id"], s["stimulus"], unperm(s["exported"])) for s in cal["samples"]]
    sf = cal["sample_faults"]
    target_ok = len(samples) - sf

    # 3. Recover A, b row by row with RANSAC; note all faults occur on the SAME sf samples
    rng = random.Random(42)
    A_mat = []
    b_vec = []
    for row_i in range(d):
        found = None
        for _ in range(10000):
            samp = rng.sample(samples, d + 1)
            M = [s[1][:] + [1] for s in samp]
            rhs = [s[2][row_i] for s in samp]
            sol = gauss_mod_p(M, rhs, p)
            if sol is None:
                continue
            ok = sum(1 for sid, x, y in samples if (sum(sol[k] * x[k] for k in range(d)) + sol[d]) % p == y[row_i])
            if ok >= target_ok:
                found = sol
                break
        if found is None:
            raise RuntimeError(f"Could not recover row {row_i} in Prism Matrix")
        A_mat.append(found[:d])
        b_vec.append(found[d])

    # Identify damaged calibration IDs
    bad_ids = []
    for sid, x, y in samples:
        if any((sum(A_mat[r][k] * x[k] for k in range(d)) + b_vec[r]) % p != y[r] for r in range(d)):
            bad_ids.append(sid)
    bad_ids.sort()

    # Invert A_mat mod p
    aug = [A_mat[i][:] + [1 if i == jj else 0 for jj in range(d)] for i in range(d)]
    for c in range(d):
        piv = next(i for i in range(c, d) if aug[i][c] % p != 0)
        aug[c], aug[piv] = aug[piv], aug[c]
        inv = pow(aug[c][c], p - 2, p)
        aug[c] = [(v * inv) % p for v in aug[c]]
        for i in range(d):
            if i != c and aug[i][c] != 0:
                fac = aug[i][c]
                aug[i] = [(aug[i][k] - fac * aug[c][k]) % p for k in range(2 * d)]
    A_inv = [aug[i][d:] for i in range(d)]

    # Decrypt capture blocks
    alpha = cap["alphabet"]
    prev_out = cap["initial_feedback"]
    chars = []
    for blk_exp in cap["blocks"]:
        blk = unperm(blk_exp)
        diff = [(blk[i] - b_vec[i]) % p for i in range(d)]
        inp = [sum(A_inv[i][k] * diff[k] for k in range(d)) % p for i in range(d)]
        pt = [(inp[i] - prev_out[i]) % p for i in range(d)]
        for v in pt:
            chars.append(alpha[v])
        prev_out = blk
    msg = "".join(chars)
    if (zlib.crc32(msg.encode()) & 0xffffffff) != cap["crc32"]:
        raise RuntimeError(f"CRC32 mismatch in Prism Matrix: {msg!r}")
    return f"{msg}|{','.join(bad_ids)}"

def solve_cipher_cages(obs):
    j = obs[0]["json"]
    N = j["size"]
    total = N * N
    cages = j["cages"]
    cell_to_cage = [-1] * total
    for ci, cg in enumerate(cages):
        for cell in cg["cells"]:
            cell_to_cage[cell] = ci
    grid = [0] * total
    row_used = [0] * N
    col_used = [0] * N
    cage_sum = [0] * len(cages)
    cage_rem = [len(cg["cells"]) for cg in cages]
    full_mask = (1 << (N + 1)) - 2  # bits 1..N

    for cell, val in j["givens"]:
        r, c = cell // N, cell % N
        grid[cell] = val
        row_used[r] |= (1 << val)
        col_used[c] |= (1 << val)
        ci = cell_to_cage[cell]
        if ci != -1:
            cage_sum[ci] += val
            cage_rem[ci] -= 1

    # Helper to compute valid digit mask for a cell including cage bounds
    def cand_mask(cell):
        r, c = cell // N, cell % N
        mask = full_mask & ~(row_used[r] | col_used[c])
        ci = cell_to_cage[cell]
        if ci != -1:
            need = cages[ci]["sum"] - cage_sum[ci]
            rem = cage_rem[ci]
            if rem == 1:
                if 1 <= need <= N and (mask & (1 << need)):
                    return 1 << need
                return 0
            else:
                lo = max(1, need - (rem - 1) * N)
                hi = min(N, need - (rem - 1))
                if lo > hi:
                    return 0
                range_mask = ((1 << (hi + 1)) - 1) ^ ((1 << lo) - 1)
                mask &= range_mask
        return mask

    def bt():
        best_cell = -1
        best_mask = 0
        best_cnt = N + 1
        for cell in range(total):
            if grid[cell] != 0:
                continue
            m = cand_mask(cell)
            cnt = m.bit_count()
            if cnt == 0:
                return False
            if cnt < best_cnt:
                best_cnt = cnt
                best_mask = m
                best_cell = cell
                if cnt == 1:
                    break
        if best_cell == -1:
            return True
        cell = best_cell
        r, c = cell // N, cell % N
        ci = cell_to_cage[cell]
        m = best_mask
        while m:
            lsb = m & -m
            val = lsb.bit_length() - 1
            m ^= lsb
            grid[cell] = val
            row_used[r] |= lsb
            col_used[c] |= lsb
            if ci != -1:
                cage_sum[ci] += val
                cage_rem[ci] -= 1
            if bt():
                return True
            if ci != -1:
                cage_sum[ci] -= val
                cage_rem[ci] += 1
            row_used[r] ^= lsb
            col_used[c] ^= lsb
            grid[cell] = 0
        return False

    if not bt():
        raise RuntimeError("No solution found in Cipher Cages")
    return "".join(str(x) for x in grid)

def solve_sable_grammar(obs):
    from collections import Counter, defaultdict
    j = obs[0]["json"]
    examples = j["examples"]
    queries = j["queries"]

    # Step 1: Identify exact words belonging to each grammatical tag by pure co-occurrence
    # For each word w, track how often it appears with each verb, tense, (subj,snum), (obj,onum)
    word_cnt = Counter()
    word_tense = defaultdict(Counter)
    word_verb = defaultdict(Counter)
    word_subj = defaultdict(Counter)
    word_obj = defaultdict(Counter)
    word_snum = defaultdict(Counter)
    word_onum = defaultdict(Counter)
    for ex in examples:
        s, sn, v, o, on, t = ex["gloss"]
        words = ex["utterance"].split()
        for w in words:
            word_cnt[w] += 1
            if t != "?":
                word_tense[w][t] += 1
            if v != "?":
                word_verb[w][v] += 1
            if s != "?" and sn != "?":
                word_subj[w][(s, sn)] += 1
            if o != "?" and on != "?":
                word_obj[w][(o, on)] += 1
            if sn != "?":
                word_snum[w][sn] += 1
            if on != "?":
                word_onum[w][on] += 1

    # Helper to find common prefix/suffix of a list of strings
    def common_prefix(strs):
        if not strs: return ""
        p = strs[0]
        for s in strs[1:]:
            while not s.startswith(p):
                p = p[:-1]
        return p
    def common_suffix(strs):
        if not strs: return ""
        sf = strs[0]
        for s in strs[1:]:
            while not s.endswith(sf):
                sf = sf[1:]
        return sf

    # Classify frequent words that have ~100% purity on tense/verb/subj/obj
    verb_words_by_tense = defaultdict(list)
    verb_words = {}  # word -> (verb, tense)
    subj_words = {}  # word -> (noun, num)
    obj_words = {}   # word -> (noun, num)

    for w, tot in word_cnt.items():
        if tot < 3:
            continue
        # Check tense purity
        if word_tense[w]:
            t, tc = word_tense[w].most_common(1)[0]
            if tc == sum(word_tense[w].values()) and tc >= 3:
                verb_words_by_tense[t].append(w)
                if word_verb[w]:
                    v, vc = word_verb[w].most_common(1)[0]
                    if vc == sum(word_verb[w].values()):
                        verb_words[w] = (v, t)
                continue
        if word_subj[w]:
            (sn_k, sc) = word_subj[w].most_common(1)[0]
            if sc == sum(word_subj[w].values()) and sc >= 3:
                subj_words[w] = sn_k
                continue
        if word_obj[w]:
            (on_k, oc) = word_obj[w].most_common(1)[0]
            if oc == sum(word_obj[w].values()) and oc >= 3:
                obj_words[w] = on_k
                continue

    # Learn affixes for verbs (per tense), subj (per num), obj (per num)
    verb_affix = {}
    for t, ws in verb_words_by_tense.items():
        verb_affix[t] = (common_prefix(ws), common_suffix(ws))

    subj_affix = {}
    for num in ("one", "many"):
        ws = [w for w, (n, nm) in subj_words.items() if nm == num]
        subj_affix[num] = (common_prefix(ws), common_suffix(ws))

    obj_affix = {}
    for num in ("one", "many"):
        ws = [w for w, (n, nm) in obj_words.items() if nm == num]
        obj_affix[num] = (common_prefix(ws), common_suffix(ws))

    # Extract stems
    def strip_affix(w, pref, suff):
        end = len(w) - len(suff) if suff else len(w)
        return w[len(pref):end]

    verb_stem_to_gloss = {}
    noun_stem_to_gloss = {}  # (stem, num) -> noun

    # First pass from pure classified words
    for w, (v, t) in verb_words.items():
        p, s = verb_affix[t]
        verb_stem_to_gloss[strip_affix(w, p, s)] = v
    for w, (n, num) in subj_words.items():
        p, s = subj_affix[num]
        noun_stem_to_gloss[(strip_affix(w, p, s), num)] = n
    for w, (n, num) in obj_words.items():
        p, s = obj_affix[num]
        noun_stem_to_gloss[(strip_affix(w, p, s), num)] = n

    # Second pass: scan ALL training examples using learned affixes to catch rare stems (incl. from ? rows)
    def match_affix(w, pref, suff):
        return w.startswith(pref) and w.endswith(suff) and len(w) > len(pref) + len(suff)

    # Check if a word is subj, obj, or verb
    role_affixes = []
    for num in ("one", "many"):
        p, s = subj_affix[num]
        role_affixes.append(("subj", num, p, s))
    for num in ("one", "many"):
        p, s = obj_affix[num]
        role_affixes.append(("obj", num, p, s))
    for t, (p, s) in verb_affix.items():
        role_affixes.append(("verb", t, p, s))

    def parse_word(w):
        for role, tag, p, s in role_affixes:
            if match_affix(w, p, s):
                return role, tag, strip_affix(w, p, s)
        raise RuntimeError(f"Could not parse word {w!r} with affixes {role_affixes}")

    for ex in examples:
        s_g, sn_g, v_g, o_g, on_g, t_g = ex["gloss"]
        for w in ex["utterance"].split():
            role, tag, stem = parse_word(w)
            if role == "subj" and s_g != "?":
                noun_stem_to_gloss[(stem, tag)] = s_g
            elif role == "obj" and o_g != "?":
                noun_stem_to_gloss[(stem, tag)] = o_g
            elif role == "verb" and v_g != "?":
                verb_stem_to_gloss[stem] = v_g

    # Parse all queries
    out_glosses = []
    for q in queries:
        s_g = sn_g = v_g = o_g = on_g = t_g = None
        for w in q.split():
            role, tag, stem = parse_word(w)
            if role == "subj":
                sn_g = tag
                s_g = noun_stem_to_gloss.get((stem, tag))
                if s_g is None:
                    raise RuntimeError(f"Unknown subj stem {(stem, tag)} in {q!r}")
            elif role == "obj":
                on_g = tag
                o_g = noun_stem_to_gloss.get((stem, tag))
                if o_g is None:
                    raise RuntimeError(f"Unknown obj stem {(stem, tag)} in {q!r}")
            elif role == "verb":
                t_g = tag
                v_g = verb_stem_to_gloss.get(stem)
                if v_g is None:
                    raise RuntimeError(f"Unknown verb stem {stem!r} in {q!r}")
        out_glosses.append(f"{s_g}-{sn_g}-{v_g}-{o_g}-{on_g}-{t_g}".lower())
    return "|".join(out_glosses)

def solve_fragmented_seating(obs):
    j = obs[0]["json"]
    names = j["names"]
    n = len(names)
    idx = {name: i for i, name in enumerate(names)}
    cons = [(idx[c["a"]], idx[c["b"]], c["kind"], c["value"]) for c in j["constraints"]]

    pos = [-1] * n
    used = [False] * n

    def ok_partial(u, p):
        for a, b, kind, val in cons:
            if a == u and pos[b] != -1:
                pa, pb = p, pos[b]
            elif b == u and pos[a] != -1:
                pa, pb = pos[a], p
            else:
                continue
            if kind == "distance" and abs(pa - pb) != val:
                return False
            if kind == "before" and not (pa < pb):
                return False
            if kind == "parity" and (abs(pa - pb) % 2) != val:
                return False
            if kind == "gap" and abs(pa - pb) < val:
                return False
        return True

    # Order by degree descending
    deg = [0] * n
    for a, b, _, _ in cons:
        deg[a] += 1
        deg[b] += 1
    order = sorted(range(n), key=lambda i: (-deg[i], i))

    def bt(step):
        if step == n:
            return True
        u = order[step]
        for p in range(n):
            if used[p]:
                continue
            if ok_partial(u, p):
                pos[u] = p
                used[p] = True
                if bt(step + 1):
                    return True
                used[p] = False
                pos[u] = -1
        return False

    if not bt(0):
        raise RuntimeError("No solution found in Fragmented Seating")
    slots = [""] * n
    for i, p in enumerate(pos):
        slots[p] = names[i]
    return ",".join(slots)

def solve_projection_calc(obs):
    j = obs[0]["json"]
    W = j["width"]
    H = j["height"]
    max_c = j["max_cell"]
    rt = j["row_totals"]
    ct = j["column_totals"]
    meas = j["measurements"]
    faults = j["faults"]
    n = W * H
    target_ok = len(meas) - faults

    # Build 11 independent row/col equations (drop last col sum since sum(rt) == sum(ct))
    base_A = []
    base_b = []
    for r in range(H):
        row = [0] * n
        for c in range(W):
            row[r * W + c] = 1
        base_A.append(row)
        base_b.append(rt[r])
    for c in range(W - 1):
        row = [0] * n
        for r in range(H):
            row[r * W + c] = 1
        base_A.append(row)
        base_b.append(ct[c])

    need_m = n - len(base_A)
    rng = random.Random(42)

    # Try numpy if available for speed, otherwise mod big prime
    try:
        import numpy as np
        base_A_np = np.array(base_A, dtype=np.float64)
        base_b_np = np.array(base_b, dtype=np.float64)
        all_M = np.array([m["mask"] for m in meas], dtype=np.float64)
        all_y = np.array([m["reading"] for m in meas], dtype=np.float64)
        for _ in range(10000):
            idxs = rng.sample(range(len(meas)), need_m)
            A = np.vstack([base_A_np, all_M[idxs]])
            b = np.concatenate([base_b_np, all_y[idxs]])
            try:
                x = np.linalg.solve(A, b)
            except np.linalg.LinAlgError:
                continue
            xr = np.rint(x).astype(int)
            if xr.min() < 0 or xr.max() > max_c:
                continue
            if not np.all(base_A_np.astype(int) @ xr == base_b_np.astype(int)):
                continue
            if sum(xr[r * W + c] for r in range(H) for c in range(W)) != sum(rt):
                continue
            preds = all_M.astype(int) @ xr
            bad = [meas[i]["id"] for i in range(len(meas)) if preds[i] != int(all_y[i])]
            if len(bad) == faults:
                bad.sort()
                return f"{''.join(str(v) for v in xr)}|{','.join(bad)}"
    except ImportError:
        pass

    # Fallback: mod big prime
    P = 1000000007
    for _ in range(10000):
        samp = rng.sample(meas, need_m)
        A = base_A + [m["mask"] for m in samp]
        b = base_b + [m["reading"] for m in samp]
        sol = gauss_mod_p(A, b, P)
        if sol is None:
            continue
        if any(v > max_c for v in sol):
            continue
        bad = [m["id"] for m in meas if sum(m["mask"][i] * sol[i] for i in range(n)) != m["reading"]]
        if len(bad) == faults:
            bad.sort()
            return f"{''.join(str(v) for v in sol)}|{','.join(bad)}"
    raise RuntimeError("Could not solve Projection Calc")

def solve_weighted_syntax(obs):
    j = obs[0]["json"]
    symbols = j["symbols"]
    terms = j["terminals"]
    leaf_costs = j["leaf_costs"]
    rules = j["rules"]
    root = j["root"]
    n = len(terms)

    # dp[i][length][sym] = (cost, tree_str)
    dp = [[{} for _ in range(n + 1)] for _ in range(n)]
    for i, t in enumerate(terms):
        for s in symbols:
            dp[i][1][s] = (leaf_costs[s][t], f"{s}({t})")

    for length in range(2, n + 1):
        for i in range(n - length + 1):
            cell = dp[i][length]
            for split in range(1, length):
                left_d = dp[i][split]
                right_d = dp[i + split][length - split]
                if not left_d or not right_d:
                    continue
                for par, lsym, rsym, rcost in rules:
                    if lsym in left_d and rsym in right_d:
                        lc, lt = left_d[lsym]
                        rc, rt_s = right_d[rsym]
                        cand = (lc + rc + rcost, f"{par}({lt},{rt_s})")
                        if par not in cell or cand < cell[par]:
                            cell[par] = cand

    cost, tree = dp[0][n][root]
    return f"{cost}|{tree}"

def solve_glass_orchard(obs):
    import base64, itertools
    from collections import defaultdict
    card = next(o["json"] for o in obs if o["name"] == "plate-card.json")
    fids = [tuple(c) for c in card["fiducial_bgr"]]
    comb_crc = card["combined_crc32"]
    frame_bytes = card["frame_bytes"]

    def parse_bmp(b):
        off = struct.unpack("<I", b[10:14])[0]
        w, h = struct.unpack("<ii", b[18:26])
        bpp = struct.unpack("<H", b[28:30])[0]
        assert bpp == 24
        top_down = h < 0
        ah = abs(h)
        stride = ((w * 3) + 3) & ~3
        rows = []
        for y in range(ah):
            sy = y if top_down else (ah - 1 - y)
            ro = off + sy * stride
            row = b[ro:ro + w * 3]
            rows.append(row)
        return w, ah, rows

    plates = []
    for i in range(4):
        exp_o = next(o for o in obs if o["name"] == f"plate-{i}-exposed.bmp")
        ref_o = next(o for o in obs if o["name"] == f"plate-{i}-reference.bmp")
        ew, eh, erows = parse_bmp(base64.b64decode(exp_o["base64"]))
        rw, rh, rrows = parse_bmp(base64.b64decode(ref_o["base64"]))
        assert (ew, eh) == (rw, rh)
        plates.append((rw, rh, erows, rrows))

    by_part = defaultdict(set)
    for pi, (w, h, erows, rrows) in enumerate(plates):
        pts = [[], [], []]
        for y in range(h):
            row = rrows[y]
            for x in range(w):
                bgr = (row[3 * x], row[3 * x + 1], row[3 * x + 2])
                for fi in range(3):
                    if bgr == fids[fi]:
                        pts[fi].append((x, y))
        for p0 in pts[0]:
            for p1 in pts[1]:
                vx = (p1[0] - p0[0], p1[1] - p0[1])
                if not ((vx[0] == 0) ^ (vx[1] == 0)):
                    continue
                step = abs(vx[0]) + abs(vx[1])
                for p2 in pts[2]:
                    vy = (p2[0] - p0[0], p2[1] - p0[1])
                    if abs(vy[0]) + abs(vy[1]) != step:
                        continue
                    if vx[0] * vy[0] + vx[1] * vy[1] != 0:
                        continue
                    # Check all logical cells (0..15, 0..15) in bounds
                    mx = p0[0] + 15 * vx[0] + 15 * vy[0]
                    my = p0[1] + 15 * vx[1] + 15 * vy[1]
                    if not (0 <= mx < w and 0 <= my < h):
                        continue
                    for c in (0, 1, 2):
                        bits = []
                        for y in range(1, 16):
                            for x in range(1, 16):
                                px = p0[0] + x * vx[0] + y * vy[0]
                                py = p0[1] + x * vx[1] + y * vy[1]
                                ch = (x + 2 * y + c) % 3
                                bit = (erows[py][3 * px + ch] ^ rrows[py][3 * px + ch]) & 1
                                bits.append(bit)
                        data = bytearray()
                        for bi in range(0, frame_bytes * 8, 8):
                            val = 0
                            for k in range(8):
                                val = (val << 1) | bits[bi + k]
                            data.append(val)
                        if data[0] in (0, 1, 2) and data[1] == 20:
                            crc = struct.unpack(">I", data[22:26])[0]
                            if (zlib.crc32(data[:22]) & 0xffffffff) == crc:
                                msg = data[2:22]
                                if all(32 <= ch <= 126 for ch in msg):
                                    by_part[data[0]].add(msg.decode("ascii"))

    for p0 in by_part[0]:
        for p1 in by_part[1]:
            for p2 in by_part[2]:
                full = p0 + p1 + p2
                if (zlib.crc32(full.encode("ascii")) & 0xffffffff) == comb_crc:
                    return full
    raise RuntimeError(f"Could not find valid plate triple in Glass Orchard: {dict(by_part)}")

def solve_residue_chronicle(obs):
    cap = next(o["json"] for o in obs if o["name"] == "captures.json")
    cal = next(o["json"] for o in obs if o["name"] == "channel-calibration.json")
    fpc = cal["faults_per_channel"]
    cap_map = {r["channel"]: r["captured"] for r in cap["records"]}

    ch_info = []  # (ch_id, p, residue)
    for ch in cal["channels"]:
        cid = ch["channel"]
        p = ch["modulus"]
        tv = ch["test_vectors"]
        target_ok = len(tv) - fpc
        found = None
        for i in range(len(tv)):
            for jj in range(i + 1, len(tv)):
                x1, y1 = tv[i]
                x2, y2 = tv[jj]
                dx = (x2 - x1) % p
                if dx == 0:
                    continue
                g = ((y2 - y1) * pow(dx, p - 2, p)) % p
                if g == 0:
                    continue
                b = (y1 - g * x1) % p
                if sum(1 for x, y in tv if (g * x + b) % p == y) == target_ok:
                    found = (g, b)
                    break
            if found is not None:
                break
        if found is None:
            raise RuntimeError(f"Could not calibrate channel {cid} in Residue Chronicle")
        g, b = found
        res = ((cap_map[cid] - b) * pow(g, p - 2, p)) % p
        ch_info.append((cid, p, res))

    def crt(items):
        x = 0
        m = 1
        for p, r in items:
            inv = pow(m, -1, p)
            k = ((r - x) * inv) % p
            x += m * k
            m *= p
        return x, m

    limit = 1 << cap["bit_limit"]
    faults = cap["faults"]
    sha_want = cap["sha256"]
    nbytes = (cap["bit_limit"] + 7) // 8
    rng = random.Random(42)
    for _ in range(10000):
        samp = rng.sample(ch_info, 16)
        x, _ = crt([(p, r) for _, p, r in samp])
        if x >= limit:
            continue
        bad = [cid for cid, p, r in ch_info if x % p != r]
        if len(bad) == faults:
            if hashlib.sha256(x.to_bytes(nbytes, "big")).hexdigest() == sha_want:
                bad.sort()
                return f"{x}|{','.join(bad)}"
    raise RuntimeError("Could not reconstruct integer in Residue Chronicle")

def solve_textile_codec(obs):
    import base64
    from collections import Counter, defaultdict
    card = next(o["json"] for o in obs if o["name"] == "archive-card.json")
    cal = next(o["json"] for o in obs if o["name"] == "codec-calibration.json")

    mtf0 = [0] * len(cal["witnesses"])
    for w in cal["witnesses"]:
        mtf0[w["index"]] = Counter(w["observations"]).most_common(1)[0][0]

    def bwt_inv(L, primary):
        n = len(L)
        # Stable sort indices by L[i]
        order = sorted(range(n), key=lambda i: (L[i], i))
        # LF mapping or F->L traversal: order[i] is index in L of F[i]
        res = bytearray(n)
        idx = primary
        for i in range(n):
            idx = order[idx]
            res[i] = L[idx]
        return bytes(res)

    valid_by_part = defaultdict(dict)  # part_idx -> {prev_lo: (pt_msg, crc)}
    for o in obs:
        if not o["name"].startswith("weaves/"):
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) < 7:
            continue
        crc_want, size, prev_lo = struct.unpack(">IHB", raw[:7])
        rle = raw[7:]
        if len(rle) % 2 != 0:
            continue
        # Decode RLE
        indices = []
        ok = True
        for i in range(0, len(rle), 2):
            cnt, idx = rle[i], rle[i + 1]
            if cnt == 0 or idx >= len(mtf0):
                ok = False
                break
            indices.extend([idx] * cnt)
        if not ok or len(indices) != size:
            continue
        # Undo MTF
        table = mtf0[:]
        L = bytearray(size)
        for i, idx in enumerate(indices):
            val = table.pop(idx)
            L[i] = val
            table.insert(0, val)
        Lb = bytes(L)
        # Compute BWT order once per block
        order = sorted(range(size), key=lambda i: (Lb[i], i))
        for prim in range(size):
            res = bytearray(size)
            idx = prim
            for i in range(size):
                idx = order[idx]
                res[i] = Lb[idx]
            if res[2:3] == b"|" and res[:2].isdigit():
                if (zlib.crc32(res) & 0xffffffff) == crc_want:
                    pidx = int(res[:2].decode("ascii"))
                    valid_by_part[pidx][prev_lo] = (res[3:].decode("ascii"), crc_want)
                    break

    # Chain parts 0..parts-1
    parts = card["parts"]
    def search(pidx, prev_lo, acc):
        if pidx == parts:
            full = "".join(acc)
            full_b = full.encode("ascii")
            if hashlib.sha256(full_b).hexdigest() == card["archive_sha256"]:
                return full
            return None
        for lo, (msg, crc) in valid_by_part[pidx].items():
            if lo == prev_lo:
                res = search(pidx + 1, crc & 0xff, acc + [msg])
                if res is not None:
                    return res
        return None

    ans = search(0, 0, [])
    if ans is None:
        raise RuntimeError(f"Could not chain blocks in Textile Codec; found parts={sorted(valid_by_part.keys())}")
    return ans

def solve_black_pendulum(obs):
    from collections import Counter
    j = obs[0]["json"]
    imps = j["impulses"]
    T = len(imps)
    fx = j["final_position"]
    fv_lo, fv_hi = j["final_velocity_bounds"]
    ix_lo, ix_hi = j["initial_x_bounds"]
    iv_lo, iv_hi = j["initial_v_bounds"]
    d_lo, d_hi = j["divisors"]
    k_lo, k_hi = j["clock_shifts"]
    gains = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    corrupt_n = j["corrupt_count"]
    readings = j["readings"]
    target_ok = len(readings) - corrupt_n

    # Note: try both fast reverse check of endpoints and matching readings
    for d in range(d_lo, d_hi + 1):
        for fv in range(fv_lo, fv_hi + 1):
            x, v = fx, fv
            for t in range(T - 1, -1, -1):
                x -= v
                v = v - imps[t] + (x // d)
            if not (ix_lo <= x <= ix_hi and iv_lo <= v <= iv_hi):
                continue
            # Forward simulate: xs[t] is position AFTER tick t
            ix, iv = x, v
            xs = []
            cx, cv = ix, iv
            for t in range(T):
                cv = cv + imps[t] - (cx // d)
                cx = cx + cv
                xs.append(cx)
            for k in range(k_lo, k_hi + 1):
                # Check all readings ticks + k are in bounds
                if any(not (0 <= r["tick"] + k < len(xs)) for r in readings):
                    continue
                for g in gains:
                    cnt = Counter(r["sensor"] - g * xs[r["tick"] + k] for r in readings)
                    b, ok = cnt.most_common(1)[0]
                    if ok == target_ok and b_lo <= b <= b_hi:
                        bad = sorted(r["tick"] for r in readings if g * xs[r["tick"] + k] + b != r["sensor"])
                        return f"{ix},{iv},{d},{fv},{k},{g},{b}|{','.join(map(str, bad))}"
    raise RuntimeError("Could not solve Black Pendulum")

def solve_sequence_alignment(obs):
    j = obs[0]["json"]
    a = j["first"]
    b = j["second"]
    sub = j["substitution"]
    dele = j["deletion"]
    ins = j["insertion"]
    m, n = len(a), len(b)
    # dp[i][j] = min cost to align a[i:] and b[j:] (so forward lex tie-breaking is exact!)
    INF = 10**18
    dp = [[INF] * (n + 1) for _ in range(m + 1)]
    dp[m][n] = 0
    for i in range(m, -1, -1):
        for jj in range(n, -1, -1):
            if i == m and jj == n:
                continue
            best = INF
            if i < m:
                best = min(best, dele[a[i]] + dp[i + 1][jj])
            if jj < n:
                best = min(best, ins[b[jj]] + dp[i][jj + 1])
            if i < m and jj < n:
                best = min(best, sub[a[i]][b[jj]] + dp[i + 1][jj + 1])
            dp[i][jj] = best
    # Reconstruct lex-smallest op string over D, I, M
    i = jj = 0
    ops = []
    while i < m or jj < n:
        cur = dp[i][jj]
        if i < m and dele[a[i]] + dp[i + 1][jj] == cur:
            ops.append("D")
            i += 1
        elif jj < n and ins[b[jj]] + dp[i][jj + 1] == cur:
            ops.append("I")
            jj += 1
        else:
            ops.append("M")
            i += 1
            jj += 1
    return f"{dp[0][0]}|{''.join(ops)}"

def solve_calibration_film(obs, spec=""):
    import base64, re
    card = next(o["json"] for o in obs if o["name"] == "card.json")
    raw = base64.b64decode(next(o["base64"] for o in obs if o["name"] == "film.ppm"))
    # Parse P6 PPM header
    tokens = []
    pos = 0
    while len(tokens) < 4:
        while pos < len(raw) and raw[pos:pos + 1].isspace():
            pos += 1
        if raw[pos:pos + 1] == b"#":
            while pos < len(raw) and raw[pos:pos + 1] != b"\n":
                pos += 1
            continue
        start = pos
        while pos < len(raw) and not raw[pos:pos + 1].isspace():
            pos += 1
        tokens.append(raw[start:pos])
    pos += 1  # single whitespace after maxval
    w = int(tokens[1])
    h = int(tokens[2])
    pix = raw[pos:]
    # Prototype values: mean/median of calibration samples
    protos = [(sum(c["samples"]) / len(c["samples"]), c["nibble"]) for c in card["calibration"]]
    def nearest_nib(rval):
        return min(protos, key=lambda pr: abs(pr[0] - rval))[1]
    shifts = card["row_left_shifts"]
    nibs = []
    for y in range(h):
        row_r = [pix[(y * w + x) * 3] for x in range(w)]
        sh = shifts[y] % w
        # Undo left shift by rotating right by sh
        row_r = row_r[-sh:] + row_r[:-sh] if sh else row_r
        for rval in row_r:
            nibs.append(nearest_nib(rval))
    out = bytes((nibs[2 * i] << 4) | nibs[2 * i + 1] for i in range(card["size"]))
    sha = hashlib.sha256(out).hexdigest()
    if "archive_sha256" in card and sha != card["archive_sha256"]:
        raise RuntimeError(f"SHA256 mismatch in Calibration Film: {sha} != {card['archive_sha256']}")
    m = re.search(r"the (\d+) ASCII bytes at zero-based offset (\d+)", spec)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return out[offset:offset + length].decode("ascii")

def solve_twofold_inventory(obs):
    j = obs[0]["json"]
    items = j["items"]
    n = len(items)
    tm = j["total_mass"]
    tf = j["total_flux"]
    cc = tuple(j["class_counts"])
    nc = len(cc)
    half = n // 2

    # Generate left half pruned by class_counts and mass/flux
    left = {}
    masses = [it["mass"] for it in items]
    fluxes = [it["flux"] for it in items]
    classes = [it["class"] for it in items]

    def gen_left(idx, counts, m, f, mask):
        if m > tm or f > tf:
            return
        if idx == half:
            left[(tuple(counts), m, f)] = mask
            return
        gen_left(idx + 1, counts, m, f, mask)
        cl = classes[idx]
        if counts[cl] < cc[cl]:
            counts[cl] += 1
            gen_left(idx + 1, counts, m + masses[idx], f + fluxes[idx], mask | (1 << idx))
            counts[cl] -= 1

    gen_left(0, [0] * nc, 0, 0, 0)
    found = []

    def gen_right(idx, counts, m, f, mask):
        if found or m > tm or f > tf:
            return
        if idx == n:
            need_c = tuple(cc[i] - counts[i] for i in range(nc))
            key = (need_c, tm - m, tf - f)
            if key in left:
                full = left[key] | mask
                found.append(sorted(items[i]["id"] for i in range(n) if (full >> i) & 1))
            return
        gen_right(idx + 1, counts, m, f, mask)
        cl = classes[idx]
        if counts[cl] < cc[cl]:
            counts[cl] += 1
            gen_right(idx + 1, counts, m + masses[idx], f + fluxes[idx], mask | (1 << idx))
            counts[cl] -= 1

    gen_right(half, [0] * nc, 0, 0, 0)
    if not found:
        raise RuntimeError("No solution found in Twofold Inventory")
    return ",".join(found[0])

def solve_latent_channel(obs):
    j = obs[0]["json"]
    states = j["states"]
    S = len(states)
    tc = j["transition_cost"]
    ec = j["emission_cost"]
    start = j["start"]
    term = j["terminal"]
    ob_seq = j["observations"]
    T = len(ob_seq)
    INF = 10**18

    # Backward DP: dp[t][s] = min cost to complete steps t+1..T-1 given state at step t is s
    dp = [[INF] * S for _ in range(T)]
    dp[T - 1][term] = 0
    for t in range(T - 2, -1, -1):
        nxt_o = ob_seq[t + 1]
        for s in range(S):
            best = INF
            for ns in range(S):
                val = tc[s][ns] + ec[ns][nxt_o] + dp[t + 1][ns]
                if val < best:
                    best = val
            dp[t][s] = best

    # Choose step 0 state (minimizing tc[start][s] + ec[s][ob[0]] + dp[0][s])
    o0 = ob_seq[0]
    best_cost = INF
    best_s = 0
    for s in range(S):
        val = tc[start][s] + ec[s][o0] + dp[0][s]
        if val < best_cost:
            best_cost = val
            best_s = s
    path = [best_s]
    cur = best_s
    for t in range(T - 1):
        nxt_o = ob_seq[t + 1]
        want = dp[t][cur]
        for ns in range(S):
            if tc[cur][ns] + ec[ns][nxt_o] + dp[t + 1][ns] == want:
                path.append(ns)
                cur = ns
                break
    return f"{best_cost}|{''.join(states[s] for s in path)}"

def solve_triangular_function(obs):
    j = obs[0]["json"]
    w = j["width"]
    probes = j["probes"]
    target = j["target"]

    def gf2_check_consistent(rows, n_cols):
        # rows: list of [mask, rhs]
        piv_row = {}
        r = 0
        rows = [row[:] for row in rows]
        for c in range(n_cols):
            bit = 1 << c
            piv = None
            for i in range(r, len(rows)):
                if rows[i][0] & bit:
                    piv = i
                    break
            if piv is None:
                continue
            rows[r], rows[piv] = rows[piv], rows[r]
            pm, pr = rows[r]
            for i in range(len(rows)):
                if i != r and (rows[i][0] & bit):
                    rows[i][0] ^= pm
                    rows[i][1] ^= pr
            piv_row[c] = r
            r += 1
        for i in range(r, len(rows)):
            if rows[i][1]:
                return None
        if len(piv_row) != n_cols:
            return None
        sol = 0
        for c in range(n_cols):
            if rows[piv_row[c]][1]:
                sol |= (1 << c)
        return sol

    # For each bit i, recover (const_and_lin_mask, a, b)
    funcs = []
    for i in range(w):
        low_mask = (1 << i) - 1
        n_cols = i + 1  # bits 0..i-1 + const bit at index i
        const_bit = 1 << i
        base_rows = [[(x & low_mask) | const_bit, ((x ^ y) >> i) & 1] for x, y in probes]
        if i < 2:
            sol = gf2_check_consistent(base_rows, n_cols)
            if sol is None:
                raise RuntimeError(f"Could not solve bit {i} in Triangular Function")
            funcs.append((sol, None, None))
        else:
            found = None
            for a in range(i):
                for b in range(a + 1, i):
                    rows = [[base_rows[k][0], base_rows[k][1] ^ (((probes[k][0] >> a) & 1) & ((probes[k][0] >> b) & 1))] for k in range(len(probes))]
                    sol = gf2_check_consistent(rows, n_cols)
                    if sol is not None:
                        found = (sol, a, b)
                        break
                if found is not None:
                    break
            if found is None:
                raise RuntimeError(f"Could not solve bit {i} in Triangular Function")
            funcs.append(found)

    raw = bytearray()
    for y in target:
        x = 0
        for i in range(w):
            sol, a, b = funcs[i]
            val = ((y >> i) & 1) ^ ((x | (1 << i)) & sol).bit_count() & 1
            if a is not None:
                val ^= ((x >> a) & 1) & ((x >> b) & 1)
            if val:
                x |= (1 << i)
        raw.extend(x.to_bytes(3, "little"))
    while raw and raw[-1] == 0:
        raw.pop()
    msg = raw.decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Triangular Function: {msg!r}")
    return msg

def solve_frozen_recurrence(obs):
    j = obs[0]["json"]
    p = j["modulus"]
    order = j["order"]
    traces = j["traces"]
    rng = random.Random(42)

    # First post-seed element at index `order` is clean with prob 6/7
    coeffs = None
    for _ in range(5000):
        samp = rng.sample(traces, order)
        # newest-first: t[order-1], t[order-2], ..., t[0]
        A = [[t[order - 1 - k] for k in range(order)] for t in samp]
        b = [t[order] for t in samp]
        sol = gauss_mod_p(A, b, p)
        if sol is None:
            continue
        # Verify: every trace has at most 1 mismatch in its post-seed rollout
        ok = True
        for t in traces:
            buf = t[:order]
            bad = 0
            for idx in range(order, len(t)):
                nxt = sum(sol[k] * buf[-1 - k] for k in range(order)) % p
                if nxt != t[idx]:
                    bad += 1
                    if bad > 1:
                        ok = False
                        break
                buf.append(nxt)
            if not ok:
                break
        if ok:
            coeffs = sol
            break
    if coeffs is None:
        raise RuntimeError("Could not solve Frozen Recurrence")
    buf = list(j["terminal_seed"])
    fc = j["forecast_count"]
    out = []
    for _ in range(fc):
        nxt = sum(coeffs[k] * buf[-1 - k] for k in range(order)) % p
        out.append(nxt)
        buf.append(nxt)
    return f"{','.join(map(str, coeffs))}|{','.join(map(str, out))}"

def solve_interaction_ghost(obs):
    j = obs[0]["json"]
    d = j["features"]
    bound = j["bound"]
    corrupt = j["corrupt_rows"]
    rows = j["rows"]
    P = 1000000007
    rng = random.Random(42)
    k = d + 2  # intercept + d linear + 1 interaction

    for i in range(d):
        for jj in range(i + 1, d):
            for _ in range(800):
                samp = rng.sample(rows, k)
                M = [[1] + r["features"] + [r["features"][i] * r["features"][jj]] for r in samp]
                rhs = [r["output"] % P for r in samp]
                sol = gauss_mod_p(M, rhs, P)
                if sol is None:
                    continue
                coeffs = [v - P if v > P // 2 else v for v in sol]
                if coeffs[-1] == 0 or any(abs(c) > bound for c in coeffs):
                    continue
                bad = []
                for r in rows:
                    f = r["features"]
                    pred = coeffs[0] + sum(coeffs[t + 1] * f[t] for t in range(d)) + coeffs[-1] * f[i] * f[jj]
                    if pred != r["output"]:
                        bad.append(r["id"])
                if len(bad) == corrupt:
                    bad.sort()
                    return f"{i},{jj}|{','.join(map(str, coeffs))}|{','.join(bad)}"
    raise RuntimeError("Could not solve Interaction Ghost")

def solve_root_register(obs):
    j = obs[0]["json"]
    p = j["p"]
    coeffs = j["coefficients"]
    # Try constant-first first, then highest-first if not 9 roots
    def find_roots(cs):
        deg = len(cs) - 1
        # Check if cs is constant-first (monic means cs[-1] == 1)
        rc = list(reversed(cs))
        roots = []
        for x in range(p):
            acc = rc[0]
            for c in rc[1:]:
                acc = (acc * x + c) % p
            if acc == 0:
                roots.append(x)
                if len(roots) == deg:
                    break
        return roots
    cs = coeffs if coeffs[-1] == 1 else list(reversed(coeffs))
    roots = find_roots(cs)
    ans = ",".join(map(str, sorted(roots)))
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Root Register: {ans}")
    return ans

def solve_parity_cathedral(obs):
    j = obs[0]["json"]
    p = j["modulus"]
    deg = j["degree_each"]
    bad_n = j["bad_pairs"]
    pts = [(r["x"], r["unordered_pair"][0] % p, r["unordered_pair"][1] % p) for r in j["rows"] if r["unordered_pair"] is not None]
    k = deg + 1
    rng = random.Random(42)

    S = None
    good_pts = None
    bad_xs = None
    for _ in range(10000):
        samp = rng.sample(pts, k)
        A = [[pow(x, i, p) for i in range(k)] for x, y1, y2 in samp]
        bvec = [(y1 + y2) % p for x, y1, y2 in samp]
        sol = gauss_mod_p(A, bvec, p)
        if sol is None:
            continue
        gp = []
        bx = []
        for pt in pts:
            x, y1, y2 = pt
            if poly_eval(sol, x, p) == (y1 + y2) % p:
                gp.append(pt)
            else:
                bx.append(x)
        if len(bx) == bad_n:
            S = sol
            good_pts = gp
            bad_xs = sorted(bx)
            break
    if S is None:
        raise RuntimeError("Could not find sum poly in Parity Cathedral")

    f = None
    for _ in range(50000):
        samp = rng.sample(good_pts, k)
        A = [[pow(x, i, p) for i in range(k)] for x, y1, y2 in samp]
        bvec = [y1 if rng.random() < 0.5 else y2 for x, y1, y2 in samp]
        sol = gauss_mod_p(A, bvec, p)
        if sol is None:
            continue
        if all(poly_eval(sol, x, p) in (y1, y2) for x, y1, y2 in good_pts):
            f = sol
            break
    if f is None:
        raise RuntimeError("Could not find factor poly in Parity Cathedral")
    g = [(S[i] - f[i]) % p for i in range(k)]
    v1, v2 = sorted([f, g])
    return f"{','.join(map(str, v1))}|{','.join(map(str, v2))}|{','.join(map(str, bad_xs))}"

def solve_postfix_scriptorium(obs):
    import itertools
    j = obs[0]["json"]
    tags = sorted(j["operators"])
    faults = j["faults"]
    cal = j["calibration"]
    target_ok = len(cal) - faults
    OPS = ["ADD", "SUB", "MUL", "XOR", "ROL", "MIX"]

    def apply_op(name, a, b):
        if name == "ADD": return (a + b) & 0xff
        if name == "SUB": return (a - b) & 0xff
        if name == "MUL": return (a * b) & 0xff
        if name == "XOR": return a ^ b
        if name == "ROL":
            s = b & 7
            return ((a << s) | (a >> (8 - s))) & 0xff if s else a
        if name == "MIX": return (3 * a + 5 * b) & 0xff

    def eval_expr(expr, mapping):
        st = []
        for tok in expr:
            if isinstance(tok, int):
                st.append(tok & 0xff)
            else:
                b = st.pop()
                a = st.pop()
                st.append(apply_op(mapping[tok], a, b))
        return st[0]

    found = None
    for p_ops in itertools.permutations(OPS):
        mapping = dict(zip(tags, p_ops))
        ok = 0
        for row in cal:
            if eval_expr(row["expression"], mapping) == row["result"]:
                ok += 1
        if ok == target_ok:
            found = mapping
            break
    if found is None:
        raise RuntimeError("Could not solve Postfix Scriptorium")
    msg_b = bytes(eval_expr(expr, found) for expr in j["program"])
    if (zlib.crc32(msg_b) & 0xffffffff) != j["crc32"]:
        raise RuntimeError("CRC32 mismatch in Postfix Scriptorium")
    op_str = ",".join(f"{t}:{found[t]}" for t in tags)
    return f"{msg_b.decode('ascii')}|{op_str}"

def solve_matching_vault(obs):
    from collections import Counter
    left = next(o["json"] for o in obs if o["name"] == "left-register.json")
    right = next(o["json"] for o in obs if o["name"] == "right-register.json")
    lrecs = left["records"]
    rrecs = right["records"]
    d = len(lrecs[0]["signature"])

    # Infer (ci, sign, offset) for each right channel rj
    # True (ci, sign, offset) will match ~18-23 (left, right) pairs!
    axis_map = []
    for rj in range(d):
        best = (-1, 0, 0, 0)
        for ci in range(d):
            for s in (1, -1):
                cnt = Counter()
                for lr in lrecs:
                    lv = lr["signature"][ci]
                    for rr in rrecs:
                        cnt[rr["signature"][rj] - s * lv] += 1
                off, hits = cnt.most_common(1)[0]
                if hits > best[0]:
                    best = (hits, ci, s, off)
        axis_map.append((best[1], best[2], best[3]))

    # Match each left record to unique right record agreeing on >= 4 channels
    pairs = []
    for lr in lrecs:
        lsig = lr["signature"]
        matches = []
        for rr in rrecs:
            rsig = rr["signature"]
            ok = sum(1 for rj in range(d) if (lambda ci, s, off: s * lsig[ci] + off == rsig[rj])(*axis_map[rj]))
            if ok >= d - 1:
                matches.append((ok, rr["id"]))
        if not matches:
            raise RuntimeError(f"No match found for {lr['id']} in Matching Vault")
        matches.sort(reverse=True)
        pairs.append((lr["id"], matches[0][1]))
    pairs.sort()
    return ",".join(f"{lid}:{rid}" for lid, rid in pairs)

def solve_network_projection(obs):
    from collections import Counter
    j = obs[0]["json"]
    nodes = j["nodes"]
    n = len(nodes)
    max_bad = j["max_corrupt_per_channel"]

    # 1. Recover export perm: exported[ei] == canon[perm[ei]]
    perm = []
    for ei in range(n):
        cnt = Counter()
        for canon, exp in j["label_calibration"]:
            for ci in range(n):
                if canon[ci] == exp[ei]:
                    cnt[ci] += 1
        perm.append(cnt.most_common(1)[0][0])

    # 2. Unpermute probe measurements
    probes = j["probe_tests"]
    P = 1000000007
    rng = random.Random(42)
    adj_rows = []
    for v in range(n):
        ei = perm.index(v)
        ys = [pt["measured"][ei] for pt in probes]
        xs = [pt["probe"] for pt in probes]
        other_cols = [c for c in range(n) if c != v]
        found = None
        for _ in range(5000):
            idxs = rng.sample(range(len(probes)), len(other_cols))
            M = [[xs[i][c] for c in other_cols] for i in idxs]
            rhs = [ys[i] % P for i in idxs]
            sol = gauss_mod_p(M, rhs, P)
            if sol is None:
                continue
            if any(val not in (0, 1) for val in sol):
                continue
            bad = sum(1 for i in range(len(probes)) if sum(xs[i][other_cols[k]] * sol[k] for k in range(len(other_cols))) != ys[i])
            if bad <= max_bad:
                row = [0] * n
                for k, c in enumerate(other_cols):
                    row[c] = sol[k]
                found = row
                break
        if found is None:
            raise RuntimeError(f"Could not recover neighbors for vertex {v} in Network Projection")
        adj_rows.append(found)

    edges = []
    for i in range(n):
        for jj in range(i + 1, n):
            if adj_rows[i][jj] == 1:
                edges.append(f"{nodes[i]}>{nodes[jj]}")
    edges.sort()
    return f"{','.join(edges)}|{','.join(map(str, perm))}"

def solve_congruence_matrix(obs):
    j = obs[0]["json"]
    rng = random.Random(42)
    vec = [0] * 5
    mod = 1
    for tbl in j["tables"]:
        p = tbl["p"]
        rows = tbl["rows"]
        n = len(rows[0]) - 1
        found = None
        for _ in range(5000):
            samp = rng.sample(rows, n)
            A = [r[:n] for r in samp]
            b = [r[n] for r in samp]
            sol = gauss_mod_p(A, b, p)
            if sol is None:
                continue
            bad = sum(1 for r in rows if sum(r[i] * sol[i] for i in range(n)) % p != r[n] % p)
            if bad == 3:
                found = sol
                break
        if found is None:
            raise RuntimeError(f"Could not solve Congruence Matrix table p={p}")
        inv = pow(mod, -1, p)
        for i in range(n):
            k = ((found[i] - vec[i]) * inv) % p
            vec[i] += mod * k
        mod *= p
    ans = ",".join(map(str, vec))
    if "answer_sha256" in j:
        got = hashlib.sha256(ans.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Congruence Matrix: {ans}")
    return ans

def solve_archive_of_echoes(obs):
    import base64
    from collections import defaultdict
    card = next(o["json"] for o in obs if o["name"] == "directory-card.json")
    nblocks = card["blocks"]
    term_crc = card["terminal_crc32"]
    want_sha = card["archive_sha256"]

    # Map (ordinal, parent_tag) -> list of (plaintext_bytes, crc)
    by_key = defaultdict(list)

    def try_decode(raw, rev):
        if len(raw) < 8:
            return None
        if rev == "A":
            parent_tag, ordinal, plen, crc = struct.unpack("<BBHI", raw[:8])
        else:
            crc, ordinal, parent_tag, plen = struct.unpack(">IBBH", raw[:8])
        payload = raw[8:]
        if len(payload) != plen or plen % 2 != 0:
            return None
        w = (parent_tag ^ (ordinal * 29)) & 0xff
        dec = bytes(b ^ w for b in payload)
        exp = bytearray()
        for i in range(0, len(dec), 2):
            if rev == "A":
                cnt, val = dec[i], dec[i + 1]
            else:
                val, cnt = dec[i], dec[i + 1]
            if cnt == 0:
                return None
            exp.extend([val] * cnt)
        # Undo XOR-delta
        pt = bytearray(len(exp))
        prev = 0
        for i, d in enumerate(exp):
            b = d ^ prev
            pt[i] = b
            prev = b
        pt_b = bytes(pt)
        if (zlib.crc32(pt_b) & 0xffffffff) == crc:
            return (ordinal, parent_tag, pt_b, crc)
        return None

    for o in obs:
        if "base64" not in o:
            continue
        raw = base64.b64decode(o["base64"])
        for rev in ("A", "B"):
            res = try_decode(raw, rev)
            if res is not None:
                ordinal, parent_tag, pt_b, crc = res
                key = (ordinal, parent_tag)
                item = (pt_b, crc)
                if item not in by_key[key]:
                    by_key[key].append(item)

    def dfs(pos, parent_tag, prev_crc, acc):
        if pos == nblocks:
            if prev_crc != term_crc:
                return None
            full = b"".join(acc)
            if hashlib.sha256(full).hexdigest() == want_sha:
                return full.decode("ascii")
            return None
        for pt_b, crc in by_key.get((pos % 8, parent_tag), []):
            acc.append(pt_b)
            res = dfs(pos + 1, crc & 0xff, crc, acc)
            if res is not None:
                return res
            acc.pop()
        return None

    ans = dfs(0, 0, 0, [])
    if ans is None:
        raise RuntimeError("Could not chain fragments in Archive of Echoes")
    return ans

def solve_ivory_mosaic(obs):
    j = obs[0]["json"]
    N = j["size"]
    half = N // 2
    rows_clue = j["rows"]
    cols_clue = j["columns"]
    quad_want = j["quadrants"]  # [TL, TR, BL, BR]
    diag_main_want, diag_anti_want = j["diagonals"]

    def expand_runs(clue):
        runs = clue["runs"]
        total = clue["total"]
        nulls = [i for i, v in enumerate(runs) if v is None]
        if not nulls:
            return [tuple(runs)]
        rem = total - sum(v for v in runs if v is not None)
        if len(nulls) == 1:
            r = list(runs)
            r[nulls[0]] = rem
            return [tuple(r)]
        res = []
        def gen(idx, left, cur):
            if idx == len(nulls) - 1:
                if left >= 1:
                    r = list(cur)
                    r[nulls[idx]] = left
                    res.append(tuple(r))
                return
            for v in range(1, left - (len(nulls) - 1 - idx) + 1):
                cur[nulls[idx]] = v
                gen(idx + 1, left - v, cur)
        gen(0, rem, list(runs))
        return res

    # Fast line propagator for a single concrete run tuple using bitmasks
    def propagate_line_concrete(runs, must1, must0):
        k = len(runs)
        if k == 0:
            return (0, (1 << N) - 1) if must1 == 0 else None
        # suffix min lengths: min cells needed for runs[i:] including separating gaps
        suf = [0] * (k + 1)
        for i in range(k - 1, -1, -1):
            suf[i] = runs[i] + (1 + suf[i + 1] if i < k - 1 else 0)
        if suf[0] > N:
            return None

        # Forward reachability: can_reach[pos][ri] = True if runs[0..ri-1] fit in [0..pos-1]
        # (with required separator after run ri-1 if ri < k)
        # Simpler: memoized DP from right: ok(pos, ri) = True if runs[ri:] fit in [pos..N-1]
        memo = {}
        def can_fit(pos, ri):
            if ri == k:
                # remaining cells must all be able to be 0 (no must1 from pos..N-1)
                rem_mask = ((1 << N) - 1) ^ ((1 << pos) - 1) if pos < N else 0
                return (must1 & rem_mask) == 0
            if pos + suf[ri] > N:
                return False
            key = (pos, ri)
            if key in memo:
                return memo[key]
            rl = runs[ri]
            ans = False
            # Option 1: place run ri at pos (if no must0 in [pos, pos+rl) and cell pos+rl is not must1)
            run_mask = ((1 << rl) - 1) << pos
            if (must0 & run_mask) == 0:
                if ri == k - 1:
                    if can_fit(pos + rl, ri + 1):
                        ans = True
                else:
                    if pos + rl < N and not ((must1 >> (pos + rl)) & 1):
                        if can_fit(pos + rl + 1, ri + 1):
                            ans = True
            # Option 2: cell pos is empty (if not must1)
            if not ans and not ((must1 >> pos) & 1):
                if can_fit(pos + 1, ri):
                    ans = True
            memo[key] = ans
            return ans

        if not can_fit(0, 0):
            return None

        # Compute union of cells that can be 1 and cells that can be 0
        # Forward state: reach[pos][ri]
        reach = [0] * (N + 2)  # bitmask of ri reachable at pos
        reach[0] = 1
        can1 = 0
        can0 = 0
        for pos in range(N + 1):
            rm = reach[pos]
            if not rm:
                continue
            for ri in range(k + 1):
                if not ((rm >> ri) & 1):
                    continue
                if ri == k:
                    if pos < N and can_fit(pos, ri):
                        rem_mask = ((1 << N) - 1) ^ ((1 << pos) - 1)
                        can0 |= rem_mask
                    continue
                if pos >= N or pos + suf[ri] > N:
                    continue
                rl = runs[ri]
                run_mask = ((1 << rl) - 1) << pos
                if (must0 & run_mask) == 0:
                    if ri == k - 1:
                        if can_fit(pos + rl, ri + 1):
                            can1 |= run_mask
                            reach[pos + rl] |= (1 << (ri + 1))
                    else:
                        if pos + rl < N and not ((must1 >> (pos + rl)) & 1):
                            if can_fit(pos + rl + 1, ri + 1):
                                can1 |= run_mask
                                can0 |= (1 << (pos + rl))
                                reach[pos + rl + 1] |= (1 << (ri + 1))
                if not ((must1 >> pos) & 1) and can_fit(pos + 1, ri):
                    can0 |= (1 << pos)
                    reach[pos + 1] |= (1 << ri)
        return (can1, can0)

    def propagate_line_multi(run_opts, must1, must0):
        u1 = 0
        u0 = 0
        valid_opts = []
        for runs in run_opts:
            res = propagate_line_concrete(runs, must1, must0)
            if res is not None:
                c1, c0 = res
                u1 |= c1
                u0 |= c0
                valid_opts.append(runs)
        if not valid_opts:
            return None
        full = (1 << N) - 1
        new_m1 = full & ~u0
        new_m0 = full & ~u1
        return new_m1, new_m0, valid_opts

    row_opts0 = [expand_runs(rc) for rc in rows_clue]
    col_opts0 = [expand_runs(cc) for cc in cols_clue]
    row_tot = [rc["total"] for rc in rows_clue]
    col_tot = [cc["total"] for cc in cols_clue]
    full = (1 << N) - 1

    def check_counts(r1, r0):
        # Quadrant and diagonal bounds
        q1 = [0, 0, 0, 0]
        qu = [0, 0, 0, 0]
        lo_mask = (1 << half) - 1
        hi_mask = full ^ lo_mask
        for r in range(N):
            qr = 0 if r < half else 2
            m1, m0 = r1[r], r0[r]
            unk = full & ~(m1 | m0)
            q1[qr] += (m1 & lo_mask).bit_count()
            qu[qr] += (unk & lo_mask).bit_count()
            q1[qr + 1] += (m1 & hi_mask).bit_count()
            qu[qr + 1] += (unk & hi_mask).bit_count()
        for qi in range(4):
            if q1[qi] > quad_want[qi] or q1[qi] + qu[qi] < quad_want[qi]:
                return False
        dm1 = dmu = da1 = dau = 0
        for i in range(N):
            if (r1[i] >> i) & 1: dm1 += 1
            elif not ((r0[i] >> i) & 1): dmu += 1
            ai = N - 1 - i
            if (r1[i] >> ai) & 1: da1 += 1
            elif not ((r0[i] >> ai) & 1): dau += 1
        if dm1 > diag_main_want or dm1 + dmu < diag_main_want:
            return False
        if da1 > diag_anti_want or da1 + dau < diag_anti_want:
            return False
        return True

    def propagate(r1, r0, ropts, copts):
        r1 = r1[:]
        r0 = r0[:]
        ropts = [list(x) for x in ropts]
        copts = [list(x) for x in copts]
        changed = True
        while changed:
            changed = False
            for r in range(N):
                res = propagate_line_multi(ropts[r], r1[r], r0[r])
                if res is None:
                    return None
                nm1, nm0, nopts = res
                if nm1 & nm0:
                    return None
                if nm1 != r1[r] or nm0 != r0[r] or len(nopts) != len(ropts[r]):
                    r1[r] = nm1
                    r0[r] = nm0
                    ropts[r] = nopts
                    changed = True
            if not check_counts(r1, r0):
                return None
            # Sync cols from rows and propagate cols
            for c in range(N):
                cm1 = cm0 = 0
                for r in range(N):
                    if (r1[r] >> c) & 1: cm1 |= (1 << r)
                    if (r0[r] >> c) & 1: cm0 |= (1 << r)
                res = propagate_line_multi(copts[c], cm1, cm0)
                if res is None:
                    return None
                nm1, nm0, nopts = res
                if nm1 & nm0:
                    return None
                if len(nopts) != len(copts[c]):
                    copts[c] = nopts
                    changed = True
                if nm1 != cm1 or nm0 != cm0:
                    changed = True
                    diff1 = nm1 ^ cm1
                    diff0 = nm0 ^ cm0
                    for r in range(N):
                        if (diff1 >> r) & 1:
                            r1[r] |= (1 << c)
                        if (diff0 >> r) & 1:
                            r0[r] |= (1 << c)
                        if r1[r] & r0[r]:
                            return None
        return r1, r0, ropts, copts

    def solve(r1, r0, ropts, copts):
        res = propagate(r1, r0, ropts, copts)
        if res is None:
            return None
        r1, r0, ropts, copts = res
        # Check if solved
        unk_cells = []
        for r in range(N):
            unk = full & ~(r1[r] | r0[r])
            if unk:
                unk_cells.append((unk.bit_count(), r, unk))
        if not unk_cells:
            return r1
        # Pick row with fewest unknowns and branch on its first unknown cell
        unk_cells.sort()
        _, br, bunk = unk_cells[0]
        bc = (bunk & -bunk).bit_length() - 1
        bit = 1 << bc
        for val in (1, 0):
            nr1 = r1[:]
            nr0 = r0[:]
            if val == 1:
                nr1[br] |= bit
            else:
                nr0[br] |= bit
            ans = solve(nr1, nr0, ropts, copts)
            if ans is not None:
                return ans
        return None

    sol = solve([0] * N, [0] * N, row_opts0, col_opts0)
    if sol is None:
        raise RuntimeError("No solution found in Ivory Mosaic")
    out = []
    for r in range(N):
        for c in range(N):
            out.append("1" if (sol[r] >> c) & 1 else "0")
    return "".join(out)

def solve_projective_alphabet(obs):
    j = obs[0]["json"]
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    rng = random.Random(42)

    def nullvec_3x4(M, p):
        # Row-reduce 3x4 mod p to find a nonzero vector v with M*v = 0
        A = [row[:] for row in M]
        pivs = []
        r = 0
        for c in range(4):
            piv = None
            for i in range(r, 3):
                if A[i][c] % p != 0:
                    piv = i
                    break
            if piv is None:
                continue
            A[r], A[piv] = A[piv], A[r]
            inv = pow(A[r][c], p - 2, p)
            A[r] = [(v * inv) % p for v in A[r]]
            for i in range(3):
                if i != r and A[i][c] != 0:
                    fac = A[i][c]
                    A[i] = [(A[i][k] - fac * A[r][k]) % p for k in range(4)]
            pivs.append(c)
            r += 1
        if len(pivs) != 3:
            return None
        free_c = [c for c in range(4) if c not in pivs][0]
        v = [0] * 4
        v[free_c] = 1
        for i, pc in enumerate(pivs):
            v[pc] = (-A[i][free_c]) % p
        return v

    def mob_eval(abcd, x):
        a, b, c, d = abcd
        if x == p:
            return p if c == 0 else (a * pow(c, p - 2, p)) % p
        den = (c * x + d) % p
        if den == 0:
            return p
        return ((a * x + b) * pow(den, p - 2, p)) % p

    def mob_inv(abcd, y):
        a, b, c, d = abcd
        return mob_eval((d, (-b) % p, (-c) % p, a), y)

    found = None
    for _ in range(10000):
        samp = rng.sample(probes, 3)
        M = []
        for x, y in samp:
            if y == p:
                M.append([0, 0, x % p, 1])
            elif x == p:
                M.append([1, 0, (-y) % p, 0])
            else:
                M.append([x % p, 1, (-y * x) % p, (-y) % p])
        v = nullvec_3x4(M, p)
        if v is None:
            continue
        a, b, c, d = v
        if (a * d - b * c) % p == 0:
            continue
        ok = sum(1 for x, y in probes if mob_eval(v, x) == y)
        if ok >= len(probes) - 10:
            found = v
            break
    if found is None:
        raise RuntimeError("Could not solve Projective Alphabet")
    msg = bytes(mob_inv(found, y) for y in target).decode("ascii")
    if "answer_sha256" in j:
        got = hashlib.sha256(msg.encode()).hexdigest()
        if got != j["answer_sha256"]:
            raise RuntimeError(f"SHA256 mismatch in Projective Alphabet: {msg!r}")
    return msg

SOLVERS = {
    "Rational Refraction": solve_rational_refraction,
    "Circular Multiplication": solve_circular_multiplication,
    "Field of Mirrors": solve_field_of_mirrors,
    "Fractional Press": solve_fractional_press,
    "Clockwork Oracle: Scrambled Register Bus": solve_clockwork_oracle,
    "Interference Spectrum": solve_interference_spectrum,
    "Unwritten Parities": solve_unwritten_parities,
    "Affine Transport": solve_affine_transport,
    "Stripe Morgue": solve_stripe_morgue,
    "Coupled Placement": solve_coupled_placement,
    "Reversible Loom": solve_reversible_loom,
    "Serial Operators": solve_serial_operators,
    "Residue Mirror": solve_residue_mirror,
    "Unglossed Register": solve_unglossed_register,
    "Feedback Alphabet": solve_feedback_alphabet,
    "Reordered Alphabet": solve_reordered_alphabet,
    "Carry Cipher": solve_carry_cipher,
    "State Echo": solve_state_echo,
    "Serpentine Film": solve_serpentine_film,
    "Two Half-Rounds": solve_two_half_rounds,
    "Lane Permutation": solve_lane_permutation,
    "Numbered Shares": solve_numbered_shares,
    "Resonance Kernel": solve_resonance_kernel,
    "Quiet Carrier: Overlapping Frames": solve_quiet_carrier,
    "Differential Stream": solve_differential_stream,
    "Erased Stripes": solve_erased_stripes,
    "Split Codeword": solve_split_codeword,
    "Nonlinear Parity": solve_nonlinear_parity,
    "Feedback Cell": solve_feedback_cell,
    "Adjacent Powers": solve_adjacent_powers,
    "Integer Lifts": solve_integer_lifts,
    "Trellis Echo": solve_trellis_echo,
    "Column Cipher": solve_column_cipher,
    "Locked Circuit: Clockwork Labyrinth": solve_clockwork_labyrinth,
    "Phase Mesh": solve_phase_mesh,
    "Subset Transcript": solve_subset_transcript,
    "Exponent Ledger": solve_exponent_ledger,
    "Transposed Bitplanes": solve_transposed_bitplanes,
    "Scarred Inscription": solve_scarred_inscription,
    "Broken Telegraph: Lost Codebook": solve_broken_telegraph,
    "Composite Register": solve_composite_register,
    "Sheared Codebook": solve_sheared_codebook,
    "Packed Oracle": solve_packed_oracle,
    "Rotated Bit Bus": solve_rotated_bit_bus,
    "Ghost Instrument: Coupled Sensors": solve_ghost_instrument,
    "Mixed Radix": solve_mixed_radix,
    "State Bus": solve_state_bus,
    "Binary Lattice": solve_binary_lattice,
    "Prism Matrix": solve_prism_matrix,
    "Cipher Cages": solve_cipher_cages,
    "Sable Grammar: Fractured Dialects": solve_sable_grammar,
    "Fragmented Seating": solve_fragmented_seating,
    "Projection Calc": solve_projection_calc,
    "Weighted Syntax": solve_weighted_syntax,
    "Glass Orchard: False Plates": solve_glass_orchard,
    "Residue Chronicle": solve_residue_chronicle,
    "Textile Codec": solve_textile_codec,
    "Black Pendulum: Phantom Clock": solve_black_pendulum,
    "Sequence Alignment": solve_sequence_alignment,
    "Calibration Film": solve_calibration_film,
    "Twofold Inventory": solve_twofold_inventory,
    "Latent Channel": solve_latent_channel,
    "Triangular Function": solve_triangular_function,
    "Frozen Recurrence": solve_frozen_recurrence,
    "Interaction Ghost": solve_interaction_ghost,
    "Root Register": solve_root_register,
    "Parity Cathedral: Twin Choirs": solve_parity_cathedral,
    "Postfix Scriptorium": solve_postfix_scriptorium,
    "Matching Vault": solve_matching_vault,
    "Network Projection": solve_network_projection,
    "Congruence Matrix": solve_congruence_matrix,
    "Archive of Echoes: Broken Directory": solve_archive_of_echoes,
    "Ivory Mosaic: Missing Runs": solve_ivory_mosaic,
    "Projective Alphabet": solve_projective_alphabet,
}

def main():
    import os
    cache_path = "Ferrite_Cathedral/cache.json"
    cache = {}
    if os.path.exists(cache_path):
        with open(cache_path) as f:
            cache = json.load(f)
    prev = DISPATCH
    for seq in range(1, len(ENTRIES) + 1):
        rec = decrypt_entry(seq, prev)
        if "cryptograms" not in rec:
            print(f"=== TERMINAL / SPECIAL ENTRY {seq} ===")
            print(json.dumps(rec, indent=2))
            return
        skey = str(seq)
        if skey in cache:
            prev = cache[skey]
            print(f"Folio {seq:2d}/{len(ENTRIES)}: CACHED ({[c['record'] for c in rec['cryptograms']]})")
            continue
        answers = []
        for c in rec["cryptograms"]:
            rtype = c["record"]
            if rtype not in SOLVERS:
                print(f"\n[Folio {seq}] NEW RECORD TYPE: {rtype!r}")
                print("SPEC:", c["specification"])
                print("OBS names:", [o["name"] for o in c["observations"]])
                for o in c["observations"]:
                    s = json.dumps(o["json"], indent=2) if "json" in o else str(o)[:500]
                    print(f"--- {o['name']} (len={len(s)}) ---")
                    print(s[:1200])
                print("\nPrevious (to resume):", repr(prev))
                return
            fn = SOLVERS[rtype]
            import inspect
            if len(inspect.signature(fn).parameters) >= 2:
                ans = fn(c["observations"], c["specification"])
            else:
                ans = fn(c["observations"])
            answers.append(ans)
        prev = "\n".join(answers)
        cache[skey] = prev
        with open(cache_path, "w") as f:
            json.dump(cache, f)
        print(f"Folio {seq:2d}/{len(ENTRIES)}: OK ({[c['record'] for c in rec['cryptograms']]})")

if __name__ == "__main__":
    main()
