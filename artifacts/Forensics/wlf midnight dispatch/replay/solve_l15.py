import sys, json, zlib, base64, struct, random, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_gf2(rows_bits, rhs_bits, nvars):
    # rows_bits: list of ints (bitmasks of length nvars), rhs_bits: list of 0/1
    M = [(rows_bits[i] << 1) | rhs_bits[i] for i in range(len(rows_bits))]
    # Gauss-Jordan
    pivs = []
    r = 0
    for col in range(nvars):
        mask = 1 << (col + 1)
        piv = None
        for i in range(r, len(M)):
            if M[i] & mask:
                piv = i
                break
        if piv is None:
            return None
        M[r], M[piv] = M[piv], M[r]
        for i in range(len(M)):
            if i != r and (M[i] & mask):
                M[i] ^= M[r]
        r += 1
    sol = 0
    for i in range(nvars):
        if M[i] & 1:
            sol |= (1 << i)
    return sol

def invert_gf2_matrix(rows, n):
    # rows[i] is n-bit mask of row i
    M = [(rows[i] << n) | (1 << i) for i in range(n)]
    for col in range(n):
        mask = 1 << (col + n)
        piv = None
        for r in range(col, n):
            if M[r] & mask:
                piv = r
                break
        if piv is None:
            raise ValueError("Singular matrix")
        M[col], M[piv] = M[piv], M[col]
        for r in range(n):
            if r != col and (M[r] & mask):
                M[r] ^= M[col]
    return [M[r] & ((1 << n) - 1) for r in range(n)]

def solve_binary_lattice(j):
    print("  bl keys:", list(j.keys()))
    w = j["width"]
    traces = j["traces"]
    rng = random.Random(42)
    A_rows = []
    b_vec = 0
    # Augment x with constant bit at position w
    aug_x = [x | (1 << w) for x, y in traces]
    for obit in range(w):
        best = None
        ys = [(y >> obit) & 1 for x, y in traces]
        for _ in range(300):
            idxs = rng.sample(range(len(traces)), w + 1)
            rb = [aug_x[i] for i in idxs]
            rh = [ys[i] for i in idxs]
            sol = solve_gf2(rb, rh, w + 1)
            if sol is None:
                continue
            matches = sum(1 for i in range(len(traces)) if ((aug_x[i] & sol).bit_count() & 1) == ys[i])
            if best is None or matches > best[0]:
                best = (matches, sol)
            if matches >= len(traces) - 3:
                break
        A_rows.append(best[1] & ((1 << w) - 1))
        if (best[1] >> w) & 1:
            b_vec |= (1 << obit)
    A_inv = invert_gf2_matrix(A_rows, w)
    targets = j.get("capture") or j.get("target") or j.get("blocks") or j.get("encoded")
    out = []
    for y in targets:
        yb = y ^ b_vec
        x = 0
        for r in range(w):
            if (A_inv[r] & yb).bit_count() & 1:
                x |= (1 << r)
        out.append(f"{x:05x}")
    return ",".join(out)

def solve_linear_mod(A, b, p):
    n = len(A)
    M = [row[:] + [b[i] % p] for i, row in enumerate(A)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if M[r][col] % p != 0:
                piv = r
                break
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], p - 2, p)
        M[col] = [(v * inv) % p for v in M[col]]
        for r in range(n):
            if r != col and M[r][col] != 0:
                f = M[r][col]
                M[r] = [(M[r][c] - f * M[col][c]) % p for c in range(n + 1)]
    return [M[r][n] for r in range(n)]

def eval_poly(coeffs, x, p):
    val = 0
    for c in reversed(coeffs):
        val = (val * x + c) % p
    return val

def solve_stripe_morgue(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["rack-card.json"]["json"]
    p = card["field"]
    deg = card["degree"]
    tag_len = card["classification_tag_bytes"]
    ncols = card["value_columns"]
    corrupt_n = card["corrupt_per_group"]

    groups = collections.defaultdict(list)
    for name, o in by_name.items():
        if not name.startswith("shards/"):
            continue
        sid = name.split("/")[1].replace(".bin", "")
        raw = base64.b64decode(o["base64"])
        tag = raw[:tag_len].decode("ascii")
        x = raw[tag_len]
        vals = struct.unpack(f">{ncols}H", raw[tag_len+1:])
        groups[tag].append((sid, x, vals))

    bad_ids = []
    chunks = {}
    rng = random.Random(99)
    for tag, items in sorted(groups.items()):
        # find good shards using col 0
        expected_good = len(items) - corrupt_n
        coeffs0 = None
        for _ in range(1000):
            sample = rng.sample(items, deg + 1)
            A = [[pow(it[1], k, p) for k in range(deg + 1)] for it in sample]
            b = [it[2][0] for it in sample]
            c = solve_linear_mod(A, b, p)
            if c is None:
                continue
            good = [it for it in items if eval_poly(c, it[1], p) == it[2][0]]
            if len(good) == expected_good:
                coeffs0 = c
                break
        assert coeffs0 is not None
        good_items = [it for it in items if eval_poly(coeffs0, it[1], p) == it[2][0]]
        bad = [it[0] for it in items if eval_poly(coeffs0, it[1], p) != it[2][0]]
        assert len(bad) == corrupt_n
        bad_ids.extend(bad)

        # solve all columns using first deg+1 good items
        base = good_items[:deg + 1]
        A = [[pow(it[1], k, p) for k in range(deg + 1)] for it in base]
        rows = [bytearray(ncols) for _ in range(deg + 1)]
        for col in range(ncols):
            b = [it[2][col] for it in base]
            c = solve_linear_mod(A, b, p)
            for it in good_items[deg + 1:]:
                assert eval_poly(c, it[1], p) == it[2][col]
            for r in range(deg + 1):
                rows[r][col] = c[r]
        frame = b"".join(rows)
        cidx, clen = frame[0], frame[1]
        text = frame[2:2+clen]
        crc_recv = struct.unpack(">I", frame[2+clen:2+clen+4])[0]
        assert (zlib.crc32(frame[:2+clen]) & 0xffffffff) == crc_recv
        chunks[cidx] = text.decode("ascii")

    full = "".join(chunks[i] for i in sorted(chunks.keys()))
    bad_ids.sort()
    return f"{full}|{','.join(bad_ids)}"

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw15 = lib.decode_layer_raw(ctrl, archives, 15, state["14"])
recs15 = lib.parse_lnp3(raw15)

a0 = solve_binary_lattice(recs15[0]["observations"][0]["json"])
print("L15 a0:", a0)
a1 = solve_stripe_morgue(recs15[1]["observations"])
print("L15 a1:", a1)

ans15 = a0 + "\n" + a1
raw16 = lib.decode_layer_raw(ctrl, archives, 16, ans15)
state["15"] = ans15
lib.save_state(state)
recs16 = lib.parse_lnp3(raw16)
print(f"\nLayer 16 decoded! len={len(raw16)}, records={len(recs16)}")
for i, r in enumerate(recs16):
    print(f"--- L16 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
