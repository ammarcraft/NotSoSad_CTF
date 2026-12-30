import sys, json, base64, struct, hashlib, random
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_bitplanes(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["card.json"]["json"]
    samples = card["samples"]
    perm = [None] * 8
    pol = [None] * 8
    for o_bit in range(8):
        best = None
        for i_bit in range(8):
            for p in (0, 1):
                matches = sum(1 for a, b in samples if (((a >> i_bit) & 1) ^ p) == ((b >> o_bit) & 1))
                if best is None or matches > best[0]:
                    best = (matches, i_bit, p)
        perm[o_bit], pol[o_bit] = best[1], best[2]
    print(f"  perm={perm}, pol={pol}")
    assert len(set(perm)) == 8

    planes = []
    for k in range(8):
        raw = base64.b64decode(by_name[f"planes/{k}.rle"]["base64"])
        bits = []
        for off in range(0, len(raw), 5):
            bit, cnt = struct.unpack("<BI", raw[off:off+5])
            bits.extend([bit] * cnt)
        planes.append(bits)
    nbytes = card["size"]
    assert all(len(pl) == nbytes for pl in planes), [len(pl) for pl in planes]
    out = bytearray(nbytes)
    for idx in range(nbytes):
        val = 0
        for o_bit in range(8):
            b = planes[o_bit][idx] ^ pol[o_bit]
            val |= (b << perm[o_bit])
        out[idx] = val
    assert hashlib.sha256(out).hexdigest() == card["archive_sha256"]
    return out[256:256+48].decode("ascii")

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

def poly_solve_mod(pts, p):
    n = len(pts)
    A = []
    b = []
    for x, y in pts:
        row = [1]
        for _ in range(1, n):
            row.append((row[-1] * x) % p)
        A.append(row)
        b.append(y % p)
    return solve_linear_mod(A, b, p)

def solve_twin_choirs(j):
    p = j["modulus"]
    deg = j["degree_each"]
    bad_n = j["bad_pairs"]
    rows = [r for r in j["rows"] if r["unordered_pair"] is not None]
    sum_pts = [(r["x"], (r["unordered_pair"][0] + r["unordered_pair"][1]) % p) for r in rows]
    expected_good = len(rows) - bad_n

    rng = random.Random(42)
    S_coeffs = None
    for _ in range(5000):
        sample = rng.sample(sum_pts, deg + 1)
        c = poly_solve_mod(sample, p)
        if c is None:
            continue
        good = sum(1 for x, y in sum_pts if eval_poly(c, x, p) == y)
        if good == expected_good:
            S_coeffs = c
            break
    assert S_coeffs is not None
    good_rows = [r for r in rows if (r["unordered_pair"][0] + r["unordered_pair"][1]) % p == eval_poly(S_coeffs, r["x"], p)]
    bad_xs = sorted(r["x"] for r in rows if (r["unordered_pair"][0] + r["unordered_pair"][1]) % p != eval_poly(S_coeffs, r["x"], p))
    assert len(good_rows) == expected_good and len(bad_xs) == bad_n
    print(f"  found S(x), good={len(good_rows)}, bad_xs={bad_xs}")

    # Pick first deg+1 good rows, fix row 0 assignment, try 2^deg assignments for rows 1..deg
    base = good_rows[:deg + 1]
    for mask in range(1 << deg):
        pts = [(base[0]["x"], base[0]["unordered_pair"][0])]
        for k in range(deg):
            bit = (mask >> k) & 1
            pts.append((base[k + 1]["x"], base[k + 1]["unordered_pair"][bit]))
        P = poly_solve_mod(pts, p)
        if P is None:
            continue
        Q = [(S_coeffs[i] - P[i]) % p for i in range(deg + 1)]
        ok = True
        for r in good_rows:
            x = r["x"]
            pair_got = sorted([eval_poly(P, x, p), eval_poly(Q, x, p)])
            if pair_got != sorted(r["unordered_pair"]):
                ok = False
                break
        if ok:
            v1, v2 = sorted([P, Q])
            return f"{','.join(str(c) for c in v1)}|{','.join(str(c) for c in v2)}|{','.join(str(x) for x in bad_xs)}"
    raise RuntimeError("Failed Twin Choirs")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw13 = lib.decode_layer_raw(ctrl, archives, 13, state["12"])
recs13 = lib.parse_lnp3(raw13)

a0 = solve_bitplanes(recs13[0]["observations"])
print("L13 a0:", a0)
a1 = solve_twin_choirs(recs13[1]["observations"][0]["json"])
print("L13 a1:", a1)

ans13 = a0 + "\n" + a1
raw14 = lib.decode_layer_raw(ctrl, archives, 14, ans13)
state["13"] = ans13
lib.save_state(state)
recs14 = lib.parse_lnp3(raw14)
print(f"\nLayer 14 decoded! len={len(raw14)}, records={len(recs14)}")
for i, r in enumerate(recs14):
    print(f"--- L14 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
