import sys, base64, hashlib, itertools
from collections import Counter
import sympy as sp
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc, gf

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 6, state["prev"]["6"])

# --- Item 0: Field of Mirrors ---
bench = items[0]["observations"][0]["json"]
mirrors = items[0]["observations"][1]["json"]

lo, hi = bench["prime_interval"]
rtests = bench["register_tests"]
rfaults = bench["register_faults"]
p = None
for cand in sp.primerange(lo, hi + 1):
    bad = sum(1 for a, b, c, res in rtests if (a * b + c) % cand != res % cand)
    if bad == rfaults:
        p = int(cand)
        break
print("Prime:", p)

# Tag calibration: tag = (gain * x + bias) % p
tcal = bench["tag_calibration"]
tfaults = bench["tag_faults"]
votes = Counter()
for i in range(len(tcal)):
    x1, t1 = tcal[i]
    for j in range(i + 1, len(tcal)):
        x2, t2 = tcal[j]
        if (x2 - x1) % p == 0:
            continue
        gain = ((t2 - t1) * pow((x2 - x1) % p, p - 2, p)) % p
        if gain == 0:
            continue
        bias = (t1 - gain * x1) % p
        votes[(gain, bias)] += 1
(gain, bias), _ = votes.most_common(1)[0]
bad_tags = sum(1 for x, t in tcal if (gain * x + bias) % p != t % p)
assert bad_tags == tfaults
inv_gain = pow(gain, p - 2, p)
print(f"gain={gain} bias={bias} bad_tags={bad_tags}")

# Mirrors
deg = mirrors["degree"]
cpairs = mirrors["corrupted_pairs"]
rows = []
for row in mirrors["rows"]:
    tag = row["tag"] % p
    x = ((tag - bias) * inv_gain) % p
    y1, y2 = row["pair"][0] % p, row["pair"][1] % p
    rows.append((x, (y1 + y2) % p, (y1 * y2) % p, y1, y2))

S_pts = [(x, s) for x, s, m, y1, y2 in rows]
S, bad_idx = gf.berlekamp_welch(S_pts, deg, cpairs, p)
assert len(bad_idx) == cpairs
bad_set = set(bad_idx)
clean_rows = [rows[i] for i in range(len(rows)) if i not in bad_set]
bad_x = sorted(rows[i][0] for i in bad_idx)
print(f"S recovered, bad_count={len(bad_idx)}")

# Interpolate M(x) of degree 2*deg from clean_rows
M = gf.poly_from_points([(x, m) for x, s, m, _, _ in clean_rows[:2*deg + 1]], 2 * deg, p)
assert all(gf.poly_eval(M, x, p) == m for x, s, m, _, _ in clean_rows)

# Compute D(x) = S(x)^2 - 4*M(x) mod p and take polynomial sqrt over GF(p)
X = sp.Symbol("X")
def to_sympy_poly(coeffs):
    return sp.Poly(sum((c % p) * X**i for i, c in enumerate(coeffs)), X, modulus=p)

Sp = to_sympy_poly(S)
Mp = to_sympy_poly(M)
Dp = Sp**2 - 4 * Mp
facs = Dp.factor_list()
# Every irreducible factor must have even multiplicity
Rp = sp.Poly(1, X, modulus=p)
lead_c = int(facs[0]) % p
# sqrt of lead_c mod p
sr = sp.sqrt_mod(lead_c, p)
assert sr is not None
Rp = sp.Poly(sr, X, modulus=p)
for f, mult in facs[1]:
    assert mult % 2 == 0
    Rp = Rp * (f ** (mult // 2))

# Check P = (S + R)/2, Q = (S - R)/2
inv2 = pow(2, p - 2, p)
def poly_coeffs_len(poly, d):
    cs = [0] * (d + 1)
    for (e,), c in poly.terms():
        cs[e] = int(c) % p
    return cs

P_poly = poly_coeffs_len((Sp + Rp) * inv2, deg)
Q_poly = poly_coeffs_len((Sp - Rp) * inv2, deg)
for x, s, m, y1, y2 in clean_rows:
    assert {gf.poly_eval(P_poly, x, p), gf.poly_eval(Q_poly, x, p)} == {y1, y2}

p1_vec, p2_vec = sorted([P_poly, Q_poly])
ans0 = (
    f"{p},{gain},{bias}|"
    + ",".join(str(c) for c in p1_vec) + "|"
    + ",".join(str(c) for c in p2_vec) + "|"
    + ",".join(str(x) for x in bad_x)
)
print("Item 0 ok, len=", len(ans0))

# --- Item 1: Lane Permutation ---
card = items[1]["observations"][0]["json"]
W = card["width"]
faults = card["faults"]
cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card["calibration"]]

# Each emitted column j is original position perm[j] XOR mask[j]
perm = [-1] * W
mask = [0] * W
for j in range(W):
    best = None
    for src in range(W):
        cnt = Counter(b[j] ^ a[src] for a, b in cal)
        mval, freq = cnt.most_common(1)[0]
        if best is None or freq > best[0]:
            best = (freq, src, mval)
    freq, src, mval = best
    perm[j] = src
    mask[j] = mval
assert sorted(perm) == list(range(W))
bad_cal = 0
for a, b in cal:
    em = bytes(a[perm[j]] ^ mask[j] for j in range(W))
    if em != b:
        bad_cal += 1
assert bad_cal == faults
print("Item 1 perm:", perm, "mask:", [hex(x) for x in mask], "bad_cal:", bad_cal)

lanes_data = [None] * W
for ob in items[1]["observations"][1:]:
    li = int(ob["name"].split("/")[-1].replace(".bin", ""))
    lanes_data[li] = base64.b64decode(ob["base64"])

nwords = len(lanes_data[0])
out = bytearray()
for w in range(nwords):
    orig = [0] * W
    for j in range(W):
        orig[perm[j]] = lanes_data[j][w] ^ mask[j]
    out.extend(orig)

stream = bytes(out[:card["size"]])
sha = hashlib.sha256(stream).hexdigest()
assert sha == card["archive_sha256"], f"sha mismatch {sha}"
ans1 = stream[256:256+48].decode("ascii")
print("Item 1:", ans1)

nxt = arc.record_answer(recs, 6, [ans0, ans1])
print("SUCCESS! Record 7 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
