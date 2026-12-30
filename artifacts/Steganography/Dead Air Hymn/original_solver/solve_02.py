import sys, hashlib, random
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc, gf

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 2, state["prev"]["2"])

# --- Item 0: Numbered Shares ---
o0 = items[0]["observations"][0]["json"]
p = o0["p"]
lookup = {((x*x + 17*x + 9) % p, (x*x*x + 3*x) % p): x for x in range(1, 101)}
pts = []
for f1, f2, y in o0["shares"]:
    x = lookup[(f1 % p, f2 % p)]
    pts.append((x, y % p))
P, bad = gf.berlekamp_welch(pts, 11, 9, p)
ans0 = ",".join(str(c) for c in P)
sha = hashlib.sha256(ans0.encode()).hexdigest()
print("Item 0:", ans0, "bad=", len(bad), "sha_match=", sha == o0["answer_sha256"])
assert sha == o0["answer_sha256"]

# --- Item 1: Rational Refraction ---
o1 = items[1]["observations"][0]["json"]
p1 = o1["prime"]
nd, dd = o1["numerator_degree"], o1["denominator_degree"]
faults = o1["faults"]
rows = [(r[0] % p1, r[1] % p1) for r in o1["rows"]]

rng = random.Random(123)
ans1 = None
k_need = nd + 1 + dd
for trial in range(5000):
    sub = rng.sample(rows, k_need)
    A = []
    b = []
    for x, y in sub:
        row = [pow(x, k, p1) for k in range(nd + 1)]
        for k in range(dd):
            row.append((-y * pow(x, k, p1)) % p1)
        A.append(row)
        b.append((y * pow(x, dd, p1)) % p1)
    sol = gf.gauss_solve(A, b, p1)
    if sol is None:
        continue
    N = sol[:nd+1]
    D = sol[nd+1:] + [1]
    bad_x = []
    ok = True
    for x, y in rows:
        dv = gf.poly_eval(D, x, p1)
        if dv == 0:
            ok = False
            break
        if (gf.poly_eval(N, x, p1) * pow(dv, p1 - 2, p1)) % p1 != y:
            bad_x.append(x)
    if ok and len(bad_x) == faults:
        bad_x.sort()
        ans1 = ",".join(str(c) for c in N) + "|" + ",".join(str(c) for c in D) + "|" + ",".join(str(x) for x in bad_x)
        print(f"Item 1 found in {trial+1} trials:", ans1)
        break

assert ans1 is not None
nxt = arc.record_answer(recs, 2, [ans0, ans1])
print("SUCCESS! Record 3 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
