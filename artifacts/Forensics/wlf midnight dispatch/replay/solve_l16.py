import sys, json, collections, random, math
from fractions import Fraction
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_overlapping(j):
    print("  ov keys:", list(j.keys()))
    N = j.get("source_length") or j.get("length") or 101
    buf = {}
    for start, rot, frag in j["records"]:
        # frag was left-rotated by rot, so original is frag[-rot:] + frag[:-rot]
        orig = frag[-rot:] + frag[:-rot] if rot else list(frag)
        for i, v in enumerate(orig):
            pos = (start + i) % N
            if pos in buf:
                assert buf[pos] == v, f"mismatch at {pos}: {buf[pos]} vs {v}"
            buf[pos] = v
    assert len(buf) == N
    req = j.get("requested") or j.get("indices") or j.get("target")
    return ",".join(str(buf[i]) for i in req)

def fit_quad(pts):
    (x1, y1), (x2, y2), (x3, y3) = pts
    d = (x1 - x2) * (x1 - x3) * (x2 - x3)
    if d == 0:
        return None
    a = Fraction(x3*(y2-y1) + x2*(y1-y3) + x1*(y3-y2), d)
    b = Fraction(x3*x3*(y1-y2) + x2*x2*(y3-y1) + x1*x1*(y2-y3), d)
    c = Fraction(x2*x3*(x2-x3)*y1 + x3*x1*(x3-x1)*y2 + x1*x2*(x1-x2)*y3, d)
    if a.denominator == 1 and b.denominator == 1 and c.denominator == 1 and a.numerator > 0:
        return (a.numerator, b.numerator, c.numerator)
    return None

def solve_public_clocks(j):
    print("  pc keys:", list(j.keys()))
    by_ch = collections.defaultdict(list)
    for ch, t, y in j["tie_points"]:
        by_ch[ch].append((t, y))
    params = {}
    rng = random.Random(42)
    for ch, pts in by_ch.items():
        best = None
        for _ in range(500):
            sample = rng.sample(pts, 3)
            q = fit_quad(sample)
            if q is None:
                continue
            a, b, c = q
            good = sum(1 for t, y in pts if a*t*t + b*t + c == y)
            if best is None or good > best[0]:
                best = (good, q)
            if good >= len(pts) - 2:
                break
        assert best is not None
        params[ch] = best[1]
    targets = j.get("targets") or j.get("target") or j.get("queries")
    out = []
    for ch, y in targets:
        a, b, c = params[ch]
        cc = c - y
        disc = b*b - 4*a*cc
        assert disc >= 0
        s = math.isqrt(disc)
        assert s * s == disc
        sols = []
        for num in (-b + s, -b - s):
            if num % (2 * a) == 0:
                t = num // (2 * a)
                if 0 <= t < 100000:
                    sols.append(t)
        assert len(sols) == 1
        out.append(str(sols[0]))
    return ",".join(out)

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw16 = lib.decode_layer_raw(ctrl, archives, 16, state["15"])
recs16 = lib.parse_lnp3(raw16)

a0 = solve_overlapping(recs16[0]["observations"][0]["json"])
print("L16 a0:", a0)
a1 = solve_public_clocks(recs16[1]["observations"][0]["json"])
print("L16 a1:", a1)

ans16 = a0 + "\n" + a1
raw17 = lib.decode_layer_raw(ctrl, archives, 17, ans16)
state["16"] = ans16
lib.save_state(state)
recs17 = lib.parse_lnp3(raw17)
print(f"\nLayer 17 decoded! len={len(raw17)}, records={len(recs17)}")
for i, r in enumerate(recs17):
    print(f"--- L17 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
