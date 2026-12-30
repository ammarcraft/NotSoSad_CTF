import itertools
import json
import random
from collections import Counter, defaultdict
from fractions import Fraction
import numpy as np
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_05.txt").read_text())
beacon_json = data["evidence"][0]["json"]
rel_json = data["evidence"][1]["json"]

frames = rel_json["frames"]
scales = rel_json["scales"]
ties = rel_json["ties"]
gen_per_pair = rel_json["genuine_per_pair"]

# All 48 signed permutations
signed_perms = []
for perm in itertools.permutations(range(3)):
    for signs in itertools.product((1, -1), repeat=3):
        signed_perms.append((perm, signs))

def apply_sp(sp, v):
    perm, signs = sp
    return (signs[0] * v[perm[0]], signs[1] * v[perm[1]], signs[2] * v[perm[2]])

def mat_of_sp(sp):
    perm, signs = sp
    M = np.zeros((3, 3), dtype=int)
    for r in range(3):
        M[r, perm[r]] = signs[r]
    return M

# Group ties by pair
by_pair = defaultdict(list)
for t in ties:
    by_pair[(t["a"], t["b"])].append(t)

print("Pairs and tie counts:", {k: len(v) for k, v in sorted(by_pair.items())})

# Recover relative transform: a_local = (ratio) * M * b_local + t_ab
# Wait: could global_i = s_i * M_i * local_i + t_i  OR  local_i = s_i * M_i * global_i + t_i?
# Let's check exact ratios!
pair_transforms = {}
bad_ties = []

for (a, b), plist in sorted(by_pair.items()):
    # Try ratio = p/q for p, q in scales
    ratios = sorted({Fraction(p, q) for p in scales for q in scales})
    found = []
    for sp in signed_perms:
        for rat in ratios:
            p, q = rat.numerator, rat.denominator
            # Check offset = q * a - p * sp(b)  (in integer arithmetic!)
            offsets = Counter()
            for t in plist:
                rb = apply_sp(sp, t["b_local"])
                off = (q * t["a_local"][0] - p * rb[0],
                       q * t["a_local"][1] - p * rb[1],
                       q * t["a_local"][2] - p * rb[2])
                offsets[off] += 1
            best_off, cnt = offsets.most_common(1)[0]
            if cnt >= gen_per_pair:
                found.append((cnt, rat, sp, best_off))
    assert len(found) == 1, f"Pair {(a,b)} found {len(found)}: {found}"
    cnt, rat, sp, best_off = found[0]
    p, q = rat.numerator, rat.denominator
    off_frac = tuple(Fraction(x, q) for x in best_off)
    print(f"Pair {a}<-{b}: count={cnt}, ratio={rat}, perm={sp[0]}, signs={sp[1]}, off={tuple(float(x) for x in off_frac)}")
    # Verify exactness & list bad ties
    pair_bad = []
    for t in plist:
        rb = apply_sp(sp, t["b_local"])
        off = (q * t["a_local"][0] - p * rb[0],
               q * t["a_local"][1] - p * rb[1],
               q * t["a_local"][2] - p * rb[2])
        if off != best_off:
            pair_bad.append(t["id"])
    print(f"  bad ties: {pair_bad}")
    bad_ties.extend(pair_bad)
    # Also store matrix M (3x3 Fraction) and vector t (3 Fraction) for a = M b + t
    M = rat * mat_of_sp(sp)  # wait numpy int * Fraction works with dtype=object
    M_obj = np.array([[rat * int(x) for x in row] for row in mat_of_sp(sp)], dtype=object)
    t_obj = np.array(off_frac, dtype=object)
    pair_transforms[(a, b)] = (M_obj, t_obj)
    # Inverse: b = M^{-1} (a - t)
    # M = rat * P where P is orthogonal -> M^{-1} = (1/rat) * P^T
    inv_M = np.array([[(1/rat) * int(x) for x in row] for row in mat_of_sp(sp).T], dtype=object)
    inv_t = np.array([-sum(inv_M[r, c] * t_obj[c] for c in range(3)) for r in range(3)], dtype=object)
    pair_transforms[(b, a)] = (inv_M, inv_t)

# BFS from F0 to get global (F0) = M_f * f_local + t_f
def compose(T1, T2):
    # T1(T2(x)) = M1 (M2 x + t2) + t1 = (M1 M2) x + (M1 t2 + t1)
    M1, t1 = T1
    M2, t2 = T2
    M = np.empty((3, 3), dtype=object)
    for i in range(3):
        for j in range(3):
            M[i, j] = sum(M1[i, k] * M2[k, j] for k in range(3))
    t = np.array([sum(M1[i, k] * t2[k] for k in range(3)) + t1[i] for i in range(3)], dtype=object)
    return M, t

I = np.array([[Fraction(1 if i==j else 0) for j in range(3)] for i in range(3)], dtype=object)
z = np.array([Fraction(0), Fraction(0), Fraction(0)], dtype=object)
to_global = {"F0": (I, z)}
adj = defaultdict(list)
for (a, b) in pair_transforms:
    adj[a].append(b)

queue = ["F0"]
while queue:
    u = queue.pop(0)
    for v in adj[u]:
        T_cand = compose(to_global[u], pair_transforms[(u, v)])
        if v not in to_global:
            to_global[v] = T_cand
            queue.append(v)
        else:
            # Verify cycle consistency!
            M0, t0 = to_global[v]
            M1, t1 = T_cand
            assert np.array_equal(M0, M1) and np.array_equal(t0, t1), f"Cycle mismatch at {u}->{v}"

print("\nCycle-consistent global transforms (p_global = M * p_local + t):")
for fr in sorted(to_global):
    M, t = to_global[fr]
    # Note: check denominators!
    print(f"  {fr}: M={[[str(x) for x in r] for r in M]}, t={[str(x) for x in t]}")

# Transform stations to global frame
stations = beacon_json["stations"]
pts = []
r2s = []
sids = []
for st in stations:
    M, t = to_global[st["frame"]]
    loc = [Fraction(x) for x in st["local"]]
    g = [sum(M[i, k] * loc[k] for k in range(3)) + t[i] for i in range(3)]
    assert all(x.denominator == 1 for x in g), f"Non-integer global coord for {st['id']}: {g}"
    pts.append([int(x) for x in g])
    r2s.append(st["squared_range"])
    sids.append(st["id"])

pts_np = np.array(pts, dtype=np.float64)
r2_np = np.array(r2s, dtype=np.float64)
lo, hi = beacon_json["bounds"]
n = len(stations)

# RANSAC to find beacons
found_beacons = {}
rng = random.Random(42)
for _ in range(3000):
    i, j, k, l = rng.sample(range(n), 4)
    A = 2.0 * np.array([
        pts_np[j] - pts_np[i],
        pts_np[k] - pts_np[i],
        pts_np[l] - pts_np[i],
    ])
    if abs(np.linalg.det(A)) < 1e-3:
        continue
    b = np.array([
        np.dot(pts_np[j], pts_np[j]) - np.dot(pts_np[i], pts_np[i]) - (r2_np[j] - r2_np[i]),
        np.dot(pts_np[k], pts_np[k]) - np.dot(pts_np[i], pts_np[i]) - (r2_np[k] - r2_np[i]),
        np.dot(pts_np[l], pts_np[l]) - np.dot(pts_np[i], pts_np[i]) - (r2_np[l] - r2_np[i]),
    ])
    x = np.linalg.solve(A, b)
    xr = tuple(int(round(v)) for v in x)
    if xr in found_beacons:
        continue
    # Exact integer check
    inliers = []
    for m in range(n):
        dx = pts[m][0] - xr[0]
        dy = pts[m][1] - xr[1]
        dz = pts[m][2] - xr[2]
        if dx*dx + dy*dy + dz*dz == r2s[m]:
            inliers.append(m)
    if len(inliers) >= 5:
        found_beacons[xr] = inliers

print("\nFound beacons:")
for b, inl in sorted(found_beacons.items(), key=lambda kv: -len(kv[1])):
    in_bounds = all(lo <= c <= hi for c in b)
    print(f"  {b} (in_bounds={in_bounds}): {len(inl)} inliers")

# Identify true beacon (17 stations), false beacon (15 stations), and 3 corrupted
true_list = [b for b, inl in found_beacons.items() if len(inl) == beacon_json["genuine_ranges"]]
false_list = [b for b, inl in found_beacons.items() if len(inl) == 15]
assert len(true_list) == 1 and len(false_list) == 1
tb = true_list[0]
fb = false_list[0]
tb_set = set(found_beacons[tb])
fb_set = set(found_beacons[fb])
bad_range_ids = sorted(sids[m] for m in range(n) if m not in tb_set and m not in fb_set)
bad_ties = sorted(bad_ties)
print(f"True beacon: {tb}")
print(f"False beacon: {fb}")
print(f"Overlap inliers: {tb_set & fb_set}")
print(f"Corrupted ties ({len(bad_ties)}): {bad_ties}")
print(f"Corrupted ranges ({len(bad_range_ids)}): {bad_range_ids}")

answer = f"{tb[0]},{tb[1]},{tb[2]}|{','.join(bad_ties)}|{','.join(bad_range_ids)}"
print("\nANSWER:", answer)
text, sha = decrypt_and_save(6, answer)
print(f"\nPAGE 6 DECRYPT OK! sha={sha}")
print(text)
