import hashlib
import json
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "ha")
import chain

# --- Puzzle 0: Last Logbook: Anonymous Media ---
d0 = {x["name"]: x["json"] for x in json.loads(open("ha/records/04_0_data.bin").read())}
hdr_doc = d0["headers.json"]
headers = hdr_doc["headers"]
terminal = hdr_doc["terminal"]
genesis = hdr_doc["genesis"]
cal = hdr_doc["clock_calibration"]

print("cal keys:", list(cal.keys()) if isinstance(cal, dict) else type(cal))
offsets = {}
if isinstance(cal, dict):
    for med, recs in cal.items():
        if isinstance(recs[0], dict):
            c = Counter(r["raw"] - r["trusted"] for r in recs)
        else:
            c = Counter(r[0] - r[1] for r in recs)
        off, cnt = c.most_common(1)[0]
        print(f"  {med}: offset={off} (cnt={cnt}/{len(recs)})")
        offsets[med] = off
else:
    by_m = defaultdict(list)
    for r in cal:
        by_m[r["medium"]].append(r["raw"] - r["trusted"])
    for med, vals in by_m.items():
        c = Counter(vals)
        off, cnt = c.most_common(1)[0]
        print(f"  {med}: offset={off} (cnt={cnt}/{len(vals)})")
        offsets[med] = off

amb = d0["amber.json"]["fragments"]
obs = d0["obsidian.json"]["fragments"]
print("amb sample:", amb[0], "len:", len(amb))
print("obs sample:", obs[0], "len:", len(obs))
print("hdr sample:", headers[0], "len:", len(headers))

# Index fragments by corrected time
t_key = "raw_time" if "raw_time" in amb[0] else "time"
p_key = "fragment"

amb_by_t = defaultdict(list)
for f in amb:
    t = f[t_key] - offsets["amber"]
    amb_by_t[t].append(f[p_key])

obs_by_t = defaultdict(list)
for f in obs:
    t = f[t_key] - offsets["obsidian"]
    obs_by_t[t].append(f[p_key])

# Check matching headers (with digest validation)
# Since terminal digest is known and parent links form a tree/chain, let's build backward from terminal?
# Wait: each header has a `digest` field? Let's match headers to (amb, obs) within +-2 ticks
valid_by_digest = {}
by_seq = defaultdict(list)
for h in headers:
    ht = h["time"]
    a_cands = set()
    for dt in range(-2, 3):
        a_cands.update(amb_by_t[ht + dt])
    o_cands = set()
    for dt in range(-2, 3):
        o_cands.update(obs_by_t[ht + dt])
    prefix = f"{h['id']}|{h['sequence']}|{h['time']}|".encode()
    suffix = f"|{h['parent']}".encode()
    target = h["digest"]
    for a in a_cands:
        pa = prefix + a.encode()
        for o in o_cands:
            dg = hashlib.sha256(pa + o.encode() + suffix).hexdigest()
            if dg == target:
                rec = (h["id"], h["sequence"], h["time"], a + o, h["parent"], dg)
                valid_by_digest[dg] = rec
                by_seq[h["sequence"]].append(rec)

print(f"Valid header/payload matches: {len(valid_by_digest)}")
# Walk backward from terminal to genesis
assert terminal in valid_by_digest
chain_recs = []
cur = terminal
while cur != genesis:
    r = valid_by_digest[cur]
    chain_recs.append(r)
    cur = r[4]
chain_recs.reverse()
assert len(chain_recs) == 42
assert [r[1] for r in chain_recs] == list(range(42))
ids = ",".join(r[0] for r in chain_recs)
phash = hashlib.sha256("".join(r[3] for r in chain_recs).encode()).hexdigest()
print("R4.0 payload sha256:", phash)
assert phash == "fd8ce03dd388d07db24d4bd9ed902bb2d6ed4bd7e1d7b4f07d1e645dd820cbe3"
ans0 = f"{ids}|{phash}"

# --- Puzzle 1: Network Projection ---
d1 = json.loads(open("ha/records/04_1_data.bin").read())[0]["json"]
nodes = d1["nodes"]
N = len(nodes)
lcal = d1["label_calibration"]
probes = d1["probe_tests"]
max_c = d1["max_corrupt_per_channel"]
print(f"R4.1: N={N}, lcal={len(lcal)}, probes={len(probes)}, max_corrupt={max_c}")
print("lcal sample:", lcal[0])
print("probe sample:", probes[0])

# Label calibration: input vector x, output vector y (permuted).
# For each exported slot s, find canonical node i such that y[s] == x[i] in most calibration tests (13/15).
# Wait: does label calibration pass identity directly (x[i]) or neighbor sum?
# Let's check exact match count first!
perm = []
for s in range(N):
    best_i = None
    best_m = -1
    for i in range(N):
        m = sum(1 for lc in lcal if lc[1][s] == lc[0][i])
        if m > best_m:
            best_m = m
            best_i = i
    perm.append(best_i)
assert len(set(perm)) == N
print("Permutation recovered! len=", len(perm), "min_matches sample check done")

# Now for each canonical vertex i (which appears at exported slot s where perm[s] == i):
# Output at slot s is sum_{j in N(i)} x[j], with <= max_c corrupt probe entries.
# Actually for each vertex i, A[i] is a 0/1 vector of length N with A[i][i] = 0.
# With 75 probes and sparse corruptions (6 total across 75 tests? or <= max_c per channel!),
# we can recover each row of A using sparse GF(2) or IRLS / L1 / subset RANSAC!
# Wait: with 25 unknowns over R, a clean 25-subset succeeds with prob (1 - max_c/75)^25!
# If max_c = 6, (69/75)^25 = 0.124 -> ~8 trials per row! Instant!
import numpy as np

X = np.array([pr["probe"] for pr in probes], dtype=np.float64)  # (75, 25)
Y = np.array([pr["measured"] for pr in probes], dtype=np.float64) # (75, 25)
slot_of = {perm[s]: s for s in range(N)}

# Use random subset + exact integer rounding check, with fixed seed
rng = np.random.default_rng(42)
A = np.zeros((N, N), dtype=int)
M = len(probes)
for i in range(N):
    y = Y[:, slot_of[i]]
    # Columns excluding i
    cols = [j for j in range(N) if j != i]
    Xi = X[:, cols]
    found = None
    for trial in range(5000):
        idx = rng.choice(M, size=N - 1, replace=False)
        try:
            sol = np.linalg.solve(Xi[idx], y[idx])
        except np.linalg.LinAlgError:
            continue
        rsol = np.rint(sol).astype(int)
        if not np.all((rsol == 0) | (rsol == 1)):
            continue
        pred = Xi @ rsol
        bad = int(np.sum(np.abs(pred - y) > 1e-6))
        if bad <= max_c:
            found = (rsol, bad)
            break
    assert found is not None, f"Failed row {i}"
    rsol, bad = found
    for k, j in enumerate(cols):
        A[i, j] = rsol[k]

assert np.array_equal(A, A.T), "Adjacency matrix not symmetric!"
assert np.all(np.diag(A) == 0)
edges = []
for i in range(N):
    for j in range(i + 1, N):
        if A[i, j]:
            edges.append(f"{nodes[i]}>{nodes[j]}")
edges.sort()
print(f"R4.1 edges: {len(edges)}")
ans1 = ",".join(edges) + "|" + ",".join(str(x) for x in perm)

chain.save_answer(4, ans0 + "\n" + ans1)
items5 = chain.test_next(4)
print(f"RECORD 5 UNWRAPPED! {len(items5)} puzzles")
for i, (sp, dt) in enumerate(items5):
    print(f"--- R5.{i} ({len(dt)} bytes) ---")
    print(sp[:300])
