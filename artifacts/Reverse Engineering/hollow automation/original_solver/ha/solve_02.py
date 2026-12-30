import json
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "ha")
import chain

# --- Puzzle 0: Copper Ledger: Split Settlement ---
d0 = {x["name"]: x["json"] for x in json.loads(open("ha/records/02_0_data.bin").read())}
bal = d0["balances.json"]
clr = d0["clearing.json"]
mch = d0["merchant.json"]

print("bal keys:", list(bal.keys()))
print("clr keys:", list(clr.keys()))
print("mch keys:", list(mch.keys()))
rates = mch["rates"] if "rates" in mch else bal.get("rates") or clr.get("rates")
print("rates:", rates)

# Find offsets per terminal (5 consistent, 1 damaged)
sync = clr["clock_calibration"]
print("sync sample:", list(sync.items())[:2] if isinstance(sync, dict) else sync[:3])

offsets = {}
if isinstance(sync, dict):
    for term, recs in sync.items():
        # recs might be list of [raw, trusted]
        c = Counter(r - t for r, t in recs)
        off, cnt = c.most_common(1)[0]
        assert cnt == 5, (term, c)
        offsets[term] = off
else:
    by_term = defaultdict(list)
    for item in sync:
        if isinstance(item, dict):
            by_term[item["terminal"]].append(item["raw"] - item["trusted"])
        else:
            by_term[item[0]].append(item[1] - item[2])
    for term, vals in by_term.items():
        c = Counter(vals)
        off, cnt = c.most_common(1)[0]
        assert cnt == 5, (term, c)
        offsets[term] = off

def conv(amount, rate_id):
    n, d = rates[rate_id]
    # nearest integer, ties upward
    return (2 * n * amount + d) // (2 * d)

# Deduplicate events by id
def dedup(lst):
    seen = {}
    for x in lst:
        xid = x["id"]
        if xid in seen:
            assert seen[xid] == x
        else:
            seen[xid] = x
    return list(seen.values())

payments = dedup(mch["events"])
credits = dedup(clr["credits"])
refunds = dedup(mch["refunds"]) if "refunds" in mch else []
print(f"Unique: payments={len(payments)}, credits={len(credits)}, refunds={len(refunds)}")

# Group payments and credits by (terminal, auth, rate, settled_minor)
pay_groups = defaultdict(list)
for p in payments:
    amt = conv(p["minor"], p["rate"])
    key = (p["terminal"], p["auth"], p["rate"], amt)
    pay_groups[key].append((p["time"], p["id"], p, amt))

clr_groups = defaultdict(list)
for c in credits:
    ct = c["raw_time"] - offsets[c["terminal"]]
    key = (c["terminal"], c["auth"], c["rate"], c["settled_minor"])
    clr_groups[key].append((ct, c["id"], c))

bal_cur = dict(bal["opening"])
pay_dest = {}
pay_src = {}
pay_rate = {}
pay_minor = {}

assert set(pay_groups.keys()) == set(clr_groups.keys())
matched = 0
for key in pay_groups:
    pg = sorted(pay_groups[key], key=lambda x: (x[0], x[1]))
    cg = sorted(clr_groups[key], key=lambda x: (x[0], x[1]))
    assert len(pg) == len(cg)
    for (pt, pid, p, amt), (ct, cid, c) in zip(pg, cg):
        assert ct - pt in (0, 1), (key, pt, ct)
        bal_cur[p["source"]] -= p["minor"]
        bal_cur[c["destination"]] += amt
        pay_dest[pid] = c["destination"]
        pay_src[pid] = p["source"]
        pay_rate[pid] = p["rate"]
        pay_minor[pid] = p["minor"]
        matched += 1

print("Matched:", matched)
if refunds:
    print("Sample refund:", refunds[0])
for rf in refunds:
    pid = rf["payment"]
    amt_r = conv(rf["minor"], pay_rate[pid])
    bal_cur[pay_src[pid]] += rf["minor"]
    bal_cur[pay_dest[pid]] -= amt_r

reported = bal["reported_close"]
diffs = []
for acc in sorted(reported.keys()):
    d = reported[acc] - bal_cur[acc]
    if d != 0:
        diffs.append(f"{acc}:{d}")
print(f"Diffs ({len(diffs)}):", diffs)
assert len(diffs) == 11
ans0 = ",".join(diffs)

# --- Puzzle 1: Exponent Ledger ---
d1 = json.loads(open("ha/records/02_1_data.bin").read())[0]["json"]
p = d1["p"]
cal = d1["calibration"]
target = d1["target"]
exps = []
for g, y in cal:
    # Discrete log mod 65537 by Pohlig-Hellman (actually p-1 = 65536, brute force odd in [1,65535] is 32768 steps!)
    found = None
    g2 = (g * g) % p
    cur = g
    for e in range(1, p, 2):
        if cur == y:
            found = e
            break
        cur = (cur * g2) % p
    assert found is not None
    exps.append(found)

chars = []
for j, val in enumerate(target):
    e = exps[j % 8]
    inv = pow(e, -1, p - 1)
    m = pow(val, inv, p)
    chars.append(chr(m))
ans1 = "".join(chars)
print("ANS1:", ans1)

ans = ans0 + "\n" + ans1
chain.save_answer(2, ans)
items3 = chain.test_next(2)
print(f"RECORD 3 UNWRAPPED! {len(items3)} puzzles")
for i, (sp, dt) in enumerate(items3):
    print(f"--- R3.{i} ({len(dt)} bytes) ---")
    print(sp[:300])
