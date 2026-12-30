import sqlite3, json
from collections import Counter, defaultdict
from solve import reconstruct_token, decrypt_page

def convert(amount, rate):
    n, d = rate
    return (2 * n * amount + d) // (2 * d)

def dedup(items):
    seen = {}
    for item in items:
        seen[item["id"]] = item
    return list(seen.values())

def preview(obj, depth=0):
    if isinstance(obj, dict):
        keys = list(obj.keys())
        if len(keys) > 6:
            return {k: preview(obj[k], depth+1) for k in keys[:3]} | {"...total_keys": len(keys)}
        return {k: preview(v, depth+1) for k, v in obj.items()}
    if isinstance(obj, list):
        if len(obj) > 2:
            return [preview(obj[0], depth+1), preview(obj[1], depth+1), f"...(len={len(obj)})"]
        return [preview(x, depth+1) for x in obj]
    if isinstance(obj, str) and len(obj) > 200:
        return obj[:200] + f"...(len={len(obj)})"
    return obj

conn = sqlite3.connect("chal")
notes = json.loads(conn.execute("SELECT body FROM sealed_notes").fetchone()[0])
token, _ = reconstruct_token(conn)
p1 = json.loads(decrypt_page(notes, 1, token))
open("page1.json", "w").write(json.dumps(p1))

ev = {e["name"]: e["json"] for e in p1["evidence"]}
bal_data = ev["balances.json"]
clearing = ev["clearing.json"]
merchant = ev["merchant.json"]

# 1. Clock offsets (5 consistent, 1 damaged per terminal)
cal = defaultdict(list)
for rec in clearing["clock_calibration"]:
    cal[rec["terminal"]].append(rec["raw"] - rec["trusted"])
offsets = {}
for term, diffs in cal.items():
    val, cnt = Counter(diffs).most_common(1)[0]
    assert cnt == 5, f"Unexpected calibration count for {term}: {diffs}"
    offsets[term] = val

# 2. Deduplicate
credits = dedup(clearing["credits"])
payments = dedup(merchant["events"])
refunds = dedup(merchant["refunds"])
rates = clearing["rates"]

# 3. Match payments to credits
p_groups = defaultdict(list)
for p in payments:
    conv = convert(p["minor"], rates[p["rate"]])
    p_groups[(p["terminal"], p["auth"], p["rate"], conv)].append(p)

c_groups = defaultdict(list)
for c in credits:
    c["corr_time"] = c["raw_time"] - offsets[c["terminal"]]
    c_groups[(c["terminal"], c["auth"], c["rate"], c["settled_minor"])].append(c)

assert set(p_groups.keys()) == set(c_groups.keys()), "Group keys mismatch!"

p_by_id = {}
match_dest = {}
bal = dict(bal_data["opening"])

for key, plist in p_groups.items():
    clist = c_groups[key]
    assert len(plist) == len(clist), f"Size mismatch in {key}"
    plist.sort(key=lambda x: (x["time"], x["id"]))
    clist.sort(key=lambda x: (x["corr_time"], x["id"]))
    for p, c in zip(plist, clist):
        dt = c["corr_time"] - p["time"]
        assert dt in (0, 1), f"Bad dt={dt} for {p['id']} and {c['id']}"
        p_by_id[p["id"]] = p
        match_dest[p["id"]] = c["destination"]
        bal[p["source"]] -= p["minor"]
        bal[c["destination"]] += c["settled_minor"]

# 4. Apply refunds
for r in refunds:
    p = p_by_id[r["payment"]]
    dest = match_dest[p["id"]]
    bal[p["source"]] += r["minor"]
    bal[dest] -= convert(r["minor"], rates[p["rate"]])

# 5. Diffs
diffs = []
for acc in sorted(bal_data["reported_close"]):
    d = bal_data["reported_close"][acc] - bal[acc]
    if d != 0:
        diffs.append(f"{acc}:{d}")

assert len(diffs) == 11, f"Expected 11 diffs, got {len(diffs)}: {diffs}"
ans1 = ",".join(diffs)
print("PAGE 1 ANSWER:", ans1)

# 6. Decrypt Page 2
p2_text = decrypt_page(notes, 2, ans1)
open("page2.json", "w").write(p2_text)
p2 = json.loads(p2_text)
print("\n===== PAGE 2 DESCRIPTION =====")
print(p2.get("description"))
print("\n===== PAGE 2 EVIDENCE PREVIEW =====")
for e in p2.get("evidence", []):
    print(f"--- {e.get('name')} (keys: {list(e.keys())}) ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
