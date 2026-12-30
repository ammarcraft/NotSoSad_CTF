# Quarantine Ward Six

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** SQLite Forensics, Heap / ROP Pwn, SQLi / Web

## Challenge Description
> 

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/quarantine-ward-six)

## Challenge Overview & Triage
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Core Mechanism / Vulnerability / Math
3.1 Artifact Triage & Integrity Verification Initial triage confirms chal is a valid SQLite 3 database of 282,624 bytes with SHA-256 digest 791f09c620fab477a036c83924e83167295ed824c31643f58db01a708ee61314. All queries are executed in read-only mode without mutating the source file. 3.2 Patient Chain Reconstruction & Native Token Derivation Querying the patient and transfer tables isolates 31 committed patient chains.

## Step-by-Step Execution
1. Quarantine Ward Six: Approach-First SQLite Forensics & Chained Cryptographic Recovery: 31-Patient Chain Reconstruction, Job-Shop Branch-and-Bound & 22-Page sealed_notes Decryption
2. Executive Summary: Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table.
3. Artifact & Hash Ledger: Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:
4. Lessons Learned & Hardening: Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.

## Scripts & Terminal Output Proof
### `solve.py`
```python
import sqlite3, json, zlib, hashlib, hmac, struct, base64, sys

DB_FILE = sys.argv[1]
ZERO = "0" * 64

def sha256_compact(obj):
    s = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(s).hexdigest()

def verify_chain(chain):
    if not chain or chain[0][1] != ZERO:
        return None
    op0 = json.loads(chain[0][3])
    if op0[0] != "base":
        return None
    cells = list(op0[1])
    if sha256_compact(cells) != chain[0][2]:
        return None
    for _, before, after, patch in chain[1:]:
        op = json.loads(patch)
        if op[0] != "add":
            return None
        cells[op[1]] += op[2]
        if sha256_compact(cells) != after:
            return None
    return cells

def reconstruct_token(conn):
    cur = conn.cursor()
    commits = cur.execute("SELECT id, terminal FROM commits").fetchall()
    rows = cur.execute("SELECT id, generation, before, after, patch, crc FROM patient").fetchall()

    by_id_after = {}
    for pid, gen, before, after, patch, crc in rows:
        calc_crc = zlib.crc32(patch.encode("utf-8")) & 0xFFFFFFFF
        if calc_crc != (crc & 0xFFFFFFFF):
            continue
        by_id_after.setdefault(pid, {}).setdefault(after, set()).add((before, after, patch))

    results = []
    for pid, terminal in commits:
        after_map = by_id_after.get(pid, {})
        found_cells = None

        def dfs(curr_hash, rev_path, visited):
            nonlocal found_cells
            if found_cells is not None:
                return
            if curr_hash == ZERO:
                chain = list(reversed(rev_path))
                cells = verify_chain(chain)
                if cells is not None:
                    found_cells = cells
                return
            for before, after, patch in after_map.get(curr_hash, ()):
                if before in visited:
                    continue
                visited.add(before)
                rev_path.append((pid, before, after, patch))
                dfs(before, rev_path, visited)
                rev_path.pop()
                visited.remove(before)

        dfs(terminal, [], {terminal})
        if found_cells is None:
            raise RuntimeError(f"Chain failed for {pid}")
        results.append([pid, found_cells])

    results.sort(key=lambda x: x[0])
    return sha256_compact(results), results

def decrypt_page(notes, n, prev_answer):
    page = next(p for p in notes["pages"] if p["number"] == n)
    ct = base64.b64decode(page["body"])
    for salt in (bytes.fromhex(notes["salt"]), notes["salt"].encode("utf-8")):
        key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
        ks = bytearray()
        counter = 0
        while len(ks) < len(ct):
            ks.extend(hmac.new(key, struct.pack(">HI", n, counter), hashlib.sha256).digest())
            counter += 1
        raw = bytes(a ^ b for a, b in zip(ct, ks))
        try:
            pt = zlib.decompress(raw)
            if hashlib.sha256(pt).hexdigest() == page["sha256"]:
                return pt.decode("utf-8")
        except Exception:
            continue
    raise RuntimeError(f"Decryption failed on page {n}")

conn = sqlite3.connect(DB_FILE)
notes = json.loads(conn.execute("SELECT body FROM sealed_notes").fetchone()[0])

if len(sys.argv) == 2:
    token, _ = reconstruct_token(conn)
    print("RECOVERED TOKEN:", token)
    print("\n===== PAGE 1 =====")
    print(decrypt_page(notes, 1, token))
else:
    print(f"===== PAGE {sys.argv[2]} =====")
    print(decrypt_page(notes, int(sys.argv[2]), sys.argv[3]))
```

### `solve_p1.py`
```python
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
```

### `p1.py`
```python
import json
from collections import Counter, defaultdict
from lib import get_token, decrypt_page, unlock_and_show

def conv(a, r): return (2 * r[0] * a + r[1]) // (2 * r[1])
def dedup(xs): return list({x["id"]: x for x in xs}.values())

p1 = json.loads(decrypt_page(1, get_token()))
ev = {e["name"]: e["json"] for e in p1["evidence"]}
bal_d, clr, mer = ev["balances.json"], ev["clearing.json"], ev["merchant.json"]

cal = defaultdict(list)
for r in clr["clock_calibration"]: cal[r["terminal"]].append(r["raw"] - r["trusted"])
off = {t: Counter(v).most_common(1)[0][0] for t, v in cal.items()}

rates = clr["rates"]
pg, cg = defaultdict(list), defaultdict(list)
for p in dedup(mer["events"]):
    pg[(p["terminal"], p["auth"], p["rate"], conv(p["minor"], rates[p["rate"]]))].append(p)
for c in dedup(clr["credits"]):
    c["ct"] = c["raw_time"] - off[c["terminal"]]
    cg[(c["terminal"], c["auth"], c["rate"], c["settled_minor"])].append(c)

bal = dict(bal_d["opening"])
p_by_id, dest_of = {}, {}
for k, pl in pg.items():
    cl = cg[k]
    pl.sort(key=lambda x: (x["time"], x["id"]))
    cl.sort(key=lambda x: (x["ct"], x["id"]))
    for p, c in zip(pl, cl):
        assert c["ct"] - p["time"] in (0, 1)
        p_by_id[p["id"]] = p
        dest_of[p["id"]] = c["destination"]
        bal[p["source"]] -= p["minor"]
        bal[c["destination"]] += c["settled_minor"]

for r in dedup(mer["refunds"]):
    p = p_by_id[r["payment"]]
    bal[p["source"]] += r["minor"]
    bal[dest_of[p["id"]]] -= conv(r["minor"], rates[p["rate"]])

ans1 = ",".join(f"{a}:{bal_d['reported_close'][a]-bal[a]}" for a in sorted(bal_d["reported_close"]) if bal_d["reported_close"][a] != bal[a])
print("ANS1:", ans1)
unlock_and_show(2, ans1)
```

## Verified Flag
```text
BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}
```

## Takeaway
Systematic Forensics analysis and verification resolved Quarantine Ward Six.
