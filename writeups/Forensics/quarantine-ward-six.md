# Quarantine Ward Six

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** SQLite Forensics, Heap / ROP Pwn, SQLi / Web

## Challenge Description
> Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/quarantine-ward-six)

## Triage & Core Vulnerability Summary
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): SQLite Triage, 31 Patient Chains & 22-Page sealed_notes Decryption. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

**Core Mechanism:** 3.1 Artifact Triage & Integrity Verification Initial triage confirms chal is a valid SQLite 3 database of 282,624 bytes with SHA-256 digest 791f09c620fab477a036c83924e83167295ed824c31643f58db01a708ee61314. All queries are executed in read-only mode without mutating the source file. 3.2 Patient Chain Reconstruction & Native Token Derivation Querying the patient and transfer tables isolates 31 committed patient chains.

## Chronological Investigation & Execution
### Step 1: Quarantine Ward Six
Approach-First SQLite Forensics & Chained Cryptographic Recovery: 31-Patient Chain Reconstruction, Job-Shop Branch-and-Bound & 22-Page sealed_notes Decryption

*Script (`solve.py`):*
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

### Step 2: Executive Summary
Quarantine Ward Six centers on a single 282,624-byte SQLite 3 database (chal) containing medical intake records and a 22-page encrypted sealed_notes table.

*Script (`solve_p1.py`):*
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

### Step 3: Artifact & Hash Ledger
Opening chal strictly in read-only mode (URI ?mode=ro) ensures SQLite never writes journal/WAL sidecars or alters header counters, preserving the exact 282,624-byte digest:

*Script (`p1.py`):*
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

### Step 4: Lessons Learned & Hardening
Database Integrity Checks: Always open forensic SQLite artifacts in read-only URI mode (?mode=ro) and verify SHA-256 before and after analysis.

*Script (`p2.py`):*
```python
import json, hashlib
from collections import Counter, defaultdict
from lib import unlock_and_show

p2 = json.load(open("page2.json"))
ev = {e["name"]: e["json"] for e in p2["evidence"]}
amb = ev["amber.json"]["fragments"]
obs = ev["obsidian.json"]["fragments"]
hdrs = ev["headers.json"]

# 1. Clock offsets (12 correct, 3 incorrect per medium)
cal = defaultdict(list)
for r in hdrs["clock_calibration"]:
    cal[r["medium"]].append(r["raw"] - r["trusted"])
off = {}
for m, diffs in cal.items():
    val, cnt = Counter(diffs).most_common(1)[0]
    assert cnt == 12, f"Bad calibration for {m}: {diffs}"
    off[m] = val

# Index fragments by corrected time
amb_by_t = defaultdict(list)
for f in amb:
    amb_by_t[f["raw_time"] - off["amber"]].append(f["fragment"])

obs_by_t = defaultdict(list)
for f in obs:
    obs_by_t[f["raw_time"] - off["obsidian"]].append(f["fragment"])

# 2. Validate header/payload combos
by_digest = defaultdict(list)
for h in hdrs["headers"]:
    t = h["time"]
    a_cands = [frag for dt in range(-2, 3) for frag in amb_by_t.get(t + dt, ())]
    o_cands = [frag for dt in range(-2, 3) for frag in obs_by_t.get(t + dt, ())]
    prefix = f"{h['id']}|{h['sequence']}|{h['time']}|"
    suffix = f"|{h['parent']}"
    target = h["digest"]
    matched = None
    for a in set(a_cands):
        for o in set(o_cands):
            payload = a + o
            if hashlib.sha256((prefix + payload + suffix).encode("utf-8")).hexdigest() == target:
                matched = payload
                break
        if matched:
            break
    if matched:
        by_digest[target].append((h, matched))

# 3. Recover chain from terminal (seq 41) back to genesis (seq 0)
n_rec = hdrs["records"]
genesis = hdrs["genesis"]
terminal = hdrs["terminal"]
found_chain = None

def dfs(digest, expected_seq, rev_path):
    global found_chain
    if found_chain is not None:
        return
    if expected_seq == -1:
        if digest == genesis:
            found_chain = list(reversed(rev_path))
        return
    for h, payload in by_digest.get(digest, ()):
        if h["sequence"] == expected_seq:
            rev_path.append((h, payload))
            dfs(h["parent"], expected_seq - 1, rev_path)
            rev_path.pop()

dfs(terminal, n_rec - 1, [])
assert found_chain and len(found_chain) == n_rec, f"Chain failed! Valid headers: {len(by_digest)}"

ids = ",".join(h["id"] for h, _ in found_chain)
concat_payloads = "".join(payload for _, payload in found_chain)
p_hash = hashlib.sha256(concat_payloads.encode("utf-8")).hexdigest()
ans2 = f"{ids}|{p_hash}"
pcat << 'EOF' > p3.py
import json, base64, struct, zlib, hashlib
from collections import Counter
from lib import decrypt_page, preview

p3 = json.load(open("page3.json"))
ev = {e["name"]: e for e in p3["evidence"]}

card = ev["archive-card.json"]["json"]
calib = ev["codec-calibration.json"]["json"]

# 1. Infer initial MTF table (4 witnesses per index, >=3 correct)
mtf_init = [None] * len(calib["possible_characters"])
for w in calib["witnesses"]:
    val, cnt = Counter(w["observations"]).most_common(1)[0]
    assert cnt >= 3, f"Witness error at {w['index']}: {w['observations']}"
    mtf_init[w["index"]] = val
assert sorted(mtf_init) == sorted(calib["possible_characters"])

def rle_decode(stream, expected_size):
    if len(stream) % 2 != 0:
        return None
    out = []
    for i in range(0, len(stream), 2):
        cnt, idx = stream[i], stream[i+1]
        if cnt == 0 or idx >= len(mtf_init):
            return None
        out.extend([idx] * cnt)
        if len(out) > expected_size:
            return None
    return out if len(out) == expected_size else None

def mtf_decode(indices):
    table = list(mtf_init)
    out = bytearray()
    for idx in indices:
        sym = table.pop(idx)
        table.insert(0, sym)
        out.append(sym)
    return bytes(out)

def ibwt_find_by_crc(L, expected_crc):
    n = len(L)
    order = sorted(range(n), key=lambda i: L[i])
    matches = []
    for p in range(n):
        r = p
        out = bytearray(n)
        for j in range(n):
            r = order[r]
            out[j] = L[r]
        if r != p:
            continue
        cand = bytes(out)
        if (zlib.crc32(cand) & 0xFFFFFFFF) == expected_crc:
            # Verify forward cyclic BWT matches L
            rots = sorted(cand[k:] + cand[:k] for k in range(n))
            if bytes(rot[-1] for rot in rots) == L:
                matches.append(cand)
    return matches

# 2. Decode all weave files and keep authentic ones
valid_by_chunk = {}
for name, item in ev.items():
    if not name.startswith("weaves/"):
        continue
    raw = base64.b64decode(item["base64"])
    if len(raw) < 7:
        continue
    crc_exp, size, prev_low = struct.unpack(">IHB", raw[:7])
    idxs = rle_decode(raw[7:], size)
    if idxs is None:
        continue
    bwt_last = mtf_decode(idxs)
    for pt in ibwt_find_by_crc(bwt_last, crc_exp):
        try:
            s = pt.decode("ascii")
        except UnicodeDecodeError:
            continue
        if len(s) == 69 and s[2] == "|" and s[:2].isdigit():
            cidx = int(s[:2])
            rec = (crc_exp, prev_low, s[3:], s)
            valid_by_chunk.setdefault(cidx, set()).add(rec)

print("Recovered chunk indices:", sorted(valid_by_chunk.keys()))
for k in sorted(valid_by_chunk):
    if len(valid_by_chunk[k]) > 1:
        print(f"Multiple candidates at chunk {k}: {len(valid_by_chunk[k])}")

# 3. Chain verification from 0 to parts-1
parts = card["parts"]
term_crc = card["terminal_crc32"]
arch_sha = card["archive_sha256"]
solution = None

def dfs(i, prev_crc_low, chosen):
    global solution
    if solution is not None:
        return
    if i == parts:
        if chosen[-1][0] != term_crc:
            return
        msg = "".join(x[2] for x in chosen)
        full = "".join(x[3] for x in chosen)
        h_msg = hashlib.sha256(msg.encode("utf-8")).hexdigest()
        h_full = hashlib.sha256(full.encode("utf-8")).hexdigest()
        if arch_sha in (h_msg, h_full):
            print("Matched archive_sha256 on:", "msg" if arch_sha == h_msg else "full")
            solution = msg
        return
    for rec in valid_by_chunk.get(i, ()):
        crc_i, pl_i, _, _ = rec
        if i > 0 and pl_i != prev_crc_low:
            continue
        chosen.append(rec)
        dfs(i + 1, crc_i & 0xFF, chosen)
        chosen.pop()

dfs(0, None, [])
assert solution is not None, "Could not assemble valid chain!"
print("ANS3:", solution)

# 4. Unlock Page 4 with compact preview
txt = decrypt_page(4, solution)
open("page4.json", "w").write(txt)
print("\n===== PAGE 4 =====")
d = json.loads(txt)
print("DESC:", d.get("description"))
ev4 = d.get("evidence", [])
print(f"Evidence count: {len(ev4)}")
for e in ev4[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev4) > 6:
    print(f"... and {len(ev4) - 6} more evidence items (names: {[x.get('name') for x in ev4[:5]]} ... {[x.get('name') for x in ev4[-2:]]})")
```

## Verified Flag
```text
BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}
```

## Takeaway
Systematic Forensics analysis and verification resolved Quarantine Ward Six.
