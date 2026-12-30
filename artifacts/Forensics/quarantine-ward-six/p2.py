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
