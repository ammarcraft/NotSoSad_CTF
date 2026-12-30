import json, zlib
from lib import decrypt_page, preview

p4 = json.load(open("page4.json"))
ev = {e["name"]: e["json"] for e in p4["evidence"]}
lex = ev["compound-lexicon.json"]
long_ins = ev["long-inscription.json"]

min_l, max_l = lex["minimum_lexeme_length"], lex["maximum_lexeme_length"]
syms = list(lex["symbols"])
examples = lex["examples"]

# 1. Initialize candidate sets per symbol from all valid 3-way splits
cands = {s: None for s in syms}
ex_triples = []

for ex in examples:
    g0, g1, g2 = ex["gloss"]
    enc = ex["encoded"]
    n = len(enc)
    s0, s1, s2 = set(), set(), set()
    triples = []
    for i in range(min_l, max_l + 1):
        for j in range(i + min_l, min(n - min_l, i + max_l) + 1):
            if not (min_l <= n - j <= max_l):
                continue
            a, b, c = enc[:i], enc[i:j], enc[j:]
            if (g0 == g1 and a != b) or (g0 == g2 and a != c) or (g1 == g2 and b != c):
                continue
            s0.add(a); s1.add(b); s2.add(c)
            triples.append((a, b, c))
    for g, sset in ((g0, s0), (g1, s1), (g2, s2)):
        cands[g] = sset if cands[g] is None else (cands[g] & sset)
    ex_triples.append((g0, g1, g2, triples))

# 2. Iterative constraint + prefix-free propagation
def propagate(cands):
    cands = {k: set(v) for k, v in cands.items()}
    changed = True
    while changed:
        changed = False
        # Prefix-free & uniqueness pruning from fixed symbols
        fixed = {k: next(iter(v)) for k, v in cands.items() if len(v) == 1}
        for k, w in fixed.items():
            for o, ov in cands.items():
                if o == k:
                    continue
                bad = {x for x in ov if x == w or x.startswith(w) or w.startswith(x)}
                if bad:
                    ov -= bad
                    if not ov:
                        return None
                    changed = True
        # Example arc consistency
        for g0, g1, g2, triples in ex_triples:
            v0, v1, v2 = set(), set(), set()
            c0, c1, c2 = cands[g0], cands[g1], cands[g2]
            for a, b, c in triples:
                if a in c0 and b in c1 and c in c2:
                    v0.add(a); v1.add(b); v2.add(c)
            for g, nv in ((g0, v0), (g1, v1), (g2, v2)):
                if len(nv) < len(cands[g]):
                    if not nv:
                        return None
                    cands[g] = nv
                    changed = True
    return cands

def solve_csp(cands):
    cands = propagate(cands)
    if cands is None:
        return None
    unfixed = [k for k, v in cands.items() if len(v) > 1]
    if not unfixed:
        return {k: next(iter(v)) for k, v in cands.items()}
    var = min(unfixed, key=lambda k: len(cands[k]))
    for val in sorted(cands[var]):
        nxt = {k: set(v) for k, v in cands.items()}
        nxt[var] = {val}
        res = solve_csp(nxt)
        if res is not None:
            return res
    return None

mapping = solve_csp(cands)
assert mapping is not None, "Dictionary solve failed!"

# 3. Decode long inscription & verify count + CRC32
rev = {v: k for k, v in mapping.items()}
enc_long = long_ins["encoded"]
out = []
pos = 0
while pos < len(enc_long):
    hit = None
    for L in range(min_l, max_l + 1):
        sub = enc_long[pos:pos+L]
        if sub in rev:
            hit = rev[sub]
            pos += L
            break
    assert hit is not None, f"Decode stuck at {pos}"
    out.append(hit)

decoded = "".join(out)
assert len(decoded) == long_ins["symbol_count"], f"Len mismatch: {len(decoded)}"
assert (zlib.crc32(decoded.encode("utf-8")) & 0xFFFFFFFF) == long_ins["crc32"], "CRC mismatch!"

ans4 = f"{decoded}|{','.join(mapping[s] for s in syms)}"
print("ANS4:", ans4)

# 4. Unlock Page 5
txt = decrypt_page(5, ans4)
open("page5.json", "w").write(txt)
print("\n===== PAGE 5 =====")
d = json.loads(txt)
print("DESC:", d.get("description"))
ev5 = d.get("evidence", [])
print(f"Evidence count: {len(ev5)}")
for e in ev5[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev5) > 6:
    print(f"... and {len(ev5)-6} more")
