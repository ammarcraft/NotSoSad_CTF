import json, zlib
from collections import Counter
from lib import decrypt_page, preview

p6 = json.load(open("page6.json"))
d = p6["evidence"][0]["json"]
alpha = d["alphabet"]
L = d["original_length"]

def edit_dist(a, b):
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev = dp[0]
        dp[0] = i
        for j, cb in enumerate(b, 1):
            cur = dp[j]
            dp[j] = prev if ca == cb else 1 + min(prev, dp[j], dp[j - 1])
            prev = cur
    return dp[-1]

def alignments(c):
    if len(c) == L + 1:
        return sorted({c[:i] + c[i+1:] for i in range(L + 1)})
    elif len(c) == L - 1:
        return sorted({c[:i] + "?" + c[i:] for i in range(L)})
    elif len(c) == L:
        return [c]
    raise ValueError(f"Unexpected copy length {len(c)}")

def hdist(a, b):
    return sum(1 for x, y in zip(a, b) if x != "?" and y != "?" and x != y)

def check_cand(s, copies, target_crc):
    if (zlib.crc32(s.encode("utf-8")) & 0xFFFFFFFF) != target_crc:
        return False
    return all(edit_dist(s, c) <= 2 for c in copies)

def solve_record(rec):
    copies = rec["copies"]
    target_crc = rec["crc32"]
    alns = [alignments(c) for c in copies]
    # Prefer a length L+1 copy as anchor (no wildcards)
    anchor_idx = next((i for i, c in enumerate(copies) if len(c) == L + 1), 0)

    def vote_from(ref):
        cols = [Counter() for _ in range(L)]
        for k, ak in enumerate(alns):
            best_d = 99
            best_list = []
            for tk in ak:
                dd = hdist(ref, tk)
                if dd < best_d:
                    best_d = dd
                    best_list = [tk]
                elif dd == best_d:
                    best_list.append(tk)
            if best_d > 2:
                return None
            w = 1.0 / len(best_list)
            for tk in best_list:
                for j, ch in enumerate(tk):
                    if ch != "?":
                        cols[j][ch] += w
        return cols

    tried = set()
    for t0 in alns[anchor_idx]:
        cols = vote_from(t0)
        if cols is None:
            continue
        # Iterative consensus refinement
        s = "".join(c.most_common(1)[0][0] for c in cols)
        for _ in range(2):
            cols2 = vote_from(s)
            if cols2 is None:
                break
            cols = cols2
            s = "".join(c.most_common(1)[0][0] for c in cols)
        if s not in tried:
            tried.add(s)
            if check_cand(s, copies, target_crc):
                return s
        # Fallback: try 1-char mutations
        for j in range(L):
            for ch in alpha:
                if ch == s[j]:
                    continue
                cand = s[:j] + ch + s[j+1:]
                if cand not in tried:
                    tried.add(cand)
                    if check_cand(cand, copies, target_crc):
                        return cand
    raise RuntimeError(f"Failed record {rec['index']}")

recs = sorted(d["records"], key=lambda r: r["index"])
originals = [solve_record(r) for r in recs]
for r, o in zip(recs, originals):
    print(f"idx {r['index']:2d}: {o}")

ans6 = "".join(originals)
print("ANS6:", ans6)

# Unlock Page 7
txt = decrypt_page(7, ans6)
open("page7.json", "w").write(txt)
print("\n===== PAGE 7 =====")
d7 = json.loads(txt)
print("DESC:", d7.get("description"))
ev7 = d7.get("evidence", [])
print(f"Evidence count: {len(ev7)}")
for e in ev7[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev7) > 6:
    print(f"... and {len(ev7)-6} more")
