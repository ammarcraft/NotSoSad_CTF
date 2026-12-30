import sys, hashlib, itertools
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 5, state["prev"]["5"])

# --- Item 0: Serpentine Film ---
o0 = items[0]["observations"][0]["json"]
W = o0["width"]
alpha = o0["alphabet"]
grid = {}
for y, pix, m_xor in o0["rows"]:
    m = m_xor ^ 17
    if y % 2 == 1:
        pix = list(reversed(pix))
    grid[y] = [p ^ m for p in pix]
flat = []
for y in sorted(grid.keys()):
    flat.extend(grid[y])
ans0 = "".join(alpha[flat[i]] for i in o0["indices"])
sha0 = hashlib.sha256(ans0.encode()).hexdigest()
print("Item 0:", ans0, "sha_match=", sha0 == o0["answer_sha256"])
assert sha0 == o0["answer_sha256"]

# --- Item 1: Column Cipher ---
o1 = items[1]["observations"][0]["json"]
probes = o1["probes"]
target = o1["target"]
plen = o1["length"]

# For each 7-symbol block, ct[j] = sub[pt[perm[j]]]
# Check all 7! = 5040 permutations for consistency with a single bijection sub
ans1 = None
for perm in itertools.permutations(range(7)):
    sub = {}
    rev = {}
    ok = True
    for pt, ct in probes:
        for i in range(0, len(pt), 7):
            pb = pt[i:i+7]
            cb = ct[i:i+7]
            if len(pb) < 7:
                continue
            for j in range(7):
                a, b = pb[perm[j]], cb[j]
                if a in sub and sub[a] != b:
                    ok = False
                    break
                if b in rev and rev[b] != a:
                    ok = False
                    break
                sub[a] = b
                rev[b] = a
            if not ok:
                break
        if not ok:
            break
    if ok:
        # Decode target
        # For any partial block at end, check how it's handled
        out = []
        for i in range(0, len(target), 7):
            cb = target[i:i+7]
            if len(cb) == 7:
                pb = [None] * 7
                for j in range(7):
                    pb[perm[j]] = rev.get(cb[j], "?")
                out.extend(pb)
            else:
                # try natural order for partial? or just see
                rem = "".join(rev.get(c, "?") for c in cb)
                out.extend(rem)
        cand = "".join(out)[:plen]
        if hashlib.sha256(cand.encode()).hexdigest() == o1["answer_sha256"]:
            ans1 = cand
            print("FOUND Item 1:", ans1, "perm=", perm)
            break

assert ans1 is not None
nxt = arc.record_answer(recs, 5, [ans0, ans1])
print("SUCCESS! Record 6 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
