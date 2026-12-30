import hashlib, base64, re
from collections import Counter

def solve_lane_permutation(js, desc=""):
    card = next(x["json"] for x in js if x["name"].endswith(".json"))
    W = card["width"]
    cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card["calibration"]]
    
    # emitted[slot] = orig[perm[slot]] ^ mask[slot]
    perm = []
    masks = []
    for slot in range(W):
        best = None
        for orig_c in range(W):
            cnt = Counter(b[slot] ^ a[orig_c] for a, b in cal)
            m, freq = cnt.most_common(1)[0]
            if best is None or freq > best[0]:
                best = (freq, orig_c, m)
        perm.append(best[1])
        masks.append(best[2])
    assert len(set(perm)) == W, f"non-bijective lane perm: {perm}"
    
    lanes = {}
    for item in js:
        if "base64" not in item:
            continue
        idx = int(item["name"].split("/")[-1].replace(".bin", ""))
        lanes[idx] = base64.b64decode(item["base64"])
    nwords = len(lanes[0])
    out = bytearray()
    for wi in range(nwords):
        word = [0] * W
        for slot in range(W):
            word[perm[slot]] = lanes[slot][wi] ^ masks[slot]
        out.extend(word)
    data = bytes(out[:card["size"]])
    assert hashlib.sha256(data).hexdigest() == card["archive_sha256"], "Lane Permutation sha mismatch"
    m = re.search(r'(\d+) ASCII bytes at zero-based offset (\d+)', desc)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return data[offset:offset + length].decode("ascii")

def solve_mixed_radix(j):
    bases = j["bases"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    k = len(bases)
    
    def to_mr(x):
        d = []
        for b in bases:
            d.append(x % b)
            x //= b
        return d
    
    def from_mr(d):
        x = 0
        mult = 1
        for di, b in zip(d, bases):
            x += di * mult
            mult *= b
        return x
    
    # possible[slot] = set of canonical indices matching all probes
    possible = [set(range(k)) for _ in range(k)]
    for val, vec in probes:
        mr = to_mr(val)
        for slot in range(k):
            possible[slot] &= {ci for ci in range(k) if mr[ci] == vec[slot]}
    
    # Resolve unique matching (MRV backtracking)
    perm = [-1] * k
    used = set()
    sol = [None]
    def bt():
        if sol[0] is not None:
            return
        un = [s for s in range(k) if perm[s] == -1]
        if not un:
            sol[0] = perm[:]
            return
        s = min(un, key=lambda x: len(possible[x] - used))
        for ci in possible[s] - used:
            perm[s] = ci
            used.add(ci)
            bt()
            if sol[0] is not None:
                return
            used.remove(ci)
            perm[s] = -1
    bt()
    assert sol[0] is not None, "Mixed Radix perm not found"
    digits = [0] * k
    for slot, ci in enumerate(sol[0]):
        digits[ci] = target[slot]
    ans = str(from_mr(digits))
    if not sha or hashlib.sha256(ans.encode()).hexdigest() == sha:
        return ans
    raise ValueError(f"Mixed Radix sha mismatch: {ans}")
