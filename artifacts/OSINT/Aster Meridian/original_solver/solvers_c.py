import hashlib, re

def solve_overlapping_export(j, desc=""):
    # Extract modulus N from description ("a N-cell source")
    m = re.search(r'(\d+)-cell source', desc)
    N = int(m.group(1)) if m else 101
    records = j["records"]
    src = {}
    for start, rot, frag in records:
        L = len(frag)
        # cyclic left rotation by rot: frag[i] = original[(i + rot) % L]
        # => original[k] = frag[(k - rot) % L]
        for k in range(L):
            idx = (start + k) % N
            val = frag[(k - rot) % L]
            if idx in src:
                assert src[idx] == val, f"conflict at {idx}: {src[idx]} vs {val}"
            src[idx] = val
    ans = ",".join(str(src[i]) for i in j["indices"])
    if "answer_sha256" in j:
        assert hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"], f"sha mismatch: {ans}"
    return ans

def solve_fragmented_seating(j):
    names = j["names"]
    N = len(names)
    idx = {name: i for i, name in enumerate(names)}
    adj = [[] for _ in range(N)]
    for c in j["constraints"]:
        a, b = idx[c["a"]], idx[c["b"]]
        k, v = c["kind"], c["value"]
        adj[a].append((b, k, v))
        if k == "before":
            adj[b].append((a, "after", v))
        else:
            adj[b].append((a, k, v))
    
    def ok_pair(pa, pb, k, v):
        if k == "distance": return abs(pa - pb) == v
        if k == "before": return pa < pb
        if k == "after": return pa > pb
        if k == "parity": return (abs(pa - pb) % 2) == v
        if k == "gap": return abs(pa - pb) >= v
        raise ValueError(f"unknown kind {k}")
    
    pos = [-1] * N
    used_pos = [False] * N
    sol = [None]
    
    def bt(placed):
        if sol[0] is not None:
            return
        if placed == N:
            sol[0] = pos[:]
            return
        # MRV: pick unplaced person with fewest legal slots
        best = None
        for i in range(N):
            if pos[i] != -1:
                continue
            avail = []
            for p in range(N):
                if used_pos[p]:
                    continue
                good = True
                for b, k, v in adj[i]:
                    if pos[b] != -1 and not ok_pair(p, pos[b], k, v):
                        good = False
                        break
                if good:
                    avail.append(p)
            if not avail:
                return
            if best is None or len(avail) < len(best[1]):
                best = (i, avail)
        i, avail = best
        for p in avail:
            pos[i] = p
            used_pos[p] = True
            bt(placed + 1)
            if sol[0] is not None:
                return
            pos[i] = -1
            used_pos[p] = False
    
    bt(0)
    assert sol[0] is not None, "no seating solution"
    arr = [None] * N
    for i, p in enumerate(sol[0]):
        arr[p] = names[i]
    return ",".join(arr)
