import hashlib, random
from solvers_g import gauss_mod_p
from solvers_p import mat_inv_mod_p

def solve_red_dispatch(j):
    jobs = j["jobs"]
    crews = j["crews"]
    fees = j["fees"]
    init_t = j["initial_travel"]
    tr_t = j["transfer_time"]
    tr_f = j["transfer_fee"]
    tc = j["travel_charge"]
    
    C = len(crews)
    J = len(jobs)
    
    # Precompute valid ordered pairs (cost, j1, j2, jmask, rig_mask) per crew
    crew_pairs = []
    for ci in range(C):
        ready = crews[ci]["ready"]
        plist = []
        for j1 in range(J):
            f1 = fees[ci][j1]
            if f1 is None:
                continue
            s1 = max(jobs[j1]["earliest"], ready + init_t[ci][j1])
            e1 = s1 + jobs[j1]["duration"]
            if e1 > jobs[j1]["latest_finish"]:
                continue
            rm1 = 0
            if jobs[j1]["equipment"]:
                for t in range(s1, e1):
                    rm1 |= (1 << t)
            for j2 in range(J):
                if j2 == j1:
                    continue
                f2 = fees[ci][j2]
                if f2 is None:
                    continue
                s2 = max(jobs[j2]["earliest"], e1 + tr_t[j1][j2])
                e2 = s2 + jobs[j2]["duration"]
                if e2 > jobs[j2]["latest_finish"]:
                    continue
                rm2 = 0
                if jobs[j2]["equipment"]:
                    for t in range(s2, e2):
                        rm2 |= (1 << t)
                if rm1 & rm2:
                    continue
                cost = f1 + f2 + tr_f[j1][j2] + init_t[ci][j1] * tc
                plist.append((cost, j1, j2, (1 << j1) | (1 << j2), rm1 | rm2))
        plist.sort()
        crew_pairs.append(plist)
    
    suf_min = [0] * (C + 1)
    for ci in range(C - 1, -1, -1):
        suf_min[ci] = suf_min[ci + 1] + crew_pairs[ci][0][0]
    
    best = [10**18, None]
    chosen = [None] * C
    
    def bt(ci, cur_cost, jmask, rmask):
        if ci == C:
            vec = tuple(chosen)
            if cur_cost < best[0] or (cur_cost == best[0] and (best[1] is None or vec < best[1])):
                best[0] = cur_cost
                best[1] = vec
            return
        if cur_cost + suf_min[ci] > best[0]:
            return
        rem_lb = suf_min[ci + 1]
        for cost, j1, j2, pm, rm in crew_pairs[ci]:
            nc = cur_cost + cost
            if nc + rem_lb > best[0]:
                break
            if (jmask & pm) or (rmask & rm):
                continue
            chosen[ci] = (j1, j2)
            bt(ci + 1, nc, jmask | pm, rmask | rm)
            chosen[ci] = None
    
    bt(0, 0, 0, 0)
    assert best[1] is not None, "Red Dispatch not solved"
    parts = [f"{crews[ci]['id']}:{jobs[best[1][ci][0]]['id']}>{jobs[best[1][ci][1]]['id']}" for ci in range(C)]
    return "|".join(parts) + f"|{best[0]}"

def solve_composite_register(j):
    p = j["p"]
    probes = j["probes"]
    target = j["target"]
    sha = j.get("answer_sha256")
    d = len(probes[0][0])
    n = len(probes)
    rng = random.Random(42)
    
    A = []
    b = []
    for r in range(d):
        found = None
        for _ in range(1000):
            idxs = rng.sample(range(n), d + 1)
            mat = [probes[k][0] + [1, probes[k][1][r]] for k in idxs]
            sol = gauss_mod_p(mat, p)
            if sol is None:
                continue
            wr, br = sol[:d], sol[d]
            inliers = sum(1 for k in range(n) if (sum(wr[c] * probes[k][0][c] for c in range(d)) + br) % p == probes[k][1][r] % p)
            if inliers >= n - 5:
                found = (wr, br)
                break
        assert found is not None, f"row {r} failed"
        A.append(found[0])
        b.append(found[1])
    
    Ainv = mat_inv_mod_p(A, p)
    out = bytearray()
    for yt in target:
        diff = [(yt[r] - b[r]) % p for r in range(d)]
        xt = [sum(Ainv[r][c] * diff[c] for c in range(d)) % p for r in range(d)]
        out.extend(xt)
    ans = bytes(out).rstrip(b"\x00").decode("ascii")
    if not sha or hashlib.sha256(ans.encode()).hexdigest() == sha:
        return ans
    raise ValueError(f"Composite Register sha mismatch: {ans}")
