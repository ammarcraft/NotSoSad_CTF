import hashlib, random, math

def solve_factory_interlock(j):
    M = j["machines"]
    jobs = j["jobs"]
    J = len(jobs)
    ops_per_job = [len(job) for job in jobs]
    total_ops = sum(ops_per_job)
    
    # Precompute remaining job duration and remaining machine work
    rem_job = []
    for job in jobs:
        r = [0] * (len(job) + 1)
        for i in range(len(job) - 1, -1, -1):
            r[i] = r[i + 1] + job[i][1]
        rem_job.append(r)
    
    # Quick upper bound via greedy SPT/remaining-work
    def greedy_ub():
        jp = [0] * J
        jr = [0] * J
        mr = [0] * M
        seq = []
        for _ in range(total_ops):
            cands = []
            for ji in range(J):
                if jp[ji] < ops_per_job[ji]:
                    m, d = jobs[ji][jp[ji]]
                    st = max(jr[ji], mr[m])
                    cands.append((st + d, -rem_job[ji][jp[ji]], ji))
            cands.sort()
            _, _, ji = cands[0]
            m, d = jobs[ji][jp[ji]]
            end = max(jr[ji], mr[m]) + d
            jr[ji] = end
            mr[m] = end
            jp[ji] += 1
            seq.append(ji)
        return max(mr), tuple(seq)
    
    best_ms, best_seq = greedy_ub()
    best = [best_ms, best_seq]
    
    # Branch and bound with memoized dominance on (jp, jr, mr)
    seen = {}
    
    def lb(jp, jr, mr):
        val = max(mr)
        mwork = [0] * M
        for ji in range(J):
            k = jp[ji]
            if k < ops_per_job[ji]:
                t = jr[ji] + rem_job[ji][k]
                if t > val:
                    val = t
                for idx in range(k, ops_per_job[ji]):
                    m, d = jobs[ji][idx]
                    mwork[m] += d
        for m in range(M):
            if mwork[m]:
                t = mr[m] + mwork[m]
                if t > val:
                    val = t
        return val
    
    # Use a two-pass approach:
    # 1. Find minimum makespan using fast memoized B&B (skipping worse or equal states)
    # 2. Find lex-smallest sequence achieving exact min makespan
    jp0 = [0] * J
    jr0 = [0] * M if False else [0] * J
    mr0 = [0] * M
    
    def dfs_opt(step, jp, jr, mr):
        if step == total_ops:
            ms = max(mr)
            if ms < best[0]:
                best[0] = ms
            return
        if lb(jp, jr, mr) >= best[0]:
            return
        key = (tuple(jp), tuple(jr), tuple(mr))
        if key in seen:
            return
        seen[key] = True
        # Try available jobs ordered by earliest finish
        avail = []
        for ji in range(J):
            k = jp[ji]
            if k < ops_per_job[ji]:
                m, d = jobs[ji][k]
                end = max(jr[ji], mr[m]) + d
                if end < best[0]:
                    avail.append((end, -rem_job[ji][k], ji))
        avail.sort()
        for end, _, ji in avail:
            k = jp[ji]
            m, d = jobs[ji][k]
            old_jr, old_mr = jr[ji], mr[m]
            jp[ji] = k + 1; jr[ji] = end; mr[m] = end
            dfs_opt(step + 1, jp, jr, mr)
            jp[ji] = k; jr[ji] = old_jr; mr[m] = old_mr
    
    # Update best_ms from greedy
    dfs_opt(0, jp0[:], jr0[:], mr0[:])
    target = best[0]
    
    # Now find lex-smallest sequence achieving exactly target!
    fail_memo = set()
    seq_sol = [None]
    seq_cur = []
    
    def dfs_lex(step, jp, jr, mr):
        if seq_sol[0] is not None:
            return True
        if step == total_ops:
            if max(mr) == target:
                seq_sol[0] = seq_cur[:]
                return True
            return False
        if lb(jp, jr, mr) > target:
            return False
        key = (tuple(jp), tuple(jr), tuple(mr))
        if key in fail_memo:
            return False
        for ji in range(J):
            k = jp[ji]
            if k < ops_per_job[ji]:
                m, d = jobs[ji][k]
                end = max(jr[ji], mr[m]) + d
                if end > target:
                    continue
                old_jr, old_mr = jr[ji], mr[m]
                jp[ji] = k + 1; jr[ji] = end; mr[m] = end
                seq_cur.append(ji)
                if dfs_lex(step + 1, jp, jr, mr):
                    return True
                seq_cur.pop()
                jp[ji] = k; jr[ji] = old_jr; mr[m] = old_mr
        fail_memo.add(key)
        return False
    
    assert dfs_lex(0, jp0[:], jr0[:], mr0[:])
    return f"{target}|" + ",".join(map(str, seq_sol[0]))

def gauss_mod_p(mat, p):
    # mat is n x (n+1)
    n = len(mat)
    A = [row[:] for row in mat]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if A[r][col] % p != 0:
                piv = r
                break
        if piv is None:
            return None
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], p - 2, p)
        A[col] = [(x * inv) % p for x in A[col]]
        for r in range(n):
            if r != col and A[r][col] != 0:
                f = A[r][col]
                A[r] = [(A[r][c] - f * A[col][c]) % p for c in range(n + 1)]
    return [A[i][n] % p for i in range(n)]

def crt_pair(a1, m1, a2, m2):
    inv = pow(m1, -1, m2)
    k = ((a2 - a1) * inv) % m2
    return a1 + m1 * k, m1 * m2

def solve_congruence_matrix(j):
    tables = j["tables"]
    rng = random.Random(42)
    nvars = len(tables[0]["rows"][0]) - 1
    
    rems = [[] for _ in range(nvars)]
    mods = []
    for tb in tables:
        p = tb["p"]
        rows = tb["rows"]
        n = len(rows)
        target_inliers = n - 3
        sol = None
        for _ in range(1000):
            sample = rng.sample(rows, nvars)
            x = gauss_mod_p(sample, p)
            if x is None:
                continue
            ok = sum(1 for r in rows if sum(r[i] * x[i] for i in range(nvars)) % p == r[nvars] % p)
            if ok == target_inliers:
                sol = x
                break
        assert sol is not None, f"failed mod {p}"
        mods.append(p)
        for i in range(nvars):
            rems[i].append(sol[i])
    
    out = []
    for i in range(nvars):
        a, m = rems[i][0], mods[0]
        for k in range(1, len(mods)):
            a, m = crt_pair(a, m, rems[i][k], mods[k])
        out.append(str(a % m))
    ans = ",".join(out)
    if "answer_sha256" in j:
        assert hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"], f"sha mismatch: {ans}"
    return ans
