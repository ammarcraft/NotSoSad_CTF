import json
from functools import lru_cache
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_02.txt").read_text())
clues = data["evidence"][0]["json"]
N = clues["size"]
rows_spec = clues["rows"]
cols_spec = clues["columns"]
q_targets = clues["quadrants"]  # TL, TR, BL, BR
d_targets = clues["diagonals"]  # main, anti

def expand_patterns(spec):
    runs = spec["runs"]
    total = spec["total"]
    null_idxs = [i for i, r in enumerate(runs) if r is None]
    if not null_idxs:
        return [tuple(runs)]
    known_sum = sum(r for r in runs if r is not None)
    rem = total - known_sum
    assert len(null_idxs) == 2
    pats = []
    for a in range(1, rem):
        b = rem - a
        r = list(runs)
        r[null_idxs[0]] = a
        r[null_idxs[1]] = b
        # Quick feasibility check: sum + len - 1 <= N
        if total + len(r) - 1 <= N:
            pats.append(tuple(r))
    return pats

row_pats = [expand_patterns(s) for s in rows_spec]
col_pats = [expand_patterns(s) for s in cols_spec]
print("Max row pat options:", max(len(p) for p in row_pats), "Max col pat options:", max(len(p) for p in col_pats))

def line_propagate_single(runs, line):
    # line is tuple of N ints: -1 unknown, 0 empty, 1 filled
    # Returns (can_be_0_mask, can_be_1_mask) or None if infeasible
    m = len(runs)
    # Build prefix sums of line? Simple DP with bitmasks
    # dp_fwd[k][j] = can place first k runs ending strictly before position j (with gap if k>0, so j is start of next run or end)
    # Better: state (i, k) where i in 0..N is number of cells placed, k in 0..m is runs placed.
    # To avoid trailing empty complexity, when placing run k at [s, s+r), require s+r <= N and if k < m-1 require cell s+r != 1 (so next starts at s+r+1).
    # Actually forward DP using ints: can_start_empty[i] etc.
    # Classic fast O(N*m) nonogram propagator:
    # Let's represent line as two ints: must1, must0
    must1 = [1 if v == 1 else 0 for v in line]
    must0 = [1 if v == 0 else 0 for v in line]
    # prefix sum of must1 and must0 for O(1) range checks
    p1 = [0] * (N + 1)
    p0 = [0] * (N + 1)
    for i in range(N):
        p1[i+1] = p1[i] + must1[i]
        p0[i+1] = p0[i] + must0[i]

    def can_fill(a, b):
        return p0[b] == p0[a]
    def can_empty(a, b):
        return p1[b] == p1[a]

    # fwd[k][i]: bool, first k runs fit in [0, i)
    fwd = [[False] * (N + 1) for _ in range(m + 1)]
    fwd[0][0] = True
    for i in range(1, N + 1):
        fwd[0][i] = fwd[0][i-1] and (line[i-1] != 1)
    for k in range(1, m + 1):
        r = runs[k - 1]
        for i in range(r, N + 1):
            # either cell i-1 is empty (only allowed if k < m or trailing empties allowed - always allowed!)
            ok = False
            if line[i-1] != 1 and fwd[k][i-1]:
                ok = True
            # or run k ends exactly at i: occupies [i-r, i)
            if not ok and can_fill(i - r, i):
                if k == 1:
                    if can_empty(0, i - r):
                        ok = True
                else:
                    if i - r - 1 >= 0 and line[i - r - 1] != 1 and fwd[k-1][i - r - 1]:
                        ok = True
            fwd[k][i] = ok

    if not fwd[m][N]:
        return None

    # bwd[k][i]: bool, runs k..m-1 fit in [i, N)
    bwd = [[False] * (N + 1) for _ in range(m + 1)]
    bwd[m][N] = True
    for i in range(N - 1, -1, -1):
        bwd[m][i] = bwd[m][i+1] and (line[i] != 1)
    for k in range(m - 1, -1, -1):
        r = runs[k]
        for i in range(N - r, -1, -1):
            ok = False
            if line[i] != 1 and bwd[k][i+1]:
                ok = True
            if not ok and can_fill(i, i + r):
                if k == m - 1:
                    if can_empty(i + r, N):
                        ok = True
                else:
                    if i + r + 1 <= N and line[i + r] != 1 and bwd[k+1][i + r + 1]:
                        ok = True
            bwd[k][i] = ok

    can0 = 0
    can1 = 0
    # A cell i can be 0 if some k splits at i: fwd[k][i] and bwd[k][i+1]
    for i in range(N):
        if line[i] != 1:
            for k in range(m + 1):
                if fwd[k][i] and bwd[k][i+1]:
                    can0 |= (1 << i)
                    break
    # A cell i can be 1 if some run k can be placed at [s, s+r) covering i
    for k in range(m):
        r = runs[k]
        for s in range(N - r + 1):
            e = s + r
            if not can_fill(s, e):
                continue
            left_ok = can_empty(0, s) if k == 0 else (s - 1 >= 0 and line[s-1] != 1 and fwd[k][s-1])
            if not left_ok:
                continue
            right_ok = can_empty(e, N) if k == m - 1 else (e + 1 <= N and line[e] != 1 and bwd[k+1][e+1])
            if not right_ok:
                continue
            # All cells in [s, e) can be 1
            can1 |= ((1 << r) - 1) << s
    return can0, can1

def propagate_line(pats, line):
    # Returns (new_line, valid_pats) or None
    total_c0 = 0
    total_c1 = 0
    new_pats = []
    for p in pats:
        res = line_propagate_single(p, line)
        if res is not None:
            new_pats.append(p)
            total_c0 |= res[0]
            total_c1 |= res[1]
    if not new_pats:
        return None
    new_line = list(line)
    for i in range(N):
        b0 = (total_c0 >> i) & 1
        b1 = (total_c1 >> i) & 1
        if not b0 and not b1:
            return None
        if b0 and not b1:
            new_line[i] = 0
        elif b1 and not b0:
            new_line[i] = 1
    return new_line, new_pats

def check_extra_counts(grid):
    half = N // 2
    # quadrants: TL, TR, BL, BR
    qs = [
        (0, half, 0, half, q_targets[0]),
        (0, half, half, N, q_targets[1]),
        (half, N, 0, half, q_targets[2]),
        (half, N, half, N, q_targets[3]),
    ]
    changed = False
    for r0, r1, c0, c1, target in qs:
        ones = 0
        unk = []
        for r in range(r0, r1):
            for c in range(c0, c1):
                v = grid[r][c]
                if v == 1: ones += 1
                elif v == -1: unk.append((r, c))
        if ones > target or ones + len(unk) < target:
            return None, False
        if unk and ones == target:
            for r, c in unk: grid[r][c] = 0
            changed = True
        elif unk and ones + len(unk) == target:
            for r, c in unk: grid[r][c] = 1
            changed = True
    # diagonals
    for is_anti, target in ((False, d_targets[0]), (True, d_targets[1])):
        ones = 0
        unk = []
        for i in range(N):
            c = (N - 1 - i) if is_anti else i
            v = grid[i][c]
            if v == 1: ones += 1
            elif v == -1: unk.append((i, c))
        if ones > target or ones + len(unk) < target:
            return None, False
        if unk and ones == target:
            for r, c in unk: grid[r][c] = 0
            changed = True
        elif unk and ones + len(unk) == target:
            for r, c in unk: grid[r][c] = 1
            changed = True
    return grid, changed

def propagate_all(grid, rpats, cpats):
    grid = [row[:] for row in grid]
    rpats = [list(p) for p in rpats]
    cpats = [list(p) for p in cpats]
    dirty_r = set(range(N))
    dirty_c = set(range(N))
    while dirty_r or dirty_c:
        while dirty_r:
            r = dirty_r.pop()
            line = grid[r]
            res = propagate_line(rpats[r], line)
            if res is None:
                return None
            new_line, np = res
            rpats[r] = np
            for c in range(N):
                if new_line[c] != line[c]:
                    grid[r][c] = new_line[c]
                    dirty_c.add(c)
        while dirty_c:
            c = dirty_c.pop()
            line = [grid[r][c] for r in range(N)]
            res = propagate_line(cpats[c], line)
            if res is None:
                return None
            new_line, np = res
            cpats[c] = np
            for r in range(N):
                if new_line[r] != line[r]:
                    grid[r][c] = new_line[r]
                    dirty_r.add(r)
        # Check quadrants and diagonals
        res_g, changed = check_extra_counts(grid)
        if res_g is None:
            return None
        if changed:
            dirty_r.update(range(N))
            dirty_c.update(range(N))
    return grid, rpats, cpats

solutions = []
nodes = 0

def solve(grid, rpats, cpats):
    global nodes
    nodes += 1
    res = propagate_all(grid, rpats, cpats)
    if res is None:
        return
    grid, rpats, cpats = res
    # Find unknown cell
    unk = [(r, c) for r in range(N) for c in range(N) if grid[r][c] == -1]
    if not unk:
        solutions.append(grid)
        return
    # Heuristic: choose cell in row/col with fewest unknowns or smallest pat count
    # Also check if any row/col has multiple pattern options and try probing
    best_cell = None
    best_score = 10**9
    for r, c in unk:
        # prefer cells with high constraint
        score = len(rpats[r]) * len(cpats[c])
        if score < best_score:
            best_score = score
            best_cell = (r, c)
    r, c = best_cell
    for val in (1, 0):
        g2 = [row[:] for row in grid]
        g2[r][c] = val
        solve(g2, rpats, cpats)
        if len(solutions) >= 2:
            return

init_grid = [[-1] * N for _ in range(N)]
# First report propagation progress
res0 = propagate_all(init_grid, row_pats, col_pats)
assert res0 is not None
g0, rp0, cp0 = res0
known = sum(1 for r in range(N) for c in range(N) if g0[r][c] != -1)
print(f"After initial propagation: {known}/{N*N} cells known!")
print("Remaining row pat counts:", [len(p) for p in rp0])
print("Remaining col pat counts:", [len(p) for p in cp0])

solve(g0, rp0, cp0)
print(f"Solutions found: {len(solutions)} (nodes={nodes})")
if solutions:
    sol = solutions[0]
    # Full verification
    def get_runs(line):
        runs = []
        cur = 0
        for v in line:
            if v == 1: cur += 1
            elif cur:
                runs.append(cur)
                cur = 0
        if cur: runs.append(cur)
        return runs

    for r in range(N):
        gr = get_runs(sol[r])
        spec = rows_spec[r]
        assert sum(gr) == spec["total"] and len(gr) == len(spec["runs"])
        for a, b in zip(gr, spec["runs"]):
            if b is not None: assert a == b
    for c in range(N):
        gc = get_runs([sol[r][c] for r in range(N)])
        spec = cols_spec[c]
        assert sum(gc) == spec["total"] and len(gc) == len(spec["runs"])
        for a, b in zip(gc, spec["runs"]):
            if b is not None: assert a == b
    half = N // 2
    qs = [
        sum(sol[r][c] for r in range(half) for c in range(half)),
        sum(sol[r][c] for r in range(half) for c in range(half, N)),
        sum(sol[r][c] for r in range(half, N) for c in range(half)),
        sum(sol[r][c] for r in range(half, N) for c in range(half, N)),
    ]
    assert qs == q_targets, f"quadrants {qs} != {q_targets}"
    ds = [sum(sol[i][i] for i in range(N)), sum(sol[i][N-1-i] for i in range(N))]
    assert ds == d_targets, f"diags {ds} != {d_targets}"
    print("ALL NONOGRAM CONSTRAINTS VERIFIED!")

    answer = "".join(str(sol[r][c]) for r in range(N) for c in range(N))
    print(f"Answer len={len(answer)}")
    text, sha = decrypt_and_save(3, answer)
    print(f"\nPAGE 3 DECRYPT OK! sha={sha}")
    print(text)
