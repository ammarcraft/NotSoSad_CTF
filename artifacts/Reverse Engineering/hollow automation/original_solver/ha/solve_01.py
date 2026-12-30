import hashlib
import json
import sys

sys.path.insert(0, "ha")
import chain

d = json.loads(open("ha/records/01_0_data.bin").read())[0]["json"]
N = d["size"]
rows_spec = d["rows"]
cols_spec = d["columns"]
quads = d["quadrants"]
diags = d["diagonals"]


def gen_concrete_runs(runs, total):
    known_sum = sum(x for x in runs if x is not None)
    rem = total - known_sum
    n_null = sum(1 for x in runs if x is None)
    if n_null == 0:
        return [tuple(runs)]
    assert n_null == 2
    res = []
    # Check minimum line length: total + len(runs) - 1 <= N
    if total + len(runs) - 1 > N:
        return []
    for a in range(1, rem):
        b = rem - a
        r = []
        k = 0
        for x in runs:
            if x is None:
                r.append(a if k == 0 else b)
                k += 1
            else:
                r.append(x)
        res.append(tuple(r))
    return res


def gen_patterns(runs, total):
    pats = []
    for r in gen_concrete_runs(runs, total):
        k = len(r)
        rem = [0] * (k + 1)
        for i in range(k - 1, -1, -1):
            rem[i] = rem[i + 1] + r[i] + (1 if i < k - 1 else 0)

        def rec(idx, pos, mask):
            if idx == k:
                pats.append(mask)
                return
            length = r[idx]
            max_start = N - rem[idx]
            for s in range(pos, max_start + 1):
                bit = ((1 << length) - 1) << s
                rec(idx + 1, s + length + 1, mask | bit)

        rec(0, 0, 0)
    return pats


# Use DP per line instead of enumerating all patterns for speed/memory
# Each cell in grid: -1 unknown, 0 empty, 1 filled
def line_propagate_dp(runs_list, line):
    # Returns (ok, new_must1, new_must0) where new_must1 & new_must0 are bitmasks
    must1 = 0
    must0 = 0
    for i in range(N):
        if line[i] == 1:
            must1 |= 1 << i
        elif line[i] == 0:
            must0 |= 1 << i

    can1 = 0
    can0 = 0
    found_any = False

    for r in runs_list:
        k = len(r)
        # Forward DP: dp[i][j] = can match prefix of length i with first j runs, ending at/before i
        # Specifically: state (pos, j) meaning we have placed runs 0..j-1 and are now at cell pos
        # (after the mandatory gap if j > 0)
        # Use bitmask or simple bool list
        fwd = [[False] * (k + 1) for _ in range(N + 2)]
        fwd[0][0] = True
        for pos in range(N + 1):
            for j in range(k + 1):
                if not fwd[pos][j]:
                    continue
                if pos < N and line[pos] != 1:
                    fwd[pos + 1][j] = True
                if j < k:
                    L = r[j]
                    if pos + L <= N:
                        # check cells pos..pos+L-1 not forced 0
                        ok = True
                        seg = ((1 << L) - 1) << pos
                        if seg & must0:
                            ok = False
                        elif pos + L < N and line[pos + L] == 1:
                            ok = False
                        if ok:
                            nxt = pos + L + (1 if pos + L < N else 0)
                            fwd[nxt][j + 1] = True
        if not (fwd[N][k] or fwd[N + 1][k]):
            continue
        found_any = True
        # Backward DP: bwd[pos][j] = can finish runs j..k-1 starting at pos
        bwd = [[False] * (k + 1) for _ in range(N + 2)]
        bwd[N][k] = True
        bwd[N + 1][k] = True
        for pos in range(N, -1, -1):
            for j in range(k, -1, -1):
                if pos < N and line[pos] != 1 and bwd[pos + 1][j]:
                    bwd[pos][j] = True
                if j < k:
                    L = r[j]
                    if pos + L <= N:
                        seg = ((1 << L) - 1) << pos
                        if not (seg & must0) and not (pos + L < N and line[pos + L] == 1):
                            nxt = pos + L + (1 if pos + L < N else 0)
                            if bwd[nxt][j + 1]:
                                bwd[pos][j] = True
        # Accumulate can0 / can1
        for pos in range(N):
            for j in range(k + 1):
                if not fwd[pos][j]:
                    continue
                if line[pos] != 1 and bwd[pos + 1][j]:
                    can0 |= 1 << pos
                if j < k:
                    L = r[j]
                    if pos + L <= N:
                        seg = ((1 << L) - 1) << pos
                        if not (seg & must0) and not (pos + L < N and line[pos + L] == 1):
                            nxt = pos + L + (1 if pos + L < N else 0)
                            if bwd[nxt][j + 1]:
                                can1 |= seg
                                if pos + L < N:
                                    can0 |= 1 << (pos + L)
    if not found_any:
        return False, 0, 0
    return True, can1 & ~can0, can0 & ~can1


row_runs = [gen_concrete_runs(s["runs"], s["total"]) for s in rows_spec]
col_runs = [gen_concrete_runs(s["runs"], s["total"]) for s in cols_spec]
print("Max concrete run lists: rows", max(len(x) for x in row_runs), "cols", max(len(x) for x in col_runs))


def propagate_sum(cells, target):
    # cells: list of (r, c), returns (ok, updates)
    ones = 0
    unk = []
    for r, c in cells:
        v = grid[r][c]
        if v == 1:
            ones += 1
        elif v == -1:
            unk.append((r, c))
    if ones > target or ones + len(unk) < target:
        return False, []
    upd = []
    if ones == target and unk:
        for r, c in unk:
            upd.append((r, c, 0))
    elif ones + len(unk) == target and unk:
        for r, c in unk:
            upd.append((r, c, 1))
    return True, upd


quad_cells = [
    [(r, c) for r in range(12) for c in range(12)],
    [(r, c) for r in range(12) for c in range(12, 24)],
    [(r, c) for r in range(12, 24) for c in range(12)],
    [(r, c) for r in range(12, 24) for c in range(12, 24)],
]
diag_cells = [
    [(i, i) for i in range(N)],
    [(i, N - 1 - i) for i in range(N)],
]


def propagate(dirty_rows=None, dirty_cols=None):
    dr = set(range(N)) if dirty_rows is None else set(dirty_rows)
    dc = set(range(N)) if dirty_cols is None else set(dirty_cols)
    changes = []
    while True:
        progressed = False
        while dr or dc:
            while dr:
                r = dr.pop()
                line = grid[r]
                if all(v != -1 for v in line):
                    # quick validate
                    ok, _, _ = line_propagate_dp(row_runs[r], line)
                    if not ok:
                        return False, changes
                    continue
                ok, m1, m0 = line_propagate_dp(row_runs[r], line)
                if not ok:
                    return False, changes
                for c in range(N):
                    if line[c] == -1:
                        if (m1 >> c) & 1:
                            grid[r][c] = 1
                            changes.append((r, c))
                            dc.add(c)
                            progressed = True
                        elif (m0 >> c) & 1:
                            grid[r][c] = 0
                            changes.append((r, c))
                            dc.add(c)
                            progressed = True
            while dc:
                c = dc.pop()
                line = [grid[r][c] for r in range(N)]
                if all(v != -1 for v in line):
                    ok, _, _ = line_propagate_dp(col_runs[c], line)
                    if not ok:
                        return False, changes
                    continue
                ok, m1, m0 = line_propagate_dp(col_runs[c], line)
                if not ok:
                    return False, changes
                for r in range(N):
                    if grid[r][c] == -1:
                        if (m1 >> r) & 1:
                            grid[r][c] = 1
                            changes.append((r, c))
                            dr.add(r)
                            progressed = True
                        elif (m0 >> r) & 1:
                            grid[r][c] = 0
                            changes.append((r, c))
                            dr.add(r)
                            progressed = True
        # Extra sum constraints
        for cells, tgt in list(zip(quad_cells, quads)) + list(zip(diag_cells, diags)):
            ok, upd = propagate_sum(cells, tgt)
            if not ok:
                return False, changes
            for r, c, val in upd:
                grid[r][c] = val
                changes.append((r, c))
                dr.add(r)
                dc.add(c)
                progressed = True
        if not (dr or dc):
            break
    return True, changes


def undo(changes):
    for r, c in changes:
        grid[r][c] = -1


grid = [[-1] * N for _ in range(N)]
ok, _ = propagate()
assert ok
filled = sum(1 for r in range(N) for c in range(N) if grid[r][c] != -1)
print(f"After initial propagation: {filled}/{N*N} cells fixed")

solutions = []


def solve():
    if len(solutions) >= 2:
        return
    # find best unknown cell (in a line with fewest unknowns)
    best = None
    best_score = 10**9
    for r in range(N):
        u_r = sum(1 for c in range(N) if grid[r][c] == -1)
        if u_r == 0:
            continue
        for c in range(N):
            if grid[r][c] == -1:
                u_c = sum(1 for rr in range(N) if grid[rr][c] == -1)
                sc = min(u_r, u_c) * 100 + u_r + u_c
                if sc < best_score:
                    best_score = sc
                    best = (r, c)
    if best is None:
        solutions.append([row[:] for row in grid])
        return
    r, c = best
    for val in (1, 0):
        grid[r][c] = val
        ok, ch = propagate([r], [c])
        if ok:
            solve()
        undo(ch)
        grid[r][c] = -1
        if len(solutions) >= 2:
            return


solve()
print("Solutions found:", len(solutions))
sol = solutions[0]
bits = "".join(str(v) for row in sol for v in row)
h = hashlib.sha256(bits.encode()).hexdigest()
print("SHA256:", h)
assert h == "7e57a56466b944dcafbe5ed8715fa41e0ce3ec7046d6fae0411ac33cbf5628ac"
print("MATCHES HANDOFF SHA256!")

# Combine with Blackout Timetable answer from 01.txt
ans_bt = (chain.ANS_DIR / "01.txt").read_text().strip()
if "\n" in ans_bt:
    ans_bt = ans_bt.split("\n")[-1]
ans1 = bits + "\n" + ans_bt
chain.save_answer(1, ans1)
items2 = chain.test_next(1)
print(f"RECORD 2 UNWRAPPED! {len(items2)} puzzles")
for i, (sp, dt) in enumerate(items2):
    print(f"--- R2.{i} ({len(dt)} bytes) ---")
    print(sp[:300])
