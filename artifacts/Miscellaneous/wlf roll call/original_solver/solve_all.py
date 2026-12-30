import hashlib
import json
import os
import struct
from itertools import permutations
from sealed_data import SEALED

SOLVED_FILE = os.path.join(os.path.dirname(__file__), 'solved.json')

def canonical_json(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

def decrypt_page(prev_result, sealed_rec):
    key = hashlib.sha256(canonical_json(prev_result)).digest()
    nonce = bytes.fromhex(sealed_rec['nonce'])
    ct = bytes.fromhex(sealed_rec['ciphertext'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(ct):
        h = hashlib.blake2b(nonce + struct.pack('>I', counter), key=key, digest_size=32).digest()
        stream.extend(h)
        counter += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    digest = hashlib.sha256(pt).hexdigest()
    assert digest == sealed_rec['digest'], f"Digest mismatch on page {sealed_rec['number']}! got {digest}, expected {sealed_rec['digest']}"
    return json.loads(pt.decode('utf-8'))

def visible_count(line):
    m = 0
    c = 0
    for x in line:
        if x > m:
            m = x
            c += 1
    return c

def solve_skyscrapers(data):
    left = data['left']
    right = data['right']
    top = data['top']
    bottom = data['bottom']
    n = len(left)
    givens = {(r, c): v for r, c, v in data.get('givens', [])}
    row_perms = []
    for r in range(n):
        perms = []
        for p in permutations(range(1, n + 1)):
            if any((r, c) in givens and givens[(r, c)] != p[c] for c in range(n)):
                continue
            if left[r] != 0 and visible_count(p) != left[r]:
                continue
            if right[r] != 0 and visible_count(p[::-1]) != right[r]:
                continue
            perms.append(p)
        row_perms.append(perms)
    col_used = [0] * n
    grid = [None] * n
    sols = []
    def bt(r):
        if r == n:
            for c in range(n):
                col = [grid[i][c] for i in range(n)]
                if top[c] != 0 and visible_count(col) != top[c]:
                    return
                if bottom[c] != 0 and visible_count(col[::-1]) != bottom[c]:
                    return
            sols.append([list(row) for row in grid])
            return
        for p in row_perms[r]:
            ok = True
            for c in range(n):
                if col_used[c] & (1 << p[c]):
                    ok = False
                    break
            if not ok:
                continue
            for c in range(n):
                col_used[c] |= (1 << p[c])
            grid[r] = p
            bt(r + 1)
            for c in range(n):
                col_used[c] ^= (1 << p[c])
    bt(0)
    assert len(sols) == 1, f"Skyscrapers: {len(sols)} sols"
    return sols[0]

def solve_futoshiki(data):
    # Ranked bunkrooms: 6x6 Latin square with horizontal/vertical inequalities
    givens = {(r, c): v for r, c, v in data.get('givens', [])}
    n = 6
    if givens:
        n = max(max(r, c) for r, c in givens) + 1
    for r, c, _ in data.get('horizontal', []):
        n = max(n, r + 1, c + 2)
    for r, c, _ in data.get('vertical', []):
        n = max(n, r + 2, c + 1)
    h_cons = {(r, c): less for r, c, less in data.get('horizontal', [])}
    v_cons = {(r, c): less for r, c, less in data.get('vertical', [])}

    row_perms = []
    for r in range(n):
        perms = []
        for p in permutations(range(1, n + 1)):
            ok = True
            for c in range(n):
                if (r, c) in givens and givens[(r, c)] != p[c]:
                    ok = False
                    break
                if (r, c) in h_cons:
                    less = h_cons[(r, c)]
                    if less and not (p[c] < p[c + 1]):
                        ok = False
                        break
                    if not less and not (p[c] > p[c + 1]):
                        ok = False
                        break
            if ok:
                perms.append(p)
        row_perms.append(perms)

    col_used = [0] * n
    grid = [None] * n
    sols = []
    def bt(r):
        if r == n:
            sols.append([list(row) for row in grid])
            return
        for p in row_perms[r]:
            ok = True
            for c in range(n):
                if col_used[c] & (1 << p[c]):
                    ok = False
                    break
                if r > 0 and (r - 1, c) in v_cons:
                    less = v_cons[(r - 1, c)]
                    if less and not (grid[r - 1][c] < p[c]):
                        ok = False
                        break
                    if not less and not (grid[r - 1][c] > p[c]):
                        ok = False
                        break
            if not ok:
                continue
            for c in range(n):
                col_used[c] |= (1 << p[c])
            grid[r] = p
            bt(r + 1)
            for c in range(n):
                col_used[c] ^= (1 << p[c])
    bt(0)
    assert len(sols) == 1, f"Futoshiki: {len(sols)} sols"
    return sols[0]

def solve_binairo(data):
    n = data['n']
    givens = {(r, c): v for r, c, v in data.get('givens', [])}
    half = n // 2
    valid_lines = []
    for mask in range(1 << n):
        if mask.bit_count() != half:
            continue
        ok = True
        for i in range(n - 2):
            b0 = (mask >> i) & 1
            b1 = (mask >> (i + 1)) & 1
            b2 = (mask >> (i + 2)) & 1
            if b0 == b1 == b2:
                ok = False
                break
        if ok:
            valid_lines.append(mask)
    valid_set = set(valid_lines)

    row_cands = []
    for r in range(n):
        cands = []
        for mask in valid_lines:
            ok = True
            for c in range(n):
                if (r, c) in givens and ((mask >> c) & 1) != givens[(r, c)]:
                    ok = False
                    break
            if ok:
                cands.append(mask)
        row_cands.append(cands)

    grid = [0] * n
    used_rows = set()
    sols = []

    def bt(r):
        if r == n:
            col_masks = set()
            for c in range(n):
                cm = 0
                for i in range(n):
                    if (grid[i] >> c) & 1:
                        cm |= (1 << i)
                if cm not in valid_set or cm in col_masks:
                    return
                col_masks.add(cm)
            sols.append([[((grid[i] >> c) & 1) for c in range(n)] for i in range(n)])
            return
        for mask in row_cands[r]:
            if mask in used_rows:
                continue
            # Quick column pruning: no > half ones/zeros, no 3 consecutive
            ok = True
            for c in range(n):
                bit = (mask >> c) & 1
                if r >= 2:
                    if ((grid[r - 2] >> c) & 1) == ((grid[r - 1] >> c) & 1) == bit:
                        ok = False
                        break
                ones = bit
                for i in range(r):
                    ones += (grid[i] >> c) & 1
                zeros = (r + 1) - ones
                if ones > half or zeros > half:
                    ok = False
                    break
            if not ok:
                continue
            used_rows.add(mask)
            grid[r] = mask
            bt(r + 1)
            used_rows.remove(mask)

    bt(0)
    assert len(sols) == 1, f"Binairo: {len(sols)} sols"
    return sols[0]

def solve_star_battle(data):
    regions = data['regions']
    n = len(regions)
    forbidden = {(r, c) for r, c in data.get('forbidden', [])}
    col_used = [False] * n
    reg_used = set()
    cols = [-1] * n
    sols = []
    def bt(r):
        if r == n:
            sols.append(list(cols))
            return
        for c in range(n):
            if (r, c) in forbidden or col_used[c]:
                continue
            reg = regions[r][c]
            if reg in reg_used:
                continue
            if r > 0 and abs(cols[r - 1] - c) <= 1:
                continue
            col_used[c] = True
            reg_used.add(reg)
            cols[r] = c
            bt(r + 1)
            col_used[c] = False
            reg_used.remove(reg)
    bt(0)
    assert len(sols) == 1, f"Star battle: {len(sols)} sols"
    return sols[0]

def solve_shikaku(data):
    size = data['size']
    clues = data['clues']
    n_clues = len(clues)
    clue_pos = [(r, c) for r, c, a in clues]
    clue_set = set(clue_pos)

    # For each clue, generate all valid rectangles (mask, [r0, c0, r1, c1])
    rects = []
    for idx, (cr, cc, area) in enumerate(clues):
        cands = []
        for h in range(1, size + 1):
            if area % h != 0:
                continue
            w = area // h
            if w > size:
                continue
            for r0 in range(max(0, cr - h + 1), min(cr, size - h) + 1):
                r1 = r0 + h
                for c0 in range(max(0, cc - w + 1), min(cc, size - w) + 1):
                    c1 = c0 + w
                    # Check no other clue inside
                    ok = True
                    for j, (orow, ocol) in enumerate(clue_pos):
                        if j != idx and r0 <= orow < r1 and c0 <= ocol < c1:
                            ok = False
                            break
                    if not ok:
                        continue
                    mask = 0
                    for r in range(r0, r1):
                        for c in range(c0, c1):
                            mask |= (1 << (r * size + c))
                    cands.append((mask, [r0, c0, r1, c1]))
        rects.append(cands)

    # Support optional 'fixed' rectangles if present
    fixed = data.get('fixed', [])
    fixed_map = {}
    for fr in fixed:
        # Assume [r0,c0,r1,c1]
        r0, c0, r1, c1 = fr
        for idx, (cr, cc) in enumerate(clue_pos):
            if r0 <= cr < r1 and c0 <= cc < c1:
                fixed_map[idx] = [r0, c0, r1, c1]
                rects[idx] = [x for x in rects[idx] if x[1] == [r0, c0, r1, c1]]
                break

    full = (1 << (size * size)) - 1
    chosen = [None] * n_clues
    sols = []

    def bt(used_mask, rem_indices):
        if not rem_indices:
            if used_mask == full:
                sols.append([list(x) for x in chosen])
            return
        # MRV: pick clue with fewest non-overlapping rects
        best_idx = None
        best_cands = None
        for idx in rem_indices:
            cands = [x for x in rects[idx] if (x[0] & used_mask) == 0]
            if not cands:
                return
            if best_cands is None or len(cands) < len(best_cands):
                best_idx = idx
                best_cands = cands
        new_rem = [i for i in rem_indices if i != best_idx]
        for m, rect in best_cands:
            chosen[best_idx] = rect
            bt(used_mask | m, new_rem)

    bt(0, list(range(n_clues)))
    assert len(sols) == 1, f"Shikaku: {len(sols)} sols"
    return sols[0]

def solve_minesweeper(data):
    size = data['size']
    mine_count = data['mine_count']
    clues = data['clues']
    clue_set = {(r, c) for r, c, _ in clues}

    unknowns = [(r, c) for r in range(size) for c in range(size) if (r, c) not in clue_set]
    u_idx = {pos: i for i, pos in enumerate(unknowns)}
    constraints = []
    for cr, cc, val in clues:
        nbrs = []
        for dr in (-1, 0, 1):
            for dc in (-1, 0, 1):
                if dr == 0 and dc == 0:
                    continue
                nr, nc = cr + dr, cc + dc
                if (nr, nc) in u_idx:
                    nbrs.append(u_idx[(nr, nc)])
        constraints.append((nbrs, val))
    # Global mine count constraint
    constraints.append((list(range(len(unknowns))), mine_count))

    n_u = len(unknowns)
    init_state = [-1] * n_u  # -1 unknown, 0 safe, 1 mine
    sols = []

    def propagate(state):
        changed = True
        while changed:
            changed = False
            for nbrs, val in constraints:
                mines = 0
                unk = []
                for i in nbrs:
                    if state[i] == 1:
                        mines += 1
                    elif state[i] == -1:
                        unk.append(i)
                rem = val - mines
                if rem < 0 or rem > len(unk):
                    return False
                if unk:
                    if rem == 0:
                        for i in unk:
                            state[i] = 0
                        changed = True
                    elif rem == len(unk):
                        for i in unk:
                            state[i] = 1
                        changed = True
        return True

    def bt(state):
        if not propagate(state):
            return
        # Find an unassigned variable in the smallest active constraint
        best_var = None
        best_len = 10**9
        for nbrs, val in constraints:
            unk = [i for i in nbrs if state[i] == -1]
            if unk and len(unk) < best_len:
                best_len = len(unk)
                best_var = unk[0]
        if best_var is None:
            sols.append([list(unknowns[i]) for i in range(n_u) if state[i] == 1])
            return
        for v in (1, 0):
            ns = state[:]
            ns[best_var] = v
            bt(ns)

    bt(init_state)
    assert len(sols) == 1, f"Minesweeper: {len(sols)} sols"
    return sorted(sols[0])

def solve_tents(data):
    size = data['size']
    trees = [tuple(t) for t in data['trees']]
    tree_set = set(trees)
    row_counts = data['row_counts']
    col_counts = data['col_counts']
    forbidden = {(r, c) for r, c in data.get('forbidden', [])}

    # Possible tent cells per tree
    tree_cands = []
    for tr, tc in trees:
        cands = []
        for dr, dc in ((-1, 0), (1, 0), (0, -1), (0, 1)):
            nr, nc = tr + dr, tc + dc
            if 0 <= nr < size and 0 <= nc < size:
                if (nr, nc) not in tree_set and (nr, nc) not in forbidden:
                    if row_counts[nr] > 0 and col_counts[nc] > 0:
                        cands.append((nr, nc))
        tree_cands.append(cands)

    # Sort trees by fewest candidates
    order = sorted(range(len(trees)), key=lambda i: len(tree_cands[i]))
    placed = set()
    r_used = [0] * size
    c_used = [0] * size
    sol_sets = set()

    def bt(k):
        if k == len(order):
            if r_used == row_counts and c_used == col_counts:
                sol_sets.add(tuple(sorted(placed)))
            return
        ti = order[k]
        for nr, nc in tree_cands[ti]:
            if r_used[nr] >= row_counts[nr] or c_used[nc] >= col_counts[nc]:
                continue
            # Check not touching any placed tent (8-neighbors + self)
            ok = True
            for dr in (-1, 0, 1):
                for dc in (-1, 0, 1):
                    if (nr + dr, nc + dc) in placed:
                        ok = False
                        break
                if not ok:
                    break
            if not ok:
                continue
            placed.add((nr, nc))
            r_used[nr] += 1
            c_used[nc] += 1
            bt(k + 1)
            placed.remove((nr, nc))
            r_used[nr] -= 1
            c_used[nc] -= 1

    bt(0)
    assert len(sol_sets) == 1, f"Tents: {len(sol_sets)} sols"
    return [list(p) for p in next(iter(sol_sets))]

def solve_witness(data):
    n = data['people']
    stmts = [[(int(m, 16), k) for m, k in person_s] for person_s in data['statements']]
    import numpy as np
    if n <= 22:
        # Vectorized check over all 2^n assignments
        pop = np.zeros(1 << n, dtype=np.uint8)
        for i in range(n):
            bit = 1 << i
            # numpy vectorized popcount
        # Faster: use a precomputed lookup table for 9 bits
        half = (n + 1) // 2
        lut = np.array([x.bit_count() for x in range(1 << half)], dtype=np.uint8)
        mask_lo = (1 << half) - 1
        cands = np.arange(1 << n, dtype=np.uint32)
        for i, person_s in enumerate(stmts):
            if len(cands) == 0:
                break
            hi = ((cands >> i) & 1) == 1
            keep = np.ones(len(cands), dtype=bool)
            for m, k in person_s:
                x = cands & m
                cnt = lut[x & mask_lo] + lut[x >> half]
                eq = (cnt == k)
                keep &= (eq == hi)
            cands = cands[keep]
        assert len(cands) == 1, f"Witness: {len(cands)} sols"
        ans = int(cands[0])
        return [i for i in range(n) if (ans >> i) & 1]
    raise NotImplementedError(f"Witness n={n} too large")

def solve_locker(data):
    guesses = data['guesses']
    n = len(guesses[0][0])
    forbid = [0] * n
    pos_guesses = []
    for g, cnt in guesses:
        if cnt == 0:
            for i, d in enumerate(g):
                forbid[i] |= (1 << d)
        else:
            pos_guesses.append((g, cnt))
    # Sort pos_guesses by smallest cnt or highest constraint? Actually just check during backtracking
    rem_pos = [0] * n
    used = 0
    perm = [-1] * n
    sols = []
    match_cnt = [0] * len(pos_guesses)

    def bt(i):
        nonlocal used
        if i == n:
            for j, (_, cnt) in enumerate(pos_guesses):
                if match_cnt[j] != cnt:
                    return
            sols.append(list(perm))
            return
        left = n - i
        for j, (_, cnt) in enumerate(pos_guesses):
            if match_cnt[j] > cnt or match_cnt[j] + left < cnt:
                return
        for d in range(n):
            if (used & (1 << d)) or (forbid[i] & (1 << d)):
                continue
            used |= (1 << d)
            perm[i] = d
            for j, (g, _) in enumerate(pos_guesses):
                if g[i] == d:
                    match_cnt[j] += 1
            bt(i + 1)
            for j, (g, _) in enumerate(pos_guesses):
                if g[i] == d:
                    match_cnt[j] -= 1
            used ^= (1 << d)

    bt(0)
    assert len(sols) == 1, f"Locker: {len(sols)} sols"
    return sols[0]

def solve_ration(data):
    base = data['base']
    eqs = data['equations']
    letters = sorted(set(''.join(w for eq in eqs for w in eq)))
    idx = {ch: i for i, ch in enumerate(letters)}
    leading = {idx[w[0]] for eq in eqs for w in eq if len(w) > 1}
    # Precompute coefficient vectors per equation: sum(c[i]*d[i]) == 0
    # Actually convert each word directly to integer for speed
    parsed = []
    for a, b, c in eqs:
        wa = [idx[ch] for ch in a]
        wb = [idx[ch] for ch in b]
        wc = [idx[ch] for ch in c]
        parsed.append((wa, wb, wc))
    sols = []
    for p in permutations(range(base), len(letters)):
        if any(p[li] == 0 for li in leading):
            continue
        ok = True
        for wa, wb, wc in parsed:
            va = 0
            for i in wa: va = va * base + p[i]
            vb = 0
            for i in wb: vb = vb * base + p[i]
            vc = 0
            for i in wc: vc = vc * base + p[i]
            if va + vb != vc:
                ok = False
                break
        if ok:
            sols.append(list(p))
    assert len(sols) == 1, f"Ration: {len(sols)} sols"
    return sols[0]

def solve_crossfile(data):
    rows = data['rows']
    cols = data['columns']
    n = len(rows[0])
    fixed = data.get('fixed', [])
    fixed_map = {(r, c): ch for r, c, ch in fixed}

    # Build prefix dict: prefixes[k] = set of k-char prefixes of cols
    col_prefixes = [set() for _ in range(n + 1)]
    for w in cols:
        for k in range(n + 1):
            col_prefixes[k].add(w[:k])

    # Deduplicate rows while preserving uniqueness check
    uniq_rows = list(dict.fromkeys(rows))
    # Precompute allowed rows per position (matching fixed cells)
    pos_rows = []
    for r in range(n):
        pos_rows.append([w for w in uniq_rows if all((r, c) not in fixed_map or fixed_map[(r, c)] == w[c] for c in range(n))])

    chosen = [None] * n
    used = set()
    sols = []
    col_strs = [''] * n

    # Notice: each row in uniq_rows might be checked quickly by clustering or direct prefix BT
    # With 42 rows and 42 cols, prefix BT checks col_prefixes[r+1]
    def bt(r):
        if r == n:
            sols.append(list(chosen))
            return
        nxt_pref = col_prefixes[r + 1]
        for w in pos_rows[r]:
            if w in used:
                continue
            ok = True
            for c in range(n):
                if (col_strs[c] + w[c]) not in nxt_pref:
                    ok = False
                    break
            if not ok:
                continue
            used.add(w)
            chosen[r] = w
            old = col_strs[:]
            for c in range(n):
                col_strs[c] += w[c]
            bt(r + 1)
            for c in range(n):
                col_strs[c] = old[c]
            used.remove(w)

    bt(0)
    assert len(sols) == 1, f"Crossfile: {len(sols)} sols"
    return sols[0]

def solve_battleship(data):
    size = data['size']
    fleet = sorted(data['fleet'], reverse=True)
    rows = data['rows']
    cols = data['columns']
    water = {(r, c) for r, c in data.get('water', [])}

    # Precompute valid placements per unique length
    def get_placements(length):
        cands = []
        if length == 1:
            for r in range(size):
                if rows[r] < 1:
                    continue
                for c in range(size):
                    if cols[c] < 1 or (r, c) in water:
                        continue
                    cells = ((r, c),)
                    cands.append(cells)
        else:
            # Horizontal
            for r in range(size):
                if rows[r] < length:
                    continue
                for c in range(size - length + 1):
                    if any(cols[c + k] < 1 or (r, c + k) in water for k in range(length)):
                        continue
                    cells = tuple((r, c + k) for k in range(length))
                    cands.append(cells)
            # Vertical
            for c in range(size):
                if cols[c] < length:
                    continue
                for r in range(size - length + 1):
                    if any(rows[r + k] < 1 or (r + k, c) in water for k in range(length)):
                        continue
                    cells = tuple((r + k, c) for k in range(length))
                    cands.append(cells)
        res = []
        for cells in cands:
            occ_mask = 0
            ban_mask = 0
            for r, c in cells:
                occ_mask |= (1 << (r * size + c))
                for dr in (-1, 0, 1):
                    nr = r + dr
                    if 0 <= nr < size:
                        for dc in (-1, 0, 1):
                            nc = c + dc
                            if 0 <= nc < size:
                                ban_mask |= (1 << (nr * size + nc))
            res.append((cells, occ_mask, ban_mask))
        return res

    placements_by_len = {}
    for L in set(fleet):
        placements_by_len[L] = get_placements(L)

    # Order fleet descending, break symmetry among identical lengths by placement index
    rem_r = list(rows)
    rem_c = list(cols)
    sols = set()

    def bt(idx, min_p, occ, ban):
        if idx == len(fleet):
            if all(x == 0 for x in rem_r) and all(x == 0 for x in rem_c):
                coords = tuple(sorted([r, c] for r in range(size) for c in range(size) if (occ >> (r * size + c)) & 1) and
                               [(r, c) for r in range(size) for c in range(size) if (occ >> (r * size + c)) & 1])
                sols.add(coords)
            return
        L = fleet[idx]
        cands = placements_by_len[L]
        same_as_prev = (idx > 0 and fleet[idx] == fleet[idx - 1])
        start = min_p if same_as_prev else 0
        for pi in range(start, len(cands)):
            cells, om, bm = cands[pi]
            if om & ban:
                continue
            ok = True
            for r, c in cells:
                if rem_r[r] == 0 or rem_c[c] == 0:
                    ok = False
                    break
            if not ok:
                continue
            for r, c in cells:
                rem_r[r] -= 1
                rem_c[c] -= 1
            bt(idx + 1, pi + 1, occ | om, ban | bm)
            for r, c in cells:
                rem_r[r] += 1
                rem_c[c] += 1

    bt(0, 0, 0, 0)
    assert len(sols) == 1, f"Battleship: {len(sols)} sols"
    return [list(p) for p in next(iter(sols))]

def solve_hashi(data):
    edges = data['edges']
    degree = data['degree']
    n_nodes = len(degree)
    n_edges = len(edges)
    fixed = {ei: val for ei, val in data.get('fixed', [])}

    inc = [[] for _ in range(n_nodes)]
    for ei, (u, v) in enumerate(edges):
        inc[u].append(ei)
        inc[v].append(ei)

    init_vals = [-1] * n_edges
    for ei, v in fixed.items():
        init_vals[ei] = v

    sols = []

    def is_connected(vals):
        adj = [[] for _ in range(n_nodes)]
        for ei, (u, v) in enumerate(edges):
            if vals[ei] > 0:
                adj[u].append(v)
                adj[v].append(u)
        seen = [False] * n_nodes
        stack = [0]
        seen[0] = True
        cnt = 1
        while stack:
            u = stack.pop()
            for v in adj[u]:
                if not seen[v]:
                    seen[v] = True
                    cnt += 1
                    stack.append(v)
        return cnt == n_nodes

    def propagate(vals):
        changed = True
        while changed:
            changed = False
            for u in range(n_nodes):
                s = 0
                unk = []
                for ei in inc[u]:
                    if vals[ei] == -1:
                        unk.append(ei)
                    else:
                        s += vals[ei]
                rem = degree[u] - s
                if rem < 0 or rem > 2 * len(unk):
                    return False
                if unk:
                    if rem == 0:
                        for ei in unk:
                            vals[ei] = 0
                        changed = True
                    elif rem == 2 * len(unk):
                        for ei in unk:
                            vals[ei] = 2
                        changed = True
                    elif len(unk) == 1:
                        vals[unk[0]] = rem
                        changed = True
                    elif rem == 2 * len(unk) - 1:
                        # Every unknown must be >= 1
                        pass
        return True

    def bt(vals):
        if not propagate(vals):
            return
        # Check connectivity feasibility (treating -1 as potentially open)
        # Pick unassigned edge incident to node with fewest unknowns
        best_ei = None
        best_score = 10**9
        for u in range(n_nodes):
            unk = [ei for ei in inc[u] if vals[ei] == -1]
            if unk and len(unk) < best_score:
                best_score = len(unk)
                best_ei = unk[0]
        if best_ei is None:
            if is_connected(vals):
                sols.append(list(vals))
            return
        for v in (2, 1, 0):
            nv = vals[:]
            nv[best_ei] = v
            bt(nv)

    bt(init_vals)
    assert len(sols) == 1, f"Hashi: {len(sols)} sols"
    return sols[0]

def solve_mirrors(data):
    size = data['size']
    mirrors = [tuple(m) for m in data['mirrors']]
    m_idx = {pos: i for i, pos in enumerate(mirrors)}
    probes = data['probes']
    fixed = {int(i): int(v) for i, v in data.get('fixed', [])} if data.get('fixed') else {}
    # Note: in case fixed is [[r,c], bit] or [idx, bit]
    DR = (0, 1, 0, -1)
    DC = (1, 0, -1, 0)

    def sim_probe(start, bits):
        r, c, d = start
        steps = 0
        seen = set()
        while True:
            r += DR[d]
            c += DC[d]
            steps += 1
            if not (0 <= r < size and 0 <= c < size):
                return [r, c, steps]
            state = (r, c, d)
            if state in seen:
                return [-9, -9, steps]
            seen.add(state)
            if (r, c) in m_idx:
                mi = m_idx[(r, c)]
                b = bits[mi]
                if b == -1:
                    return None
                if b == 0:
                    d = 3 - d
                else:
                    d = d ^ 1

    def sim_probe_branch(bits, probe_idx):
        start, expected = probes[probe_idx]
        r, c, d = start
        steps = 0
        seen = set()
        while True:
            r += DR[d]
            c += DC[d]
            steps += 1
            if not (0 <= r < size and 0 <= c < size):
                return [r, c, steps] == expected, None
            state = (r, c, d)
            if state in seen:
                return [-9, -9, steps] == expected, None
            seen.add(state)
            if (r, c) in m_idx:
                mi = m_idx[(r, c)]
                b = bits[mi]
                if b == -1:
                    return None, mi
                if b == 0:
                    d = 3 - d
                else:
                    d = d ^ 1

    n_m = len(mirrors)
    init = [-1] * n_m
    for k, v in fixed.items():
        init[k] = v

    sols = set()

    def bt(bits):
        first_unk = None
        for pi in range(len(probes)):
            res, unk = sim_probe_branch(bits, pi)
            if res is False:
                return
            if res is None and first_unk is None:
                first_unk = unk
        if first_unk is None:
            # Check if any mirror is still unassigned (shouldn't affect probes if unique)
            if -1 in bits:
                i = bits.index(-1)
                for v in (0, 1):
                    nb = bits[:]
                    nb[i] = v
                    bt(nb)
            else:
                sols.add(tuple(bits))
            return
        for v in (0, 1):
            nb = bits[:]
            nb[first_unk] = v
            bt(nb)

    bt(init)
    assert len(sols) == 1, f"Mirrors: {len(sols)} sols"
    return list(next(iter(sols)))

def solve_kakuro(data):
    size = data['size']
    black = {(r, c) for r, c in data['black']}
    runs = data['runs']
    fixed = {(r, c): v for (r, c), v in data.get('fixed', [])}

    whites = sorted((r, c) for r in range(size) for c in range(size) if (r, c) not in black)
    w_idx = {pos: i for i, pos in enumerate(whites)}
    n_w = len(whites)

    run_defs = []
    cell_runs = [[] for _ in range(n_w)]
    for ri, (cells, target) in enumerate(runs):
        cidxs = [w_idx[(r, c)] for r, c in cells]
        run_defs.append((cidxs, target))
        for ci in cidxs:
            cell_runs[ci].append(ri)

    vals = [0] * n_w
    for (r, c), v in fixed.items():
        vals[w_idx[(r, c)]] = v

    # Precompute valid digit tuples? Better: domain bitmask + sum bounds
    def get_dom(ci, vals):
        if vals[ci] != 0:
            return 1 << vals[ci]
        dom = 0x3FE  # bits 1..9
        for ri in cell_runs[ci]:
            cidxs, target = run_defs[ri]
            s = 0
            used = 0
            rem_cnt = 0
            for j in cidxs:
                if vals[j] != 0:
                    s += vals[j]
                    used |= (1 << vals[j])
                elif j != ci:
                    rem_cnt += 1
            dom &= ~used
            rem_sum = target - s
            if rem_cnt == 0:
                if 1 <= rem_sum <= 9:
                    dom &= (1 << rem_sum)
                else:
                    return 0
            else:
                avail = [d for d in range(1, 10) if not (used & (1 << d))]
                if len(avail) < rem_cnt + 1:
                    return 0
                new_dom = 0
                for d in range(1, 10):
                    if not (dom & (1 << d)):
                        continue
                    # Check if rem_sum - d can be formed by rem_cnt distinct digits from avail \ {d}
                    need = rem_sum - d
                    others = [x for x in avail if x != d]
                    if sum(others[:rem_cnt]) <= need <= sum(others[-rem_cnt:]):
                        new_dom |= (1 << d)
                dom = new_dom
            if dom == 0:
                return 0
        return dom

    sols = []

    def bt(vals):
        # Propagate forced singles
        v = vals[:]
        changed = True
        while changed:
            changed = False
            for ci in range(n_w):
                if v[ci] != 0:
                    continue
                d = get_dom(ci, v)
                if d == 0:
                    return
                if d & (d - 1) == 0:
                    v[ci] = d.bit_length() - 1
                    changed = True
        # Check all runs satisfied if complete
        best_ci = None
        best_dom = 0
        best_cnt = 10
        for ci in range(n_w):
            if v[ci] == 0:
                d = get_dom(ci, v)
                if d == 0:
                    return
                cnt = d.bit_count()
                if cnt < best_cnt:
                    best_cnt = cnt
                    best_ci = ci
                    best_dom = d
        if best_ci is None:
            for cidxs, target in run_defs:
                s = sum(v[j] for j in cidxs)
                if s != target or len({v[j] for j in cidxs}) != len(cidxs):
                    return
            sols.append(v)
            return
        for d in range(1, 10):
            if best_dom & (1 << d):
                nv = v[:]
                nv[best_ci] = d
                bt(nv)

    bt(vals)
    assert len(sols) == 1, f"Kakuro: {len(sols)} sols"
    return sols[0]

def solve_slitherlink(data):
    size = data['size']
    edges = data['edges']
    clues = data['clues']
    n_e = len(edges)
    fixed = {ei: val for ei, val in data.get('fixed', [])}

    # Build vertex -> edges and cell -> edges
    v_edges = {}
    edge_map = {}
    for ei, ((r0, c0), (r1, c1)) in enumerate(edges):
        a = (r0, c0)
        b = (r1, c1)
        if a > b:
            a, b = b, a
        edge_map[(a, b)] = ei
        v_edges.setdefault(a, []).append(ei)
        v_edges.setdefault(b, []).append(ei)

    v_list = list(v_edges.values())
    cell_cons = []
    for r in range(size):
        for c in range(size):
            val = clues[r][c]
            if val is not None and val >= 0:
                es = [
                    edge_map[((r, c), (r, c + 1))],
                    edge_map[((r + 1, c), (r + 1, c + 1))],
                    edge_map[((r, c), (r + 1, c))],
                    edge_map[((r, c + 1), (r + 1, c + 1))],
                ]
                cell_cons.append((es, val))

    init = [-1] * n_e
    for ei, v in fixed.items():
        init[ei] = v

    sols = set()

    def propagate(state):
        changed = True
        while changed:
            changed = False
            for es, val in cell_cons:
                on = 0
                unk = []
                for ei in es:
                    if state[ei] == 1:
                        on += 1
                    elif state[ei] == -1:
                        unk.append(ei)
                rem = val - on
                if rem < 0 or rem > len(unk):
                    return False
                if unk:
                    if rem == 0:
                        for ei in unk:
                            state[ei] = 0
                        changed = True
                    elif rem == len(unk):
                        for ei in unk:
                            state[ei] = 1
                        changed = True
            for es in v_list:
                on = 0
                unk = []
                for ei in es:
                    if state[ei] == 1:
                        on += 1
                    elif state[ei] == -1:
                        unk.append(ei)
                if on > 2:
                    return False
                if on == 2 and unk:
                    for ei in unk:
                        state[ei] = 0
                    changed = True
                elif on == 1 and len(unk) == 0:
                    return False
                elif on == 1 and len(unk) == 1:
                    state[unk[0]] = 1
                    changed = True
                elif on == 0 and len(unk) == 1:
                    state[unk[0]] = 0
                    changed = True
        return True

    def is_single_loop(state):
        adj = {}
        on_edges = 0
        for ei, ((r0, c0), (r1, c1)) in enumerate(edges):
            if state[ei] == 1:
                on_edges += 1
                a, b = (r0, c0), (r1, c1)
                adj.setdefault(a, []).append(b)
                adj.setdefault(b, []).append(a)
        if on_edges == 0:
            return False
        for deg in (len(v) for v in adj.values()):
            if deg != 2:
                return False
        start = next(iter(adj))
        seen = {start}
        stack = [start]
        while stack:
            u = stack.pop()
            for v in adj[u]:
                if v not in seen:
                    seen.add(v)
                    stack.append(v)
        return len(seen) == len(adj)

    def has_premature_loop(state):
        adj = {}
        on_edges = 0
        for ei, ((r0, c0), (r1, c1)) in enumerate(edges):
            if state[ei] == 1:
                on_edges += 1
                a, b = (r0, c0), (r1, c1)
                adj.setdefault(a, []).append(b)
                adj.setdefault(b, []).append(a)
        visited = set()
        for start in adj:
            if start in visited:
                continue
            comp = []
            stack = [start]
            visited.add(start)
            all_deg2 = True
            while stack:
                u = stack.pop()
                comp.append(u)
                if len(adj[u]) != 2:
                    all_deg2 = False
                for v in adj[u]:
                    if v not in visited:
                        visited.add(v)
                        stack.append(v)
            if all_deg2 and len(comp) < len(adj):
                return True
        return False

    def bt(state):
        if not propagate(state):
            return
        if has_premature_loop(state):
            return
        # Pick unassigned edge in most constrained clue/vertex
        best_ei = None
        best_len = 10
        for es, val in cell_cons:
            unk = [ei for ei in es if state[ei] == -1]
            if unk and len(unk) < best_len:
                best_len = len(unk)
                best_ei = unk[0]
        if best_ei is None:
            for ei in range(n_e):
                if state[ei] == -1:
                    best_ei = ei
                    break
        if best_ei is None:
            if is_single_loop(state):
                sols.add(tuple(state))
            return
        for v in (1, 0):
            ns = state[:]
            ns[best_ei] = v
            bt(ns)

    bt(init)
    assert len(sols) == 1, f"Slitherlink: {len(sols)} sols"
    return list(next(iter(sols)))

def solve_nqueens(data):
    n = data['size']
    blocked = {(r, c) for r, c in data.get('blocked', [])}
    fixed = {r: c for r, c in data.get('fixed', [])}

    col_used = 0
    d1_used = 0  # r - c + n
    d2_used = 0  # r + c
    cols = [-1] * n
    sols = []

    def bt(r):
        nonlocal col_used, d1_used, d2_used
        if r == n:
            sols.append(list(cols))
            return
        if r in fixed:
            cands = (fixed[r],)
        else:
            cands = range(n)
        for c in cands:
            if (r, c) in blocked:
                continue
            cb = 1 << c
            d1b = 1 << (r - c + n)
            d2b = 1 << (r + c)
            if (col_used & cb) or (d1_used & d1b) or (d2_used & d2b):
                continue
            col_used |= cb
            d1_used |= d1b
            d2_used |= d2b
            cols[r] = c
            bt(r + 1)
            col_used ^= cb
            d1_used ^= d1b
            d2_used ^= d2b

    bt(0)
    assert len(sols) == 1, f"N-Queens: {len(sols)} sols"
    return sols[0]

def solve_dominosa(data):
    grid = data['grid']
    H = len(grid)
    W = len(grid[0])
    fixed = data.get('fixed', [])

    # Build all adjacent edges and map by unordered value pair
    max_v = max(max(row) for row in grid)
    pair_edges = {}
    for a in range(max_v + 1):
        for b in range(a, max_v + 1):
            pair_edges[(a, b)] = []

    cell_edges = [[] for _ in range(H * W)]
    all_edges = []
    for r in range(H):
        for c in range(W):
            u = r * W + c
            for dr, dc in ((0, 1), (1, 0)):
                nr, nc = r + dr, c + dc
                if nr < H and nc < W:
                    v = nr * W + nc
                    va, vb = grid[r][c], grid[nr][nc]
                    if va > vb:
                        va, vb = vb, va
                    p = (va, vb)
                    ei = len(all_edges)
                    all_edges.append((u, v, p, [[r, c], [nr, nc]]))
                    pair_edges[p].append(ei)
                    cell_edges[u].append(ei)
                    cell_edges[v].append(ei)

    used_cell = [False] * (H * W)
    used_pair = set()
    chosen = []

    for (r0, c0), (r1, c1) in fixed:
        p0, p1 = [r0, c0], [r1, c1]
        if p0 > p1:
            p0, p1 = p1, p0
        u = p0[0] * W + p0[1]
        v = p1[0] * W + p1[1]
        va, vb = grid[p0[0]][p0[1]], grid[p1[0]][p1[1]]
        if va > vb:
            va, vb = vb, va
        used_cell[u] = True
        used_cell[v] = True
        used_pair.add((va, vb))
        chosen.append([p0, p1])

    all_pairs = list(pair_edges.keys())
    sols = []

    def bt():
        # MRV: pick either an unused pair or an uncovered cell with fewest options
        best_cands = None
        best_kind = None
        for p in all_pairs:
            if p in used_pair:
                continue
            cands = [ei for ei in pair_edges[p] if not used_cell[all_edges[ei][0]] and not used_cell[all_edges[ei][1]]]
            if not cands:
                return
            if best_cands is None or len(cands) < len(best_cands):
                best_cands = cands
                best_kind = 'pair'
                if len(cands) == 1:
                    break
        if best_cands is None:
            sols.append(sorted(chosen))
            return
        if len(best_cands) > 1:
            for u in range(H * W):
                if used_cell[u]:
                    continue
                cands = []
                for ei in cell_edges[u]:
                    a, b, p, _ = all_edges[ei]
                    if p not in used_pair and not used_cell[a] and not used_cell[b]:
                        cands.append(ei)
                if not cands:
                    return
                if len(cands) < len(best_cands):
                    best_cands = cands
                    if len(cands) == 1:
                        break
        for ei in best_cands:
            u, v, p, coords = all_edges[ei]
            used_cell[u] = True
            used_cell[v] = True
            used_pair.add(p)
            chosen.append(coords)
            bt()
            chosen.pop()
            used_pair.remove(p)
            used_cell[u] = False
            used_cell[v] = False

    bt()
    assert len(sols) == 1, f"Dominosa: {len(sols)} sols"
    return sols[0]

def solve_hidato(data):
    n = data['size']
    total = n * n
    givens = {v: (r, c) for v, r, c in data['givens']}
    grid = [[0] * n for _ in range(n)]
    pos = {}
    for v, (r, c) in givens.items():
        grid[r][c] = v
        pos[v] = (r, c)

    known_nums = sorted(pos.keys())
    sols = []

    def king_dist(a, b):
        return max(abs(a[0] - b[0]), abs(a[1] - b[1]))

    def bt(v, r, c):
        if v == total:
            sols.append([row[:] for row in grid])
            return
        nxt = v + 1
        # Find next known >= nxt
        next_known = None
        for kn in known_nums:
            if kn >= nxt:
                next_known = kn
                break
        if next_known is not None:
            if king_dist((r, c), pos[next_known]) > (next_known - v):
                return
        if nxt in pos:
            nr, nc = pos[nxt]
            if king_dist((r, c), (nr, nc)) == 1:
                bt(nxt, nr, nc)
            return
        for dr in (-1, 0, 1):
            nr = r + dr
            if 0 <= nr < n:
                for dc in (-1, 0, 1):
                    if dr == 0 and dc == 0:
                        continue
                    nc = c + dc
                    if 0 <= nc < n and grid[nr][nc] == 0:
                        grid[nr][nc] = nxt
                        bt(nxt, nr, nc)
                        grid[nr][nc] = 0

    if 1 in pos:
        bt(1, pos[1][0], pos[1][1])
    else:
        for r in range(n):
            for c in range(n):
                if grid[r][c] == 0:
                    grid[r][c] = 1
                    bt(1, r, c)
                    grid[r][c] = 0

    assert len(sols) == 1, f"Hidato: {len(sols)} sols"
    return sols[0]

def solve_kenken(data):
    n = data['size']
    cages = data['cages']
    fixed = data.get('fixed', [])

    grid = [[0] * n for _ in range(n)]
    cell_cage = {}
    cage_defs = []
    for ci, (cells, op, target) in enumerate(cages):
        cs = [tuple(p) for p in cells]
        cage_defs.append((cs, op, target))
        for p in cs:
            cell_cage[p] = ci

    for item in fixed:
        # Handle both [[r,c], v] and [r,c,v]
        if len(item) == 2:
            (r, c), v = item
        else:
            r, c, v = item
        grid[r][c] = v

    # Apply "=" cages immediately
    for cs, op, target in cage_defs:
        if op == '=' and len(cs) == 1:
            r, c = cs[0]
            grid[r][c] = target

    def cage_ok(ci):
        cs, op, target = cage_defs[ci]
        vals = [grid[r][c] for r, c in cs]
        if 0 in vals:
            return True
        if op == '=':
            return vals[0] == target
        if op == '+':
            return sum(vals) == target
        if op == '*':
            p = 1
            for x in vals:
                p *= x
            return p == target
        if op == '-':
            if len(vals) == 2:
                return abs(vals[0] - vals[1]) == target
            m = max(vals)
            return m - (sum(vals) - m) == target
        if op == '/':
            a, b = sorted(vals)
            return b % a == 0 and b // a == target
        raise ValueError(f"Unknown op {op}")

    sols = []

    def bt(idx):
        if idx == n * n:
            for ci in range(len(cage_defs)):
                if not cage_ok(ci):
                    return
            sols.append([row[:] for row in grid])
            return
        r, c = divmod(idx, n)
        if grid[r][c] != 0:
            bt(idx + 1)
            return
        used = 0
        for i in range(n):
            if grid[r][i]:
                used |= (1 << grid[r][i])
            if grid[i][c]:
                used |= (1 << grid[i][c])
        ci = cell_cage.get((r, c))
        for d in range(1, n + 1):
            if used & (1 << d):
                continue
            grid[r][c] = d
            if ci is None or cage_ok(ci):
                bt(idx + 1)
            grid[r][c] = 0

    bt(0)
    assert len(sols) == 1, f"KenKen: {len(sols)} sols"
    return sols[0]

def solve_paired(data):
    n = data['people']
    clues = data['clues']
    sums = {}
    first_fixed = {}
    cross = []
    for cl in clues:
        if cl[1] == 'sum':
            sums[cl[0]] = cl[2]
        elif cl[1] == 'first':
            first_fixed[cl[0]] = cl[2]
        elif cl[1] == 'cross':
            cross.append((cl[0], cl[2], cl[3]))
        else:
            raise ValueError(f"Unknown clue {cl}")
    sols = set()
    for p in permutations(range(n)):
        if any(p[i] != v for i, v in first_fixed.items()):
            continue
        # If all sums present, second is uniquely determined
        if len(sums) == n:
            q = [sums[i] - p[i] for i in range(n)]
            if len(set(q)) != n or any(x < 0 or x >= n for x in q):
                continue
            if all(p[i] - q[j] == val for i, j, val in cross):
                sols.add((p, tuple(q)))
        else:
            for q in permutations(range(n)):
                if all(p[i] + q[i] == val for i, val in sums.items()) and all(p[i] - q[j] == val for i, j, val in cross):
                    sols.add((p, q))
    assert len(sols) == 1, f"Paired: {len(sols)} sols"
    p, q = next(iter(sols))
    return [list(p), list(q)]

def solve_shift_color(data):
    relations = data['relations']
    totals = data['totals']
    mod = len(totals)
    n = sum(totals)
    # Use constraint propagation + backtracking over GF(mod)
    adj = [[] for _ in range(n)]
    for i, j, a, b, val in relations:
        adj[i].append((j, a, b, val))
        adj[j].append((i, b, a, val))

    # Build allowed domains from totals (colors with total==0 forbidden)
    allowed_colors = [c for c in range(mod) if totals[c] > 0]
    init = [-1] * n
    sols = set()

    def propagate(vals):
        cnt = [0] * mod
        for v in vals:
            if v != -1:
                cnt[v] += 1
                if cnt[v] > totals[v]:
                    return False
        queue = [i for i in range(n) if vals[i] != -1]
        while queue:
            u = queue.pop()
            vu = vals[u]
            for v, au, av, target in adj[u]:
                rhs = (target - au * vu) % mod
                # av * vv == rhs (mod mod), mod is prime (5)
                inv = pow(av, mod - 2, mod)
                vv = (rhs * inv) % mod
                if vals[v] == -1:
                    if cnt[vv] >= totals[vv]:
                        return False
                    vals[v] = vv
                    cnt[vv] += 1
                    queue.append(v)
                elif vals[v] != vv:
                    return False
        return True

    def bt(vals):
        if not propagate(vals):
            return
        # Find unassigned variable with highest degree
        best_i = None
        best_deg = -1
        for i in range(n):
            if vals[i] == -1 and len(adj[i]) > best_deg:
                best_deg = len(adj[i])
                best_i = i
        if best_i is None:
            cnt = [vals.count(c) for c in range(mod)]
            if cnt == totals:
                sols.add(tuple(vals))
            return
        for c in allowed_colors:
            nv = vals[:]
            nv[best_i] = c
            bt(nv)

    bt(init)
    assert len(sols) == 1, f"Shift-color: {len(sols)} sols"
    return list(next(iter(sols)))

def solve_sudoku_x(data):
    n = 9
    grid = [[0] * n for _ in range(n)]
    rm = [0] * n
    cm = [0] * n
    bm = [0] * n
    d1 = 0
    d2 = 0
    for r, c, v in data['givens']:
        grid[r][c] = v
        bit = 1 << v
        rm[r] |= bit
        cm[c] |= bit
        bm[(r // 3) * 3 + (c // 3)] |= bit
        if r == c:
            d1 |= bit
        if r + c == 8:
            d2 |= bit

    full = 0x3FE  # bits 1..9
    sols = []

    def bt():
        nonlocal d1, d2
        best_pos = None
        best_mask = 0
        best_cnt = 10
        for r in range(n):
            for c in range(n):
                if grid[r][c] != 0:
                    continue
                used = rm[r] | cm[c] | bm[(r // 3) * 3 + (c // 3)]
                if r == c:
                    used |= d1
                if r + c == 8:
                    used |= d2
                avail = full & ~used
                if avail == 0:
                    return
                cnt = avail.bit_count()
                if cnt < best_cnt:
                    best_cnt = cnt
                    best_pos = (r, c)
                    best_mask = avail
                    if cnt == 1:
                        break
            if best_cnt == 1:
                break
        if best_pos is None:
            sols.append([row[:] for row in grid])
            return
        r, c = best_pos
        bi = (r // 3) * 3 + (c // 3)
        for v in range(1, 10):
            bit = 1 << v
            if not (best_mask & bit):
                continue
            grid[r][c] = v
            rm[r] |= bit
            cm[c] |= bit
            bm[bi] |= bit
            if r == c:
                d1 |= bit
            if r + c == 8:
                d2 |= bit
            bt()
            if r + c == 8:
                d2 ^= bit
            if r == c:
                d1 ^= bit
            bm[bi] ^= bit
            cm[c] ^= bit
            rm[r] ^= bit
            grid[r][c] = 0

    bt()
    assert len(sols) == 1, f"SudokuX: {len(sols)} sols"
    return sols[0]

def solve_nonogram(data):
    row_clues = data['rows']
    col_clues = data['columns']
    H = len(row_clues)
    W = len(col_clues)
    givens = {(r, c): v for r, c, v in data.get('givens', [])}

    def gen_lines(length, clue):
        if not clue or clue == [0]:
            return [0]
        res = []
        k = len(clue)
        rem_min = [0] * (k + 1)
        for i in range(k - 1, -1, -1):
            rem_min[i] = clue[i] + (1 + rem_min[i + 1] if i < k - 1 else 0)
        def rec(idx, pos, mask):
            if idx == k:
                res.append(mask)
                return
            run = clue[idx]
            max_start = length - rem_min[idx]
            run_mask = ((1 << run) - 1)
            for s in range(pos, max_start + 1):
                rec(idx + 1, s + run + 1, mask | (run_mask << s))
        rec(0, 0, 0)
        return res

    row_cands = [gen_lines(W, c) for c in row_clues]
    col_cands = [gen_lines(H, c) for c in col_clues]

    # Filter by givens
    for r, c, v in data.get('givens', []):
        row_cands[r] = [m for m in row_cands[r] if ((m >> c) & 1) == v]
        col_cands[c] = [m for m in col_cands[c] if ((m >> r) & 1) == v]

    def prune(rc, cc):
        changed = True
        while changed:
            changed = False
            for r in range(H):
                if not rc[r]:
                    return False
                all_one = (1 << W) - 1
                all_zero = (1 << W) - 1
                for m in rc[r]:
                    all_one &= m
                    all_zero &= ~m
                fixed_bits = all_one | all_zero
                if fixed_bits:
                    for c in range(W):
                        if (fixed_bits >> c) & 1:
                            bit = (all_one >> c) & 1
                            new_cc = [cm for cm in cc[c] if ((cm >> r) & 1) == bit]
                            if len(new_cc) < len(cc[c]):
                                cc[c] = new_cc
                                changed = True
            for c in range(W):
                if not cc[c]:
                    return False
                all_one = (1 << H) - 1
                all_zero = (1 << H) - 1
                for m in cc[c]:
                    all_one &= m
                    all_zero &= ~m
                fixed_bits = all_one | all_zero
                if fixed_bits:
                    for r in range(H):
                        if (fixed_bits >> r) & 1:
                            bit = (all_one >> r) & 1
                            new_rc = [rm for rm in rc[r] if ((rm >> c) & 1) == bit]
                            if len(new_rc) < len(rc[r]):
                                rc[r] = new_rc
                                changed = True
        return True

    sols = set()

    def bt(rc, cc):
        rc = [x[:] for x in rc]
        cc = [x[:] for x in cc]
        if not prune(rc, cc):
            return
        best_r = None
        best_len = 10**9
        for r in range(H):
            if len(rc[r]) > 1 and len(rc[r]) < best_len:
                best_len = len(rc[r])
                best_r = r
        if best_r is None:
            grid = tuple(tuple((rc[r][0] >> c) & 1 for c in range(W)) for r in range(H))
            sols.add(grid)
            return
        for m in rc[best_r]:
            nrc = [x[:] for x in rc]
            nrc[best_r] = [m]
            bt(nrc, cc)

    bt(row_cands, col_cands)
    assert len(sols) == 1, f"Nonogram: {len(sols)} sols"
    return [list(r) for r in next(iter(sols))]

def solve_kropki(data):
    n = 5
    for r, c, _ in data.get('horizontal', []):
        n = max(n, r + 1, c + 2)
    for r, c, _ in data.get('vertical', []):
        n = max(n, r + 2, c + 1)
    h_map = {(r, c): code for r, c, code in data.get('horizontal', [])}
    v_map = {(r, c): code for r, c, code in data.get('vertical', [])}
    givens = {(r, c): v for r, c, v in data.get('givens', [])}

    def rel_code(a, b):
        code = 0
        if abs(a - b) == 1:
            code |= 1
        if a == 2 * b or b == 2 * a:
            code |= 2
        return code

    row_perms = []
    for r in range(n):
        perms = []
        for p in permutations(range(1, n + 1)):
            ok = True
            for c in range(n):
                if (r, c) in givens and givens[(r, c)] != p[c]:
                    ok = False
                    break
                if (r, c) in h_map and rel_code(p[c], p[c + 1]) != h_map[(r, c)]:
                    ok = False
                    break
            if ok:
                perms.append(p)
        row_perms.append(perms)

    col_used = [0] * n
    grid = [None] * n
    sols = []

    def bt(r):
        if r == n:
            sols.append([list(row) for row in grid])
            return
        for p in row_perms[r]:
            ok = True
            for c in range(n):
                if col_used[c] & (1 << p[c]):
                    ok = False
                    break
                if r > 0 and (r - 1, c) in v_map:
                    if rel_code(grid[r - 1][c], p[c]) != v_map[(r - 1, c)]:
                        ok = False
                        break
            if not ok:
                continue
            for c in range(n):
                col_used[c] |= (1 << p[c])
            grid[r] = p
            bt(r + 1)
            for c in range(n):
                col_used[c] ^= (1 << p[c])

    bt(0)
    assert len(sols) == 1, f"Kropki: {len(sols)} sols"
    return sols[0]

def solve_pair_sums(data):
    n = 6
    sums = data.get('sums', [])
    givens = {(r, c): v for r, c, v in data.get('givens', [])}
    h_sums = {}
    v_sums = []
    other_sums = []
    for r1, c1, r2, c2, s in sums:
        if r1 == r2:
            h_sums.setdefault(r1, []).append((c1, c2, s))
        else:
            other_sums.append((r1, c1, r2, c2, s))

    row_perms = []
    for r in range(n):
        rs = h_sums.get(r, [])
        perms = []
        for p in permutations(range(1, n + 1)):
            ok = True
            for c in range(n):
                if (r, c) in givens and givens[(r, c)] != p[c]:
                    ok = False
                    break
            if ok:
                for c1, c2, s in rs:
                    if p[c1] + p[c2] != s:
                        ok = False
                        break
            if ok:
                perms.append(p)
        row_perms.append(perms)

    # Group cross-row constraints by max(r1, r2)
    by_row = [[] for _ in range(n)]
    for r1, c1, r2, c2, s in other_sums:
        by_row[max(r1, r2)].append((r1, c1, r2, c2, s))

    col_used = [0] * n
    grid = [None] * n
    sols = []

    def bt(r):
        if r == n:
            sols.append([list(row) for row in grid])
            return
        cons = by_row[r]
        for p in row_perms[r]:
            ok = True
            for c in range(n):
                if col_used[c] & (1 << p[c]):
                    ok = False
                    break
            if not ok:
                continue
            grid[r] = p
            for r1, c1, r2, c2, s in cons:
                if grid[r1][c1] + grid[r2][c2] != s:
                    ok = False
                    break
            if not ok:
                continue
            for c in range(n):
                col_used[c] |= (1 << p[c])
            bt(r + 1)
            for c in range(n):
                col_used[c] ^= (1 << p[c])

    bt(0)
    assert len(sols) == 1, f"PairSums: {len(sols)} sols"
    return sols[0]

def solve_interlocking(data):
    clues = data['clues']
    n = 5
    # Union-find over (attr, val)
    parent = {}
    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    def union(x, y):
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx
    for a, v, b, w in clues:
        union((a, v), (b, w))
    # For each person p in 0..4, find attr1, attr2, attr3 in same component as (0, p)
    res = []
    for p in range(n):
        rp = find((0, p))
        triple = []
        for a in (1, 2, 3):
            found = [v for v in range(n) if find((a, v)) == rp]
            assert len(found) == 1, f"Interlocking ambiguous for p={p}, a={a}: {found}"
            triple.append(found[0])
        res.append(triple)
    return res

def solve_mosaic(data):
    rows = data['rows']
    cols = data['cols']
    H = len(rows)
    W = len(cols)
    windows = data.get('windows', [])
    givens = {(r, c): v for r, c, v in data.get('givens', [])}

    # Build row candidates matching row counts and givens
    from itertools import product
    row_cands = []
    for r in range(H):
        target = rows[r]
        cands = []
        for p in product((0, 1, 2), repeat=W):
            if any((r, c) in givens and givens[(r, c)] != p[c] for c in range(W)):
                continue
            if [p.count(0), p.count(1), p.count(2)] != target:
                continue
            # Also check col count allows this color
            if any(cols[c][p[c]] == 0 for c in range(W)):
                continue
            cands.append(p)
        row_cands.append(cands)

    win_by_r = [[] for _ in range(H)]
    for r, c, n0, n1, n2 in windows:
        win_by_r[r + 1].append((r, c, (n0, n1, n2)))

    col_cnt = [[0, 0, 0] for _ in range(W)]
    grid = [None] * H
    sols = []

    def bt(r):
        if r == H:
            if col_cnt == cols:
                sols.append([list(row) for row in grid])
            return
        wlist = win_by_r[r]
        for p in row_cands[r]:
            ok = True
            for c in range(W):
                if col_cnt[c][p[c]] >= cols[c][p[c]]:
                    ok = False
                    break
            if not ok:
                continue
            grid[r] = p
            for wr, wc, target in wlist:
                cnt = [0, 0, 0]
                cnt[grid[wr][wc]] += 1
                cnt[grid[wr][wc + 1]] += 1
                cnt[grid[wr + 1][wc]] += 1
                cnt[grid[wr + 1][wc + 1]] += 1
                if tuple(cnt) != target:
                    ok = False
                    break
            if not ok:
                continue
            for c in range(W):
                col_cnt[c][p[c]] += 1
            bt(r + 1)
            for c in range(W):
                col_cnt[c][p[c]] -= 1

    bt(0)
    assert len(sols) == 1, f"Mosaic: {len(sols)} sols"
    return sols[0]

def solve_watch_order(data):
    n = data['residents']
    comps = data['comparisons']
    adj = [set() for _ in range(n)]
    indeg = [0] * n
    for a, b, v in comps:
        u, w = (a, b) if v == 1 else (b, a)
        if w not in adj[u]:
            adj[u].add(w)
            indeg[w] += 1
    order = []
    while len(order) < n:
        zeros = [i for i in range(n) if indeg[i] == 0]
        assert len(zeros) == 1, f"Watch order not unique: {zeros}"
        u = zeros[0]
        indeg[u] = -1
        order.append(u)
        for w in adj[u]:
            indeg[w] -= 1
    rank = [0] * n
    for r, u in enumerate(order):
        rank[u] = r
    return rank

def solve_akari(data):
    n = data['size']
    walls = {(r, c): cnt for r, c, cnt in data['walls']}
    anchors = {(r, c): bit for r, c, bit in data.get('anchors', [])}

    open_cells = [(r, c) for r in range(n) for c in range(n) if (r, c) not in walls]
    o_idx = {pos: i for i, pos in enumerate(open_cells)}
    n_o = len(open_cells)

    # Precompute visibility masks (including self) for each open cell
    vis = [0] * n_o
    for i, (r, c) in enumerate(open_cells):
        m = 1 << i
        for dr, dc in ((0, 1), (0, -1), (1, 0), (-1, 0)):
            nr, nc = r + dr, c + dc
            while 0 <= nr < n and 0 <= nc < n and (nr, nc) not in walls:
                m |= (1 << o_idx[(nr, nc)])
                nr += dr
                nc += dc
        vis[i] = m

    wall_cons = []
    for (r, c), cnt in walls.items():
        if cnt is not None and cnt >= 0:
            nbrs = []
            for dr, dc in ((0, 1), (0, -1), (1, 0), (-1, 0)):
                nr, nc = r + dr, c + dc
                if (nr, nc) in o_idx:
                    nbrs.append(o_idx[(nr, nc)])
            wall_cons.append((nbrs, cnt))

    init = [-1] * n_o
    for (r, c), bit in anchors.items():
        init[o_idx[(r, c)]] = bit

    sols = set()

    def bt(state):
        s = state[:]
        changed = True
        while changed:
            changed = False
            # Bulb forbids all other visible cells
            for i in range(n_o):
                if s[i] == 1:
                    vm = vis[i] ^ (1 << i)
                    for j in range(n_o):
                        if (vm >> j) & 1:
                            if s[j] == 1:
                                return
                            if s[j] == -1:
                                s[j] = 0
                                changed = True
            # Wall constraints
            for nbrs, cnt in wall_cons:
                bulbs = 0
                unk = []
                for j in nbrs:
                    if s[j] == 1:
                        bulbs += 1
                    elif s[j] == -1:
                        unk.append(j)
                rem = cnt - bulbs
                if rem < 0 or rem > len(unk):
                    return
                if unk:
                    if rem == 0:
                        for j in unk:
                            s[j] = 0
                        changed = True
                    elif rem == len(unk):
                        for j in unk:
                            s[j] = 1
                        changed = True
            # Every open cell must be lit
            for i in range(n_o):
                vm = vis[i]
                lit = False
                cands = []
                for j in range(n_o):
                    if (vm >> j) & 1:
                        if s[j] == 1:
                            lit = True
                            break
                        elif s[j] == -1:
                            cands.append(j)
                if not lit:
                    if not cands:
                        return
                    if len(cands) == 1:
                        s[cands[0]] = 1
                        changed = True

        # Pick first unassigned
        unk = [i for i in range(n_o) if s[i] == -1]
        if not unk:
            sols.add(tuple(open_cells[i] for i in range(n_o) if s[i] == 1))
            return
        i = unk[0]
        for v in (1, 0):
            ns = s[:]
            ns[i] = v
            bt(ns)

    bt(init)
    assert len(sols) == 1, f"Akari: {len(sols)} sols"
    return [list(p) for p in sorted(next(iter(sols)))]

def solve_hitori(data):
    vals = data['values']
    H = len(vals)
    W = len(vals[0])
    target_shaded = data['shaded_count']
    anchors = data.get('anchors', [])

    # state: -1 unknown, 0 unshaded, 1 shaded
    init = [-1] * (H * W)
    for item in anchors:
        r, c, bit = item
        init[r * W + c] = bit

    # Build duplicate pairs (same row or same col with same value)
    dup_groups = []
    for r in range(H):
        by_v = {}
        for c in range(W):
            by_v.setdefault(vals[r][c], []).append(r * W + c)
        for grp in by_v.values():
            if len(grp) > 1:
                dup_groups.append(grp)
    for c in range(W):
        by_v = {}
        for r in range(H):
            by_v.setdefault(vals[r][c], []).append(r * W + c)
        for grp in by_v.values():
            if len(grp) > 1:
                dup_groups.append(grp)

    def unshaded_connected(state):
        unsh = [i for i in range(H * W) if state[i] != 1]
        if not unsh:
            return False
        unsh_set = set(unsh)
        start = unsh[0]
        seen = {start}
        stack = [start]
        while stack:
            u = stack.pop()
            r, c = divmod(u, W)
            for dr, dc in ((0, 1), (0, -1), (1, 0), (-1, 0)):
                nr, nc = r + dr, c + dc
                if 0 <= nr < H and 0 <= nc < W:
                    v = nr * W + nc
                    if v in unsh_set and v not in seen:
                        seen.add(v)
                        stack.append(v)
        return len(seen) == len(unsh)

    sols = set()

    def bt(state):
        s = state[:]
        changed = True
        while changed:
            changed = False
            # Shaded cells cannot be orthogonally adjacent
            for i in range(H * W):
                if s[i] == 1:
                    r, c = divmod(i, W)
                    for dr, dc in ((0, 1), (0, -1), (1, 0), (-1, 0)):
                        nr, nc = r + dr, c + dc
                        if 0 <= nr < H and 0 <= nc < W:
                            v = nr * W + nc
                            if s[v] == 1:
                                return
                            if s[v] == -1:
                                s[v] = 0
                                changed = True
            # At most one unshaded per dup group
            for grp in dup_groups:
                unsh = [i for i in grp if s[i] == 0]
                if len(unsh) > 1:
                    return
                if len(unsh) == 1:
                    for i in grp:
                        if i != unsh[0]:
                            if s[i] == 0:
                                return
                            if s[i] == -1:
                                s[i] = 1
                                changed = True
            sh_cnt = s.count(1)
            if sh_cnt > target_shaded:
                return
            if sh_cnt == target_shaded:
                for i in range(H * W):
                    if s[i] == -1:
                        s[i] = 0
                        changed = True
        if not unshaded_connected(s):
            return
        # Pick unassigned cell in smallest dup group with >1 non-shaded
        best_i = None
        for grp in dup_groups:
            if sum(1 for i in grp if s[i] == 0) == 0:
                unk = [i for i in grp if s[i] == -1]
                if len(unk) > 1:
                    best_i = unk[0]
                    break
        if best_i is None:
            unk = [i for i in range(H * W) if s[i] == -1]
            if not unk:
                if s.count(1) == target_shaded and unshaded_connected(s):
                    sols.add(tuple(divmod(i, W) for i in range(H * W) if s[i] == 1))
                return
            best_i = unk[0]
        for v in (1, 0):
            ns = s[:]
            ns[best_i] = v
            bt(ns)

    bt(init)
    assert len(sols) == 1, f"Hitori: {len(sols)} sols"
    return [list(p) for p in sorted(next(iter(sols)))]

def solve_locker_sums(data):
    clues = data['clues']
    n = 8
    for idxs, _ in clues:
        for i in idxs:
            n = max(n, i + 1)
    givens = {}
    for g in data.get('givens', []):
        givens[g[0]] = g[1]
    sols = []
    for p in permutations(range(1, n + 1)):
        if any(p[i] != v for i, v in givens.items()):
            continue
        if all(sum(p[i] for i in idxs) == tot for idxs, tot in clues):
            sols.append(list(p))
    assert len(sols) == 1, f"Locker sums: {len(sols)} sols"
    return sols[0]

def solve_tally(data):
    clues = data['clues']
    anchors = data.get('anchors', [])
    n = max(max(r, c) for r, c, _ in clues) + 1
    grid = [[-1] * n for _ in range(n)]
    for r, c, v in anchors:
        grid[r][c] = v
    changed = True
    while changed:
        changed = False
        for cr, cc, val in clues:
            ones = 0
            unk = []
            for dr in (-1, 0, 1):
                nr = cr + dr
                if 0 <= nr < n:
                    for dc in (-1, 0, 1):
                        nc = cc + dc
                        if 0 <= nc < n:
                            if grid[nr][nc] == 1:
                                ones += 1
                            elif grid[nr][nc] == -1:
                                unk.append((nr, nc))
            rem = val - ones
            assert 0 <= rem <= len(unk), f"Tally contradiction at ({cr},{cc})"
            if unk:
                if rem == 0:
                    for nr, nc in unk:
                        grid[nr][nc] = 0
                    changed = True
                elif rem == len(unk):
                    for nr, nc in unk:
                        grid[nr][nc] = 1
                    changed = True
    assert all(grid[r][c] != -1 for r in range(n) for c in range(n)), "Tally incomplete"
    return grid

def solve_offsets(data):
    offsets = data['offsets']
    n = max(max(a, b) for a, b, _ in offsets) + 1
    adj = [[] for _ in range(n)]
    for a, b, d in offsets:
        adj[a].append((b, d))
        adj[b].append((a, -d))
    pos = [None] * n
    pos[0] = 0
    stack = [0]
    while stack:
        u = stack.pop()
        for v, d in adj[u]:
            if pos[v] is None:
                pos[v] = pos[u] + d
                stack.append(v)
            else:
                assert pos[v] == pos[u] + d
    min_p = min(pos)
    pos = [p - min_p for p in pos]
    assert sorted(pos) == list(range(n))
    order = [0] * n
    for ident, p in enumerate(pos):
        order[p] = ident
    return order

def solve_parity(data):
    groups = data['groups']
    anchors = data.get('anchors', [])
    n = max(max(g) for g, _ in groups) + 1
    anc = {i: v for i, v in anchors}
    sols = []
    for mask in range(1 << n):
        bits = [(mask >> i) & 1 for i in range(n)]
        if any(bits[i] != v for i, v in anc.items()):
            continue
        if all((sum(bits[i] for i in g) & 1) == p for g, p in groups):
            sols.append(bits)
    assert len(sols) == 1, f"Parity: {len(sols)} sols"
    return sols[0]

C01_DATA = {
    "left": [2, 3, 2, 1, 4, 2],
    "right": [4, 2, 2, 4, 1, 4],
    "top": [2, 3, 1, 2, 3, 4],
    "bottom": [3, 1, 4, 2, 3, 2],
    "givens": [[0,2,6],[1,0,2],[2,0,4],[2,2,3],[3,0,6],[3,1,4],[3,2,5],[3,5,2],[4,1,2],[4,5,6],[5,3,5]]
}

SOLVERS = {
    'Watchtower census': solve_skyscrapers,
    'Ranked bunkrooms': solve_futoshiki,
    'Alternating dormitory': solve_binairo,
    'Isolation rooms': solve_star_battle,
    'Rectangular inspection zones': solve_shikaku,
    'Minefield census': solve_minesweeper,
    'Shelter camps': solve_tents,
    'Witness census': solve_witness,
    'Locker sequence': solve_locker,
    'Ration arithmetic': solve_ration,
    'Cross-file identifiers': solve_crossfile,
    'Flooded dock': solve_battleship,
    'Footbridge census': solve_hashi,
    'Mirror survey': solve_mirrors,
    'Ration sums': solve_kakuro,
    'Quarantine boundary': solve_slitherlink,
    'Watch positions': solve_nqueens,
    'Warehouse domino register': solve_dominosa,
    'Evacuation path': solve_hidato,
    'Allocation cages': solve_kenken,
    'Paired identities': solve_paired,
    'Shift-color registry': solve_shift_color,
    'Diagonal register': solve_sudoku_x,
    'Damaged shelter blueprint': solve_nonogram,
    'Marked wall register': solve_kropki,
    'Torn adjacency totals': solve_pair_sums,
    'Interlocking identity registry': solve_interlocking,
    'Three-color census mosaic': solve_mosaic,
    'Watch order comparisons': solve_watch_order,
    'Emergency lamp placement': solve_akari,
    'Duplicate-name quarantine': solve_hitori,
    'Confiscated locker sums': solve_locker_sums,
    'Neighborhood tally image': solve_tally,
    'Evacuation line offsets': solve_offsets,
    'Parity witness census': solve_parity,
}

def main():
    if os.path.exists(SOLVED_FILE):
        with open(SOLVED_FILE) as f:
            cache = json.load(f)
    else:
        cache = {}

    if '1' not in cache:
        res1 = solve_skyscrapers(C01_DATA)
        cache['1'] = {'page': {'id': 'C01', 'district': 'Watchtower census', 'data': C01_DATA}, 'result': res1}
        with open(SOLVED_FILE, 'w') as f:
            json.dump(cache, f, indent=2)
        print("Solved 1 (C01: Watchtower census)")

    for num in range(2, 37):
        s_num = str(num)
        if s_num in cache:
            continue
        prev_res = cache[str(num - 1)]['result']
        page = decrypt_page(prev_res, SEALED[num])
        if isinstance(page, str) or 'district' not in page:
            print(f"Page {num} (TERMINAL?): {page}")
            cache[s_num] = {'page': page, 'result': None}
            with open(SOLVED_FILE, 'w') as f:
                json.dump(cache, f, indent=2)
            break
        district = page['district']
        if district in SOLVERS:
            res = SOLVERS[district](page['data'])
            cache[s_num] = {'page': page, 'result': res}
            with open(SOLVED_FILE, 'w') as f:
                json.dump(cache, f, indent=2)
            print(f"Solved {num} ({page['id']}: {district})")
        else:
            print(f"\n=== NEED SOLVER FOR PAGE {num} ({page['id']}: {district}) ===")
            print(json.dumps(page, indent=2))
            break

if __name__ == '__main__':
    main()
