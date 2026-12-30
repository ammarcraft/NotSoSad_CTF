import base64
import numpy as np

def parse_ppm(b64):
    raw = base64.b64decode(b64)
    # P6\nW H\n255\n<bytes>
    parts = raw.split(b'\n', 3)
    w, h = map(int, parts[1].split())
    arr = np.frombuffer(parts[3], dtype=np.uint8).reshape((h, w, 3))
    return arr

def solve_mosaic(js):
    card = js[0]["json"]
    N = card["size"]
    anchor = card["anchor"]
    thresh = card["threshold"]
    
    tiles = {}
    for item in js[1:]:
        tid = item["name"].split("/")[-1].replace(".ppm", "")
        tiles[tid] = parse_ppm(item["base64"])
    
    tids = sorted(tiles.keys())
    T = len(tids)
    # For each tile and k (clockwise 90-deg turns: np.rot90(img, -k)),
    # compute 4 edges read clockwise around tile (22 non-corner pixels):
    # top: row 0, cols 1..w-2 (left->right)
    # right: col w-1, rows 1..h-2 (top->bottom)
    # bottom: row h-1, cols w-2..1 (right->left)
    # left: col 0, rows h-2..1 (bottom->top)
    edges = np.zeros((T, 4, 4, 22, 3), dtype=np.int16) # tile, k, side(0=T,1=R,2=B,3=L)
    is_dark = np.zeros((T, 4, 4), dtype=bool)
    for ti, tid in enumerate(tids):
        img = tiles[tid]
        for k in range(4):
            r = np.rot90(img, -k)
            e = [
                r[0, 1:-1, :],
                r[1:-1, -1, :],
                r[-1, -2:0:-1, :],
                r[-2:0:-1, 0, :],
            ]
            for s in range(4):
                edges[ti, k, s] = e[s]
                is_dark[ti, k, s] = bool(np.all(e[s] <= 6))
    
    # Precompute valid neighbor transitions:
    # right_match[(ti, k)] -> list of (tj, kj)
    # down_match[(ti, k)] -> list of (tj, kj)
    # For adjoining edges, reverse the second edge sequence
    right_ok = {}
    down_ok = {}
    # Faster with numpy broadcasting!
    # side 1 (right) of u matches side 3 (left) of v
    # side 2 (bottom) of u matches side 0 (top) of v
    E_flat = edges.reshape(T*4, 4, 22*3)
    D_flat = is_dark.reshape(T*4, 4)
    rev_idx = np.arange(21, -1, -1)
    E_rev = edges[:, :, :, rev_idx, :].reshape(T*4, 4, 22*3)
    
    def match_matrix(s1, s2):
        # (T*4, 66) vs (T*4, 66)
        a = E_flat[:, s1, :] # (M, 66)
        b = E_rev[:, s2, :]  # (M, 66)
        # chunk to save memory
        M = len(a)
        adj = [[] for _ in range(M)]
        for i in range(M):
            if D_flat[i, s1]:
                continue
            d = np.abs(b - a[i]).sum(axis=1)
            ok = np.where((d <= thresh) & (~D_flat[:, s2]))[0]
            ti = i // 4
            adj[i] = [(int(j), int(d[j])) for j in ok if j // 4 != ti]
            adj[i].sort(key=lambda x: x[1])
        return adj
    
    rm = match_matrix(1, 3)
    dm = match_matrix(2, 0)
    
    # Build sets for fast intersection
    rm_set = [set(j for j, _ in lst) for lst in rm]
    dm_set = [set(j for j, _ in lst) for lst in dm]
    
    # Valid orientations at cell (r, c)
    anchor_ti = tids.index(anchor)
    # Find valid orientation for anchor at (0,0): top dark, left dark, right not dark, bottom not dark
    board = [[-1]*N for _ in range(N)]
    used = [False]*T
    
    start_cands = []
    for k in range(4):
        idx = anchor_ti*4 + k
        if D_flat[idx, 0] and D_flat[idx, 3] and not D_flat[idx, 1] and not D_flat[idx, 2]:
            start_cands.append(idx)
    
    def cell_dark_ok(idx, r, c):
        if (r == 0) != bool(D_flat[idx, 0]): return False
        if (r == N-1) != bool(D_flat[idx, 2]): return False
        if (c == 0) != bool(D_flat[idx, 3]): return False
        if (c == N-1) != bool(D_flat[idx, 1]): return False
        return True
    
    sol = [None]
    def bt(pos):
        if sol[0] is not None:
            return
        if pos == N*N:
            sol[0] = [row[:] for row in board]
            return
        r, c = divmod(pos, N)
        if c == 0:
            cands = dm_set[board[r-1][0]]
        elif r == 0:
            cands = rm_set[board[r][c-1]]
        else:
            cands = rm_set[board[r][c-1]] & dm_set[board[r-1][c]]
        for idx in cands:
            ti = idx // 4
            if used[ti]:
                continue
            if not cell_dark_ok(idx, r, c):
                continue
            used[ti] = True
            board[r][c] = idx
            bt(pos + 1)
            if sol[0] is not None:
                return
            used[ti] = False
            board[r][c] = -1
    
    for s in start_cands:
        used[anchor_ti] = True
        board[0][0] = s
        bt(1)
        if sol[0] is not None:
            break
        used[anchor_ti] = False
    
    assert sol[0] is not None, "No mosaic solution found"
    parts = []
    for r in range(N):
        for c in range(N):
            idx = sol[0][r][c]
            parts.append(f"{tids[idx//4]}:{idx%4}")
    return ",".join(parts)

def solve_polyform(j):
    W, H = j["width"], j["height"]
    holes = {tuple(h) for h in j["holes"]}
    pieces = j["pieces"]
    anchors = j.get("anchors", {})
    if isinstance(anchors, list):
        anchors_dict = {a["id"]: tuple(a["cell"]) for a in anchors}
    elif isinstance(anchors, dict):
        anchors_dict = {k: tuple(v) for k, v in anchors.items()}
    else:
        anchors_dict = {}
    
    board_cells = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]
    cell_to_bit = {c: i for i, c in enumerate(board_cells)}
    full_mask = (1 << len(board_cells)) - 1
    
    def orientations(cells):
        seen = set()
        out = []
        for flip in (False, True):
            for rot in range(4):
                pts = []
                for x, y in cells:
                    if flip: x = -x
                    for _ in range(rot):
                        x, y = -y, x
                    pts.append((x, y))
                mx = min(x for x, y in pts)
                my = min(y for x, y in pts)
                norm = tuple(sorted((x - mx, y - my) for x, y in pts))
                if norm not in seen:
                    seen.add(norm)
                    out.append(norm)
        return out
    
    pids = sorted(pieces.keys())
    placements = {}
    for pid in pids:
        anc = anchors_dict.get(pid)
        pl = []
        for ori in orientations(pieces[pid]):
            ow = max(x for x, y in ori) + 1
            oh = max(y for x, y in ori) + 1
            for dy in range(H - oh + 1):
                for dx in range(W - ow + 1):
                    gcells = [(x + dx, y + dy) for x, y in ori]
                    if anc is not None and anc not in gcells:
                        continue
                    mask = 0
                    ok = True
                    for gc in gcells:
                        b = cell_to_bit.get(gc)
                        if b is None:
                            ok = False
                            break
                        mask |= (1 << b)
                    if ok:
                        pl.append((mask, tuple(sorted(gcells, key=lambda p: (p[1], p[0])))))
        placements[pid] = pl
    
    # Build cell -> list of (pi, placement_idx, mask)
    num_c = len(board_cells)
    num_p = len(pids)
    cell_cover = [[] for _ in range(num_c)]
    for pi, pid in enumerate(pids):
        for pli, (mask, _) in enumerate(placements[pid]):
            m = mask
            while m:
                lsb = m & -m
                bi = lsb.bit_length() - 1
                cell_cover[bi].append((pi, pli, mask))
                m ^= lsb
    
    chosen = [None] * num_p
    used_p = 0
    sol = [None]
    
    def bt(covered):
        if sol[0] is not None:
            return
        if covered == full_mask:
            sol[0] = chosen[:]
            return
        # MRV: pick uncovered cell with fewest legal placements
        rem = full_mask ^ covered
        best_len = 10**9
        best_cands = None
        m = rem
        while m:
            lsb = m & -m
            bi = lsb.bit_length() - 1
            m ^= lsb
            cands = [x for x in cell_cover[bi] if not (used_p & (1 << x[0])) and not (covered & x[2])]
            if not cands:
                return
            if len(cands) < best_len:
                best_len = len(cands)
                best_cands = cands
                if best_len == 1:
                    break
        for pi, pli, mask in best_cands:
            nonlocal used_p
            used_p |= (1 << pi)
            chosen[pi] = pli
            bt(covered | mask)
            if sol[0] is not None:
                return
            used_p ^= (1 << pi)
            chosen[pi] = None
    
    bt(0)
    assert sol[0] is not None, "No polyform solution found"
    parts = []
    for pi, pid in enumerate(pids):
        _, gcells = placements[pid][sol[0][pi]]
        parts.append(f"{pid}:" + ",".join(f"{x}.{y}" for x, y in gcells))
    return "|".join(parts)
