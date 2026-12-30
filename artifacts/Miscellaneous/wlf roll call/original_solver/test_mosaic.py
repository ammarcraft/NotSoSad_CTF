import base64
import json
import sys
import time
import numpy as np

sys.path.insert(0, '/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call')
import stage2_solve as s


def parse_ppm(b):
    parts = []
    idx = 0
    while len(parts) < 4:
        while b[idx:idx+1] in b' \t\r\n':
            idx += 1
        if b[idx:idx+1] == b'#':
            while b[idx:idx+1] != b'\n':
                idx += 1
            continue
        start = idx
        while b[idx:idx+1] not in b' \t\r\n':
            idx += 1
        parts.append(b[start:idx])
    idx += 1
    assert parts[0] == b'P6'
    w, h, mv = int(parts[1]), int(parts[2]), int(parts[3])
    assert mv == 255 and len(b) - idx == w * h * 3
    return np.frombuffer(b[idx:], dtype=np.uint8).reshape(h, w, 3)


def get_edges(img):
    return [
        img[0, 1:23].astype(np.int32),
        img[1:23, 23].astype(np.int32),
        img[23, 22:0:-1].astype(np.int32),
        img[22:0:-1, 0].astype(np.int32),
    ]


def solve_mosaic(obs):
    card = obs[0]['json']
    N = card['size']
    anchor_id = card['anchor']
    thr = card['threshold']

    tids = []
    orig_edges = []
    is_dark = []
    for o in obs[1:]:
        tid = o['name'].split('/')[-1].split('.')[0]
        img = parse_ppm(base64.b64decode(o['base64']))
        es = get_edges(img)
        ds = [bool(e.max() <= 6) for e in es]
        tids.append(tid)
        orig_edges.append(es)
        is_dark.append(ds)

    T = len(tids)
    assert T == N * N
    # States: s = t * 4 + k, where k is CW quarter turns
    # edge e of state (t, k) is orig_edges[t][(e - k) % 4]
    S = T * 4
    # Classify each cell by required dark pattern (top, right, bottom, left)
    # Build edge arrays for all states
    top_e = np.empty((S, 22, 3), dtype=np.int32)
    right_e = np.empty((S, 22, 3), dtype=np.int32)
    bot_e = np.empty((S, 22, 3), dtype=np.int32)
    left_e = np.empty((S, 22, 3), dtype=np.int32)
    dark_s = []
    for t in range(T):
        for k in range(4):
            idx = t * 4 + k
            top_e[idx] = orig_edges[t][(0 - k) % 4]
            right_e[idx] = orig_edges[t][(1 - k) % 4]
            bot_e[idx] = orig_edges[t][(2 - k) % 4]
            left_e[idx] = orig_edges[t][(3 - k) % 4]
            dark_s.append(tuple(is_dark[t][(e - k) % 4] for e in range(4)))

    # Compatibility:
    # horizontal: left state s1 right edge vs right state s2 left edge (reversed)
    # vertical: top state s1 bottom edge vs bottom state s2 top edge (reversed)
    left_rev = left_e[:, ::-1, :].reshape(S, 66)
    right_f = right_e.reshape(S, 66)
    top_rev = top_e[:, ::-1, :].reshape(S, 66)
    bot_f = bot_e.reshape(S, 66)

    # Precompute dist matrices (S, S)
    h_dist = np.abs(right_f[:, None, :] - left_rev[None, :, :]).sum(axis=2)
    v_dist = np.abs(bot_f[:, None, :] - top_rev[None, :, :]).sum(axis=2)
    # Also forbid dark edges facing another tile and same tile
    tile_id = np.arange(S) // 4
    diff_tile = tile_id[:, None] != tile_id[None, :]
    dark_r = np.array([d[1] for d in dark_s])
    dark_l = np.array([d[3] for d in dark_s])
    dark_b = np.array([d[2] for d in dark_s])
    dark_t = np.array([d[0] for d in dark_s])

    h_ok = (h_dist <= thr) & diff_tile & (~dark_r[:, None]) & (~dark_l[None, :])
    v_ok = (v_dist <= thr) & diff_tile & (~dark_b[:, None]) & (~dark_t[None, :])

    # For each cell type (4-tuple of bools for dark edges), list allowed states
    cell_states = {}
    for r in range(N):
        for c in range(N):
            req = (r == 0, c == N - 1, r == N - 1, c == 0)
            if (r, c) == (0, 0):
                t_anc = tids.index(anchor_id)
                st = [t_anc * 4 + k for k in range(4) if dark_s[t_anc * 4 + k] == req]
                assert len(st) == 1
                cell_states[(r, c)] = st
            else:
                cell_states[(r, c)] = [idx for idx in range(S) if dark_s[idx] == req]

    # Bitmask compatibility lists
    h_compat = [0] * S
    v_compat = [0] * S
    h_compat_rev = [0] * S
    v_compat_rev = [0] * S
    for i in range(S):
        mr = sum(1 << int(j) for j in np.flatnonzero(h_ok[i]))
        mb = sum(1 << int(j) for j in np.flatnonzero(v_ok[i]))
        h_compat[i] = mr
        v_compat[i] = mb

    # Build neighbor-based AC-3 domain? Simple row-major with forward checking using bitmasks is blazingly fast!
    # Wait: use tile bitmask for used tiles, and cell domain as bitmask of allowed states.
    order = [(r, c) for r in range(N) for c in range(N)]
    cell_mask = [0] * (N * N)
    for r in range(N):
        for c in range(N):
            m = 0
            for st in cell_states[(r, c)]:
                m |= (1 << st)
            cell_mask[r * N + c] = m

    # Precompute tile mask -> state mask of that tile (4 bits)
    tile_to_states = [0xF << (t * 4) for t in range(T)]

    # Fast row-major backtracking with precomputed h_ok/v_ok lists sorted by distance
    grid = [-1] * (N * N)
    used_t = [False] * T
    sols = []

    def bt(pos):
        if pos == N * N:
            sols.append(grid[:])
            return
        r, c = pos // N, pos % N
        cands = cell_mask[pos]
        if c > 0:
            cands &= h_compat[grid[pos - 1]]
        if r > 0:
            cands &= v_compat[grid[pos - N]]
        while cands:
            lsb = cands & -cands
            st = lsb.bit_length() - 1
            cands ^= lsb
            t = st >> 2
            if used_t[t]:
                continue
            used_t[t] = True
            grid[pos] = st
            bt(pos + 1)
            used_t[t] = False
            grid[pos] = -1

    t0 = time.time()
    bt(0)
    print(f"Solved in {time.time() - t0:.2f}s, {len(sols)} sols")
    assert len(sols) == 1
    sol = sols[0]
    ans = ','.join(f"{tids[st >> 2]}:{st & 3}" for st in sol)
    return ans


if __name__ == '__main__':
    cache = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/stage2_cache.json'))
    ar = s.load_archives()
    txt = s.decrypt_stage('WC', 8, cache['7']['joined'], ar[8])
    recs = s.parse_records(txt)
    ans = solve_mosaic(recs[1]['observations'])
    print("ANS:", ans)
