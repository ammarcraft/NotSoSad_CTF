import pickle, struct, hashlib, zlib, json
from collections import Counter
import itertools

dispatch, archives = pickle.load(open('/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/scratch/archives.pkl', 'rb'))

def decrypt_seq(seq, prev_str, ct):
    seed = b"LL" + struct.pack('!I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f"bad magic: {data[:16]!r}"
    pos = 4
    recs = []
    while pos < len(data):
        (n,) = struct.unpack_from('<I', data, pos)
        pos += 4
        rec = json.loads(data[pos:pos+n].decode('utf-8'))
        pos += n
        recs.append(rec)
    return recs

def solve_latent_channel(rec):
    d = rec['observations'][0]['json']
    states = d['states']
    n = len(states)
    tc = d['transition_cost']
    ec = d['emission_cost']
    start = d['start']
    terminal = d['terminal']
    obs = d['observations']
    # dp[j] = (cost, path_str)
    dp = []
    o0 = obs[0]
    for j in range(n):
        dp.append((tc[start][j] + ec[j][o0], states[j]))
    for o in obs[1:]:
        ndp = []
        for j in range(n):
            em = ec[j][o]
            best = None
            for i in range(n):
                cand = (dp[i][0] + tc[i][j] + em, dp[i][1] + states[j])
                if best is None or cand < best:
                    best = cand
            ndp.append(best)
        dp = ndp
    cost, path = dp[terminal]
    return f"{cost}|{path}"

def solve_masked_parity_volume(rec):
    d = rec['observations'][0]['json']
    probes = d['probes']
    target = d['target']
    w = len(target[0])
    # exported[j] = orig[perm[j]] ^ mask[j]
    # score each (j, p) by max count of orig[p] ^ exported[j]
    candidates = []
    for j in range(w):
        row = []
        for p in range(w):
            cnt = Counter(orig[p] ^ exp[j] for orig, exp in probes)
            m, c = cnt.most_common(1)[0]
            row.append((c, m, p))
        row.sort(reverse=True)
        candidates.append(row)
    # Greedily check top match, fallback to assignment if needed
    # Use DFS over valid permutations maximizing score
    best_score = -1
    best_map = None
    # Actually 7! = 5040 is tiny, but filter to top candidates per j with c >= len(probes) - 10
    top = [[(c, m, p) for c, m, p in row if c >= row[0][0] - 2] for row in candidates]
    for combo in itertools.product(*top):
        ps = [x[2] for x in combo]
        if len(set(ps)) != w:
            continue
        sc = sum(x[0] for x in combo)
        if sc > best_score:
            best_score = sc
            best_map = combo
    out = bytearray()
    for row in target:
        orig = [None] * w
        for j, (c, m, p) in enumerate(best_map):
            if row[j] is not None:
                orig[p] = row[j] ^ m
        missing = [i for i, v in enumerate(orig) if v is None]
        if len(missing) == 1:
            x = 0
            for v in orig:
                if v is not None:
                    x ^= v
            orig[missing[0]] = x
        out.extend(orig[:w-1])
    ans = out.decode('ascii')
    if 'answer_sha256' in d:
        h = hashlib.sha256(ans.encode()).hexdigest()
        assert h == d['answer_sha256'], f"MPV hash mismatch: {ans!r} {h} != {d['answer_sha256']}"
    return ans


def solve_fragmented_seating(rec):
    d = rec['observations'][0]['json']
    names = d['names']
    n = len(names)
    idx = {name: i for i, name in enumerate(names)}
    cons = [[] for _ in range(n)]
    for c in d['constraints']:
        a, b, kind, val = idx[c['a']], idx[c['b']], c['kind'], c['value']
        cons[a].append((b, kind, val, True))
        cons[b].append((a, kind, val, False))
    order = sorted(range(n), key=lambda i: -len(cons[i]))
    pos = [-1] * n
    used = [False] * n
    def ok(u, p):
        for v, kind, val, is_a in cons[u]:
            pv = pos[v]
            if pv == -1: continue
            pa, pb = (p, pv) if is_a else (pv, p)
            if kind == 'distance' and abs(pa - pb) != val: return False
            if kind == 'before' and not (pa < pb): return False
            if kind == 'parity' and abs(pa - pb) % 2 != val: return False
            if kind == 'gap' and abs(pa - pb) < val: return False
        return True
    def bt(k):
        if k == n:
            return True
        u = order[k]
        for p in range(n):
            if used[p]: continue
            if ok(u, p):
                used[p] = True
                pos[u] = p
                if bt(k + 1): return True
                pos[u] = -1
                used[p] = False
        return False
    assert bt(0), 'No seating solution!'
    slots = [None] * n
    for i, p in enumerate(pos):
        slots[p] = names[i]
    return ','.join(slots)

def solve_interference_spectrum(rec):
    d = rec['observations'][0]['json']
    costs = d['costs']
    n = len(costs)
    k = len(costs[0])
    adj = [set() for _ in range(n)]
    for u, v in d['edges']:
        adj[u].add(v)
        adj[v].add(u)
    adj_list = [sorted(s) for s in adj]
    # Branch and bound with MRV + lower bound
    best_cost = [10**18]
    best_assign = [None]
    assign = [-1] * n
    # forbidden[u][c] = count of assigned neighbors using c
    forbidden = [[0] * k for _ in range(n)]
    def bt(assigned_cnt, cur_cost):
        if assigned_cnt == n:
            vec = tuple(assign)
            if cur_cost < best_cost[0] or (cur_cost == best_cost[0] and vec < best_assign[0]):
                best_cost[0] = cur_cost
                best_assign[0] = vec
            return
        # Lower bound & MRV
        lb = cur_cost
        pick = -1
        pick_key = None
        for u in range(n):
            if assign[u] != -1: continue
            avail = 0
            mn = 10**18
            for c in range(k):
                if forbidden[u][c] == 0:
                    avail += 1
                    if costs[u][c] < mn:
                        mn = costs[u][c]
            if avail == 0:
                return
            lb += mn
            if lb > best_cost[0]:
                return
            key = (avail, -len(adj_list[u]), u)
            if pick_key is None or key < pick_key:
                pick_key = key
                pick = u
        u = pick
        # Order colors by cost
        order = sorted([c for c in range(k) if forbidden[u][c] == 0], key=lambda c: (costs[u][c], c))
        for c in order:
            assign[u] = c
            for v in adj_list[u]:
                forbidden[v][c] += 1
            bt(assigned_cnt + 1, cur_cost + costs[u][c])
            for v in adj_list[u]:
                forbidden[v][c] -= 1
            assign[u] = -1
    bt(0, 0)
    assert best_assign[0] is not None
    return f'{best_cost[0]}|' + ''.join(str(x) for x in best_assign[0])


def _apply_transform(local, tr):
    swap, sx, sy, sc, tx, ty = tr
    lx, ly = local
    if swap:
        lx, ly = ly, lx
    return (sc * sx * lx + tx, sc * sy * ly + ty)

def _circle_intersections_int(x1, y1, r1, x2, y2, r2, limit):
    import math
    dx = x2 - x1
    dy = y2 - y1
    d2 = dx*dx + dy*dy
    if d2 == 0:
        return []
    # 2*dx*(x-x1) + 2*dy*(y-y1) = r1 - r2 + d2
    c = r1 - r2 + d2
    # u = x - x1, v = y - y1: 2*dx*u + 2*dy*v = c, u^2 + v^2 = r1
    # Project: u0 = c*dx / (2*d2), v0 = c*dy / (2*d2)
    # h^2 = r1 - (c^2)/(4*d2) = (4*d2*r1 - c*c) / (4*d2)
    disc = 4 * d2 * r1 - c * c
    if disc < 0:
        return []
    s = math.isqrt(disc)
    if s * s != disc:
        return []
    denom = 2 * d2
    res = []
    for sign in (1, -1) if s != 0 else (1,):
        nx = c * dx + sign * (-dy) * s
        ny = c * dy + sign * dx * s
        if nx % denom == 0 and ny % denom == 0:
            x = x1 + nx // denom
            y = y1 + ny // denom
            if -limit <= x <= limit and -limit <= y <= limit:
                res.append((x, y))
    return res

def solve_meridian_ash(rec):
    cp = rec['observations'][0]['json']
    sv = rec['observations'][1]['json']
    scales = cp['scales']
    valid_per_frame = cp['valid_per_frame']
    by_frame = {}
    for t in cp['ties']:
        by_frame.setdefault(t['frame'], []).append(t)
    transforms = {}
    bad_cp = []
    for frame, ties in sorted(by_frame.items()):
        best_tr = None
        best_cnt = -1
        for swap in (0, 1):
            for sx in (-1, 1):
                for sy in (-1, 1):
                    for sc in scales:
                        cnt = Counter()
                        for t in ties:
                            lx, ly = t['local']
                            if swap: lx, ly = ly, lx
                            tx = t['global'][0] - sc * sx * lx
                            ty = t['global'][1] - sc * sy * ly
                            cnt[(tx, ty)] += 1
                        (tx, ty), c = cnt.most_common(1)[0]
                        if c > best_cnt:
                            best_cnt = c
                            best_tr = (swap, sx, sy, sc, tx, ty)
        assert best_cnt == valid_per_frame, f'frame {frame}: best_cnt={best_cnt} != {valid_per_frame}'
        transforms[frame] = best_tr
        for t in ties:
            if list(_apply_transform(t['local'], best_tr)) != t['global']:
                bad_cp.append(t['id'])
    bad_cp.sort()
    stations = []
    for s in sv['stations']:
        gx, gy = _apply_transform(s['local'], transforms[s['frame']])
        stations.append((s['id'], gx, gy, s['square_range']))
    valid_ranges = sv['valid_ranges']
    limit = sv['limit']
    seen = set()
    hits = []
    for i in range(len(stations)):
        _, x1, y1, r1 = stations[i]
        for j in range(i + 1, len(stations)):
            _, x2, y2, r2 = stations[j]
            for pt in _circle_intersections_int(x1, y1, r1, x2, y2, r2, limit):
                if pt in seen: continue
                seen.add(pt)
                px, py = pt
                cnt = sum(1 for _, sx, sy, sr in stations if (px - sx)**2 + (py - sy)**2 == sr)
                if cnt == valid_ranges:
                    hits.append((px, py))
    assert len(hits) == 1, f'Expected 1 beacon hit, got {hits}'
    bx, by = hits[0]
    bad_sv = sorted(sid for sid, sx, sy, sr in stations if (bx - sx)**2 + (by - sy)**2 != sr)
    return f'{bx},{by}|' + ','.join(bad_cp) + '|' + ','.join(bad_sv)

def solve_broken_telegraph(rec):
    tg = rec['observations'][0]['json']
    partial = tg['partial_lengths']
    erased_vals = tg['erased_length_multiset']
    missing_syms = sorted(k for k, v in partial.items() if v is None)
    lanes = tg['lanes']
    bits_str = tg['transmitted_bits']
    N = len(bits_str)
    base_bits = [int(c) for c in bits_str]
    w1, w2 = tg['burst_windows']
    blens = tg['burst_lengths']
    pt_len = tg['plaintext_length']
    target_crc = tg['crc32']

    # Precompute lane un-interleave index map: deint_idx[raw_pos] = tx_pos
    lane_lens = [N // lanes + (1 if l < N % lanes else 0) for l in range(lanes)]
    lane_starts = [0]
    for ll in lane_lens[:-1]:
        lane_starts.append(lane_starts[-1] + ll)
    raw_to_tx = [lane_starts[i % lanes] + (i // lanes) for i in range(N)]

    def build_trie(lengths_map):
        items = sorted(lengths_map.items(), key=lambda kv: (kv[1], kv[0]))
        code = 0
        prev_len = items[0][1]
        # dict node: [child0, child1, sym]
        root = [None, None, None]
        for sym, l in items:
            if l > prev_len:
                code <<= (l - prev_len)
                prev_len = l
            node = root
            for shift in range(l - 1, -1, -1):
                b = (code >> shift) & 1
                if node[b] is None:
                    node[b] = [None, None, None]
                node = node[b]
            node[2] = sym
            code += 1
        return root

    def make_bursts(win):
        s, e = win
        out = []
        for l in blens:
            for start in range(s, e - l + 1):
                out.append((start, l))
        return out

    b1s = make_bursts(w1)
    b2s = make_bursts(w2)

    # Unique permutations of erased_vals
    perms = sorted(set(itertools.permutations(erased_vals)))
    tries = []
    for p in perms:
        lm = dict(partial)
        for sym, val in zip(missing_syms, p):
            lm[sym] = val
        tries.append((p, build_trie(lm)))

    # Precompute raw bit array flipped by bursts
    for s1, l1 in b1s:
        for i in range(s1, s1 + l1): base_bits[i] ^= 1
        for s2, l2 in b2s:
            for i in range(s2, s2 + l2): base_bits[i] ^= 1
            raw = [base_bits[idx] for idx in raw_to_tx]
            for p, root in tries:
                node = root
                out = []
                ok = True
                for b in raw:
                    nxt = node[b]
                    if nxt is None:
                        ok = False
                        break
                    node = nxt
                    if node[2] is not None:
                        out.append(node[2])
                        node = root
                        if len(out) > pt_len:
                            ok = False
                            break
                if ok and node is root and len(out) == pt_len:
                    msg = ''.join(out)
                    if (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == target_crc:
                        miss_str = ','.join(f'{sym}:{val}' for sym, val in zip(missing_syms, p))
                        return f'{msg}|{s1}:{l1},{s2}:{l2}|{miss_str}'
            for i in range(s2, s2 + l2): base_bits[i] ^= 1
        for i in range(s1, s1 + l1): base_bits[i] ^= 1
    raise RuntimeError('No telegraph solution found!')


def solve_projection_calc(rec):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    d = rec['observations'][0]['json']
    w, h = d['width'], d['height']
    n = w * h
    max_cell = d['max_cell']
    row_totals = d['row_totals']
    col_totals = d['column_totals']
    meas = d['measurements']
    m = len(meas)
    faults = d['faults']

    # Try fast RANSAC-like least-squares? Even cleaner: exact MILP with big-M binary fault indicators
    # Variables: x[0..n-1] in [0, max_cell] integer, z[0..m-1] in {0,1} integer (1 if faulty)
    # For each measurement j: -M*z_j <= mask_j . x - r_j <= M*z_j
    M = 100.0
    c = np.zeros(n + m)
    c[n:] = 1.0  # minimize number of faults

    integrality = np.ones(n + m, dtype=int)
    lb = np.zeros(n + m)
    ub = np.concatenate([np.full(n, max_cell, dtype=float), np.ones(m, dtype=float)])
    bounds = Bounds(lb, ub)

    rows = []
    clb = []
    cub = []

    # Row totals
    for r in range(h):
        vec = np.zeros(n + m)
        vec[r*w:(r+1)*w] = 1.0
        rows.append(vec); clb.append(row_totals[r]); cub.append(row_totals[r])
    # Col totals
    for col in range(w):
        vec = np.zeros(n + m)
        vec[:n][col::w] = 1.0
        rows.append(vec); clb.append(col_totals[col]); cub.append(col_totals[col])
    # Measurements
    for j, ms in enumerate(meas):
        mask = ms['mask']
        rval = ms['reading']
        Mj = float(abs(rval) + max_cell * sum(abs(v) for v in mask) + 1)
        v1 = np.zeros(n + m)
        v1[:n] = mask
        v1[n + j] = -Mj
        rows.append(v1); clb.append(-np.inf); cub.append(rval)
        v2 = np.zeros(n + m)
        v2[:n] = mask
        v2[n + j] = Mj
        rows.append(v2); clb.append(rval); cub.append(np.inf)

    A = np.array(rows, dtype=float)
    constraints = LinearConstraint(A, clb, cub)
    res = milp(c=c, integrality=integrality, bounds=bounds, constraints=constraints)
    assert res.success, f'MILP failed: {res.message}'
    sol = np.rint(res.x).astype(int)
    x = sol[:n]
    bad = sorted(meas[j]['id'] for j in range(m) if sum(meas[j]['mask'][i] * int(x[i]) for i in range(n)) != meas[j]['reading'])
    assert len(bad) == faults, f'Expected {faults} faults, got {len(bad)}: {bad}'
    return ''.join(str(int(v)) for v in x) + '|' + ','.join(bad)

def _read_bmp_bgr(raw):
    # Returns (height, width, bgr_bytes) in top-down order
    offset = struct.unpack_from('<I', raw, 10)[0]
    w, h = struct.unpack_from('<ii', raw, 18)
    bpp = struct.unpack_from('<H', raw, 28)[0]
    assert bpp == 24, f'Unexpected bpp={bpp}'
    top_down = h < 0
    h = abs(h)
    stride = (w * 3 + 3) & ~3
    buf = bytearray(w * h * 3)
    for y in range(h):
        src_y = y if top_down else (h - 1 - y)
        src_off = offset + src_y * stride
        dst_off = y * w * 3
        buf[dst_off:dst_off + w*3] = raw[src_off:src_off + w*3]
    return h, w, bytes(buf)

def solve_glass_orchard(rec):
    import base64
    card = None
    plates = {}
    for obs in rec['observations']:
        name = obs['name']
        if name.endswith('.json'):
            card = obs['json']
        else:
            parts = name[:-4].split('-')
            idx = int(parts[1])
            kind = parts[2]
            plates.setdefault(idx, {})[kind] = _read_bmp_bgr(base64.b64decode(obs['base64']))
    fid = [tuple(x) for x in card['fiducial_bgr']]
    target_crc = card['combined_crc32']
    frame_bytes = card['frame_bytes']

    def find_points(img, bgr):
        h, w, buf = img
        pat = bytes(bgr)
        pts = []
        for y in range(h):
            row = y * w * 3
            for x in range(w):
                off = row + x * 3
                if buf[off:off+3] == pat:
                    pts.append((x, y))
        return pts

    def extract_plate(idx):
        ref = plates[idx]['reference']
        exp = plates[idx]['exposed']
        h, w, rbuf = ref
        _, _, ebuf = exp
        p0 = find_points(ref, fid[0])
        px = find_points(ref, fid[1])
        py = find_points(ref, fid[2])
        valid = []
        for x0, y0 in p0:
            for x1, y1 in px:
                vx, vy = x1 - x0, y1 - y0
                if vx == 0 and vy == 0: continue
                if vx != 0 and vy != 0: continue  # axis-aligned
                for x2, y2 in py:
                    ux, uy = x2 - x0, y2 - y0
                    # perpendicular and equal length
                    if vx*ux + vy*uy != 0: continue
                    if vx*vx + vy*vy != ux*ux + uy*uy: continue
                    # Check all logical cells x=0..15, y=0..15 in bounds
                    corners = [(x0, y0), (x0 + 15*vx, y0 + 15*vy), (x0 + 15*ux, y0 + 15*uy), (x0 + 15*vx + 15*ux, y0 + 15*vy + 15*uy)]
                    if all(0 <= cx < w and 0 <= cy < h for cx, cy in corners):
                        for c_off in (0, 1, 2):
                            bits = []
                            for y in range(1, 16):
                                for x in range(1, 16):
                                    ix = x0 + x*vx + y*ux
                                    iy = y0 + x*vy + y*uy
                                    off = (iy * w + ix) * 3
                                    ch = (x + 2*y + c_off) % 3
                                    bits.append((ebuf[off + ch] ^ rbuf[off + ch]) & 1)
                            data = bytearray()
                            for i in range(0, frame_bytes * 8, 8):
                                val = 0
                                for b in bits[i:i+8]:
                                    val = (val << 1) | b
                                data.append(val)
                            data = bytes(data)
                            part_idx = data[0]
                            mlen = data[1]
                            if part_idx not in (0, 1, 2) or mlen != 20:
                                continue
                            crc_got = struct.unpack_from('!I', data, 22)[0]
                            crc_exp = zlib.crc32(data[:22]) & 0xffffffff
                            if crc_got == crc_exp:
                                try:
                                    msg = data[2:22].decode('ascii')
                                    valid.append((part_idx, msg))
                                except UnicodeDecodeError:
                                    pass
        return valid

    by_part = {0: [], 1: [], 2: []}
    for idx in sorted(plates):
        for p_idx, msg in extract_plate(idx):
            if msg not in by_part[p_idx]:
                by_part[p_idx].append(msg)
    for m0 in by_part[0]:
        for m1 in by_part[1]:
            for m2 in by_part[2]:
                cand = m0 + m1 + m2
                if (zlib.crc32(cand.encode('ascii')) & 0xffffffff) == target_crc:
                    return cand
    raise RuntimeError(f'No glass orchard match! by_part={by_part}')


def _vm_exec(state, insns, opmap):
    s = list(state)
    for opc, a, b in insns:
        name = opmap[opc]
        if name == 'XOR':
            s[a] ^= b
        elif name == 'ADD':
            s[a] = (s[a] + b) & 0xff
        elif name == 'ROL':
            r = b & 7
            v = s[a]
            s[a] = ((v << r) | (v >> (8 - r))) & 0xff if r else v
        elif name == 'SWAP':
            s[a], s[b] = s[b], s[a]
        elif name == 'MIX':
            s[a] = (s[a] + s[b]) & 0xff
        elif name == 'MUL':
            m = (b | 1) & 0xff
            s[a] = (s[a] * m) & 0xff
        elif name == 'XORMIX':
            s[a] ^= s[b]
    return bytes(s)

def _vm_inv(state, insns, opmap):
    s = list(state)
    for opc, a, b in reversed(insns):
        name = opmap[opc]
        if name == 'XOR':
            s[a] ^= b
        elif name == 'ADD':
            s[a] = (s[a] - b) & 0xff
        elif name == 'ROL':
            r = b & 7
            v = s[a]
            s[a] = ((v >> r) | (v << (8 - r))) & 0xff if r else v
        elif name == 'SWAP':
            s[a], s[b] = s[b], s[a]
        elif name == 'MIX':
            s[a] = (s[a] - s[b]) & 0xff
        elif name == 'MUL':
            m = (b | 1) & 0xff
            inv = pow(m, -1, 256)
            s[a] = (s[a] * inv) & 0xff
        elif name == 'XORMIX':
            s[a] ^= s[b]
    return bytes(s)

def solve_clockwork_oracle(rec):
    cal = rec['observations'][0]['json']
    prog = rec['observations'][1]['json']
    nreg = cal['registers']
    traces = [(bytes.fromhex(t['before']), t['instructions'], bytes.fromhex(t['exported_after'])) for t in cal['compound_traces']]
    # Collect all numeric opcodes
    opcodes = sorted({opc for _, insns, _ in traces for opc, _, _ in insns} | {opc for opc, _, _ in prog['instructions']})
    # Step 1: infer export permutation from untouched registers
    # Note: a register could be modified as operand a or operand b (for SWAP). Conservatively mark both a and b as touched.
    cand = [set(range(nreg)) for _ in range(nreg)]  # cand[slot] = possible canonical idx
    for bef, insns, exp_aft in traces:
        touched = set()
        for opc, a, b in insns:
            if 0 <= a < nreg: touched.add(a)
            if 0 <= b < nreg: touched.add(b)
        for reg in range(nreg):
            if reg not in touched:
                val = bef[reg]
                for slot in range(nreg):
                    if exp_aft[slot] != val:
                        cand[slot].discard(reg)
    # Solve unique bipartite matching if any slot has >1
    perm = [None] * nreg
    used = set()
    changed = True
    while changed:
        changed = False
        for slot in range(nreg):
            if perm[slot] is None:
                rem = cand[slot] - used
                if len(rem) == 1:
                    r = next(iter(rem))
                    perm[slot] = r
                    used.add(r)
                    changed = True
    if None in perm:
        # Backtrack
        slots = [i for i in range(nreg) if perm[i] is None]
        def bt(k):
            if k == len(slots): return True
            sl = slots[k]
            for r in sorted(cand[sl] - used):
                perm[sl] = r; used.add(r)
                if bt(k+1): return True
                perm[sl] = None; used.remove(r)
            return False
        assert bt(0), 'Could not infer export permutation'

    # Un-permute trace afters
    canon_traces = []
    for bef, insns, exp_aft in traces:
        aft = bytearray(nreg)
        for slot, reg in enumerate(perm):
            aft[reg] = exp_aft[slot]
        canon_traces.append((bef, insns, bytes(aft)))

    # Step 2: test all 7! opcode permutations
    names = ['XOR', 'ADD', 'ROL', 'SWAP', 'MIX', 'MUL', 'XORMIX']
    # Filter traces where opcode b is >= nreg (must be immediate: XOR, ADD, ROL, MUL)
    imm_only = set()
    for _, insns, _ in canon_traces:
        for opc, a, b in insns:
            if b >= nreg:
                imm_only.add(opc)
    for opc, a, b in prog['instructions']:
        if b >= nreg:
            imm_only.add(opc)
    imm_names = {'XOR', 'ADD', 'ROL', 'MUL'}

    found = None
    for p in itertools.permutations(names):
        opmap = dict(zip(opcodes, p))
        if any(opmap[o] not in imm_names for o in imm_only):
            continue
        ok = True
        for bef, insns, aft in canon_traces:
            if _vm_exec(bef, insns, opmap) != aft:
                ok = False
                break
        if ok:
            found = opmap
            break
    assert found is not None, 'No opcode mapping found!'

    # Invert program
    exp_term = bytes.fromhex(prog['exported_terminal'])
    term = bytearray(nreg)
    for slot, reg in enumerate(perm):
        term[reg] = exp_term[slot]
    init = _vm_inv(bytes(term), prog['instructions'], found)
    perm_str = ','.join(str(x) for x in perm)
    op_str = ','.join(f'{o}:{found[o]}' for o in opcodes)
    return f'{init.hex()}|{perm_str}|{op_str}'

def solve_resonance_kernel(rec):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    ic = rec['observations'][0]['json']
    sr = rec['observations'][1]['json']
    klen = ic['kernel_length']
    clo, chi = ic['coefficient_range']
    blo, bhi = ic['bias_range']
    faults = ic['faults']
    trials = ic['trials']
    m = len(trials)

    # Variables: h[1..klen-1] (h[0]=1 fixed), bias, z[0..m-1] binary fault indicator
    nvar = (klen - 1) + 1 + m
    c = np.zeros(nvar)
    c[klen:] = 1.0
    integrality = np.ones(nvar, dtype=int)
    lb = np.concatenate([np.full(klen - 1, clo, dtype=float), [float(blo)], np.zeros(m)])
    ub = np.concatenate([np.full(klen - 1, chi, dtype=float), [float(bhi)], np.ones(m)])
    bounds = Bounds(lb, ub)

    rows = []
    clb = []
    cub = []
    max_abs_coeff = max(abs(clo), abs(chi))
    max_abs_bias = max(abs(blo), abs(bhi))
    for j, (stim, y) in enumerate(trials):
        # stim[0] * 1 + sum_{i=1}^{klen-1} stim[i]*h[i] + bias = y (when z_j = 0)
        rhs = float(y - stim[0])
        Mj = float(abs(rhs) + max_abs_coeff * sum(abs(v) for v in stim[1:]) + max_abs_bias + 1)
        v1 = np.zeros(nvar)
        v1[:klen-1] = stim[1:]
        v1[klen-1] = 1.0
        v1[klen + j] = -Mj
        rows.append(v1); clb.append(-np.inf); cub.append(rhs)
        v2 = np.zeros(nvar)
        v2[:klen-1] = stim[1:]
        v2[klen-1] = 1.0
        v2[klen + j] = Mj
        rows.append(v2); clb.append(rhs); cub.append(np.inf)

    res = milp(c=c, integrality=integrality, bounds=bounds, constraints=LinearConstraint(np.array(rows), clb, cub))
    assert res.success, f'Resonance MILP failed: {res.message}'
    sol = np.rint(res.x).astype(int)
    h = [1] + [int(v) for v in sol[:klen-1]]
    bias = int(sol[klen-1])
    bad = sum(1 for stim, y in trials if sum(a*b for a, b in zip(stim, h)) + bias != y)
    assert bad == faults, f'Expected {faults} faults, got {bad}'

    hist = sr['history_oldest_first']
    samples = sr['samples']
    target_crc = sr['message_crc32']
    ns = len(samples)
    for rot in range(ns):
        seq = samples[rot:] + samples[:rot]
        buf = list(hist)
        msg_bytes = bytearray()
        ok = True
        for y in seq:
            # newest is x, older are buf[-1], buf[-2], ..., buf[-(klen-1)]
            val = y - bias
            for i in range(1, klen):
                val -= h[i] * buf[-i]
            if not (0 <= val <= 127):
                ok = False
                break
            buf.append(val)
            msg_bytes.append(val)
        if ok and (zlib.crc32(bytes(msg_bytes)) & 0xffffffff) == target_crc:
            msg = msg_bytes.decode('ascii')
            params = ','.join(str(x) for x in h + [bias])
            return f'{msg}|{params}'
    raise RuntimeError('No rotation matched CRC32!')


def solve_sealed_cargo(rec):
    d = rec['observations'][0]['json']
    w = d['weights']
    cap = d['capacity']
    n = len(w)
    bad = [0] * n
    for u, v in d['incompatibilities']:
        bad[u] |= (1 << v)
        bad[v] |= (1 << u)
    full_mask = (1 << n) - 1

    # Memoized feasibility: can rem_mask be packed into k bins?
    from functools import lru_cache
    @lru_cache(maxsize=None)
    def weight_sum(mask):
        s = 0
        m = mask
        while m:
            lsb = m & -m
            s += w[lsb.bit_length() - 1]
            m ^= lsb
        return s

    @lru_cache(maxsize=None)
    def can_pack(rem, k):
        if rem == 0:
            return True
        if k == 0:
            return False
        if weight_sum(rem) > k * cap:
            return False
        # Pick heaviest remaining item (actually lowest bit is fine, heaviest prunes faster)
        first_bit = rem & -rem
        first = first_bit.bit_length() - 1
        rest = rem ^ first_bit
        # Generate valid subsets containing first
        avail = rest & ~bad[first]
        # Collect items in avail
        items = []
        m = avail
        while m:
            lsb = m & -m
            items.append(lsb.bit_length() - 1)
            m ^= lsb
        rem_cap = cap - w[first]
        def gen(idx, cur_mask, cur_bad, left):
            if can_pack(rem ^ cur_mask, k - 1):
                return True
            for j in range(idx, len(items)):
                it = items[j]
                if w[it] <= left and not (cur_bad & (1 << it)):
                    if gen(j + 1, cur_mask | (1 << it), cur_bad | bad[it], left - w[it]):
                        return True
            return False
        return gen(0, first_bit, bad[first], rem_cap)

    min_k = (sum(w) + cap - 1) // cap
    K = min_k
    while not can_pack(full_mask, K):
        K += 1

    # Reconstruct exact lex-smallest tuple of sorted tuples
    result = []
    rem = full_mask
    k_left = K
    while rem:
        first_bit = rem & -rem
        first = first_bit.bit_length() - 1
        avail = (rem ^ first_bit) & ~bad[first]
        items = []
        m = avail
        while m:
            lsb = m & -m
            items.append(lsb.bit_length() - 1)
            m ^= lsb
        # Lex order of sorted tuples starting with first:
        # (first,) < (first, a) < (first, a, b) < ... < (first, a2)
        def pick_bin(idx, cur_mask, cur_bad, left, chosen):
            if can_pack(rem ^ cur_mask, k_left - 1):
                return cur_mask, chosen
            for j in range(idx, len(items)):
                it = items[j]
                if w[it] <= left and not (cur_bad & (1 << it)):
                    res = pick_bin(j + 1, cur_mask | (1 << it), cur_bad | bad[it], left - w[it], chosen + [it])
                    if res is not None:
                        return res
            return None
        bmask, bitems = pick_bin(0, first_bit, bad[first], cap - w[first], [first])
        result.append(bitems)
        rem ^= bmask
        k_left -= 1
    return f'{K}|' + ';'.join(','.join(str(x) for x in b) for b in result)

def solve_unwritten_parities(rec):
    d = rec['observations'][0]['json']
    w = d['width']
    n = w * w
    known = {int(k): int(v) for k, v in d['known'].items()}
    unknown_cells = sorted(i for i in range(n) if i not in known)
    uidx = {c: i for i, c in enumerate(unknown_cells)}
    nu = len(unknown_cells)
    rows = []
    for eq in d['parities']:
        mask = 0
        rhs = int(eq['parity'])
        for c in eq['cells']:
            if c in known:
                rhs ^= known[c]
            else:
                mask |= (1 << uidx[c])
        rows.append((mask, rhs))
    # GF(2) Gauss-Jordan elimination
    pivots = {}
    for mask, rhs in rows:
        while mask:
            lsb = mask & -mask
            col = lsb.bit_length() - 1
            if col in pivots:
                pm, pr = pivots[col]
                mask ^= pm
                rhs ^= pr
            else:
                pivots[col] = (mask, rhs)
                break
        if mask == 0 and rhs != 0:
            raise RuntimeError('Inconsistent GF(2) system!')
    assert len(pivots) == nu, f'Underdetermined GF(2): {len(pivots)}/{nu}'
    # Back-substitute
    sol = [0] * nu
    for col in sorted(pivots.keys(), reverse=True):
        pm, pr = pivots[col]
        val = pr
        other = pm ^ (1 << col)
        while other:
            lsb = other & -other
            oc = lsb.bit_length() - 1
            val ^= sol[oc]
            other ^= lsb
        sol[col] = val
    bits = []
    for i in range(n):
        if i in known:
            bits.append(str(known[i]))
        else:
            bits.append(str(sol[uidx[i]]))
    ans = ''.join(bits)
    assert (zlib.crc32(ans.encode('ascii')) & 0xffffffff) == d['checksum'], 'Parity CRC mismatch!'
    return ans


def solve_residue_chronicle(rec):
    import random
    cap = rec['observations'][0]['json']
    cc = rec['observations'][1]['json']
    bit_limit = cap['bit_limit']
    nbytes = (bit_limit + 7) // 8
    target_sha = cap['sha256']
    faults = cap['faults']
    faults_per_ch = cc['faults_per_channel']
    cap_map = {r['channel']: r['captured'] for r in cap['records']}
    limit = 1 << bit_limit

    residues = []  # (channel, p, r)
    for ch in cc['channels']:
        name = ch['channel']
        p = ch['modulus']
        tvs = ch['test_vectors']
        best = None
        # Find (gain, bias) fitting all but faults_per_ch vectors
        found = None
        for i in range(len(tvs)):
            x1, y1 = tvs[i]
            x1m = x1 % p
            for j in range(i + 1, len(tvs)):
                x2, y2 = tvs[j]
                dx = (x2 - x1) % p
                if dx == 0: continue
                g = ((y2 - y1) * pow(dx, -1, p)) % p
                if g == 0: continue
                b = (y1 - g * x1m) % p
                ok = sum(1 for x, y in tvs if (g * x + b) % p == y)
                if ok == len(tvs) - faults_per_ch:
                    found = (g, b)
                    break
            if found is not None:
                break
        assert found is not None, f'Could not calibrate channel {name}'
        g, b = found
        y_cap = cap_map[name]
        r = ((y_cap - b) * pow(g, -1, p)) % p
        residues.append((name, p, r))

    # Find subset of n_ch - faults consistent residues yielding X < 2^bit_limit with matching SHA-256
    n_ch = len(residues)
    # Pick minimum prefix size whose product exceeds limit
    ps_sorted = sorted(p for _, p, _ in residues)
    k = 0
    prod = 1
    while prod < limit:
        prod *= ps_sorted[k]
        k += 1
    # CRT helper
    def crt(idxs):
        x = 0
        m = 1
        for idx in idxs:
            _, p, r = residues[idx]
            inv = pow(m, -1, p)
            t = ((r - x) * inv) % p
            x += m * t
            m *= p
        return x, m

    rng = random.Random(42)
    all_idxs = list(range(n_ch))
    for _ in range(50000):
        sub = rng.sample(all_idxs, k)
        x, m = crt(sub)
        if x < limit:
            # Check how many channels agree
            bad = sorted(name for name, p, r in residues if x % p != r)
            if len(bad) == faults:
                if hashlib.sha256(x.to_bytes(nbytes, 'big')).hexdigest() == target_sha:
                    return f'{x}|' + ','.join(bad)
    raise RuntimeError('No CRT solution found!')

def solve_blackout_timetable(rec):
    import heapq
    ge = rec['observations'][0]['json']
    net = rec['observations'][1]['json']
    plo, phi = ge['period_range']
    gate_sched = {}
    for g in ge['gates']:
        name = g['gate']
        obs = g['observations']
        fl = g['faults']
        found = None
        for p in range(plo, phi + 1):
            for a in range(p):
                for s in range(1, p):
                    bad = 0
                    for t, st in obs:
                        pred = 1 if ((t - a) % p < s) else 0
                        if pred != st:
                            bad += 1
                            if bad > fl:
                                break
                    if bad == fl:
                        found = (p, a, s)
                        break
                if found is not None:
                    break
            if found is not None:
                break
        assert found is not None, f'Gate {name} not inferred!'
        gate_sched[name] = found

    def next_legal(t, gname):
        p, a, s = gate_sched[gname]
        while (t - a) % p >= s:
            t += 1
        return t

    nodes = net['nodes']
    start = nodes[0]
    end = nodes[-1]
    cp0, cp1 = net['checkpoints']
    max_e = net['energy']
    max_r = net['risk']
    deadline = net['deadline']
    pcolor = net['permit_color']
    pdisc = net['permit_discount']
    cfee = net['change_fee']

    adj = {n: [] for n in nodes}
    for eid, u, v, toll, dur, eng, risk, col, gname in net['edges']:
        adj[u].append((eid, v, toll, dur, eng, risk, col, gname))

    # Dijkstra with state (u, cp_mask, col_mask, last_col, v_state)
    # v_state: 0 = no voucher yet, 1 = have unused voucher, 2 = voucher used
    # Note: first checkpoint (cp0) grants the voucher!
    pq = []
    # (cost, arr, path_tuple, vid, u, cp_mask, col_mask, last_col, v_state, eng, risk)
    heapq.heappush(pq, (0, 0, (start,), '', start, 0, 0, -1, 0, 0, 0))
    # Dominance: for each key (u, cp_mask, col_mask, last_col, v_state), keep list of (cost, arr, eng, risk)
    seen = {}

    def dominated(key, cost, arr, eng, risk):
        lst = seen.get(key)
        if lst is None:
            seen[key] = [(cost, arr, eng, risk)]
            return False
        for c0, a0, e0, r0 in lst:
            if c0 <= cost and a0 <= arr and e0 <= eng and r0 <= risk:
                if (c0, a0, e0, r0) < (cost, arr, eng, risk):
                    return True
                # If exact tie in all 4, allow through so tie-breaker (path, vid) works
        # Also remove dominated entries? Keep simple list filter
        new_lst = [(c0, a0, e0, r0) for (c0, a0, e0, r0) in lst if not (cost <= c0 and arr <= a0 and eng <= e0 and risk <= r0 and (cost, arr, eng, risk) < (c0, a0, e0, r0))]
        new_lst.append((cost, arr, eng, risk))
        seen[key] = new_lst
        return False

    while pq:
        cost, arr, path, vid, u, cp_m, col_m, last_c, vst, eng, risk = heapq.heappop(pq)
        if u == end and cp_m == 3 and col_m == 15 and vst == 2:
            gstr = ';'.join(f'{gn}:{gate_sched[gn][0]},{gate_sched[gn][1]},{gate_sched[gn][2]}' for gn in sorted(gate_sched))
            pstr = '>'.join(path)
            return f'{gstr}|{pstr}|{vid}|{cost}|{arr}'
        for eid, v, toll, dur, e_add, r_add, col, gname in adj[u]:
            neng = eng + e_add
            nrisk = risk + r_add
            if neng > max_e or nrisk > max_r:
                continue
            dep = next_legal(arr, gname)
            narr = dep + dur
            if narr > deadline:
                continue
            fee = 0 if (last_c == -1 or last_c == col) else cfee
            ncp = cp_m
            nvst_after = vst
            if v == cp0 and not (cp_m & 1):
                ncp |= 1
                if vst == 0:
                    nvst_after = 1
            if v == cp1 and not (cp_m & 2):
                ncp |= 2
            ncol_m = col_m | (1 << col)
            # Option 1: do not use voucher on this edge
            ncost = cost + toll + fee
            key = (v, ncp, ncol_m, col, nvst_after)
            if not dominated(key, ncost, narr, neng, nrisk):
                heapq.heappush(pq, (ncost, narr, path + (v,), vid, v, ncp, ncol_m, col, nvst_after, neng, nrisk))
            # Option 2: use voucher on this edge (if we have unused voucher before traversing this edge and col == pcolor)
            if vst == 1 and col == pcolor:
                dtoll = max(0, toll - pdisc)
                ncost2 = cost + dtoll + fee
                nvst2 = 2
                key2 = (v, ncp, ncol_m, col, nvst2)
                if not dominated(key2, ncost2, narr, neng, nrisk):
                    heapq.heappush(pq, (ncost2, narr, path + (v,), eid, v, ncp, ncol_m, col, nvst2, neng, nrisk))
    raise RuntimeError('No timetable route found!')


def solve_drift_register(rec):
    d = rec['observations'][0]['json']
    gains = d['gain_options']
    plo, phi = d['step_period_bounds']
    bad_per = d['bad_per_device']
    by_dev = {}
    for c in d['calibration']:
        by_dev.setdefault(c['device'], []).append((c['reference'], c['raw']))
    params = {}
    for dev in sorted(by_dev):
        pts = by_dev[dev]
        need = len(pts) - bad_per
        found = None
        for g in gains:
            for p in range(plo, phi + 1):
                cnt = Counter(raw - (g * t + t // p) for t, raw in pts)
                b, c = cnt.most_common(1)[0]
                if c == need:
                    found = (g, b, p)
                    break
            if found is not None:
                break
        assert found is not None, f'Clock {dev} not calibrated!'
        params[dev] = found

    events_t = []
    for ev in d['events']:
        g, b, p = params[ev['device']]
        raw = ev['raw']
        # Invert g*t + b + t//p == raw
        # Approx t
        lo = (raw - b) // (g + 1) - 10
        hi = (raw - b) // g + 10
        if lo < 0: lo = 0
        t_found = None
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + b + mid // p
            if val == raw:
                t_found = mid
                break
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        assert t_found is not None, f'Event {ev} invert failed!'
        events_t.append((t_found, ev['id']))
    events_t.sort()
    ev_str = ','.join(eid for _, eid in events_t)
    cal_str = ';'.join(f'{dev}:{params[dev][0]},{params[dev][1]},{params[dev][2]}' for dev in sorted(params))
    return f'{ev_str}|{cal_str}'

def _parse_ppm(raw):
    parts = []
    pos = 0
    while len(parts) < 4:
        while pos < len(raw) and raw[pos] <= 32:
            pos += 1
        if raw[pos:pos+1] == b'#':
            while pos < len(raw) and raw[pos] != 10:
                pos += 1
            continue
        start = pos
        while pos < len(raw) and raw[pos] > 32:
            pos += 1
        parts.append(raw[start:pos])
    pos += 1
    w, h = int(parts[1]), int(parts[2])
    return w, h, raw[pos:pos + w * h * 3]

def solve_mosaic_of_salt(rec):
    import base64
    card = None
    tiles = {}
    for obs in rec['observations']:
        name = obs['name']
        if name.endswith('.json'):
            card = obs['json']
        else:
            tid = name.split('/')[-1][:-4]
            tiles[tid] = _parse_ppm(base64.b64decode(obs['base64']))
    N = card['size']
    anchor = card['anchor']
    thresh = card['threshold']
    tids = sorted(tiles.keys())
    nt = len(tids)
    # Extract 4 clockwise edges (excluding corners) for each tile
    # 0=top (left->right), 1=right (top->bottom), 2=bottom (right->left), 3=left (bottom->top)
    edges = []
    is_dark = []
    for tid in tids:
        w, h, buf = tiles[tid]
        top = [buf[(0*w + x)*3:(0*w + x)*3+3] for x in range(1, w-1)]
        right = [buf[(y*w + (w-1))*3:(y*w + (w-1))*3+3] for y in range(1, h-1)]
        bot = [buf[((h-1)*w + x)*3:((h-1)*w + x)*3+3] for x in range(w-2, 0, -1)]
        left = [buf[(y*w + 0)*3:(y*w + 0)*3+3] for y in range(h-2, 0, -1)]
        es = [top, right, bot, left]
        edges.append(es)
        is_dark.append([all(b <= 6 for px in e for b in px) for e in es])

    # Precompute integer lists for fast edge distance
    edges_int = [[[tuple(px) for px in e] for e in es] for es in edges]
    def edge_dist(e1, e2):
        # reverse e2
        tot = 0
        m = len(e1)
        for i in range(m):
            a = e1[i]; b = e2[m - 1 - i]
            tot += abs(a[0]-b[0]) + abs(a[1]-b[1]) + abs(a[2]-b[2])
            if tot > thresh:
                return tot
        return tot

    # Build compatibility sets: for each (t1, e1) -> list of (t2, e2, dist) for non-dark matching edges
    compat = {}
    for t1 in range(nt):
        for e1 in range(4):
            if is_dark[t1][e1]: continue
            lst = []
            for t2 in range(nt):
                if t2 == t1: continue
                for e2 in range(4):
                    if is_dark[t2][e2]: continue
                    d = edge_dist(edges_int[t1][e1], edges_int[t2][e2])
                    if d <= thresh:
                        lst.append((t2, e2, d))
            compat[(t1, e1)] = lst

    # Build fast lookup: valid (t, k) by (t_dark, r_dark, b_dark, l_dark)
    anchor_idx = tids.index(anchor)
    # Placement: (tid_idx, k) where k = clockwise quarter turns
    # After rotating cw by k: top=e[(0-k)%4], right=e[(1-k)%4], bottom=e[(2-k)%4], left=e[(3-k)%4]
    by_mask = {}
    for t in range(nt):
        for k in range(4):
            mask = (is_dark[t][(0-k)%4], is_dark[t][(1-k)%4], is_dark[t][(2-k)%4], is_dark[t][(3-k)%4])
            by_mask.setdefault(mask, []).append((t, k))

    # Build fast edge-match boolean lookup: match_set[(t1, e1)] = set of (t2, e2)
    match_h = {}  # (t1, e1_right) -> set of (t2, k2)
    match_v = {}  # (t1, e1_bot) -> set of (t2, k2)
    for t1 in range(nt):
        for e1 in range(4):
            if is_dark[t1][e1]: continue
            sh = set()
            sv = set()
            for t2, e2, d in compat[(t1, e1)]:
                # For horizontal neighbor, t2's left edge is e2 => (3-k2)%4 == e2 => k2 = (3-e2)%4
                sh.add((t2, (3 - e2) % 4))
                # For vertical neighbor, t2's top edge is e2 => (0-k2)%4 == e2 => k2 = (-e2)%4
                sv.add((t2, (-e2) % 4))
            match_h[(t1, e1)] = sh
            match_v[(t1, e1)] = sv

    grid = [[None]*N for _ in range(N)]
    used = [False]*nt
    # Cell candidate lists by dark mask
    cell_cands = [[None]*N for _ in range(N)]
    for r in range(N):
        for c in range(N):
            mask = (r == 0, c == N-1, r == N-1, c == 0)
            cands = by_mask.get(mask, [])
            if r == 0 and c == 0:
                cands = [(t, k) for (t, k) in cands if t == anchor_idx]
            cell_cands[r][c] = set(cands)

    def dfs(pos):
        if pos == N * N:
            return True
        r, c = divmod(pos, N)
        cands = cell_cands[r][c]
        if c > 0:
            lt, lk = grid[r][c-1]
            cands = cands & match_h[(lt, (1 - lk) % 4)]
        if r > 0:
            ut, uk = grid[r-1][c]
            cands = cands & match_v[(ut, (2 - uk) % 4)]
        for t, k in cands:
            if used[t]: continue
            used[t] = True
            grid[r][c] = (t, k)
            if dfs(pos + 1):
                return True
            grid[r][c] = None
            used[t] = False
        return False

    assert dfs(0), 'No mosaic solution found!'
    out = []
    for r in range(N):
        for c in range(N):
            t, k = grid[r][c]
            out.append(f'{tids[t]}:{k}')
    return ','.join(out)


def solve_coupled_placement(rec):
    d = rec['observations'][0]['json']
    dist = d['distance']
    pl = d['placement']
    inter = d['interaction']
    n = len(pl)
    # Precompute allowed sites per instrument, sorted by placement cost
    avail = [[s for s in range(n) if pl[i][s] is not None] for i in range(n)]
    # Order instruments by fewest available sites, then highest interaction sum
    order = sorted(range(n), key=lambda i: (len(avail[i]), -sum(inter[i])))
    # Precompute lower bound for unassigned-unassigned interactions
    min_dist = min(dist[s1][s2] for s1 in range(n) for s2 in range(n) if s1 != s2)
    # Use branch & bound in chosen order
    best_cost = [10**18]
    best_assign = [None]
    assign = [-1] * n
    used = [False] * n
    placed_list = []

    # Precompute min placement cost per instrument
    min_pl = [min(pl[i][s] for s in avail[i]) for i in range(n)]
    # Precompute suffix sum of min_pl
    suf_pl = [0] * (n + 1)
    for k in range(n - 1, -1, -1):
        suf_pl[k] = suf_pl[k + 1] + min_pl[order[k]]

    # Precompute pairwise interaction sum among remaining
    suf_inter = [0] * (n + 1)
    for k in range(n - 1, -1, -1):
        u = order[k]
        add = sum(inter[u][order[j]] for j in range(k + 1, n))
        suf_inter[k] = suf_inter[k + 1] + add * min_dist

    # Better lower bound: greedy initial upper bound using nearest/cheapest
    def bt(k, cur_cost):
        if k == n:
            if cur_cost < best_cost[0]:
                best_cost[0] = cur_cost
                best_assign[0] = list(assign)
            return
        if cur_cost + suf_pl[k] + suf_inter[k] >= best_cost[0]:
            return
        u = order[k]
        # Score each available unused site
        cands = []
        iu = inter[u]
        pu = pl[u]
        for s in avail[u]:
            if used[s]: continue
            add = pu[s]
            ds = dist[s]
            for prev_u, prev_s in placed_list:
                add += iu[prev_u] * ds[prev_s]
            cands.append((add, s))
        cands.sort()
        # Tighter remaining lower bound using actual unused sites
        rem_pl_lb = 0
        for j in range(k + 1, n):
            v = order[j]
            mn = 10**18
            pv = pl[v]
            for s2 in avail[v]:
                if not used[s2] and pv[s2] < mn:
                    mn = pv[s2]
            if mn == 10**18:
                return
            rem_pl_lb += mn
        base_lb = rem_pl_lb + suf_inter[k + 1]
        for add, s in cands:
            if cur_cost + add + base_lb >= best_cost[0]:
                break
            used[s] = True
            assign[u] = s
            placed_list.append((u, s))
            bt(k + 1, cur_cost + add)
            placed_list.pop()
            assign[u] = -1
            used[s] = False

    # Warm start: run fast greedy
    g_used = [False] * n
    g_assign = [-1] * n
    g_cost = 0
    g_ok = True
    g_placed = []
    for u in order:
        best_c = None
        for s in avail[u]:
            if g_used[s]: continue
            add = pl[u][s] + sum(inter[u][pu] * dist[s][ps] for pu, ps in g_placed)
            if best_c is None or add < best_c[0]:
                best_c = (add, s)
        if best_c is None:
            g_ok = False
            break
        add, s = best_c
        g_used[s] = True
        g_assign[u] = s
        g_placed.append((u, s))
        g_cost += add
    if g_ok:
        best_cost[0] = g_cost + 1
        best_assign[0] = g_assign
        # Re-run exact from warm start? Actually just set best_cost = g_cost + 1
        # so if g_assign is already optimal we verify it cleanly.
    bt(0, 0)
    assert best_assign[0] is not None
    return ','.join(str(x) for x in best_assign[0]) + '|' + str(best_cost[0])

def solve_overlapping_export(rec):
    d = rec['observations'][0]['json']
    src_len = 101
    # Check if we can infer source length (default 101 per spec)
    grid = {}
    for start, rot, frag in d['records']:
        L = len(frag)
        # cyclic left rotation by rot => undo by right rotation: orig[i] = frag[(i - rot) % L]
        unrot = [frag[(i - rot) % L] for i in range(L)]
        for i, v in enumerate(unrot):
            pos = (start + i) % src_len
            if pos in grid:
                assert grid[pos] == v, f'Overlap mismatch at {pos}: {grid[pos]} != {v}'
            grid[pos] = v
    ans = ','.join(str(grid[i]) for i in d['indices'])
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Overlap SHA mismatch!'
    return ans


def solve_violet_transit(rec):
    import heapq
    net = rec['observations'][0]['json']
    nodes = net['nodes']
    start = nodes[0]
    end = nodes[-1]
    cp0, cp1 = net['checkpoints']
    max_e = net['energy']
    max_r = net['risk']
    deadline = net['deadline']
    pcolor = net['permit_color']
    pdisc = net['permit_discount']
    cfee = net['change_fee']
    all_colors = set()
    adj = {n: [] for n in nodes}
    for eid, u, v, toll, dur, eng, risk, col, period, phase, span in net['edges']:
        all_colors.add(col)
        adj[u].append((eid, v, toll, dur, eng, risk, col, period, phase, span))
    full_col_mask = 0
    for c in all_colors:
        full_col_mask |= (1 << c)

    def next_legal(t, period, phase, span):
        while (t - phase) % period >= span:
            t += 1
        return t

    pq = []
    # (cost, arr, path, vid, u, cp_stage, col_mask, last_col, v_state, eng, risk)
    # cp_stage: 0=none, 1=visited cp0, 2=visited cp0 then cp1
    heapq.heappush(pq, (0, 0, (start,), '', start, 0, 0, -1, 0, 0, 0))
    seen = {}

    def dominated(key, cost, arr, eng, risk):
        lst = seen.get(key)
        if lst is None:
            seen[key] = [(cost, arr, eng, risk)]
            return False
        for c0, a0, e0, r0 in lst:
            if c0 <= cost and a0 <= arr and e0 <= eng and r0 <= risk:
                if (c0, a0, e0, r0) < (cost, arr, eng, risk):
                    return True
        new_lst = [(c0, a0, e0, r0) for (c0, a0, e0, r0) in lst if not (cost <= c0 and arr <= a0 and eng <= e0 and risk <= r0 and (cost, arr, eng, risk) < (c0, a0, e0, r0))]
        new_lst.append((cost, arr, eng, risk))
        seen[key] = new_lst
        return False

    while pq:
        cost, arr, path, vid, u, cp_st, col_m, last_c, vst, eng, risk = heapq.heappop(pq)
        if u == end and cp_st == 2 and col_m == full_col_mask and vst == 2:
            pstr = '>'.join(path)
            return f'{pstr}|{vid}|{cost}|{arr}'
        for eid, v, toll, dur, e_add, r_add, col, period, phase, span in adj[u]:
            neng = eng + e_add
            nrisk = risk + r_add
            if neng > max_e or nrisk > max_r:
                continue
            dep = next_legal(arr, period, phase, span)
            narr = dep + dur
            if narr > deadline:
                continue
            fee = 0 if (last_c == -1 or last_c == col) else cfee
            ncp = cp_st
            nvst_after = vst
            if cp_st == 0 and v == cp0:
                ncp = 1
                nvst_after = 1
            elif cp_st == 1 and v == cp1:
                ncp = 2
            ncol_m = col_m | (1 << col)
            ncost = cost + toll + fee
            key = (v, ncp, ncol_m, col, nvst_after)
            if not dominated(key, ncost, narr, neng, nrisk):
                heapq.heappush(pq, (ncost, narr, path + (v,), vid, v, ncp, ncol_m, col, nvst_after, neng, nrisk))
            if vst == 1 and col == pcolor:
                dtoll = max(0, toll - pdisc)
                ncost2 = cost + dtoll + fee
                nvst2 = 2
                key2 = (v, ncp, ncol_m, col, nvst2)
                if not dominated(key2, ncost2, narr, neng, nrisk):
                    heapq.heappush(pq, (ncost2, narr, path + (v,), eid, v, ncp, ncol_m, col, nvst2, neng, nrisk))
    raise RuntimeError('No violet transit route found!')

def _solve_mod_p(A, b, p):
    # A is m x n, b is len m. Returns x of len n.
    m = len(A)
    n = len(A[0])
    mat = [list(row) + [b[i] % p] for i, row in enumerate(A)]
    r = 0
    piv_cols = []
    for c in range(n):
        piv = None
        for i in range(r, m):
            if mat[i][c] % p != 0:
                piv = i
                break
        if piv is None:
            continue
        mat[r], mat[piv] = mat[piv], mat[r]
        inv = pow(mat[r][c] % p, -1, p)
        mat[r] = [(v * inv) % p for v in mat[r]]
        for i in range(m):
            if i != r and mat[i][c] % p != 0:
                f = mat[i][c] % p
                row_r = mat[r]
                mat[i] = [(mat[i][j] - f * row_r[j]) % p for j in range(n + 1)]
        piv_cols.append(c)
        r += 1
        if r == n:
            break
    assert len(piv_cols) == n, f'Rank {len(piv_cols)} < {n}'
    x = [0] * n
    for i, c in enumerate(piv_cols):
        x[c] = mat[i][n] % p
    return x

def solve_circular_multiplication(rec):
    d = rec['observations'][0]['json']
    p = d['p']
    probes = d['probes']
    L = len(probes[0][0])
    # y[i] = sum_j k[j] * x[(i-j) % L] mod p
    A = []
    b = []
    for x, y in probes:
        for i in range(L):
            A.append([x[(i - j) % L] % p for j in range(L)])
            b.append(y[i] % p)
    k = _solve_mod_p(A, b, p)
    # Build circulant matrix C where (C @ v)[i] = sum_j k[j] * v[(i-j) % L]
    C = [[k[(i - j) % L] % p for j in range(L)] for i in range(L)]
    out = bytearray()
    for tvec in d['target']:
        v = _solve_mod_p(C, tvec, p)
        out.extend(v)
    msg = out.rstrip(b'\x00').decode('ascii')
    if 'answer_sha256' in d:
        assert hashlib.sha256(msg.encode()).hexdigest() == d['answer_sha256'], 'Circular mul SHA mismatch!'
    return msg


def solve_polyform_foundry(rec):
    d = rec['observations'][0]['json']
    W, H = d['width'], d['height']
    holes = {tuple(h) for h in d['holes']}
    pieces = d['pieces']
    anchors = d['anchors']
    pids = sorted(pieces.keys())
    np_ = len(pids)
    full_mask = 0
    for y in range(H):
        for x in range(W):
            if (x, y) not in holes:
                full_mask |= (1 << (y * W + x))

    def orientations(cells):
        seen = set()
        out = []
        for flip in (1, -1):
            for rot in range(4):
                pts = []
                for x, y in cells:
                    xx, yy = x * flip, y
                    for _ in range(rot):
                        xx, yy = -yy, xx
                    pts.append((xx, yy))
                mx = min(p[0] for p in pts)
                my = min(p[1] for p in pts)
                norm = tuple(sorted((p[0] - mx, p[1] - my) for p in pts))
                if norm not in seen:
                    seen.add(norm)
                    out.append(norm)
        return out

    # For each piece, enumerate all valid placements containing its anchor point (ax, ay)
    cands = {}
    for pid in pids:
        ax, ay = anchors[pid]
        pmasks = set()
        plist = []
        for orient in orientations(pieces[pid]):
            for ox, oy in orient:
                dx = ax - ox
                dy = ay - oy
                m = 0
                ok = True
                gcells = []
                for px, py in orient:
                    gx, gy = px + dx, py + dy
                    if not (0 <= gx < W and 0 <= gy < H) or (gx, gy) in holes:
                        ok = False
                        break
                    m |= (1 << (gy * W + gx))
                    gcells.append((gx, gy))
                if ok and m not in pmasks:
                    pmasks.add(m)
                    plist.append((m, sorted(gcells, key=lambda c: (c[1], c[0]))))
        cands[pid] = plist

    # MRV backtracking over pieces
    placed = {}
    def dfs(used_mask, rem_pids):
        if not rem_pids:
            return used_mask == full_mask
        # Pick piece with fewest compatible placements
        best_pid = None
        best_opts = None
        for pid in rem_pids:
            opts = [o for o in cands[pid] if (o[0] & used_mask) == 0]
            if not opts:
                return False
            if best_opts is None or len(opts) < len(best_opts):
                best_opts = opts
                best_pid = pid
        nxt_rem = [p for p in rem_pids if p != best_pid]
        for m, gcells in best_opts:
            placed[best_pid] = gcells
            if dfs(used_mask | m, nxt_rem):
                return True
            del placed[best_pid]
        return False

    assert dfs(0, list(pids)), 'No polyform solution found!'
    parts = []
    for pid in pids:
        cstr = ','.join(f'{x}.{y}' for x, y in placed[pid])
        parts.append(f'{pid}:{cstr}')
    return '|'.join(parts)

def solve_numbered_shares(rec):
    import random
    d = rec['observations'][0]['json']
    p = d['p']
    target_sha = d['answer_sha256']
    # Map (x^2+17x+9 mod p, x^3+3x mod p) -> x for x in [1, 100]
    lookup = {}
    for x in range(1, 101):
        lookup[((x*x + 17*x + 9) % p, (x*x*x + 3*x) % p)] = x
    pts = [(lookup[(a, b)], y) for a, b, y in d['shares']]
    # Degree 11 => 12 coeffs
    deg_plus_1 = 12
    need = len(pts) - 9
    rng = random.Random(123)
    for _ in range(50000):
        sub = rng.sample(pts, deg_plus_1)
        A = [[pow(x, j, p) for j in range(deg_plus_1)] for x, _ in sub]
        b = [y % p for _, y in sub]
        coeffs = _solve_mod_p(A, b, p)
        ok = 0
        for x, y in pts:
            val = 0
            xp = 1
            for c in coeffs:
                val = (val + c * xp) % p
                xp = (xp * x) % p
            if val == y:
                ok += 1
        if ok >= need:
            ans = ','.join(str(c) for c in coeffs)
            if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
                return ans
    raise RuntimeError('No polynomial share solution found!')


def solve_frozen_recurrence(rec):
    import random
    d = rec['observations'][0]['json']
    p = d['modulus']
    order = d['order']
    traces = d['traces']
    rng = random.Random(7)

    # First post-seed value traces[i][order] is clean in 6/7 of traces
    coeffs = None
    for _ in range(2000):
        sub = rng.sample(traces, order)
        # newest-first multipliers over seed[0..order-1]
        A = [[tr[order - 1 - j] % p for j in range(order)] for tr in sub]
        b = [tr[order] % p for tr in sub]
        try:
            c = _solve_mod_p(A, b, p)
        except AssertionError:
            continue
        # Verify on all traces: each must have exactly 1 corrupted post-seed value
        ok_all = True
        for tr in traces:
            buf = list(tr[:order])
            post = tr[order:]
            bad = 0
            for y in post:
                pred = 0
                for j in range(order):
                    pred = (pred + c[j] * buf[-1 - j]) % p
                if pred != y:
                    bad += 1
                    if bad > 2:
                        break
                buf.append(pred)
            if bad != 1:
                ok_all = False
                break
        if ok_all:
            coeffs = c
            break
    assert coeffs is not None, 'Recurrence not found!'

    buf = list(d['terminal_seed'])
    fc = []
    for _ in range(d['forecast_count']):
        pred = 0
        for j in range(order):
            pred = (pred + coeffs[j] * buf[-1 - j]) % p
        fc.append(pred)
        buf.append(pred)
    return ','.join(str(x) for x in coeffs) + '|' + ','.join(str(x) for x in fc)

def _tonelli_shanks(n, p):
    n %= p
    if n == 0: return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(n, q, p)
    r = pow(n, (q + 1) // 2, p)
    while t != 1:
        i = 1
        t2 = (t * t) % p
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return r

def _poly_eval(poly, x, p):
    val = 0
    for c in reversed(poly):
        val = (val * x + c) % p
    return val

def _poly_mul(a, b, p):
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai == 0: continue
        for j, bj in enumerate(b):
            res[i + j] = (res[i + j] + ai * bj) % p
    return res

def solve_parity_cathedral(rec):
    import random
    d = rec['observations'][0]['json']
    p = d['modulus']
    deg = d['degree_each']
    bad_count = d['bad_pairs']
    rows = [r for r in d['rows'] if r.get('unordered_pair') is not None]
    need_good = len(rows) - bad_count
    rng = random.Random(99)

    # Step 1: recover S(x) = P(x) + Q(x) of degree deg
    S = None
    good_rows = None
    bad_xs = None
    for _ in range(5000):
        sub = rng.sample(rows, deg + 1)
        A = [[pow(r['x'], j, p) for j in range(deg + 1)] for r in sub]
        b = [(r['unordered_pair'][0] + r['unordered_pair'][1]) % p for r in sub]
        try:
            cand = _solve_mod_p(A, b, p)
        except AssertionError:
            continue
        gr = []
        bx = []
        for r in rows:
            sval = (r['unordered_pair'][0] + r['unordered_pair'][1]) % p
            if _poly_eval(cand, r['x'], p) == sval:
                gr.append(r)
            else:
                bx.append(r['x'])
        if len(gr) == need_good:
            S = cand
            good_rows = gr
            bad_xs = sorted(bx)
            break
    assert S is not None, 'Could not recover sum polynomial S(x)!'

    # Step 2: interpolate M(x) = P(x) * Q(x) of degree 2*deg
    mdeg = 2 * deg
    sub = good_rows[:mdeg + 1]
    A = [[pow(r['x'], j, p) for j in range(mdeg + 1)] for r in sub]
    b = [(r['unordered_pair'][0] * r['unordered_pair'][1]) % p for r in sub]
    M = _solve_mod_p(A, b, p)
    for r in good_rows:
        mval = (r['unordered_pair'][0] * r['unordered_pair'][1]) % p
        assert _poly_eval(M, r['x'], p) == mval, 'M(x) verification failed!'

    # Step 3: H(x) = S(x)^2 - 4*M(x) = D(x)^2
    S2 = _poly_mul(S, S, p)
    H = [(S2[i] - 4 * (M[i] if i < len(M) else 0)) % p for i in range(mdeg + 1)]
    # Shift out any leading zero constant terms if h0 == 0
    shift = 0
    while H[shift] == 0:
        shift += 1
    assert shift % 2 == 0
    H_trim = H[shift:]
    d0 = _tonelli_shanks(H_trim[0], p)
    assert d0 is not None, 'No sqrt for H[0]!'
    inv2d0 = pow((2 * d0) % p, -1, p)
    D_trim = [d0]
    target_dlen = deg + 1 - shift // 2
    for k in range(1, target_dlen):
        s = sum(D_trim[j] * D_trim[k - j] for j in range(1, k)) % p
        hk = H_trim[k] if k < len(H_trim) else 0
        D_trim.append(((hk - s) * inv2d0) % p)
    D = [0] * (shift // 2) + D_trim
    assert _poly_mul(D, D, p)[:mdeg + 1] == H, 'D(x)^2 != H(x)!'

    inv2 = pow(2, -1, p)
    P = [((S[i] + D[i]) * inv2) % p for i in range(deg + 1)]
    Q = [((S[i] - D[i]) * inv2) % p for i in range(deg + 1)]
    # Verify on all good rows
    for r in good_rows:
        x = r['x']
        got = sorted((_poly_eval(P, x, p), _poly_eval(Q, x, p)))
        exp = sorted(r['unordered_pair'])
        assert got == exp, f'Pair mismatch at x={x}: {got} != {exp}'
    v1, v2 = sorted((P, Q))
    return ','.join(str(c) for c in v1) + '|' + ','.join(str(c) for c in v2) + '|' + ','.join(str(x) for x in bad_xs)


def solve_rational_refraction(rec):
    import random
    d = rec['observations'][0]['json']
    p = d['prime']
    nd = d['numerator_degree']
    dd = d['denominator_degree']
    faults = d['faults']
    rows = d['rows']
    nunk = (nd + 1) + dd
    need_good = len(rows) - faults
    rng = random.Random(314)
    for _ in range(5000):
        sub = rng.sample(rows, nunk)
        A = []
        b = []
        for x, y in sub:
            row = [pow(x, j, p) for j in range(nd + 1)]
            row += [(-y * pow(x, j, p)) % p for j in range(dd)]
            A.append(row)
            b.append((y * pow(x, dd, p)) % p)
        try:
            sol = _solve_mod_p(A, b, p)
        except AssertionError:
            continue
        N = sol[:nd + 1]
        D = sol[nd + 1:] + [1]
        bad_xs = []
        ok_cnt = 0
        for x, y in rows:
            den = _poly_eval(D, x, p)
            if den == 0:
                ok_cnt = -1
                break
            num = _poly_eval(N, x, p)
            if (num - y * den) % p == 0:
                ok_cnt += 1
            else:
                bad_xs.append(x)
        if ok_cnt == need_good:
            bad_xs.sort()
            return ','.join(str(c) for c in N) + '|' + ','.join(str(c) for c in D) + '|' + ','.join(str(x) for x in bad_xs)
    raise RuntimeError('Rational refraction not found!')

def solve_mutual_preference(rec):
    d = rec['observations'][0]['json']
    lp = d['left_preferences']
    rp = d['right_preferences']
    costs = d['costs']
    n = len(lp)
    lrank = [[0] * n for _ in range(n)]
    rrank = [[0] * n for _ in range(n)]
    for i in range(n):
        for rk, j in enumerate(lp[i]):
            lrank[i][j] = rk
        for rk, j in enumerate(rp[i]):
            rrank[i][j] = rk
    # First find man-optimal and woman-optimal to verify, or just enumerate all stable matchings via backtracking!
    # Wait: for n=9, enumerate all stable matchings with early blocking-pair check
    best = [None]  # (cost, tuple)
    partner_l = [-1] * n
    partner_r = [-1] * n

    def bt(l, cur_cost):
        if l == n:
            cand = (cur_cost, tuple(partner_l))
            if best[0] is None or cand < best[0]:
                best[0] = cand
            return
        for r in range(n):
            if partner_r[r] != -1:
                continue
            # Check blocking pairs with already assigned (l2, r2)
            lr_l_r = lrank[l][r]
            rr_r_l = rrank[r][l]
            ok = True
            for l2 in range(l):
                r2 = partner_l[l2]
                if lrank[l][r2] < lr_l_r and rrank[r2][l] < rrank[r2][l2]:
                    ok = False
                    break
                if lrank[l2][r] < lrank[l2][r2] and rrank[r][l2] < rr_r_l:
                    ok = False
                    break
            if not ok:
                continue
            partner_l[l] = r
            partner_r[r] = l
            bt(l + 1, cur_cost + costs[l][r])
            partner_r[r] = -1
            partner_l[l] = -1

    # Also compute GS man-optimal / woman-optimal? Actually n=9 with blocking-pair pruning is super fast!
    # To be safe against slow worst case, prune using min remaining cost
    min_c = [min(costs[i]) for i in range(n)]
    suf_c = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_c[i] = suf_c[i + 1] + min_c[i]

    def bt2(l, cur_cost):
        if best[0] is not None and cur_cost + suf_c[l] > best[0][0]:
            return
        if l == n:
            cand = (cur_cost, tuple(partner_l))
            if best[0] is None or cand < best[0]:
                best[0] = cand
            return
        # Order r by cost ascending for fast warm bound
        order_r = sorted([r for r in range(n) if partner_r[r] == -1], key=lambda r: costs[l][r])
        for r in order_r:
            if best[0] is not None and cur_cost + costs[l][r] + suf_c[l + 1] > best[0][0]:
                break
            lr_l_r = lrank[l][r]
            rr_r_l = rrank[r][l]
            ok = True
            for l2 in range(l):
                r2 = partner_l[l2]
                if lrank[l][r2] < lr_l_r and rrank[r2][l] < rrank[r2][l2]:
                    ok = False
                    break
                if lrank[l2][r] < lrank[l2][r2] and rrank[r][l2] < rr_r_l:
                    ok = False
                    break
            if not ok:
                continue
            partner_l[l] = r
            partner_r[r] = l
            bt2(l + 1, cur_cost + costs[l][r])
            partner_r[r] = -1
            partner_l[l] = -1

    bt2(0, 0)
    assert best[0] is not None
    return f'{best[0][0]}|' + ','.join(str(x) for x in best[0][1])


def solve_packed_oracle(rec):
    import base64
    af = rec['observations'][0]['json']
    ct = rec['observations'][1]['json']
    prog_raw = base64.b64decode(rec['observations'][2]['base64'])
    term_json = rec['observations'][3]['json']

    # Step 1: recover 3-byte field permutation and 3 byte masks
    fixtures = [(f['logical'], bytes.fromhex(f['packed'])) for f in af['fixtures']]
    need = len(fixtures) - af['faults']
    field_perm = None
    masks = None
    for p in itertools.permutations(range(3)):
        # For each output byte j, majority vote logical[p[j]] ^ packed[j]
        ms = []
        for j in range(3):
            cnt = Counter(lg[p[j]] ^ pk[j] for lg, pk in fixtures)
            m, c = cnt.most_common(1)[0]
            ms.append(m)
        ok = sum(1 for lg, pk in fixtures if all((lg[p[j]] ^ ms[j]) == pk[j] for j in range(3)))
        if ok == need:
            field_perm = p
            masks = ms
            break
    assert field_perm is not None, 'Could not recover packing!'

    def unpack_stream(raw):
        inv_p = [0, 0, 0]
        for out_j, src_i in enumerate(field_perm):
            inv_p[src_i] = out_j
        out = []
        for off in range(0, len(raw), 3):
            b = raw[off:off+3]
            vals = [b[inv_p[i]] ^ masks[inv_p[i]] for i in range(3)]
            out.append(vals)
        return out

    nreg = ct['registers']
    traces = [(bytes.fromhex(t['before']), unpack_stream(bytes.fromhex(t['packed_stream'])), bytes.fromhex(t['exported_after'])) for t in ct['traces']]
    prog_insns = unpack_stream(prog_raw)
    opcodes = sorted({opc for _, insns, _ in traces for opc, _, _ in insns} | {opc for opc, _, _ in prog_insns})

    # Step 2: infer export permutation
    cand = [set(range(nreg)) for _ in range(nreg)]
    for bef, insns, exp_aft in traces:
        touched = set()
        for opc, a, b in insns:
            if 0 <= a < nreg: touched.add(a)
            if 0 <= b < nreg: touched.add(b)
        for reg in range(nreg):
            if reg not in touched:
                val = bef[reg]
                for slot in range(nreg):
                    if exp_aft[slot] != val:
                        cand[slot].discard(reg)
    perm = [None] * nreg
    used = set()
    changed = True
    while changed:
        changed = False
        for slot in range(nreg):
            if perm[slot] is None:
                rem = cand[slot] - used
                if len(rem) == 1:
                    r = next(iter(rem))
                    perm[slot] = r
                    used.add(r)
                    changed = True
    if None in perm:
        slots = [i for i in range(nreg) if perm[i] is None]
        def bt(k):
            if k == len(slots): return True
            sl = slots[k]
            for r in sorted(cand[sl] - used):
                perm[sl] = r; used.add(r)
                if bt(k+1): return True
                perm[sl] = None; used.remove(r)
            return False
        assert bt(0), 'Could not infer export permutation'

    canon_traces = []
    for bef, insns, exp_aft in traces:
        aft = bytearray(nreg)
        for slot, reg in enumerate(perm):
            aft[reg] = exp_aft[slot]
        canon_traces.append((bef, insns, bytes(aft)))

    # Step 3: find 7! opcode mapping
    names = ['XOR', 'ADD', 'ROL', 'SWAP', 'MIX', 'MUL', 'XORMIX']
    imm_only = set()
    for _, insns, _ in canon_traces:
        for opc, a, b in insns:
            if b >= nreg:
                imm_only.add(opc)
    for opc, a, b in prog_insns:
        if b >= nreg:
            imm_only.add(opc)
    imm_names = {'XOR', 'ADD', 'ROL', 'MUL'}

    found = None
    for p in itertools.permutations(names):
        opmap = dict(zip(opcodes, p))
        if any(opmap[o] not in imm_names for o in imm_only):
            continue
        ok = True
        for bef, insns, aft in canon_traces:
            if _vm_exec(bef, insns, opmap) != aft:
                ok = False
                break
        if ok:
            found = opmap
            break
    assert found is not None, 'No opcode mapping found!'

    exp_term = bytes.fromhex(term_json['exported'])
    term = bytearray(nreg)
    for slot, reg in enumerate(perm):
        term[reg] = exp_term[slot]
    init = _vm_inv(bytes(term), prog_insns, found)
    fperm_str = ','.join(str(x) for x in field_perm)
    mask_str = ','.join(str(x) for x in masks)
    rperm_str = ','.join(str(x) for x in perm)
    op_str = ','.join(f'{o}:{found[o]}' for o in opcodes)
    return f'{init.hex()}|{fperm_str}|{mask_str}|{rperm_str}|{op_str}'

def solve_exponent_ledger(rec):
    d = rec['observations'][0]['json']
    p = d['p']
    order = p - 1
    exps = []
    for base, y in d['calibration']:
        b2 = (base * base) % p
        cur = base % p
        found = None
        for e in range(1, order, 2):
            if cur == y:
                found = e
                break
            cur = (cur * b2) % p
        assert found is not None, f'Exponent not found for {base}->{y}'
        exps.append(pow(found, -1, order))
    out = bytearray()
    for j, c in enumerate(d['target']):
        out.append(pow(c, exps[j % len(exps)], p))
    msg = out.decode('ascii')
    if 'answer_sha256' in d:
        assert hashlib.sha256(msg.encode()).hexdigest() == d['answer_sha256'], 'Exponent ledger SHA mismatch!'
    return msg


def solve_perspective_survey(rec):
    import random
    import numpy as np
    from fractions import Fraction
    d = rec['observations'][0]['json']
    pts = [(x, y, Fraction(u), Fraction(v)) for x, y, u, v in d['control']]
    pu, pv = Fraction(d['photograph'][0]), Fraction(d['photograph'][1])
    target_sha = d['answer_sha256']
    rng = random.Random(55)
    # Use numpy for fast candidate filtering, Fraction for exact verification
    pts_f = [(float(x), float(y), float(u), float(v)) for x, y, u, v in pts]
    for _ in range(5000):
        sub = rng.sample(range(len(pts)), 4)
        A = []
        b = []
        for idx in sub:
            x, y, u, v = pts_f[idx]
            # a*x + b*y + c - g*u*x - h*u*y = 101*u
            # d*x + e*y + f - g*v*x - h*v*y = 101*v
            A.append([x, y, 1.0, 0.0, 0.0, 0.0, -u*x, -u*y])
            b.append(101.0 * u)
            A.append([0.0, 0.0, 0.0, x, y, 1.0, -v*x, -v*y])
            b.append(101.0 * v)
        try:
            sol = np.linalg.solve(np.array(A), np.array(b))
        except np.linalg.LinAlgError:
            continue
        ok = 0
        for x, y, u, v in pts_f:
            den = sol[6]*x + sol[7]*y + 101.0
            if abs(den) < 1e-9:
                ok = -1; break
            if abs((sol[0]*x + sol[1]*y + sol[2])/den - u) < 1e-7 and abs((sol[3]*x + sol[4]*y + sol[5])/den - v) < 1e-7:
                ok += 1
        if ok >= len(pts) - 5:
            # Solve exact integer/fraction coefficients
            puf, pvf = float(pu), float(pv)
            for xx in range(1, 12):
                for yy in range(1, 12):
                    den = sol[6]*xx + sol[7]*yy + 101.0
                    if abs(den) < 1e-9: continue
                    if abs((sol[0]*xx + sol[1]*yy + sol[2])/den - puf) < 1e-6 and abs((sol[3]*xx + sol[4]*yy + sol[5])/den - pvf) < 1e-6:
                        ans = f'{xx},{yy}'
                        if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
                            return ans
    raise RuntimeError('Perspective survey not found!')

def _align_copy(ref, copy):
    L = len(ref)
    if len(copy) == L + 1:
        # 1 insertion at pos k in 0..L
        best = None
        for k in range(L + 1):
            m = 0
            for i in range(L):
                ci = copy[i] if i < k else copy[i + 1]
                if ci == ref[i]: m += 1
            if best is None or m > best[0]:
                best = (m, [copy[i] if i < k else copy[i + 1] for i in range(L)])
        return best[1]
    elif len(copy) == L - 1:
        # 1 deletion at pos k in 0..L-1
        best = None
        for k in range(L):
            m = 0
            for i in range(L):
                if i == k: continue
                ci = copy[i] if i < k else copy[i - 1]
                if ci == ref[i]: m += 1
            if best is None or m > best[0]:
                best = (m, [None if i == k else (copy[i] if i < k else copy[i - 1]) for i in range(L)])
        return best[1]
    else:
        return list(copy[:L])

def solve_scarred_inscription(rec):
    d = rec['observations'][0]['json']
    alpha = d['alphabet']
    L = d['original_length']
    recs = sorted(d['records'], key=lambda r: r['index'])
    out = []
    for r in recs:
        copies = r['copies']
        tcrc = r['crc32']
        # Try deleting each char of a length-(L+1) copy or inserting into length-(L-1) copy as initial seed
        found = None
        # First build consensus using prefix/suffix counts directly!
        prefix_cnts = [Counter() for _ in range(L)]
        suffix_cnts = [Counter() for _ in range(L)]
        for c in copies:
            for i in range(L):
                if i < len(c):
                    prefix_cnts[i][c[i]] += 1
                suffix_cnts[L - 1 - i][c[len(c) - 1 - i]] += 1
        seed = []
        for i in range(L):
            comb = prefix_cnts[i] + suffix_cnts[i]
            seed.append(comb.most_common(1)[0][0])
        # Iterative EM alignment
        for _ in range(8):
            cols = [Counter() for _ in range(L)]
            for c in copies:
                al = _align_copy(seed, c)
                for i, ch in enumerate(al):
                    if ch is not None:
                        cols[i][ch] += 1
            new_seed = [cols[i].most_common(1)[0][0] for i in range(L)]
            s = ''.join(new_seed)
            if (zlib.crc32(s.encode('ascii')) & 0xffffffff) == tcrc:
                found = s
                break
            seed = new_seed
        if found is None:
            # Try 1-char fixes on columns with lowest confidence
            cols = [Counter() for _ in range(L)]
            for c in copies:
                al = _align_copy(seed, c)
                for i, ch in enumerate(al):
                    if ch is not None:
                        cols[i][ch] += 1
            for i in range(L):
                for ch in alpha:
                    cand = ''.join(ch if j == i else seed[j] for j in range(L))
                    if (zlib.crc32(cand.encode('ascii')) & 0xffffffff) == tcrc:
                        found = cand
                        break
                if found is not None:
                    break
        if found is None:
            # Try 2-char fixes on the 6 least confident positions
            weak = sorted(range(L), key=lambda i: cols[i][seed[i]])[:6]
            for a_idx in range(len(weak)):
                i = weak[a_idx]
                for b_idx in range(a_idx + 1, len(weak)):
                    j = weak[b_idx]
                    c1s = [ch for ch, _ in cols[i].most_common(4)]
                    c2s = [ch for ch, _ in cols[j].most_common(4)]
                    for ch1 in c1s:
                        for ch2 in c2s:
                            arr = list(seed)
                            arr[i] = ch1; arr[j] = ch2
                            cand = ''.join(arr)
                            if (zlib.crc32(cand.encode('ascii')) & 0xffffffff) == tcrc:
                                found = cand
                                break
                        if found is not None: break
                    if found is not None: break
                if found is not None: break
        assert found is not None, f'Inscription {r["index"]} failed! seed={"".join(seed)}'
        out.append(found)
    return ''.join(out)


def solve_congruence_matrix(rec):
    import random
    d = rec['observations'][0]['json']
    tables = d['tables']
    rng = random.Random(17)
    mod_sols = []  # (p, [x0..x4])
    for tbl in tables:
        p = tbl['p']
        rows = tbl['rows']
        need = len(rows) - 3
        found = None
        for _ in range(5000):
            sub = rng.sample(rows, 5)
            A = [r[:5] for r in sub]
            b = [r[5] for r in sub]
            try:
                x = _solve_mod_p(A, b, p)
            except AssertionError:
                continue
            ok = sum(1 for r in rows if sum(r[i] * x[i] for i in range(5)) % p == r[5] % p)
            if ok == need:
                found = x
                break
        assert found is not None, f'Congruence table mod {p} failed!'
        mod_sols.append((p, found))
    ans_vals = []
    for coord in range(5):
        x = 0
        m = 1
        for p, vec in mod_sols:
            r = vec[coord]
            inv = pow(m, -1, p)
            t = ((r - x) * inv) % p
            x += m * t
            m *= p
        ans_vals.append(str(x))
    ans = ','.join(ans_vals)
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Congruence matrix SHA mismatch!'
    return ans

def solve_prism_matrix(rec):
    import random
    cal = rec['observations'][0]['json']
    cap = rec['observations'][1]['json']
    p = cal['modulus']
    # Step 1: recover export permutation perm[slot] = canon_idx
    labels = cal['channel_labels']
    need_lbl = len(labels) - cal['label_faults']
    perm = None
    for cand in itertools.permutations(range(6)):
        ok = sum(1 for row in labels if all(row['exported'][j] == row['canonical'][cand[j]] for j in range(6)))
        if ok >= need_lbl:
            # Check even tighter: majority vote per position
            perm = cand
            break
    assert perm is not None, 'Prism export perm not found!'
    def unperm(exp):
        out = [0] * 6
        for j, ci in enumerate(perm):
            out[ci] = exp[j]
        return out

    # Step 2: recover affine map y = A x + b mod p
    samples = [(s['id'], s['stimulus'], unperm(s['exported'])) for s in cal['samples']]
    need_s = len(samples) - cal['sample_faults']
    rng = random.Random(29)
    A_mat = None
    b_vec = None
    bad_ids = None
    for _ in range(5000):
        sub = rng.sample(samples, 7)
        M = [s[1] + [1] for s in sub]
        try:
            # Solve each row separately
            rows_A = []
            vec_b = []
            for r_idx in range(6):
                rhs = [s[2][r_idx] for s in sub]
                sol = _solve_mod_p(M, rhs, p)
                rows_A.append(sol[:6])
                vec_b.append(sol[6])
        except AssertionError:
            continue
        bad = []
        ok_cnt = 0
        for sid, x, y in samples:
            pred = [(sum(rows_A[r][c] * x[c] for c in range(6)) + vec_b[r]) % p for r in range(6)]
            if pred == y:
                ok_cnt += 1
            else:
                bad.append(sid)
        if ok_cnt == need_s:
            A_mat = rows_A
            b_vec = vec_b
            bad_ids = sorted(bad)
            break
    assert A_mat is not None, 'Prism affine map not found!'

    # Step 3: decrypt chained blocks
    alpha = cap['alphabet']
    fb = list(cap['initial_feedback'])
    out = []
    for blk in cap['blocks']:
        y = unperm(blk)
        rhs = [(y[i] - b_vec[i]) % p for i in range(6)]
        x = _solve_mod_p(A_mat, rhs, p)
        pt_vals = [(x[i] - fb[i]) % p for i in range(6)]
        out.extend(alpha[v] for v in pt_vals)
        fb = y
    msg = ''.join(out)
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == cap['crc32'], f'Prism CRC mismatch: {msg!r}'
    return f'{msg}|' + ','.join(bad_ids)


def solve_feedback_alphabet(rec):
    d = rec['observations'][0]['json']
    p = 251
    probes = d['probes']
    target = d['target']
    target_sha = d['answer_sha256']
    for period in range(5, 11):
        for a in range(p):
            ks = []
            bad = 0
            for r in range(period):
                cnt = Counter()
                for m, c in probes:
                    for i in range(period if r == 0 else r, len(m), period):
                        if i % period == r:
                            cnt[(c[i] - m[i] - a * c[i - 1]) % p] += 1
                kv, kc = cnt.most_common(1)[0]
                tot = sum(cnt.values())
                bad += (tot - kc)
                if bad > 2:
                    break
                ks.append(kv)
            if bad > 2:
                continue
            # Infer a*IV from i=0
            cnt0 = Counter((c[0] - m[0] - ks[0]) % p for m, c in probes)
            aiv, c0 = cnt0.most_common(1)[0]
            bad0 = len(probes) - c0
            if bad + bad0 <= 2:
                # Decrypt target: m[i] = c[i] - k[i % period] - a*c[i-1] mod p
                out = bytearray()
                for i, cv in enumerate(target):
                    prev_term = aiv if i == 0 else (a * target[i - 1]) % p
                    mv = (cv - ks[i % period] - prev_term) % p
                    out.append(mv)
                try:
                    msg = out.decode('ascii')
                    if hashlib.sha256(msg.encode()).hexdigest() == target_sha:
                        return msg
                except UnicodeDecodeError:
                    pass
    raise RuntimeError('Feedback alphabet not solved!')

def solve_state_echo(rec):
    ct = rec['observations'][0]['json']
    rec_d = rec['observations'][1]['json']
    states = sorted(ct['states'])
    alpha = ct['input_symbols']
    traces = ct['traces']

    # Step 1: exact first emission table out_map[(state, inp)] = byte
    out_map = {}
    for tr in traces:
        s = tr['start']
        x = tr['inputs'][0]
        o = tr['outputs'][0]
        out_map.setdefault((s, x), set()).add(o)
    for k, v in out_map.items():
        assert len(v) == 1, f'Ambiguous first emission for {k}: {v}'
    out_map = {k: next(iter(v)) for k, v in out_map.items()}

    # Step 2: infer next_map[(s, x)] using majority vote on second emission across all y
    next_map = {}
    for s in states:
        for x in alpha:
            votes = Counter()
            # Group traces starting with (s, x, y) by y
            by_y = {y: Counter() for y in alpha}
            for tr in traces:
                if tr['start'] == s and len(tr['inputs']) >= 2 and tr['inputs'][0] == x:
                    y = tr['inputs'][1]
                    by_y[y][tr['outputs'][1]] += 1
            for ns in states:
                score = sum(by_y[y][out_map[(ns, y)]] for y in alpha)
                votes[ns] = score
            # Actually check consistency: wrong emissions are rare, so best ns matches majority of y's
            best_s, best_sc = votes.most_common(1)[0]
            next_map[(s, x)] = best_s

    # Refine any (s, x) if needed: check against traces of length >= 2 matching end state
    # First try decoding recording
    def try_decode(nmap):
        s = rec_d['initial']
        out = []
        for o in rec_d['encoded']:
            found_x = None
            for x in alpha:
                if out_map[(s, x)] == o:
                    found_x = x
                    break
            if found_x is None:
                return None
            out.append(found_x)
            s = nmap[(s, found_x)]
        if s != rec_d['terminal']:
            return None
        msg = ''.join(out)
        if (zlib.crc32(msg.encode('ascii')) & 0xffffffff) != rec_d['crc32']:
            return None
        return msg

    msg = try_decode(next_map)
    if msg is None:
        # Refine by checking full trace agreement
        for s in states:
            for x in alpha:
                best = None
                for ns in states:
                    # Count traces of len >= 2 matching second output AND matching end state if len==2
                    sc = 0
                    for tr in traces:
                        if tr['start'] == s and len(tr['inputs']) >= 2 and tr['inputs'][0] == x:
                            y = tr['inputs'][1]
                            if out_map[(ns, y)] == tr['outputs'][1]:
                                sc += 1
                            if len(tr['inputs']) == 2 and next_map[(ns, y)] == tr['end']:
                                sc += 2
                    if best is None or sc > best[0]:
                        best = (sc, ns)
                next_map[(s, x)] = best[1]
        msg = try_decode(next_map)
    assert msg is not None, 'State echo decode failed!'

    lines = []
    for s in states:
        for x in alpha:
            lines.append(f'{s},{x},{out_map[(s, x)]},{next_map[(s, x)]}')
    tsha = hashlib.sha256('\n'.join(lines).encode('ascii')).hexdigest()
    return f'{msg}|{tsha}'


def _is_prime(n):
    if n < 2: return False
    if n % 2 == 0: return n == 2
    d = 3
    while d * d <= n:
        if n % d == 0: return False
        d += 2
    return True

def solve_field_of_mirrors(rec):
    import random
    bn = rec['observations'][0]['json']
    mr = rec['observations'][1]['json']
    plo, phi = bn['prime_interval']
    rtests = bn['register_tests']
    need_r = len(rtests) - bn['register_faults']
    prime = None
    for cand in range(plo, phi + 1):
        if not _is_prime(cand): continue
        ok = sum(1 for a, b, c, r in rtests if (a * b + c) % cand == r)
        if ok == need_r:
            prime = cand
            break
    assert prime is not None, 'Prime not found!'
    p = prime

    # Tag calibration: tag = (gain*x + bias) mod p
    tcal = bn['tag_calibration']
    need_t = len(tcal) - bn['tag_faults']
    gain = bias = None
    for i in range(len(tcal)):
        x1, t1 = tcal[i]
        for j in range(i + 1, len(tcal)):
            x2, t2 = tcal[j]
            dx = (x2 - x1) % p
            if dx == 0: continue
            g = ((t2 - t1) * pow(dx, -1, p)) % p
            if g == 0: continue
            b = (t1 - g * x1) % p
            if sum(1 for x, t in tcal if (g * x + b) % p == t) == need_t:
                gain, bias = g, b
                break
        if gain is not None:
            break
    assert gain is not None, 'Tag calibration failed!'
    inv_g = pow(gain, -1, p)

    rows = [{'x': ((r['tag'] - bias) * inv_g) % p, 'unordered_pair': r['pair']} for r in mr['rows']]
    deg = mr['degree']
    need_good = len(rows) - mr['corrupted_pairs']
    rng = random.Random(101)
    S = good_rows = bad_xs = None
    for _ in range(5000):
        sub = rng.sample(rows, deg + 1)
        A = [[pow(r['x'], j, p) for j in range(deg + 1)] for r in sub]
        b = [(r['unordered_pair'][0] + r['unordered_pair'][1]) % p for r in sub]
        try:
            cand = _solve_mod_p(A, b, p)
        except AssertionError:
            continue
        gr = []
        bx = []
        for r in rows:
            sval = (r['unordered_pair'][0] + r['unordered_pair'][1]) % p
            if _poly_eval(cand, r['x'], p) == sval:
                gr.append(r)
            else:
                bx.append(r['x'])
        if len(gr) == need_good:
            S = cand
            good_rows = gr
            bad_xs = sorted(bx)
            break
    assert S is not None, 'Field of mirrors S(x) failed!'

    mdeg = 2 * deg
    sub = good_rows[:mdeg + 1]
    A = [[pow(r['x'], j, p) for j in range(mdeg + 1)] for r in sub]
    b = [(r['unordered_pair'][0] * r['unordered_pair'][1]) % p for r in sub]
    M = _solve_mod_p(A, b, p)
    S2 = _poly_mul(S, S, p)
    H = [(S2[i] - 4 * (M[i] if i < len(M) else 0)) % p for i in range(mdeg + 1)]
    shift = 0
    while H[shift] == 0:
        shift += 1
    assert shift % 2 == 0
    H_trim = H[shift:]
    d0 = _tonelli_shanks(H_trim[0], p)
    inv2d0 = pow((2 * d0) % p, -1, p)
    D_trim = [d0]
    for k in range(1, deg + 1 - shift // 2):
        s = sum(D_trim[j] * D_trim[k - j] for j in range(1, k)) % p
        hk = H_trim[k] if k < len(H_trim) else 0
        D_trim.append(((hk - s) * inv2d0) % p)
    D = [0] * (shift // 2) + D_trim
    inv2 = pow(2, -1, p)
    P = [((S[i] + D[i]) * inv2) % p for i in range(deg + 1)]
    Q = [((S[i] - D[i]) * inv2) % p for i in range(deg + 1)]
    v1, v2 = sorted((P, Q))
    return f'{p},{gain},{bias}|' + ','.join(str(c) for c in v1) + '|' + ','.join(str(c) for c in v2) + '|' + ','.join(str(x) for x in bad_xs)

def solve_postfix_scriptorium(rec):
    d = rec['observations'][0]['json']
    tags = d['operators']
    need = len(d['calibration']) - d['faults']
    ops = ['ADD', 'SUB', 'MUL', 'XOR', 'ROL', 'MIX']

    def eval_expr(expr, opmap):
        st = []
        for tok in expr:
            if isinstance(tok, int):
                st.append(tok & 0xff)
            else:
                b = st.pop()
                a = st.pop()
                op = opmap[tok]
                if op == 'ADD': v = (a + b) & 0xff
                elif op == 'SUB': v = (a - b) & 0xff
                elif op == 'MUL': v = (a * b) & 0xff
                elif op == 'XOR': v = a ^ b
                elif op == 'ROL':
                    r = b & 7
                    v = ((a << r) | (a >> (8 - r))) & 0xff if r else a
                elif op == 'MIX': v = (3 * a + 5 * b) & 0xff
                st.append(v)
        return st[0]

    found = None
    for perm in itertools.permutations(ops):
        opmap = dict(zip(tags, perm))
        ok = 0
        bad = 0
        for row in d['calibration']:
            if eval_expr(row['expression'], opmap) == row['result']:
                ok += 1
            else:
                bad += 1
                if bad > d['faults']:
                    break
        if ok == need:
            found = opmap
            break
    assert found is not None, 'Postfix mapping not found!'
    msg = ''.join(chr(eval_expr(e, found)) for e in d['program'])
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == d['crc32'], f'Postfix CRC mismatch: {msg!r}'
    tstr = ','.join(f'{t}:{found[t]}' for t in sorted(tags))
    return f'{msg}|{tstr}'


def solve_ghost_instrument(rec):
    import random
    import numpy as np
    cal = rec['observations'][0]['json']
    ia = rec['observations'][1]['json']
    ib = rec['observations'][2]['json']

    # Step 1: recover 8-element feature permutation perm[b_idx] = canon_idx
    fps = cal['feature_pairs']
    need_fp = len(fps) - cal['feature_pair_faults']
    perm = []
    for bj in range(8):
        best = None
        for ci in range(8):
            c = sum(1 for row in fps if row['sensor_b'][bj] == row['canonical'][ci])
            if best is None or c > best[0]:
                best = (c, ci)
        assert best[0] >= need_fp, f'Ambiguous feature perm at {bj}: {best}'
        perm.append(best[1])
    assert len(set(perm)) == 8, f'Non-bijective perm: {perm}'

    # Step 2: recover (gain, bias)
    q = cal['quantum']
    gcal = cal['gain_calibration']
    need_g = len(gcal) - cal['gain_faults']
    blo, bhi = cal['bias_bounds']
    gain = bias = None
    for g in cal['gain_options']:
        for b in range(blo, bhi + 1):
            ok = 0
            bad = 0
            for row in gcal:
                pred = ((g * row['level'] + b) // q) * q
                if pred == row['reading']:
                    ok += 1
                else:
                    bad += 1
                    if bad > cal['gain_faults']:
                        break
            if ok == need_g:
                gain, bias = g, b
                break
        if gain is not None:
            break
    assert gain is not None, 'Gain/bias not found!'

    # Step 3: un-permute instrument B features
    a_rows = ia['rows']
    need_a = len(a_rows) - ia['bad_count']
    b_rows = []
    for row in ib['rows']:
        feats = [0] * 8
        for bj, ci in enumerate(perm):
            feats[ci] = row['features'][bj]
        b_rows.append({'id': row['id'], 'features': feats, 'reading': row['reading']})
    need_b = len(b_rows) - ib['bad_count']

    # RANSAC on A to find a model fitting need_a rows of A AND need_b rows of B
    rng = random.Random(77)
    def eval_a(coeffs, row):
        return coeffs[0] + sum(coeffs[i + 1] * row['features'][i] for i in range(8))

    found = None
    seen_models = set()
    for _ in range(20000):
        sub = rng.sample(a_rows, 9)
        A = np.array([[1.0] + row['features'] for row in sub], dtype=float)
        y = np.array([row['reading'] for row in sub], dtype=float)
        try:
            sol = np.linalg.solve(A, y)
        except np.linalg.LinAlgError:
            continue
        coeffs = tuple(int(round(v)) for v in sol)
        if coeffs in seen_models:
            continue
        if any(not (-27 <= c <= 27) for c in coeffs):
            continue
        seen_models.add(coeffs)
        bad_a = [row['id'] for row in a_rows if eval_a(coeffs, row) != row['reading']]
        if len(a_rows) - len(bad_a) != need_a:
            continue
        bad_b = [row['id'] for row in b_rows if (((gain * eval_a(coeffs, row) + bias) // q) * q) != row['reading']]
        if len(b_rows) - len(bad_b) == need_b:
            found = (coeffs, sorted(bad_a + bad_b))
            break
    assert found is not None, 'Ghost instrument model not found!'
    coeffs, bad_all = found
    cstr = ','.join(str(c) for c in coeffs)
    pstr = ','.join(str(x) for x in perm)
    bstr = ','.join(bad_all)
    return f'{cstr}|{pstr}|{gain},{bias}|{bstr}'

def solve_trellis_echo(rec):
    cap = rec['observations'][0]['json']
    ke = rec['observations'][1]['json']
    mem = ke['memory']
    nch = ke['output_channels']
    nstates = 1 << mem
    smask = nstates - 1

    # Step 1: recover (mask, polarity) for each channel independently
    masks = []
    pols = []
    for ch in range(nch):
        best = None
        for m in range(1, 1 << (mem + 1)):
            for pol in (0, 1):
                err = 0
                for tr in ke['training']:
                    hist = 0
                    outs = tr['output']
                    for i, bch in enumerate(tr['input']):
                        b = int(bch)
                        x = (hist << 1) | b
                        pred = ((x & m).bit_count() ^ pol) & 1
                        if pred != int(outs[i * nch + ch]):
                            err += 1
                        hist = x & smask
                if best is None or err < best[0]:
                    best = (err, m, pol)
        masks.append(best[1])
        pols.append(best[2])

    # Precompute transitions: trans[(state, bit)] = (next_state, (o0, o1, o2))
    trans = {}
    for st in range(nstates):
        for b in (0, 1):
            x = (st << 1) | b
            em = tuple(((x & masks[c]).bit_count() ^ pols[c]) & 1 for c in range(nch))
            trans[(st, b)] = (x & smask, em)

    # Step 2: Viterbi decode
    enc = cap['encoded']
    nsteps = len(enc) // nch
    INF = 10**9
    dp = [INF] * nstates
    dp[0] = 0
    parent = []  # list of [(prev_st, bit)]
    for t in range(nsteps):
        o = (int(enc[t*nch]), int(enc[t*nch+1]), int(enc[t*nch+2]))
        ndp = [INF] * nstates
        par = [None] * nstates
        for st in range(nstates):
            if dp[st] >= INF: continue
            for b in (0, 1):
                nst, em = trans[(st, b)]
                d = (em[0] != o[0]) + (em[1] != o[1]) + (em[2] != o[2])
                cand = dp[st] + d
                if cand < ndp[nst]:
                    ndp[nst] = cand
                    par[nst] = (st, b)
        dp = ndp
        parent.append(par)

    # Backtrack from state 0
    bits = []
    st = 0
    for t in range(nsteps - 1, -1, -1):
        pst, b = parent[t][st]
        bits.append(b)
        st = pst
    bits.reverse()
    pbytes = cap['payload_bytes']
    payload = bytearray()
    for i in range(pbytes):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i * 8 + j]
        payload.append(v)
    msg_bytes = bytes(payload[:-4])
    crc_got = struct.unpack_from('!I', payload, pbytes - 4)[0]
    crc_exp = zlib.crc32(msg_bytes) & 0xffffffff
    assert crc_got == crc_exp, f'Trellis CRC mismatch: {crc_got} != {crc_exp}'
    msg = msg_bytes.decode('ascii')
    mstr = ','.join(str(m) for m in masks)
    pstr = ''.join(str(p) for p in pols)
    return f'{msg}|{mstr}|{pstr}'


def solve_red_dispatch(rec):
    d = rec['observations'][0]['json']
    jobs = d['jobs']
    crews = d['crews']
    fees = d['fees']
    init_tr = d['initial_travel']
    ttime = d['transfer_time']
    tfee = d['transfer_fee']
    tchg = d['travel_charge']
    nc = len(crews)
    nj = len(jobs)

    # Precompute valid ordered pairs (j1, j2) for each crew c:
    # (total_cost, j1, j2, rig_mask)
    pairs_by_c = [[] for _ in range(nc)]
    for c in range(nc):
        ready = crews[c]['ready']
        for j1 in range(nj):
            f1 = fees[c][j1]
            if f1 is None: continue
            jb1 = jobs[j1]
            s1 = max(jb1['earliest'], ready + init_tr[c][j1])
            e1 = s1 + jb1['duration']
            if e1 > jb1['latest_finish']: continue
            rm1 = 0
            if jb1['equipment']:
                for t in range(s1, e1):
                    rm1 |= (1 << t)
            base1 = f1 + init_tr[c][j1] * tchg
            for j2 in range(nj):
                if j2 == j1: continue
                f2 = fees[c][j2]
                if f2 is None: continue
                jb2 = jobs[j2]
                s2 = max(jb2['earliest'], e1 + ttime[j1][j2])
                e2 = s2 + jb2['duration']
                if e2 > jb2['latest_finish']: continue
                rm2 = 0
                if jb2['equipment']:
                    for t in range(s2, e2):
                        rm2 |= (1 << t)
                if rm1 & rm2: continue
                tot = base1 + f2 + tfee[j1][j2]
                pairs_by_c[c].append((tot, j1, j2, rm1 | rm2))
        pairs_by_c[c].sort()

    # Lower bound per remaining crew
    suf_min = [0] * (nc + 1)
    for c in range(nc - 1, -1, -1):
        suf_min[c] = suf_min[c + 1] + pairs_by_c[c][0][0]

    best_cost = [10**18]
    best_assign = [None]
    cur_assign = [None] * nc

    def dfs(c, used_j, rig_m, cost):
        if c == nc:
            vec = tuple(cur_assign)
            if cost < best_cost[0] or (cost == best_cost[0] and vec < best_assign[0]):
                best_cost[0] = cost
                best_assign[0] = vec
            return
        if cost + suf_min[c] > best_cost[0]:
            return
        for tot, j1, j2, rm in pairs_by_c[c]:
            if cost + tot + suf_min[c + 1] > best_cost[0]:
                break
            jbits = (1 << j1) | (1 << j2)
            if used_j & jbits:
                continue
            if rig_m & rm:
                continue
            cur_assign[c] = (j1, j2)
            dfs(c + 1, used_j | jbits, rig_m | rm, cost + tot)
            cur_assign[c] = None

    dfs(0, 0, 0, 0)
    assert best_assign[0] is not None, 'No red dispatch solution!'
    parts = []
    for c in range(nc):
        j1, j2 = best_assign[0][c]
        parts.append(f'{crews[c]["id"]}:{jobs[j1]["id"]}>{jobs[j2]["id"]}')
    parts.append(str(best_cost[0]))
    return '|'.join(parts)

def _hamming74_encode(nib):
    # nib is 0..15, bits MSB-first d3,d5,d6,d7 at positions 3,5,6,7 (1-indexed)
    d3 = (nib >> 3) & 1
    d5 = (nib >> 2) & 1
    d6 = (nib >> 1) & 1
    d7 = nib & 1
    p1 = d3 ^ d5 ^ d7
    p2 = d3 ^ d6 ^ d7
    p4 = d5 ^ d6 ^ d7
    return [p1, p2, d3, p4, d5, d6, d7]

def solve_sheared_codebook(rec):
    cap = rec['observations'][0]['json']
    cb = rec['observations'][1]['json']

    # Build lookup table for all 16 Hamming(7,4) codewords
    codewords = [_hamming74_encode(n) for n in range(16)]
    training = [(nib, obs) for nib, obs in cb['training']]

    # Infer perm[exported_bit] = canonical_bit and pol[exported_bit]
    # Note: exported[j] = canonical[perm[j]] ^ pol[j] (with occasional 1-bit errors)
    perm = []
    pol = []
    scores = []
    for j in range(7):
        row = []
        for ci in range(7):
            for pbit in (0, 1):
                m = sum(1 for nib, obs in training if (codewords[nib][ci] ^ pbit) == obs[j])
                row.append((m, ci, pbit))
        row.sort(reverse=True)
        scores.append(row)

    best_perm = None
    best_pol = None
    best_sc = -1
    # Top 2 per position is plenty
    for combo in itertools.product(*(s[:3] for s in scores)):
        cis = [x[1] for x in combo]
        if len(set(cis)) != 7:
            continue
        sc = sum(x[0] for x in combo)
        if sc > best_sc:
            best_sc = sc
            best_perm = cis
            best_pol = [x[2] for x in combo]

    # Map plane tags to actual_plane indices
    tag_to_actual = {row['tag']: row['actual_plane'] for row in cb['plane_tags']}
    wc = cap['word_count']
    bits = cap['bits']
    # Split into 7 planes in cap['planes'] order
    planes_by_actual = {}
    for p_idx, tag in enumerate(cap['planes']):
        actual = tag_to_actual[tag]
        planes_by_actual[actual] = bits[p_idx * wc:(p_idx + 1) * wc]

    # Decode each word
    nibbles = []
    for w in range(wc):
        canon = [0] * 7
        for exp_j in range(7):
            raw_b = int(planes_by_actual[exp_j][w])
            canon[best_perm[exp_j]] = raw_b ^ best_pol[exp_j]
        # Nearest Hamming(7,4) codeword (min Hamming distance <= 1)
        best_n = None
        best_d = 99
        for nib in range(16):
            cw = codewords[nib]
            d = sum(1 for i in range(7) if cw[i] != canon[i])
            if d < best_d:
                best_d = d
                best_n = nib
        nibbles.append(best_n)

    raw_bytes = bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(wc // 2))
    msg_bytes = raw_bytes[:-4]
    crc_got = struct.unpack_from('!I', raw_bytes, len(raw_bytes) - 4)[0]
    crc_exp = zlib.crc32(msg_bytes) & 0xffffffff
    assert crc_got == crc_exp, f'Sheared codebook CRC mismatch: {crc_got} != {crc_exp}'
    msg = msg_bytes.decode('ascii')
    pstr = ','.join(str(x) for x in best_perm)
    polstr = ''.join(str(x) for x in best_pol)
    return f'{msg}|{pstr}|{polstr}'


def solve_hidden_dendrite(rec):
    d = rec['observations'][0]['json']
    leaves = d['leaves']
    pair_cnt = {}
    for u, v, h in d['replicates']:
        key = (u, v) if u < v else (v, u)
        pair_cnt.setdefault(key, Counter())[h] += 1
    dist = {k: cnt.most_common(1)[0][0] for k, cnt in pair_cnt.items()}
    def get_d(a, b):
        return dist[(a, b) if a < b else (b, a)]

    # Agglomerative ultrametric clustering
    clusters = [{l} for l in leaves]
    merges = []
    while len(clusters) > 1:
        best = None
        for i in range(len(clusters)):
            for j in range(i + 1, len(clusters)):
                c1 = clusters[i]
                c2 = clusters[j]
                h = get_d(next(iter(c1)), next(iter(c2)))
                if best is None or h < best[0]:
                    best = (h, i, j)
        h, i, j = best
        merged = clusters[i] | clusters[j]
        merges.append((h, sorted(merged)))
        clusters.pop(j)
        clusters[i] = merged
    merges.sort(key=lambda x: x[0])
    return ';'.join(f'{h}:' + ','.join(ms) for h, ms in merges)

def solve_fragment_pool(rec):
    from collections import defaultdict
    d = rec['observations'][0]['json']
    target_term = bytes.fromhex(d['terminal'])
    frags = defaultdict(dict)
    for hx in d['pages']:
        raw = bytes.fromhex(hx)
        if len(raw) < 10:
            continue
        body = raw[:-4]
        crc_got = struct.unpack_from('<I', raw, len(raw) - 4)[0]
        if (zlib.crc32(body) & 0xffffffff) != crc_got:
            continue
        fid, fidx, fcnt = struct.unpack_from('<IBB', body, 0)
        frags[fid][fidx] = (fcnt, body[6:])

    # Reassemble frames and verify frame CRC32 + BLAKE2s-96
    by_digest = {}
    for fid, parts in frags.items():
        fcnt = next(iter(parts.values()))[0]
        if not all(i in parts for i in range(fcnt)):
            continue
        frame = b''.join(parts[i][1] for i in range(fcnt))
        if len(frame) < 2 + 12 + 8 + 12 + 4:
            continue
        body = frame[:-4]
        crc_got = struct.unpack_from('<I', frame, len(frame) - 4)[0]
        if (zlib.crc32(body) & 0xffffffff) != crc_got:
            continue
        seq = struct.unpack_from('<H', body, 0)[0]
        parent = body[2:14]
        payload = body[14:22]
        digest = body[22:34]
        calc = hashlib.blake2s(body[:22], digest_size=12).digest()
        if calc != digest:
            continue
        by_digest[digest] = (seq, parent, payload)

    # Walk backwards from terminal to zero digest
    cur = target_term
    chain = []
    zero = b'\x00' * 12
    while cur != zero:
        seq, parent, payload = by_digest[cur]
        chain.append((seq, payload))
        cur = parent
    chain.reverse()
    ans = b''.join(p for _, p in chain).decode('ascii')
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Fragment pool SHA mismatch!'
    return ans


def solve_signed_road_register(rec):
    import random
    d = rec['observations'][0]['json']
    cons = d['constraints']
    target_sha = d['answer_sha256']
    nodes = sorted({a for a, b, _ in cons} | {b for a, b, _ in cons})
    need = len(cons) - 6
    rng = random.Random(2025)
    for _ in range(500):
        shuffled = list(cons)
        rng.shuffle(shuffled)
        # Union-find / incremental BFS with majority voting on already-placed nodes
        adj = {n: [] for n in nodes}
        for a, b, off in shuffled:
            adj[a].append((b, off))
            adj[b].append((a, -off))
        # Build spanning forest using random edge order (avoiding bad edges via voting)
        pos = {nodes[0]: 0}
        queue = [nodes[0]]
        for u in queue:
            for v, off in adj[u]:
                if v not in pos:
                    # Wait: try majority vote from all placed neighbors of v
                    cnt = Counter(pos[u2] + off2 for u2, off2 in [(v2, -o2) for v2, o2 in adj[v]] if u2 in pos)
                    if cnt:
                        pos[v] = cnt.most_common(1)[0][0]
                        queue.append(v)
        if len(pos) == len(nodes):
            # Test both signs: pos[b] - pos[a] == off and pos[a] - pos[b] == off
            for sign in (1, -1):
                ok = sum(1 for a, b, off in cons if (pos[b] - pos[a]) == sign * off)
                if ok >= need:
                    ordered = sorted(nodes, key=lambda n: pos[n] * sign)
                    ans = ','.join(ordered)
                    if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
                        return ans
    raise RuntimeError('Signed road register not solved!')

def solve_serpentine_film(rec):
    d = rec['observations'][0]['json']
    w = d['width']
    alpha = d['alphabet']
    target_sha = d['answer_sha256']
    grid = [None] * len(d['rows'])
    for y, pixels, mask_x17 in d['rows']:
        mask = mask_x17 ^ 17
        vals = [px ^ mask for px in pixels]
        if y % 2 == 1:
            vals.reverse()
        grid[y] = vals
    flat = [v for row in grid for v in row]
    ans = ''.join(alpha[flat[i]] for i in d['indices'])
    if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
        return ans
    # Fallback check if mask was XORed differently
    raise RuntimeError(f'Serpentine film SHA mismatch: {ans!r}')


def solve_interaction_ghost(rec):
    import random
    import numpy as np
    d = rec['observations'][0]['json']
    nf = d['features']
    bnd = d['bound']
    rows = d['rows']
    need = len(rows) - d['corrupt_rows']
    rng = random.Random(404)
    pairs = [(i, j) for i in range(nf) for j in range(i + 1, nf)]
    for i, j in pairs:
        feats_ext = [[1] + r['features'] + [r['features'][i] * r['features'][j]] for r in rows]
        outs = [r['output'] for r in rows]
        seen = set()
        for _ in range(500):
            sub = rng.sample(range(len(rows)), nf + 2)
            A = np.array([feats_ext[k] for k in sub], dtype=float)
            y = np.array([outs[k] for k in sub], dtype=float)
            try:
                sol = np.linalg.solve(A, y)
            except np.linalg.LinAlgError:
                continue
            coeffs = tuple(int(round(v)) for v in sol)
            if coeffs in seen:
                continue
            if coeffs[-1] == 0 or any(not (-bnd <= c <= bnd) for c in coeffs):
                continue
            seen.add(coeffs)
            bad = [rows[k]['id'] for k in range(len(rows)) if sum(coeffs[m] * feats_ext[k][m] for m in range(nf + 2)) != outs[k]]
            if len(rows) - len(bad) == need:
                bad.sort()
                return f'{i},{j}|' + ','.join(str(c) for c in coeffs) + '|' + ','.join(bad)
    raise RuntimeError('Interaction ghost not found!')

def solve_relative_datum(rec):
    import random
    import numpy as np
    br = rec['observations'][0]['json']
    rc = rec['observations'][1]['json']
    frames = rc['frames']
    gframe = rc['global_frame']
    scales = rc['scales']
    need_pair = rc['genuine_per_pair']
    ties = rc['ties']

    # Build pair map
    by_pair = {}
    for t in ties:
        by_pair.setdefault((t['a'], t['b']), []).append(t)

    # Known local->global transform: f(p) = (sc*s0*p[perm[0]] + t0, sc*s1*p[perm[1]] + t1, sc*s2*p[perm[2]] + t2)
    def apply_tr(p, tr):
        perm, signs, sc, off = tr
        return (sc * signs[0] * p[perm[0]] + off[0],
                sc * signs[1] * p[perm[1]] + off[1],
                sc * signs[2] * p[perm[2]] + off[2])

    transforms = {gframe: ((0, 1, 2), (1, 1, 1), 1, (0, 0, 0))}
    signed_perms = [(perm, signs) for perm in itertools.permutations(range(3)) for signs in itertools.product((-1, 1), repeat=3)]

    while len(transforms) < len(frames):
        progressed = False
        for (fa, fb), pties in by_pair.items():
            if fa in transforms and fb not in transforms:
                known_side, unk_side = 'a', 'b'
                known_tr = transforms[fa]
            elif fb in transforms and fa not in transforms:
                known_side, unk_side = 'b', 'a'
                known_tr = transforms[fb]
            else:
                continue
            pts = [(t[f'{unk_side}_local'], apply_tr(t[f'{known_side}_local'], known_tr)) for t in pties]
            best = None
            for perm, signs in signed_perms:
                for sc in scales:
                    cnt = Counter((gp[0] - sc * signs[0] * lp[perm[0]],
                                   gp[1] - sc * signs[1] * lp[perm[1]],
                                   gp[2] - sc * signs[2] * lp[perm[2]]) for lp, gp in pts)
                    off, c = cnt.most_common(1)[0]
                    if best is None or c > best[0]:
                        best = (c, (perm, signs, sc, off))
            if best[0] == need_pair:
                transforms[fb if unk_side == 'b' else fa] = best[1]
                progressed = True
        assert progressed, 'Could not solve all 3D frame transforms!'

    # Identify all corrupted control-point IDs
    bad_ties = []
    for t in ties:
        ga = apply_tr(t['a_local'], transforms[t['a']])
        gb = apply_tr(t['b_local'], transforms[t['b']])
        if ga != gb:
            bad_ties.append(t['id'])
    bad_ties.sort()

    # Convert stations to global frame
    stations = []
    for s in br['stations']:
        gp = apply_tr(s['local'], transforms[s['frame']])
        stations.append((s['id'], gp[0], gp[1], gp[2], s['squared_range']))

    blo, bhi = br['bounds']
    need_r = br['genuine_ranges']
    rng = random.Random(88)
    found = None
    for _ in range(10000):
        sub = rng.sample(stations, 4)
        _, x0, y0, z0, r0 = sub[0]
        s0 = x0*x0 + y0*y0 + z0*z0 - r0
        A = []
        b = []
        for _, xi, yi, zi, ri in sub[1:]:
            si = xi*xi + yi*yi + zi*zi - ri
            A.append([2*(xi - x0), 2*(yi - y0), 2*(zi - z0)])
            b.append(si - s0)
        try:
            sol = np.linalg.solve(np.array(A, dtype=float), np.array(b, dtype=float))
        except np.linalg.LinAlgError:
            continue
        bx, by, bz = (int(round(v)) for v in sol)
        if not (blo <= bx <= bhi and blo <= by <= bhi and blo <= bz <= bhi):
            continue
        bad_r = [sid for sid, sx, sy, sz, sr in stations if (bx - sx)**2 + (by - sy)**2 + (bz - sz)**2 != sr]
        if len(stations) - len(bad_r) == need_r:
            found = (bx, by, bz, sorted(bad_r))
            break
    assert found is not None, '3D beacon not found!'
    bx, by, bz, bad_r = found
    return f'{bx},{by},{bz}|' + ','.join(bad_ties) + '|' + ','.join(bad_r)


def solve_phantom_choir(rec):
    import base64, wave, io
    import numpy as np
    obs = rec['observations']
    pilot_b64 = card = recv_b64 = None
    for o in obs:
        if o['name'].endswith('pilot.wav'): pilot_b64 = o['base64']
        elif o['name'].endswith('.json'): card = o['json']
        elif o['name'].endswith('receiver.wav'): recv_b64 = o['base64']

    def read_wav(b64):
        with wave.open(io.BytesIO(base64.b64decode(b64)), 'rb') as wf:
            sr = wf.getframerate()
            nch = wf.getnchannels()
            nf = wf.getnframes()
            data = wf.readframes(nf)
        arr = np.frombuffer(data, dtype=np.int16).reshape(-1, nch).astype(float)
        return sr, arr[:, 0] - arr[:, 1]

    sr, pdiff = read_wav(pilot_b64)
    nz = np.where(np.abs(pdiff) > 10)[0]
    gaps = np.where(np.diff(nz) > 5)[0]
    starts = [int(nz[0])] + [int(nz[g + 1]) for g in gaps]
    ends = [int(nz[g]) + 1 for g in gaps] + [int(nz[-1]) + 1]
    durs = [e - s for s, e in zip(starts, ends)]
    assert len(durs) == 2, f'Expected 2 pilot bursts, got {durs}'
    nom = card['nominal_pilot_samples']
    scale = durs[0] / nom[0]
    low_hz = [f / scale for f in card['low_nominal_hz']]
    high_hz = [f / scale for f in card['high_nominal_hz']]
    alpha = card['alphabet']
    sync = card['sync']
    payload_n = card['payload_symbols']
    total_syms = len(sync) + payload_n + 7
    s_lo, s_hi = card['start_interval']

    sr2, rdiff = read_wav(recv_b64)
    assert sr2 == sr

    def tone_power(seg, freq):
        t = np.arange(len(seg), dtype=float)
        ang = 2.0 * np.pi * freq * t / sr
        re = np.dot(seg, np.cos(ang))
        im = np.dot(seg, np.sin(ang))
        return re * re + im * im

    # Precompute sync (lo_idx, hi_idx) pairs
    sync_pairs = [divmod(alpha.index(ch), 8) for ch in sync]

    # Search best (first_d_idx, start) by checking sync tone power coarsely, then refining
    best = None
    for first_idx in (0, 1):
        dseq = [durs[(first_idx + i) % 2] for i in range(total_syms)]
        offs = [0]
        for d in dseq[:-1]:
            offs.append(offs[-1] + d)
        max_start = min(s_hi, len(rdiff) - (offs[-1] + dseq[-1]))
        # Coarse scan step 10
        cand_starts = []
        for st in range(s_lo, max_start + 1, 10):
            sc = 0.0
            for i, (li, hi) in enumerate(sync_pairs):
                seg = rdiff[st + offs[i]:st + offs[i] + dseq[i]]
                sc += tone_power(seg, low_hz[li]) + tone_power(seg, high_hz[hi])
            cand_starts.append((sc, st))
        cand_starts.sort(reverse=True)
        # Fine scan around top 3 coarse peaks
        checked = set()
        for _, cst in cand_starts[:3]:
            for st in range(max(s_lo, cst - 12), min(max_start, cst + 12) + 1):
                if st in checked: continue
                checked.add(st)
                syms = []
                for i in range(total_syms):
                    seg = rdiff[st + offs[i]:st + offs[i] + dseq[i]]
                    li = max(range(4), key=lambda k: tone_power(seg, low_hz[k]))
                    hi = max(range(8), key=lambda k: tone_power(seg, high_hz[k]))
                    syms.append(alpha[li * 8 + hi])
                s_got = ''.join(syms[:len(sync)])
                if s_got != sync:
                    continue
                msg = ''.join(syms[len(sync):len(sync) + payload_n])
                crc_str = ''.join(syms[len(sync) + payload_n:])
                crc_got = 0
                for ch in crc_str:
                    crc_got = crc_got * 32 + alpha.index(ch)
                crc_exp = zlib.crc32(msg.encode('ascii')) & 0xffffffff
                if crc_got == crc_exp:
                    return msg
    raise RuntimeError('Phantom choir decode failed!')

def solve_carved_record_trail(rec):
    import base64
    d = rec['observations'][0]['json']
    img = base64.b64decode(d['image'])
    marker = bytes.fromhex('9d5352')
    term = bytes.fromhex(d['terminal'])
    by_digest = {}
    pos = 0
    while True:
        idx = img.find(marker, pos)
        if idx == -1:
            break
        pos = idx + 1
        body_start = idx + 3
        if body_start + 2 + 4 + 16 + 1 > len(img):
            continue
        plen = img[body_start + 22]
        end = body_start + 23 + plen + 16 + 4
        if end > len(img):
            continue
        seq_to_payload = img[body_start:body_start + 23 + plen]
        digest = img[body_start + 23 + plen:body_start + 23 + plen + 16]
        crc_got = struct.unpack_from('!I', img, end - 4)[0]
        if (zlib.crc32(seq_to_payload + digest) & 0xffffffff) != crc_got:
            continue
        if hashlib.sha256(seq_to_payload).digest()[:16] != digest:
            continue
        seq = struct.unpack_from('!H', seq_to_payload, 0)[0]
        parent = seq_to_payload[6:22]
        payload = seq_to_payload[23:]
        by_digest[digest] = (seq, parent, payload)

    cur = term
    zero = b'\x00' * 16
    chain = []
    while cur != zero:
        seq, parent, payload = by_digest[cur]
        chain.append((seq, payload))
        cur = parent
    chain.reverse()
    ans = b''.join(p for _, p in chain).decode('ascii')
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Carved record trail SHA mismatch!'
    return ans


def solve_factory_interlock(rec):
    d = rec['observations'][0]['json']
    nm = d['machines']
    jobs = d['jobs']
    nj = len(jobs)
    total_ops = sum(len(jb) for jb in jobs)
    # Use iterative deepening on target makespan T, trying jobs 0..nj-1 in order so first hit is lex-smallest!
    rem_j_dur = [[0] * (len(jobs[j]) + 1) for j in range(nj)]
    for j in range(nj):
        for k in range(len(jobs[j]) - 1, -1, -1):
            rem_j_dur[j][k] = rem_j_dur[j][k + 1] + jobs[j][k][1]
    lb_start = max([rem_j_dur[j][0] for j in range(nj)] + [sum(op[1] for jb in jobs for op in jb if op[0] == m) for m in range(nm)])

    def solve_for_T(T):
        # Memoize dead states: (jstep, jready, mready) -> dead
        dead = set()
        seq = []
        jstep = [0] * nj
        jready = [0] * nj
        mready = [0] * nm
        mrem = [sum(op[1] for jb in jobs for op in jb if op[0] == m) for m in range(nm)]

        def dfs(done):
            if done == total_ops:
                return True
            state = (tuple(jstep), tuple(jready), tuple(mready))
            if state in dead:
                return False
            for m in range(nm):
                if mready[m] + mrem[m] > T:
                    dead.add(state)
                    return False
            for j in range(nj):
                k = jstep[j]
                if k >= len(jobs[j]):
                    continue
                if jready[j] + rem_j_dur[j][k] > T:
                    dead.add(state)
                    return False
            for j in range(nj):
                k = jstep[j]
                if k >= len(jobs[j]):
                    continue
                m, dur = jobs[j][k]
                st = max(jready[j], mready[m])
                fin = st + dur
                if fin + rem_j_dur[j][k + 1] > T or fin + (mrem[m] - dur) > T:
                    continue
                pj, pm = jready[j], mready[m]
                jstep[j] = k + 1
                jready[j] = fin
                mready[m] = fin
                mrem[m] -= dur
                seq.append(j)
                if dfs(done + 1):
                    return True
                seq.pop()
                mrem[m] += dur
                mready[m] = pm
                jready[j] = pj
                jstep[j] = k
            dead.add(state)
            return False

        if dfs(0):
            return seq
        return None

    for T in range(lb_start, lb_start + 100):
        res = solve_for_T(T)
        if res is not None:
            return f'{T}|' + ','.join(str(x) for x in res)
    raise RuntimeError('Factory interlock failed!')

def solve_redundant_delta_log(rec):
    d = rec['observations'][0]['json']
    by_seq = {}
    for seq, key, prev0, stored, crc in d['rows']:
        by_seq.setdefault(seq, (key, prev0, crc, []))[3].append(stored)
    out = bytearray()
    for seq in sorted(by_seq):
        key, prev0, crc, reps = by_seq[seq]
        blen = len(reps[0])
        maj = [Counter(r[i] for r in reps).most_common(1)[0][0] for i in range(blen)]
        pt = bytearray()
        prev = prev0
        for sb in maj:
            b = sb ^ prev ^ key
            pt.append(b)
            prev = b
        assert (zlib.crc32(bytes(pt)) & 0xffffffff) == crc, f'Delta log CRC mismatch at seq {seq}'
        out.extend(pt)
    ans = out.decode('ascii')
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Delta log SHA mismatch!'
    return ans


def solve_sequence_alignment(rec):
    d = rec['observations'][0]['json']
    a = d['first']
    b = d['second']
    sub = d['substitution']
    dele = d['deletion']
    ins = d['insertion']
    n, m = len(a), len(b)
    # dp[i][j] = (cost, ops_str)
    dp = [[None] * (m + 1) for _ in range(n + 1)]
    dp[0][0] = (0, '')
    for i in range(n + 1):
        for j in range(m + 1):
            if i == 0 and j == 0:
                continue
            best = None
            if i > 0:
                c, s = dp[i - 1][j]
                cand = (c + dele[a[i - 1]], s + 'D')
                if best is None or cand < best:
                    best = cand
            if j > 0:
                c, s = dp[i][j - 1]
                cand = (c + ins[b[j - 1]], s + 'I')
                if best is None or cand < best:
                    best = cand
            if i > 0 and j > 0:
                c, s = dp[i - 1][j - 1]
                cand = (c + sub[a[i - 1]][b[j - 1]], s + 'M')
                if best is None or cand < best:
                    best = cand
            dp[i][j] = best
    cost, ops = dp[n][m]
    return f'{cost}|{ops}'

def solve_single_pass_itinerary(rec):
    d = rec['observations'][0]['json']
    costs = d['costs']
    n = len(costs)
    # prereq[v] = bitmask of nodes that must be visited before v
    prereq = [0] * n
    for a, b in d['precedence']:
        prereq[b] |= (1 << a)
    full = (1 << n) - 1
    end_node = n - 1
    # Held-Karp DP: dp[mask] = dict {last: (cost, path_tuple)}
    dp = {1: {0: (0, (0,))}}
    for step in range(1, n):
        ndp = {}
        for mask, states in dp.items():
            for u, (c, path) in states.items():
                cu = costs[u]
                for v in range(1, n):
                    bit = 1 << v
                    if mask & bit:
                        continue
                    if (prereq[v] & mask) != prereq[v]:
                        continue
                    if v == end_node and step < n - 1:
                        continue
                    ec = cu[v]
                    if ec is None:
                        continue
                    nmask = mask | bit
                    cand = (c + ec, path + (v,))
                    bucket = ndp.setdefault(nmask, {})
                    prev = bucket.get(v)
                    if prev is None or cand < prev:
                        bucket[v] = cand
        dp = ndp
    best_cost, best_path = dp[full][end_node]
    return f'{best_cost}|' + ','.join(str(x) for x in best_path)


def solve_causal_order(rec):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    d = rec['observations'][0]['json']
    events = d['events']
    n = len(events)
    idx = {e: i for i, e in enumerate(events)}
    # Binary variables x[i * n + p] = 1 iff event i is at position p
    nv = n * n
    c = np.zeros(nv)
    bounds = Bounds(np.zeros(nv), np.ones(nv))
    integrality = np.ones(nv, dtype=int)
    rows = []
    lb = []
    ub = []
    # Each event gets 1 position
    for i in range(n):
        v = np.zeros(nv)
        v[i*n:(i+1)*n] = 1.0
        rows.append(v); lb.append(1.0); ub.append(1.0)
    # Each position gets 1 event
    for p in range(n):
        v = np.zeros(nv)
        v[p::n] = 1.0
        rows.append(v); lb.append(1.0); ub.append(1.0)
    pos_w = np.arange(n, dtype=float)
    # Precedence: pos(a) + 1 <= pos(b)
    for a, b in d['precedence']:
        ia, ib = idx[a], idx[b]
        v = np.zeros(nv)
        v[ib*n:(ib+1)*n] = pos_w
        v[ia*n:(ia+1)*n] = -pos_w
        rows.append(v); lb.append(1.0); ub.append(np.inf)
    # Groups: slot_sum and weighted
    for g in d['groups']:
        mems = sorted(g['members'])
        v1 = np.zeros(nv)
        v2 = np.zeros(nv)
        for rank, m in enumerate(mems, 1):
            im = idx[m]
            v1[im*n:(im+1)*n] = pos_w
            v2[im*n:(im+1)*n] = rank * pos_w
        rows.append(v1); lb.append(float(g['slot_sum'])); ub.append(float(g['slot_sum']))
        rows.append(v2); lb.append(float(g['weighted'])); ub.append(float(g['weighted']))

    res = milp(c=c, integrality=integrality, bounds=bounds, constraints=LinearConstraint(np.array(rows), lb, ub))
    assert res.success, f'Causal order MILP failed: {res.message}'
    sol = np.rint(res.x).astype(int).reshape(n, n)
    order = [None] * n
    for i in range(n):
        p = int(np.argmax(sol[i]))
        order[p] = events[i]
    ans = ','.join(order)
    assert (zlib.crc32(ans.encode('ascii')) & 0xffffffff) == d['order_crc32'], 'Causal order CRC mismatch!'
    return ans

def solve_rotated_bit_bus(rec):
    d = rec['observations'][0]['json']
    probes = d['probes']
    target = d['target']
    target_sha = d['answer_sha256']
    # Find for each output bit j in 0..31: (in_bit i, mask_bit m) maximizing match count
    mapping = []
    for j in range(32):
        best = None
        for i in range(32):
            same = sum(1 for x, y in probes if ((x >> i) & 1) == ((y >> j) & 1))
            if best is None or same > best[0]:
                best = (same, i, 0)
            diff = len(probes) - same
            if diff > best[0]:
                best = (diff, i, 1)
        mapping.append((best[1], best[2]))
    assert len({i for i, _ in mapping}) == 32, 'Non-bijective bit bus!'
    out = bytearray()
    for word in target:
        val = 0
        for j, (i, m) in enumerate(mapping):
            bit = ((word >> j) & 1) ^ m
            val |= (bit << i)
        out.extend(struct.pack('<I', val))
    ans = out.decode('ascii')
    if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
        return ans
    raise RuntimeError(f'Rotated bit bus SHA mismatch: {ans!r}')


def solve_column_cipher(rec):
    d = rec['observations'][0]['json']
    probes = d['probes']
    target = d['target']
    tlen = d['length']
    target_sha = d['answer_sha256']
    # Extract 7-char blocks from probes
    blocks = []
    for inp, out in probes:
        for off in range(0, len(inp), 7):
            blocks.append((inp[off:off+7], out[off:off+7]))
    # Test all 7! permutations: out[j] = sub[inp[perm[j]]]
    for perm in itertools.permutations(range(7)):
        fwd = {}
        rev = {}
        ok = True
        for ib, ob in blocks:
            for j in range(7):
                ic = ib[perm[j]]
                oc = ob[j]
                if ic in fwd:
                    if fwd[ic] != oc:
                        ok = False; break
                elif oc in rev:
                    ok = False; break
                else:
                    fwd[ic] = oc
                    rev[oc] = ic
            if not ok:
                break
        if ok:
            # Decrypt target
            out = []
            for off in range(0, len(target), 7):
                blk = target[off:off+7]
                orig = [''] * 7
                for j in range(7):
                    orig[perm[j]] = rev[blk[j]]
                out.extend(orig)
            msg = ''.join(out)[:tlen]
            if hashlib.sha256(msg.encode()).hexdigest() == target_sha:
                return msg
    raise RuntimeError('Column cipher not solved!')

def _ibwt(L, primary):
    n = len(L)
    # LF mapping: sort (L[i], i)
    order = sorted(range(n), key=lambda i: (L[i], i))
    # F[k] = L[order[k]]
    out = bytearray(n)
    idx = primary
    for k in range(n):
        idx = order[idx]
        out[k] = L[idx]
    return bytes(out)

def solve_textile_codec(rec):
    import base64
    card = None
    cal = None
    weaves = []
    for obs in rec['observations']:
        if obs['name'] == 'archive-card.json':
            card = obs['json']
        elif obs['name'] == 'codec-calibration.json':
            cal = obs['json']
        elif obs['name'].endswith('.dat'):
            weaves.append(base64.b64decode(obs['base64']))

    # Step 1: recover initial MTF table from witnesses
    init_mtf = [0] * len(cal['witnesses'])
    for w in cal['witnesses']:
        idx = w['index']
        init_mtf[idx] = Counter(w['observations']).most_common(1)[0][0]

    # Step 2: decode each weave file
    valid_by_idx = {}  # chunk_idx -> (crc, prev_low, msg_part)
    for raw in weaves:
        if len(raw) < 7:
            continue
        exp_crc, usize, prev_low = struct.unpack_from('>IHB', raw, 0)
        runs = raw[7:]
        if len(runs) % 2 != 0:
            continue
        mtf_idxs = []
        ok = True
        for i in range(0, len(runs), 2):
            cnt, idx = runs[i], runs[i + 1]
            if cnt == 0 or idx >= len(init_mtf):
                ok = False; break
            mtf_idxs.extend([idx] * cnt)
        if not ok or len(mtf_idxs) != usize:
            continue
        # Inverse MTF
        table = list(init_mtf)
        bwt_L = bytearray(usize)
        for i, idx in enumerate(mtf_idxs):
            ch = table.pop(idx)
            table.insert(0, ch)
            bwt_L[i] = ch
        bwt_L = bytes(bwt_L)
        # Try all primary row indices
        for pri in range(usize):
            pt = _ibwt(bwt_L, pri)
            if (zlib.crc32(pt) & 0xffffffff) == exp_crc:
                if len(pt) == 69 and pt[2:3] == b'|' and pt[:2].isdigit():
                    cidx = int(pt[:2].decode('ascii'))
                    msg_part = pt[3:].decode('ascii')
                    valid_by_idx.setdefault(cidx, []).append((exp_crc, prev_low, msg_part))
                break

    parts = card['parts']
    term_crc = card['terminal_crc32']
    arch_sha = card['archive_sha256']
    # DFS backwards or forwards checking prev_low chain
    def dfs(i, prev_crc_low, acc):
        if i == parts:
            last_crc = acc[-1][0]
            if last_crc != term_crc:
                return None
            msg = ''.join(x[2] for x in acc)
            if hashlib.sha256(msg.encode('ascii')).hexdigest() == arch_sha:
                return msg
            return None
        for entry in valid_by_idx.get(i, []):
            ecrc, plow, mpart = entry
            if i == 0 or plow == prev_crc_low:
                acc.append(entry)
                res = dfs(i + 1, ecrc & 0xff, acc)
                if res is not None:
                    return res
                acc.pop()
        return None

    ans = dfs(0, 0, [])
    assert ans is not None, 'Textile codec chain not found!'
    return ans


def solve_network_projection(rec):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    d = rec['observations'][0]['json']
    nodes = d['nodes']
    n = len(nodes)
    lcal = d['label_calibration']
    perm = []
    for slot in range(n):
        best = None
        for ci in range(n):
            c = sum(1 for canon, exp in lcal if exp[slot] == canon[ci])
            if best is None or c > best[0]:
                best = (c, ci)
        perm.append(best[1])
    assert len(set(perm)) == n, 'Non-bijective export perm!'

    probes = d['probe_tests']
    m = len(probes)
    max_corr = d['max_corrupt_per_channel']
    P = np.array([pt['probe'] for pt in probes], dtype=float)  # m x n
    Y = np.zeros((m, n), dtype=float)
    for j, pt in enumerate(probes):
        meas = pt['measured']
        for slot, ci in enumerate(perm):
            Y[j, ci] = meas[slot]

    # For each node u, solve binary adj row (n-1 vars) + fault indicators z (m vars)
    adj = [[0] * n for _ in range(n)]
    nv = (n - 1) + m
    c = np.zeros(nv)
    c[n - 1:] = 1.0
    integrality = np.ones(nv, dtype=int)
    bounds = Bounds(np.zeros(nv), np.ones(nv))
    for u in range(n):
        cols = [v for v in range(n) if v != u]
        Pu = P[:, cols]
        yu = Y[:, u]
        rows = []
        clb = []
        cub = []
        for j in range(m):
            Mj = float(abs(yu[j]) + np.sum(np.abs(Pu[j])) + 1.0)
            v1 = np.zeros(nv)
            v1[:n - 1] = Pu[j]
            v1[n - 1 + j] = -Mj
            rows.append(v1); clb.append(-np.inf); cub.append(float(yu[j]))
            v2 = np.zeros(nv)
            v2[:n - 1] = Pu[j]
            v2[n - 1 + j] = Mj
            rows.append(v2); clb.append(float(yu[j])); cub.append(np.inf)
        res = milp(c=c, integrality=integrality, bounds=bounds, constraints=LinearConstraint(np.array(rows), clb, cub))
        assert res.success, f'Network projection MILP failed for node {u}'
        sol = np.rint(res.x).astype(int)
        for idx_c, v in enumerate(cols):
            adj[u][v] = int(sol[idx_c])
    edges = []
    for u in range(n):
        for v in range(u + 1, n):
            assert adj[u][v] == adj[v][u], f'Asymmetric edge ({u},{v})!'
            if adj[u][v] == 1:
                edges.append(f'{nodes[u]}>{nodes[v]}')
    edges.sort()
    pstr = ','.join(str(x) for x in perm)
    return ','.join(edges) + '|' + pstr

def _gf2_solve_rows(rows_rhs, nvars):
    # rows_rhs: list of (mask, rhs_bit)
    pivots = {}
    for mask, rhs in rows_rhs:
        while mask:
            lsb = mask & -mask
            col = lsb.bit_length() - 1
            if col in pivots:
                pm, pr = pivots[col]
                mask ^= pm
                rhs ^= pr
            else:
                pivots[col] = (mask, rhs)
                break
        if mask == 0 and rhs != 0:
            return None
    if len(pivots) != nvars:
        return None
    sol_mask = 0
    for col in sorted(pivots.keys(), reverse=True):
        pm, pr = pivots[col]
        val = pr ^ ((pm & sol_mask).bit_count() & 1)
        if val:
            sol_mask |= (1 << col)
    return sol_mask

def solve_nonlinear_parity(rec):
    import random
    d = rec['observations'][0]['json']
    w = d['width']
    examples = d['examples']
    # Monomials of degree <= 2: constant (1), linear (8), quadratic (28) = 37
    monoms = [()]
    for i in range(w):
        monoms.append((i,))
    for i in range(w):
        for j in range(i + 1, w):
            monoms.append((i, j))
    nm = len(monoms)

    def feat_mask(x):
        m = 0
        for idx, mo in enumerate(monoms):
            if len(mo) == 0:
                m |= (1 << idx)
            elif len(mo) == 1:
                if (x >> mo[0]) & 1:
                    m |= (1 << idx)
            else:
                if ((x >> mo[0]) & 1) and ((x >> mo[1]) & 1):
                    m |= (1 << idx)
        return m

    ex_masks = [feat_mask(x) for x, _ in examples]
    all_masks = [feat_mask(x) for x in range(1 << w)]
    rng = random.Random(2026)

    func_masks = []
    for bit in range(w):
        ys = [(y >> bit) & 1 for _, y in examples]
        best = None
        for _ in range(3000):
            # Pick a full-rank subset of nm examples
            idxs = rng.sample(range(len(examples)), nm)
            sol = _gf2_solve_rows([(ex_masks[i], ys[i]) for i in idxs], nm)
            if sol is None:
                continue
            ok = sum(1 for i in range(len(examples)) if ((ex_masks[i] & sol).bit_count() & 1) == ys[i])
            if best is None or ok > best[0]:
                best = (ok, sol)
            if ok >= len(examples) - 20:
                # Re-solve on all inliers? Check if unique/high confidence
                inliers = [i for i in range(len(examples)) if ((ex_masks[i] & sol).bit_count() & 1) == ys[i]]
                if len(inliers) >= len(examples) - 25:
                    # Wait a tiny bit to be sure we got the true optimum
                    if ok == best[0] and ok >= len(examples) - 10:
                        break
        # Refine by checking against max inliers across 1000 more? If we already hit >= 180/195 it's exact
        func_masks.append(best[1])

    # Build permutation table 0..255
    sbox = [0] * (1 << w)
    for x in range(1 << w):
        xm = all_masks[x]
        y = 0
        for bit in range(w):
            if (xm & func_masks[bit]).bit_count() & 1:
                y |= (1 << bit)
        sbox[x] = y
    assert len(set(sbox)) == (1 << w), f'Non-bijective sbox! unique={len(set(sbox))}'
    inv = [0] * (1 << w)
    for x, y in enumerate(sbox):
        inv[y] = x
    msg = bytes(inv[c] for c in d['ciphertext']).decode('ascii')
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == d['crc32'], f'Nonlinear parity CRC mismatch: {msg!r}'
    return f'{msg}|{bytes(sbox).hex()}'


def solve_state_bus(rec):
    d = rec['observations'][0]['json']
    dec = {}
    for st, inp, out, nst in d['probes']:
        dec[(st, out)] = (inp, nst)
    st = 0
    out = []
    for o in d['target']:
        inp, st = dec[(st, o)]
        out.append(str(inp))
    ans = ''.join(out)
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'State bus SHA mismatch!'
    return ans

def solve_matching_vault(rec):
    lv = rec['observations'][0]['json']
    rv = rec['observations'][1]['json']
    cal = rv['calibration']
    w = len(cal[0][0])
    need = len(cal) - rv['calibration_faults']
    # Find for each right channel j: (canon_i, sign, offset)
    cands = []
    for j in range(w):
        row = []
        for ci in range(w):
            for sgn in (-1, 1):
                cnt = Counter(r[j] - sgn * l[ci] for l, r in cal)
                off, c = cnt.most_common(1)[0]
                row.append((c, ci, sgn, off))
        row.sort(reverse=True)
        cands.append(row)
    best_sc = -1
    best_map = None
    for combo in itertools.product(*(r[:2] for r in cands)):
        cis = [x[1] for x in combo]
        if len(set(cis)) != w:
            continue
        sc = sum(x[0] for x in combo)
        if sc > best_sc:
            best_sc = sc
            best_map = combo
    assert best_sc >= need * w
    # Transform right signatures back to canonical coordinates
    lrecs = sorted(lv['records'], key=lambda r: r['id'])
    rrecs = []
    for r in rv['records']:
        sig = [0] * w
        for j, (_, ci, sgn, off) in enumerate(best_map):
            sig[ci] = (r['signature'][j] - off) * sgn
        rrecs.append((r['id'], sig))
    # Build bipartite matchings where records agree on w - 1 channels (or all w)
    rf = rv['record_faults_per_signature']
    need_match = w - rf
    opts = []
    for lr in lrecs:
        lsig = lr['signature']
        ms = [rid for rid, rsig in rrecs if sum(1 for i in range(w) if lsig[i] == rsig[i]) >= need_match]
        opts.append(ms)
    # Solve unique bipartite matching
    used = set()
    res = [None] * len(lrecs)
    order = sorted(range(len(lrecs)), key=lambda i: len(opts[i]))
    def bt(k):
        if k == len(order): return True
        i = order[k]
        for rid in opts[i]:
            if rid in used: continue
            used.add(rid); res[i] = rid
            if bt(k + 1): return True
            res[i] = None; used.remove(rid)
        return False
    assert bt(0), 'Matching vault failed!'
    return ','.join(f'{lrecs[i]["id"]}:{res[i]}' for i in range(len(lrecs)))


def solve_triangular_function(rec):
    d = rec['observations'][0]['json']
    w = d['width']
    probes = d['probes']
    target = d['target']
    target_sha = d['answer_sha256']

    # For each bit i, find (lin_mask, quad_pair) where:
    # y_i = x_i ^ ((feat_i(x) & lin_mask) parity) ^ (x_a & x_b)
    # where feat_i(x) has bit 0 = 1 (const), bits 1..i = x_0..x_{i-1}
    base_feats = [((x & ((1 << w) - 1)) << 1) | 1 for x, _ in probes]
    models = []
    for i in range(w):
        nv = 1 + i
        fmask = (1 << nv) - 1
        pairs = [None] if i < 2 else [(a, b) for a in range(i) for b in range(a + 1, i)]
        found = None
        for pr in pairs:
            if pr is None:
                rows_rhs = [(base_feats[k] & fmask, ((y >> i) ^ (x >> i)) & 1) for k, (x, y) in enumerate(probes)]
            else:
                a, b = pr
                rows_rhs = [(base_feats[k] & fmask, (((y >> i) ^ (x >> i)) ^ (((x >> a) & 1) & ((x >> b) & 1))) & 1) for k, (x, y) in enumerate(probes)]
            sol = _gf2_solve_rows(rows_rhs, nv)
            if sol is not None:
                found = (sol, pr)
                break
        assert found is not None, f'Triangular bit {i} failed!'
        models.append(found)

    # Invert target words bit by bit
    out = bytearray()
    for y in target:
        x = 0
        for i in range(w):
            lmask, pr = models[i]
            fval = ((x << 1) | 1) & ((1 << (1 + i)) - 1)
            rhs = ((y >> i) & 1) ^ ((fval & lmask).bit_count() & 1)
            if pr is not None:
                a, b = pr
                rhs ^= ((x >> a) & 1) & ((x >> b) & 1)
            if rhs:
                x |= (1 << i)
        out.extend(x.to_bytes(3, 'little'))
    ans = out.rstrip(b'\x00').decode('ascii')
    if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
        return ans
    raise RuntimeError(f'Triangular SHA mismatch: {ans!r}')

def solve_reversible_loom(rec):
    d = rec['observations'][0]['json']
    W = d['width']
    mask = (1 << W) - 1
    cals = d['calibration']

    def rotl(v, r):
        r %= W
        if r == 0: return v
        return ((v << r) | (v >> (W - r))) & mask

    def rotr(v, r):
        r %= W
        if r == 0: return v
        return ((v >> r) | (v << (W - r))) & mask

    def step_F(row, rule):
        out = 0
        for i in range(W):
            left = (row >> ((i - 1) % W)) & 1
            ctr = (row >> i) & 1
            right = (row >> ((i + 1) % W)) & 1
            idx = (left << 2) | (ctr << 1) | right
            if (rule >> idx) & 1:
                out |= (1 << i)
        return out

    def evolve(a, b, steps, rule):
        for _ in range(steps):
            a, b = b, a ^ step_F(b, rule)
        return a, b

    def rewind(a, b, steps, rule):
        for _ in range(steps):
            a, b = b ^ step_F(a, rule), a
        return a, b

    c0 = min(cals, key=lambda c: c['steps'])
    found = None
    for rule in range(256):
        a0, b0 = evolve(c0['initial'][0], c0['initial'][1], c0['steps'], rule)
        for r in range(W):
            if rotl(a0, r) == c0['exported'][0] and rotl(b0, r) == c0['exported'][1]:
                # Verify on all calibration rows
                ok = True
                for cal in cals:
                    ac, bc = evolve(cal['initial'][0], cal['initial'][1], cal['steps'], rule)
                    if rotl(ac, r) != cal['exported'][0] or rotl(bc, r) != cal['exported'][1]:
                        ok = False
                        break
                if ok:
                    found = (rule, r)
                    break
        if found is not None:
            break
    assert found is not None, 'Reversible loom rule/rot not found!'
    rule, r = found
    ta = rotr(d['exported_terminal'][0], r)
    tb = rotr(d['exported_terminal'][1], r)
    ia, ib = rewind(ta, tb, d['main_steps'], rule)
    return f'{rule},{r},{ia},{ib}'


def solve_quiet_carrier(rec):
    import base64
    import numpy as np
    obs = rec['observations']
    cap = np.frombuffer(base64.b64decode(obs[0]['base64']), dtype='<i2').astype(float)
    pil = np.frombuffer(base64.b64decode(obs[1]['base64']), dtype='<i2').astype(float)
    rc = obs[2]['json']
    sync_bits = [int(c) for c in rc['sync']]
    sync_pm = [1 if b else -1 for b in sync_bits]
    s_lo, s_hi = rc['start_interval']
    pbytes = rc['payload_bytes']
    n_cw = pbytes * 2
    n_data_bits = n_cw * 7
    total_bits = len(sync_bits) + n_data_bits
    codewords = [_hamming74_encode(n) for n in range(16)]

    # Infer (base, extra_period) from pilot
    psigns = np.sign(pil)
    best_timing = None
    for base in rc['base_candidates']:
        for ep in rc['extra_period_candidates']:
            pos = 0
            chip = 1
            ok = True
            while pos < len(psigns):
                dur = base + (1 if chip % ep == 0 else 0)
                if pos + dur > len(psigns):
                    break
                expect = 1 if (chip % 2 == 1) else -1
                if not np.all(psigns[pos:pos + dur] == expect):
                    ok = False
                    break
                pos += dur
                chip += 1
            if ok and pos >= len(psigns) - base:
                best_timing = (base, ep)
                break
        if best_timing is not None:
            break
    assert best_timing is not None, 'Pilot timing not inferred!'
    base, ep = best_timing

    # Precompute chip start offsets and durations relative to frame start
    # Total chips = total_bits * 31
    clen = len(rc['chip_candidates'][0])
    total_chips = total_bits * clen
    chip_durs = np.array([base + (1 if (i + 1) % ep == 0 else 0) for i in range(total_chips)], dtype=int)
    chip_offs = np.empty(total_chips, dtype=int)
    chip_offs[0] = 0
    np.cumsum(chip_durs[:-1], out=chip_offs[1:])
    frame_len = int(chip_offs[-1] + chip_durs[-1])

    # Precompute per-sample chip sum helper for fast sync scan
    # For each start, build chip values only for the sync bits (16 * 31 = 496 chips)
    sync_chips_n = len(sync_bits) * clen
    sync_offs = chip_offs[:sync_chips_n]
    sync_durs = chip_durs[:sync_chips_n]
    cands = [np.array(cc, dtype=float) for cc in rc['chip_candidates']]
    sync_templates = [np.concatenate([cc * s for s in sync_pm]) for cc in cands]

    max_st = min(s_hi, len(cap) - frame_len)
    # Build prefix sum of cap for O(1) chip sums
    pref = np.concatenate([[0.0], np.cumsum(cap)])

    # Rank (cc_idx, st) by |dot(chip_sums, sync_template)|
    scored = []
    for st in range(s_lo, max_st + 1):
        cs = pref[st + sync_offs + sync_durs] - pref[st + sync_offs]
        for ci, tmpl in enumerate(sync_templates):
            val = float(np.dot(cs, tmpl))
            scored.append((abs(val), 1 if val >= 0 else -1, ci, st))
    scored.sort(reverse=True)

    # Check top candidates until CRC32 matches!
    for _, pol, ci, st in scored[:20]:
        cc = cands[ci] * pol
        # Despread data bits
        data_cs = pref[st + chip_offs[sync_chips_n:] + chip_durs[sync_chips_n:]] - pref[st + chip_offs[sync_chips_n:]]
        data_cs = data_cs.reshape(n_data_bits, clen)
        dots = data_cs @ cc
        raw_bits = (dots >= 0).astype(int)
        # Deinterleave column-major: raw_bits[bpos * n_cw + cw_idx]
        nibbles = []
        for cw_idx in range(n_cw):
            word = [int(raw_bits[bpos * n_cw + cw_idx]) for bpos in range(7)]
            best_n = min(range(16), key=lambda nib: sum(1 for k in range(7) if codewords[nib][k] != word[k]))
            nibbles.append(best_n)
        raw_bytes = bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(pbytes))
        msg_bytes = raw_bytes[:-4]
        crc_got = struct.unpack_from('!I', raw_bytes, pbytes - 4)[0]
        if (zlib.crc32(msg_bytes) & 0xffffffff) == crc_got:
            try:
                return msg_bytes.decode('ascii')
            except UnicodeDecodeError:
                pass
    raise RuntimeError('Quiet carrier decode failed!')

def solve_adjacent_powers(rec):
    d = rec['observations'][0]['json']
    inv = {}
    for x, pk, pk1 in d['probes']:
        inv[pk1] = pk
    ans = ','.join(str(inv[t]) for t in d['target'])
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Adjacent powers SHA mismatch!'
    return ans


def solve_balanced_severance(rec):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    d = rec['observations'][0]['json']
    n = d['vertices']
    lsz = d['left_size']
    edges = d['edges']
    ne = len(edges)
    nv = n + ne
    c = np.zeros(nv)
    for e_idx, (u, v, w) in enumerate(edges):
        c[n + e_idx] = float(w)
    lb = np.zeros(nv)
    ub = np.ones(nv)
    lb[0] = 1.0  # vertex 0 on left
    bounds = Bounds(lb, ub)
    integrality = np.ones(nv, dtype=int)
    rows = []
    clb = []
    cub = []
    # sum x[v] == left_size
    r = np.zeros(nv); r[:n] = 1.0
    rows.append(r); clb.append(float(lsz)); cub.append(float(lsz))
    # Quotas
    for q in d['quotas']:
        r = np.zeros(nv)
        for v in q['vertices']:
            r[v] = 1.0
        rows.append(r); clb.append(float(q['left_count'])); cub.append(float(q['left_count']))
    # Cut edges: y_e >= x_u - x_v, y_e >= x_v - x_u
    for e_idx, (u, v, w) in enumerate(edges):
        r1 = np.zeros(nv); r1[u] = 1.0; r1[v] = -1.0; r1[n + e_idx] = -1.0
        rows.append(r1); clb.append(-np.inf); cub.append(0.0)
        r2 = np.zeros(nv); r2[v] = 1.0; r2[u] = -1.0; r2[n + e_idx] = -1.0
        rows.append(r2); clb.append(-np.inf); cub.append(0.0)
    res = milp(c=c, integrality=integrality, bounds=bounds, constraints=LinearConstraint(np.array(rows), clb, cub))
    assert res.success, f'Balanced severance MILP failed: {res.message}'
    sol = np.rint(res.x).astype(int)
    left = [v for v in range(n) if sol[v] == 1]
    cut = sum(w for u, v, w in edges if sol[u] != sol[v])
    return f'{cut}|' + ','.join(str(v) for v in left)

def solve_anonymous_erasure_rows(rec):
    d = rec['observations'][0]['json']
    p = d['p']
    lane_x = {lane: x for lane, x in d['lane_calibration']}
    stripes = {}
    for stripe, lane, val in d['packets']:
        stripes.setdefault(stripe, []).append((lane_x[lane], val))
    out = bytearray()
    for s in sorted(stripes):
        pts = stripes[s][:6]
        A = [[pow(x, j, p) for j in range(6)] for x, _ in pts]
        b = [y % p for _, y in pts]
        coeffs = _solve_mod_p(A, b, p)
        out.extend(coeffs)
    ans = out.decode('ascii')
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Anonymous erasure SHA mismatch!'
    return ans


def solve_last_logbook(rec):
    am = rec['observations'][0]['json']
    hd = rec['observations'][1]['json']
    ob = rec['observations'][2]['json']

    # Step 1: infer constant clock offset for amber & obsidian: trusted = raw + offset
    offsets = {}
    for med in ('amber', 'obsidian'):
        cnt = Counter(row['trusted'] - row['raw'] for row in hd['clock_calibration'] if row['medium'] == med)
        offsets[med] = cnt.most_common(1)[0][0]

    # Index fragments by corrected timestamp
    am_by_t = {}
    for f in am['fragments']:
        am_by_t.setdefault(f['raw_time'] + offsets['amber'], []).append(f['fragment'])
    ob_by_t = {}
    for f in ob['fragments']:
        ob_by_t.setdefault(f['raw_time'] + offsets['obsidian'], []).append(f['fragment'])

    # Walk backwards from terminal? Better: index headers by digest, walk backwards solving ONLY headers on the chain!
    by_digest = {}
    for h in hd['headers']:
        by_digest.setdefault(h['digest'], []).append(h)
    genesis = hd['genesis']

    def walk(cur_d, expect_seq):
        if cur_d == genesis:
            return [] if expect_seq == -1 else None
        for h in by_digest.get(cur_d, ()):
            if h['sequence'] != expect_seq:
                continue
            t0 = h['time']
            am_cands = [fr for dt in range(-2, 3) for fr in am_by_t.get(t0 + dt, ())]
            ob_cands = [fr for dt in range(-2, 3) for fr in ob_by_t.get(t0 + dt, ())]
            found_p = None
            prefix = f"{h['id']}|{h['sequence']}|{t0}|"
            suffix = f"|{h['parent']}"
            for af in am_cands:
                for of in ob_cands:
                    pl = af + of
                    if hashlib.sha256((prefix + pl + suffix).encode('utf-8')).hexdigest() == cur_d:
                        found_p = pl
                        break
                if found_p is not None:
                    break
            if found_p is None:
                continue
            rest = walk(h['parent'], expect_seq - 1)
            if rest is not None:
                return [(h['sequence'], h['id'], found_p)] + rest
        return None

    chain = walk(hd['terminal'], hd['records'] - 1)
    assert chain is not None, 'No valid logbook chain found!' 
    chain.reverse()
    assert len(chain) == hd['records']
    ids_str = ','.join(x[1] for x in chain)
    psha = hashlib.sha256(''.join(x[2] for x in chain).encode('utf-8')).hexdigest()
    return f'{ids_str}|{psha}'

def solve_composite_register(rec):
    import random
    d = rec['observations'][0]['json']
    p = d['p']
    probes = d['probes']
    n = len(probes[0][0])
    target_sha = d['answer_sha256']
    rng = random.Random(61)
    # Solve each output row r independently: y_r = A_r . x + b_r mod p
    A_mat = []
    b_vec = []
    for r in range(n):
        found = None
        for _ in range(1000):
            sub = rng.sample(probes, n + 1)
            M = [x + [1] for x, _ in sub]
            rhs = [y[r] for _, y in sub]
            try:
                sol = _solve_mod_p(M, rhs, p)
            except AssertionError:
                continue
            ok = sum(1 for x, y in probes if (sum(sol[c] * x[c] for c in range(n)) + sol[n]) % p == y[r] % p)
            if ok >= len(probes) - 5:
                found = sol
                break
        assert found is not None, f'Composite register row {r} failed!'
        A_mat.append(found[:n])
        b_vec.append(found[n])
    out = bytearray()
    for tvec in d['target']:
        rhs = [(tvec[i] - b_vec[i]) % p for i in range(n)]
        x = _solve_mod_p(A_mat, rhs, p)
        out.extend(x)
    ans = out.rstrip(b'\x00').decode('ascii')
    if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
        return ans
    raise RuntimeError(f'Composite register SHA mismatch: {ans!r}')


def solve_residue_mirror(rec):
    d = rec['observations'][0]['json']
    target_sha = d['answer_sha256']
    x = 0
    m = 1
    for p, s, prod, a, b, qtag, ctag in d['rows']:
        disc = (s * s - 4 * prod) % p
        sq = _tonelli_shanks(disc, p)
        assert sq is not None
        inv2 = pow(2, -1, p)
        r1 = ((s + sq) * inv2) % p
        r2 = ((s - sq) * inv2) % p
        chosen = None
        for r in (r1, r2):
            if (a * r * r + b * r) % p == qtag % p and (r * r * r + 3 * r + 5) % p == ctag % p:
                chosen = r
                break
        assert chosen is not None, f'No root matched for p={p}'
        inv = pow(m, -1, p)
        t = ((chosen - x) * inv) % p
        x += m * t
        m *= p
    ans = str(x)
    assert hashlib.sha256(ans.encode()).hexdigest() == target_sha, f'Residue mirror SHA mismatch: {ans}'
    return ans

def solve_sable_grammar(rec):
    import os
    d = rec['observations'][0]['json']
    examples = d['examples']
    queries = d['queries']

    def lcp(strs):
        return os.path.commonprefix(strs)
    def lcs(strs):
        return os.path.commonprefix([s[::-1] for s in strs])[::-1]

    # Step 1: discover word order per tense & affix signatures from unambiguous examples
    # First group words by tense; find which position is always verb (common affix across same tense)
    by_tense = {}
    for ex in examples:
        words = ex['utterance'].split()
        g = ex['gloss']
        by_tense.setdefault(g[5], []).append((words, g))

    tense_order = {}  # tense -> [pos_subj, pos_verb, pos_obj]
    verb_aff = {}     # tense -> (pref, suff)
    role_words = {('subj', 'one'): [], ('subj', 'many'): [], ('obj', 'one'): [], ('obj', 'many'): []}
    verb_words = {}   # verb_gloss -> set of stems

    # Find verb position in each tense: highest max(len(lcp), len(lcs)) among the 3 positions
    for tense, items in by_tense.items():
        pos_words = [[w[i] for w, _ in items] for i in range(3)]
        scores = []
        for i in range(3):
            p = lcp(pos_words[i])
            s = lcs(pos_words[i])
            scores.append((len(p) + len(s), i, p, s))
        scores.sort(reverse=True)
        # Wait: subj and obj also share prefixes/suffixes, so identify verb by checking
        # which position changes ONLY with tense (or check stem sharing with nouns across positions)
        # Actually across all examples in the same tense, verb position has NO number variation!
        # So for a single tense, let's check which position has consistent (pref, suff) across ALL rows of that tense!
        vpos = None
        for i in range(3):
            p = lcp(pos_words[i])
            s = lcs(pos_words[i])
            # Count distinct values of word[len(p):len(word)-len(s)] vs unique glosses of (subj, verb, obj)
            n_g_v = len({g[2] for _, g in items if g[2] != '?'})
            n_g_s = len({(g[0], g[1]) for _, g in items if g[0] != '?'})
            n_g_o = len({(g[3], g[4]) for _, g in items if g[3] != '?'})
            stems = {w[len(p):len(w)-len(s) if len(s) else len(w)] for w in pos_words[i]}
            if abs(len(stems) - n_g_v) <= 2 and (len(p) + len(s)) >= 1:
                vpos = i
                verb_aff[tense] = (p, s)
                break
        assert vpos is not None, f'Verb position not found for tense {tense}'
        rem = [i for i in range(3) if i != vpos]
        # Distinguish subj vs obj position by checking which correlates with g[0],g[1] vs g[3],g[4]
        p0, s0 = lcp(pos_words[rem[0]]), lcs(pos_words[rem[0]])
        # Check how many distinct words correspond to fixed (g[0], g[1])
        m_as_subj = {}
        for w, g in items:
            if g[0] == '?': continue
            m_as_subj.setdefault((g[0], g[1]), set()).add(w[rem[0]])
        avg_subj = sum(len(v) for v in m_as_subj.values()) / max(1, len(m_as_subj))
        m_as_obj = {}
        for w, g in items:
            if g[3] == '?': continue
            m_as_obj.setdefault((g[3], g[4]), set()).add(w[rem[0]])
        avg_obj = sum(len(v) for v in m_as_obj.values()) / max(1, len(m_as_obj))
        if avg_subj <= avg_obj:
            spos, opos = rem[0], rem[1]
        else:
            spos, opos = rem[1], rem[0]
        tense_order[tense] = (spos, vpos, opos)
        for w, g in items:
            if g[0] != '?':
                role_words[('subj', g[1])].append((w[spos], g[0]))
            if g[3] != '?':
                role_words[('obj', g[4])].append((w[opos], g[3]))
            if g[2] != '?':
                vp, vs = verb_aff[tense]
                st = w[vpos][len(vp):len(w[vpos])-len(vs) if vs else len(w[vpos])]
                verb_words.setdefault(g[2], set()).add(st)

    # Infer noun affixes for each (role, number)
    noun_aff = {}
    for key, pairs in role_words.items():
        ws = [w for w, _ in pairs]
        p = lcp(ws)
        s = lcs(ws)
        noun_aff[key] = (p, s)

    # Build stem -> noun gloss dictionary (including separate (gloss, num) -> stem and stem -> gloss for irregular plurals!)
    stem_to_noun = {}
    noun_num_to_stem = {}
    for key, pairs in role_words.items():
        role, num = key
        p, s = noun_aff[key]
        for w, g in pairs:
            st = w[len(p):len(w)-len(s) if s else len(w)]
            if st in stem_to_noun:
                # Prefer consistent mapping
                pass
            stem_to_noun.setdefault(st, Counter())[g] += 1
            noun_num_to_stem[(g, num)] = st
    stem_to_noun = {st: cnt.most_common(1)[0][0] for st, cnt in stem_to_noun.items()}

    # Build stem -> verb gloss
    stem_to_verb = {}
    for g, sts in verb_words.items():
        for st in sts:
            stem_to_verb[st] = g

    # Decode queries
    def match_noun(word, role):
        # Try matching (pref, suff) for 'one' and 'many'
        cands = []
        for num in ('one', 'many'):
            p, s = noun_aff[(role, num)]
            if word.startswith(p) and (not s or word.endswith(s)) and len(word) > len(p) + len(s):
                st = word[len(p):len(word)-len(s) if s else len(word)]
                if st in stem_to_noun:
                    cands.append((stem_to_noun[st], num, len(p) + len(s)))
        cands.sort(key=lambda x: -x[2])
        if cands:
            return cands[0][0], cands[0][1]
        return None

    def match_verb(word):
        cands = []
        for tense, (vp, vs) in verb_aff.items():
            if word.startswith(vp) and (not vs or word.endswith(vs)) and len(word) > len(vp) + len(vs):
                st = word[len(vp):len(word)-len(vs) if vs else len(word)]
                if st in stem_to_verb:
                    cands.append((stem_to_verb[st], tense, len(vp) + len(vs)))
        cands.sort(key=lambda x: -x[2])
        if cands:
            return cands[0][0], cands[0][1]
        return None

    out = []
    for q in queries:
        ws = q.split()
        # Identify tense from the unique position matching a verb affix/stem
        found = None
        for tense, (spos, vpos, opos) in tense_order.items():
            vp, vs = verb_aff[tense]
            vw = ws[vpos]
            if not (vw.startswith(vp) and (not vs or vw.endswith(vs)) and len(vw) > len(vp) + len(vs)):
                continue
            vst = vw[len(vp):len(vw)-len(vs) if vs else len(vw)]
            if vst not in stem_to_verb:
                continue
            vg = stem_to_verb[vst]
            sn = match_noun(ws[spos], 'subj')
            on = match_noun(ws[opos], 'obj')
            if sn is not None and on is not None:
                found = f'{sn[0]}-{sn[1]}-{vg}-{on[0]}-{on[1]}-{tense}'
                break
        assert found is not None, f'Could not parse query: {q}'
        out.append(found.lower())
    return '|'.join(out)


def _revcomp(s):
    return s.translate(str.maketrans('ACGT', 'TGCA'))[::-1]

def solve_circular_bloom(rec):
    pr = rec['observations'][0]['json']
    sr = rec['observations'][1]['json']
    L = sr['length']
    k = sr['k']
    depth = sr['nominal_depth']
    anchor = sr['anchor']
    bridges = pr['bridges']

    # Count canonical k-mers
    cnt = Counter()
    for r in sr['reads']:
        rc = _revcomp(r)
        cnt[r if r < rc else rc] += 1

    # Retain genuine canonical k-mers with inferred multiplicity >= 1
    mult = {}
    for ck, c in cnt.items():
        m = int(round(c / depth))
        if m >= 1:
            mult[ck] = m
    assert sum(mult.values()) == L, f'Total mult {sum(mult.values())} != {L}'

    # Build undirected-pair Eulerian orientation starting at anchor!
    # In the compacted double-stranded de Bruijn graph, each canonical k-mer can be traversed
    # as either forward or revcomp, total times == mult[ck].
    # Start at anchor, compact linear paths greedily when unique next edge exists!
    def canon(s):
        rc = _revcomp(s)
        return s if s < rc else rc

    # Map (k-1)-mer prefix -> list of k-mers in mult (both orientations)
    by_pref = {}
    for ck in mult:
        for orient in (ck, _revcomp(ck)):
            by_pref.setdefault(orient[:-1], []).append(orient)

    # Check bridges helper on complete sequence seq of length L
    def check_bridges(seq):
        dbl = seq + seq
        pos_map = {}
        for i in range(L):
            km = dbl[i:i + k]
            pos_map.setdefault(km, []).append(i)
        for br in bridges:
            l, r, d = br['left'], br['right'], br['start_distance']
            ok = False
            # Forward
            for pl in pos_map.get(l, ()):
                if dbl[(pl + d):(pl + d + k)] == r:
                    ok = True; break
            if not ok:
                # Reverse-complemented and swapped
                rl, rr = _revcomp(r), _revcomp(l)
                for pl in pos_map.get(rl, ()):
                    if dbl[(pl + d):(pl + d + k)] == rr:
                        ok = True; break
            if not ok:
                return False
        return True

    # DFS with forced-move (single available next edge) optimization
    rem = dict(mult)
    ac = canon(anchor)
    rem[ac] -= 1
    found = [None]

    def dfs(seq_chars, cur_kmer):
        if found[0] is not None:
            return
        steps = len(seq_chars) - k + 1
        if steps == L:
            # Must close back to anchor
            if cur_kmer[1:] == anchor[:-1]:
                seq = ''.join(seq_chars[:L])
                if check_bridges(seq):
                    found[0] = seq
            return
        # Available next k-mers starting with cur_kmer[1:]
        suf = cur_kmer[1:]
        cands = []
        for nk in by_pref.get(suf, ()):
            cn = canon(nk)
            if rem[cn] > 0:
                cands.append((nk, cn))
        if not cands:
            return
        # Fast-forward chain of forced moves
        added = []
        used_cns = []
        while len(cands) == 1 and len(seq_chars) - k + 1 < L:
            nk, cn = cands[0]
            rem[cn] -= 1
            used_cns.append(cn)
            seq_chars.append(nk[-1])
            added.append(1)
            cur_kmer = nk
            suf = cur_kmer[1:]
            cands = []
            for nk2 in by_pref.get(suf, ()):
                cn2 = canon(nk2)
                if rem[cn2] > 0:
                    cands.append((nk2, cn2))
        if len(seq_chars) - k + 1 == L:
            if cur_kmer[1:] == anchor[:-1]:
                seq = ''.join(seq_chars[:L])
                if check_bridges(seq):
                    found[0] = seq
        elif cands:
            for nk, cn in cands:
                rem[cn] -= 1
                seq_chars.append(nk[-1])
                dfs(seq_chars, nk)
                seq_chars.pop()
                rem[cn] += 1
                if found[0] is not None:
                    break
        # Undo forced moves
        for cn in reversed(used_cns):
            rem[cn] += 1
            seq_chars.pop()

    dfs(list(anchor), anchor)
    assert found[0] is not None, 'Circular bloom assembly failed!'
    return found[0]

def solve_black_pendulum(rec):
    d_json = rec['observations'][0]['json']
    impulses = d_json['impulses']
    T = len(impulses)
    fx = d_json['final_position']
    fv_lo, fv_hi = d_json['final_velocity_bounds']
    ix_lo, ix_hi = d_json['initial_x_bounds']
    iv_lo, iv_hi = d_json['initial_v_bounds']
    divs = d_json['divisors']
    shifts = d_json['clock_shifts']
    gains = d_json['gain_options']
    b_lo, b_hi = d_json['bias_bounds']
    corrupt_n = d_json['corrupt_count']
    readings = d_json['readings']
    need = len(readings) - corrupt_n

    # Note: tick t updates v = v + impulse[t] - x//d; x = x + v
    # Check indexing: after update t (0-indexed), x_after[t] is recorded!
    # Rewind from (x=fx, v=fv) after tick T-1 back to initial (x0, v0) before tick 0
    for div in range(divs[0], divs[1] + 1):
        for fv in range(fv_lo, fv_hi + 1):
            x = fx
            v = fv
            xs = [0] * T
            for t in range(T - 1, -1, -1):
                xs[t] = x
                x_prev = x - v
                v_prev = v - impulses[t] + (x_prev // div)
                x = x_prev
                v = v_prev
            if not (ix_lo <= x <= ix_hi and iv_lo <= v <= iv_hi):
                continue
            ix, iv = x, v
            for sh in range(shifts[0], shifts[1] + 1):
                # Verify all readings ticks+sh are in range 0..T-1 (or -1 for initial)
                ok_range = True
                for r in readings:
                    ti = r['tick'] + sh
                    if not (0 <= ti < T):
                        ok_range = False
                        break
                if not ok_range:
                    continue
                for g in gains:
                    cnt = Counter(r['sensor'] - g * xs[r['tick'] + sh] for r in readings)
                    b, c = cnt.most_common(1)[0]
                    if c == need and b_lo <= b <= b_hi:
                        bad = sorted(r['tick'] for r in readings if g * xs[r['tick'] + sh] + b != r['sensor'])
                        if len(bad) == corrupt_n:
                            return f'{ix},{iv},{div},{fv},{sh},{g},{b}|' + ','.join(str(t) for t in bad)
    raise RuntimeError('Black pendulum not solved!')


def solve_mixed_radix(rec):
    d = rec['observations'][0]['json']
    bases = d['bases']
    nb = len(bases)
    def to_digits(val):
        digs = []
        v = val
        for b in bases:
            digs.append(v % b)
            v //= b
        return digs
    canon_probes = [(to_digits(val), exp) for val, exp in d['probes']]
    perm = []
    for slot in range(nb):
        cands = [ci for ci in range(nb) if all(exp[slot] == cp[ci] for cp, exp in canon_probes)]
        assert len(cands) >= 1
        perm.append(cands)
    # Solve unique bijection
    used = set()
    chosen = [None] * nb
    order = sorted(range(nb), key=lambda s: len(perm[s]))
    def bt(k):
        if k == nb: return True
        s = order[k]
        for ci in perm[s]:
            if ci in used: continue
            used.add(ci); chosen[s] = ci
            if bt(k + 1): return True
            chosen[s] = None; used.remove(ci)
        return False
    assert bt(0), 'Mixed radix perm failed!'
    digs = [0] * nb
    for slot, ci in enumerate(chosen):
        digs[ci] = d['target'][slot]
    val = 0
    mult = 1
    for i in range(nb):
        val += digs[i] * mult
        mult *= bases[i]
    ans = str(val)
    if 'answer_sha256' in d:
        assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Mixed radix SHA mismatch!'
    return ans

def solve_subset_transcript(rec):
    d = rec['observations'][0]['json']
    weights = d['weights']
    target_sum = d['sum']
    target_chk = d['check']
    target_sha = d['answer_sha256']
    n = len(weights)
    mid = n // 2
    cubes = [(i + 1) ** 3 for i in range(n)]
    # Left half: map (cnt, sum_w, sum_c) -> mask
    left = {}
    def gen_left(i, cnt, sw, sc, mask):
        if cnt > 15:
            return
        if i == mid:
            left[(cnt, sw, sc)] = mask
            return
        gen_left(i + 1, cnt, sw, sc, mask)
        gen_left(i + 1, cnt + 1, sw + weights[i], sc + cubes[i], mask | (1 << i))
    gen_left(0, 0, 0, 0, 0)

    found = [None]
    def gen_right(i, cnt, sw, sc, mask):
        if found[0] is not None or cnt > 15:
            return
        if i == n:
            key = (15 - cnt, target_sum - sw, target_chk - sc)
            if key in left:
                full = left[key] | mask
                idxs = [k for k in range(n) if (full >> k) & 1]
                ans = ','.join(str(k) for k in idxs)
                if hashlib.sha256(ans.encode()).hexdigest() == target_sha:
                    found[0] = ans
            return
        gen_right(i + 1, cnt, sw, sc, mask)
        gen_right(i + 1, cnt + 1, sw + weights[i], sc + cubes[i], mask | (1 << i))
    gen_right(mid, 0, 0, 0, 0)
    assert found[0] is not None, 'Subset transcript not found!'
    return found[0]


def solve_trajectory_forge(rec):
    d = rec['observations'][0]['json']
    x0, y0 = d['anchored_position']
    vlo, vhi = d['velocity_bounds']
    alo, ahi = d['acceleration_bounds']
    frames = d['frames']
    pts_sets = [{(p[0], p[1]) for p in fr['points']} for fr in frames]
    ticks = [fr['tick'] for fr in frames]
    # Check x-axis and y-axis candidates separately
    xs_sets = [{p[0] for p in fr['points']} for fr in frames]
    ys_sets = [{p[1] for p in fr['points']} for fr in frames]
    x_cands = []
    for vx in range(vlo, vhi + 1):
        for ax in range(alo, ahi + 1):
            if all((x0 + vx * t + ax * t * (t - 1) // 2) in xs_sets[i] for i, t in enumerate(ticks)):
                x_cands.append((vx, ax))
    y_cands = []
    for vy in range(vlo, vhi + 1):
        for ay in range(alo, ahi + 1):
            if all((y0 + vy * t + ay * t * (t - 1) // 2) in ys_sets[i] for i, t in enumerate(ticks)):
                y_cands.append((vy, ay))
    hits = []
    for vx, ax in x_cands:
        for vy, ay in y_cands:
            coords = [(x0 + vx * t + ax * t * (t - 1) // 2, y0 + vy * t + ay * t * (t - 1) // 2) for t in ticks]
            if all(coords[i] in pts_sets[i] for i in range(len(ticks))):
                hits.append((vx, vy, ax, ay, coords))
    assert len(hits) == 1, f'Expected 1 trajectory, got {len(hits)}'
    vx, vy, ax, ay, coords = hits[0]
    cstr = ';'.join(f'{x},{y}' for x, y in coords)
    return f'{x0},{y0},{vx},{vy},{ax},{ay}|{cstr}'

def solve_stripe_morgue(rec):
    import base64
    card = None
    groups = {}
    for obs in rec['observations']:
        name = obs['name']
        if name == 'rack-card.json':
            card = obs['json']
        else:
            sid = name.split('/')[-1][:-4]
            raw = base64.b64decode(obs['base64'])
            tlen = card['classification_tag_bytes']
            tag = raw[:tlen].decode('ascii')
            x = raw[tlen]
            cols = card['value_columns']
            vals = list(struct.unpack_from(f'>{cols}H', raw, tlen + 1))
            groups.setdefault(tag, []).append((sid, x, vals))
    p = card['field']
    deg = card['degree']
    nunk = deg + 1
    corrupt_n = card['corrupt_per_group']
    cols = card['value_columns']
    chunks = {}
    bad_ids = []
    for tag, shards in sorted(groups.items()):
        m = len(shards)
        need = m - corrupt_n
        found = None
        for skip in itertools.combinations(range(m), corrupt_n):
            skip_set = set(skip)
            good = [shards[i] for i in range(m) if i not in skip_set]
            # Solve col 0 on first nunk good shards
            sub = good[:nunk]
            A = [[pow(s[1], j, p) for j in range(nunk)] for s in sub]
            b0 = [s[2][0] % p for s in sub]
            try:
                c0 = _solve_mod_p(A, b0, p)
            except AssertionError:
                continue
            if not all(_poly_eval(c0, s[1], p) == s[2][0] % p for s in good):
                continue
            # Solve all 20 columns and verify all good shards match
            coeff_rows = [c0]
            ok = True
            for col in range(1, cols):
                bc = [s[2][col] % p for s in sub]
                cc = _solve_mod_p(A, bc, p)
                if not all(_poly_eval(cc, s[1], p) == s[2][col] % p for s in good):
                    ok = False; break
                coeff_rows.append(cc)
            if ok:
                # Reconstruct bytes: 8 rows of 20 bytes, constant first
                raw = bytearray()
                for row in range(nunk):
                    for col in range(cols):
                        raw.append(coeff_rows[col][row])
                cidx = raw[0]
                clen = raw[1]
                msg = bytes(raw[2:2 + clen])
                crc_got = struct.unpack_from('>I', raw, 2 + clen)[0]
                if (zlib.crc32(bytes(raw[:2 + clen])) & 0xffffffff) == crc_got:
                    found = (cidx, msg.decode('ascii'), [shards[i][0] for i in skip])
                    break
        assert found is not None, f'Stripe group {tag} failed!'
        chunks[found[0]] = found[1]
        bad_ids.extend(found[2])
    bad_ids.sort()
    text = ''.join(chunks[i] for i in sorted(chunks))
    return f'{text}|' + ','.join(bad_ids)


def solve_projective_alphabet(rec):
    import random
    d = rec['observations'][0]['json']
    p = d['p']
    probes = d['probes']
    target = d['target']
    target_sha = d['answer_sha256']
    need = len(probes) - 9

    def mobius(a, b, c, dd, x):
        if x == p:
            return p if c == 0 else (a * pow(c, -1, p)) % p
        num = (a * x + b) % p
        den = (c * x + dd) % p
        if den == 0:
            return p
        return (num * pow(den, -1, p)) % p

    # Cross-ratio formula / linear homogeneous solve on 3 points
    rng = random.Random(19)
    for _ in range(5000):
        sub = rng.sample(probes, 3)
        # Try normalized d=1 first, then d=0
        for dval in (1, 0):
            A = []
            rhs = []
            ok_sub = True
            for x, y in sub:
                # (a*x + b) = y*(c*x + d)
                if x == p and y == p:
                    # c = 0
                    A.append([0, 0, 1]); rhs.append(0)
                elif x == p:
                    # a = y*c
                    A.append([1, 0, -y % p]); rhs.append(0)
                elif y == p:
                    # c*x + d = 0
                    A.append([0, 0, x % p]); rhs.append((-dval) % p)
                else:
                    A.append([x % p, 1, (-x * y) % p]); rhs.append((y * dval) % p)
            try:
                a, b, c = _solve_mod_p(A, rhs, p)
            except AssertionError:
                continue
            if (a * dval - b * c) % p == 0:
                continue
            ok = sum(1 for x, y in probes if mobius(a, b, c, dval, x) == y)
            if ok == need:
                # Inverse: (d*y - b) / (-c*y + a)
                out = bytearray()
                for y in target:
                    out.append(mobius(dval, (-b) % p, (-c) % p, a, y))
                try:
                    msg = out.decode('ascii')
                    if hashlib.sha256(msg.encode()).hexdigest() == target_sha:
                        return msg
                except UnicodeDecodeError:
                    pass
    raise RuntimeError('Projective alphabet failed!')

def solve_binary_lattice(rec):
    import random
    d = rec['observations'][0]['json']
    w = d['width']
    traces = d['traces']
    max_f = d['max_faults_per_output_bit']
    need = len(traces) - max_f
    nv = w + 1
    ex_masks = [((x & ((1 << w) - 1)) << 1) | 1 for x, _ in traces]
    rng = random.Random(2027)

    row_masks = []
    consts = []
    for bit in range(w):
        ys = [(y >> bit) & 1 for _, y in traces]
        best = None
        for _ in range(5000):
            idxs = rng.sample(range(len(traces)), nv)
            sol = _gf2_solve_rows([(ex_masks[i], ys[i]) for i in idxs], nv)
            if sol is None:
                continue
            ok = sum(1 for i in range(len(traces)) if ((ex_masks[i] & sol).bit_count() & 1) == ys[i])
            if best is None or ok > best[0]:
                best = (ok, sol)
            if ok >= need:
                break
        assert best is not None and best[0] >= need, f'Binary lattice bit {bit} failed: best={best}'
        sol = best[1]
        consts.append(sol & 1)
        row_masks.append(sol >> 1)

    out_hex = []
    for y in d['capture']:
        rows_rhs = [(row_masks[bit], ((y >> bit) & 1) ^ consts[bit]) for bit in range(w)]
        x = _gf2_solve_rows(rows_rhs, w)
        assert x is not None, f'Binary lattice invert failed for {y}'
        out_hex.append(f'{x:05x}')
    return ','.join(out_hex)


def solve_spectrum_card(rec):
    import base64, wave, io
    import numpy as np
    obs = rec['observations']
    rec_b64 = card = train_b64 = None
    for o in obs:
        if o['name'] == 'recording.wav': rec_b64 = o['base64']
        elif o['name'] == 'training.wav': train_b64 = o['base64']
        elif o['name'].endswith('.json'): card = o['json']

    def read_wav(b64):
        with wave.open(io.BytesIO(base64.b64decode(b64)), 'rb') as wf:
            sr = wf.getframerate()
            nf = wf.getnframes()
            data = wf.readframes(nf)
        return sr, np.frombuffer(data, dtype='<i2').astype(float)

    sr, tr = read_wav(train_b64)
    sr2, sig = read_wav(rec_b64)
    assert sr == sr2
    tsym = card['training_symbols']
    tdur = len(tr) // len(tsym)
    scale = tdur / card['nominal_training_samples']
    nom_freqs = card['nominal_frequency_candidates']
    act_freqs = [f / scale for f in nom_freqs]

    def tone_power(seg, freq):
        t = np.arange(len(seg), dtype=float)
        ang = 2.0 * np.pi * freq * t / sr
        re = np.dot(seg, np.cos(ang))
        im = np.dot(seg, np.sin(ang))
        return re * re + im * im

    # Infer codebook from training.wav
    codebook = {}  # sym -> (nom_lo, nom_hi)
    pair_to_sym = {}
    for i, ch in enumerate(tsym):
        seg = tr[i * tdur:(i + 1) * tdur]
        pows = [(tone_power(seg, act_freqs[k]), k) for k in range(len(nom_freqs))]
        pows.sort(reverse=True)
        k1, k2 = sorted((pows[0][1], pows[1][1]))
        codebook[ch] = (nom_freqs[k1], nom_freqs[k2])
        pair_to_sym[(nom_freqs[k1], nom_freqs[k2])] = ch

    alpha = card['alphabet']
    sync = card['sync']
    plen = card['payload_symbols']
    total_syms = len(sync) + plen + 7
    s_lo, s_hi = card['start_interval']

    # Try each delta candidate and first_is_long in (0, 1)
    # Wait: short = tdur - delta, long = tdur + delta OR short = tdur, long = tdur + delta?
    # Let's test both (tdur, tdur+d) and (tdur-d, tdur) and (tdur-d//2, tdur+d//2)!
    dur_pair_cands = []
    for delta in card['actual_duration_delta_candidates']:
        dur_pair_cands.append((tdur - delta, tdur))
        dur_pair_cands.append((tdur, tdur + delta))
        if delta % 2 == 0:
            dur_pair_cands.append((tdur - delta // 2, tdur + delta // 2))

    # Precompute sync tone pairs (actual Hz)
    sync_act = [(codebook[ch][0] / scale, codebook[ch][1] / scale) for ch in sync]

    for dshort, dlong in dur_pair_cands:
        if dshort <= 0:
            continue
        for first_idx in (0, 1):
            pair_d = (dshort, dlong)
            dseq = [pair_d[(first_idx + i) % 2] for i in range(total_syms)]
            offs = [0]
            for d in dseq[:-1]:
                offs.append(offs[-1] + d)
            max_st = min(s_hi, len(sig) - (offs[-1] + dseq[-1]))
            if max_st < s_lo:
                continue
            # Coarse scan step 10 on sync energy
            cands = []
            for st in range(s_lo, max_st + 1, 10):
                sc = 0.0
                for i, (f1, f2) in enumerate(sync_act):
                    seg = sig[st + offs[i]:st + offs[i] + dseq[i]]
                    sc += tone_power(seg, f1) + tone_power(seg, f2)
                cands.append((sc, st))
            cands.sort(reverse=True)
            checked = set()
            for _, cst in cands[:3]:
                for st in range(max(s_lo, cst - 12), min(max_st, cst + 12) + 1):
                    if st in checked: continue
                    checked.add(st)
                    syms = []
                    ok = True
                    for i in range(total_syms):
                        seg = sig[st + offs[i]:st + offs[i] + dseq[i]]
                        if i < len(sync):
                            f1, f2 = sync_act[i]
                            # Quick check: top 2 must match sync
                            pows = [(tone_power(seg, act_freqs[k]), k) for k in range(len(nom_freqs))]
                            pows.sort(reverse=True)
                            k1, k2 = sorted((pows[0][1], pows[1][1]))
                            got_ch = pair_to_sym.get((nom_freqs[k1], nom_freqs[k2]))
                            if got_ch != sync[i]:
                                ok = False; break
                            syms.append(got_ch)
                        else:
                            pows = [(tone_power(seg, act_freqs[k]), k) for k in range(len(nom_freqs))]
                            pows.sort(reverse=True)
                            k1, k2 = sorted((pows[0][1], pows[1][1]))
                            got_ch = pair_to_sym.get((nom_freqs[k1], nom_freqs[k2]))
                            if got_ch is None:
                                ok = False; break
                            syms.append(got_ch)
                    if not ok:
                        continue
                    msg = ''.join(syms[len(sync):len(sync) + plen])
                    crc_str = ''.join(syms[len(sync) + plen:])
                    crc_got = 0
                    for ch in crc_str:
                        crc_got = crc_got * 32 + alpha.index(ch)
                    if (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == crc_got:
                        cb_str = ','.join(f'{codebook[ch][0]}/{codebook[ch][1]}' for ch in alpha)
                        return f'{msg}|{cb_str}'
    raise RuntimeError('Spectrum card decode failed!')

def solve_quadrature_watermark(rec):
    import numpy as np
    d = rec['observations'][0]['json']
    bins = d['bins']
    bsz = d['block_samples']
    alpha = d['alphabet']
    pilot = np.array(d['pilot'], dtype=float)
    target = np.array(d['target'], dtype=float)
    target_sha = d['answer_sha256']

    def block_sig(seg):
        mag = np.abs(np.fft.rfft(seg))
        bvals = sorted(((mag[b], b) for b in bins), reverse=True)
        # Single bin vs pair: if second is > 0.35 * first, it's a pair
        if bvals[1][0] > 0.35 * bvals[0][0]:
            return tuple(sorted((bvals[0][1], bvals[1][1])))
        return (bvals[0][1],)

    sig_to_ch = {}
    for i, ch in enumerate(alpha):
        sig_to_ch[block_sig(pilot[i * bsz:(i + 1) * bsz])] = ch
    assert len(sig_to_ch) == len(alpha), f'Ambiguous pilot bins: {len(sig_to_ch)}'
    nb = len(target) // bsz
    ans = ''.join(sig_to_ch[block_sig(target[i * bsz:(i + 1) * bsz])] for i in range(nb))
    assert hashlib.sha256(ans.encode()).hexdigest() == target_sha, f'Quadrature watermark SHA mismatch: {ans}'
    return ans


def solve_feedback_cell(rec):
    d = rec['observations'][0]['json']
    p = d['p']
    probes = d['probes']
    A = [[s % p, inp % p] for s, inp, _ in probes[:2]]
    b = [ns % p for _, _, ns in probes[:2]]
    a, bb = _solve_mod_p(A, b, p)
    for s, inp, ns in probes:
        assert (a * s + bb * inp) % p == ns % p
    inv_a = pow(a, -1, p)
    st = d['terminal']
    for inp in reversed(d['inputs']):
        st = ((st - bb * inp) * inv_a) % p
    ans = str(st)
    assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Feedback cell SHA mismatch!'
    return ans

def _line_candidates_exact(n, runs):
    k = len(runs)
    if k == 0:
        return [0]
    min_rem = [0] * (k + 1)
    for i in range(k - 1, -1, -1):
        min_rem[i] = runs[i] + (1 + min_rem[i + 1] if i + 1 < k else 0)
    out = []
    def gen(i, pos, mask):
        if i == k:
            out.append(mask)
            return
        r = runs[i]
        max_start = n - min_rem[i]
        rmask = ((1 << r) - 1)
        for st in range(pos, max_start + 1):
            gen(i + 1, st + r + 1, mask | (rmask << st))
    gen(0, 0, 0)
    return out

def _line_candidates_runs(n, runs_tmpl, total):
    null_idxs = [i for i, v in enumerate(runs_tmpl) if v is None]
    if not null_idxs:
        return _line_candidates_exact(n, runs_tmpl)
    known_sum = sum(v for v in runs_tmpl if v is not None)
    rem_sum = total - known_sum
    out = []
    if len(null_idxs) == 1:
        r = list(runs_tmpl)
        r[null_idxs[0]] = rem_sum
        if rem_sum >= 1 and sum(r) + len(r) - 1 <= n:
            out.extend(_line_candidates_exact(n, r))
    elif len(null_idxs) == 2:
        i0, i1 = null_idxs
        min_len = len(runs_tmpl) - 1
        if total + min_len <= n:
            for a in range(1, rem_sum):
                b = rem_sum - a
                r = list(runs_tmpl)
                r[i0] = a
                r[i1] = b
                out.extend(_line_candidates_exact(n, r))
    else:
        raise RuntimeError(f'Too many nulls: {len(null_idxs)}')
    return out

def solve_ivory_mosaic(rec):
    d = rec['observations'][0]['json']
    N = d['size']
    full = (1 << N) - 1
    half = N // 2
    q_targets = d['quadrants']
    d_main_t, d_anti_t = d['diagonals']

    row_cands = [_line_candidates_runs(N, r['runs'], r['total']) for r in d['rows']]
    col_cands = [_line_candidates_runs(N, c['runs'], c['total']) for c in d['columns']]

    def propagate(rc, cc, known1, known0):
        # known1[r] = bitmask of filled cells in row r; known0[r] = bitmask of empty cells in row r
        r_one = list(known1)
        r_zero = list(known0)
        rc = list(rc)
        cc = list(cc)
        changed = True
        while changed:
            changed = False
            # Filter rows
            for r in range(N):
                o = r_one[r]
                z = r_zero[r]
                nc = [m for m in rc[r] if (m & o) == o and (m & z) == 0]
                if not nc:
                    return None
                if len(nc) != len(rc[r]):
                    rc[r] = nc
                    changed = True
                common1 = nc[0]
                common0 = full ^ nc[0]
                for m in nc[1:]:
                    common1 &= m
                    common0 &= (full ^ m)
                if (common1 & ~r_one[r]) or (common0 & ~r_zero[r]):
                    r_one[r] |= common1
                    r_zero[r] |= common0
                    changed = True
            # Filter cols
            for c in range(N):
                bit = 1 << c
                co = 0
                cz = 0
                for r in range(N):
                    if r_one[r] & bit:
                        co |= (1 << r)
                    elif r_zero[r] & bit:
                        cz |= (1 << r)
                nc = [m for m in cc[c] if (m & co) == co and (m & cz) == 0]
                if not nc:
                    return None
                if len(nc) != len(cc[c]):
                    cc[c] = nc
                    changed = True
                common1 = nc[0]
                common0 = full ^ nc[0]
                for m in nc[1:]:
                    common1 &= m
                    common0 &= (full ^ m)
                for r in range(N):
                    rb = 1 << r
                    if (common1 & rb) and not (r_one[r] & bit):
                        r_one[r] |= bit
                        changed = True
                    if (common0 & rb) and not (r_zero[r] & bit):
                        r_zero[r] |= bit
                        changed = True
            # Check quadrant bounds
            low_mask = (1 << half) - 1
            hi_mask = full ^ low_mask
            for qi, (r0, r1, cmask) in enumerate(((0, half, low_mask), (0, half, hi_mask), (half, N, low_mask), (half, N, hi_mask))):
                mn = 0
                mx = 0
                for r in range(r0, r1):
                    mn += (r_one[r] & cmask).bit_count()
                    mx += (cmask & ~r_zero[r]).bit_count()
                qt = q_targets[qi]
                if mn > qt or mx < qt:
                    return None
                if mn == qt:
                    for r in range(r0, r1):
                        add0 = cmask & ~r_one[r] & ~r_zero[r]
                        if add0:
                            r_zero[r] |= add0
                            changed = True
                elif mx == qt:
                    for r in range(r0, r1):
                        add1 = cmask & ~r_one[r] & ~r_zero[r]
                        if add1:
                            r_one[r] |= add1
                            changed = True
            # Check diagonal bounds
            dm_min = dm_max = da_min = da_max = 0
            for r in range(N):
                bm = 1 << r
                ba = 1 << (N - 1 - r)
                if r_one[r] & bm: dm_min += 1; dm_max += 1
                elif not (r_zero[r] & bm): dm_max += 1
                if r_one[r] & ba: da_min += 1; da_max += 1
                elif not (r_zero[r] & ba): da_max += 1
            if dm_min > d_main_t or dm_max < d_main_t or da_min > d_anti_t or da_max < d_anti_t:
                return None
            if dm_min == d_main_t:
                for r in range(N):
                    bm = 1 << r
                    if not (r_one[r] & bm) and not (r_zero[r] & bm):
                        r_zero[r] |= bm; changed = True
            elif dm_max == d_main_t:
                for r in range(N):
                    bm = 1 << r
                    if not (r_one[r] & bm) and not (r_zero[r] & bm):
                        r_one[r] |= bm; changed = True
            if da_min == d_anti_t:
                for r in range(N):
                    ba = 1 << (N - 1 - r)
                    if not (r_one[r] & ba) and not (r_zero[r] & ba):
                        r_zero[r] |= ba; changed = True
            elif da_max == d_anti_t:
                for r in range(N):
                    ba = 1 << (N - 1 - r)
                    if not (r_one[r] & ba) and not (r_zero[r] & ba):
                        r_one[r] |= ba; changed = True
        return rc, cc, r_one, r_zero

    def solve(rc, cc, r_one, r_zero):
        res = propagate(rc, cc, r_one, r_zero)
        if res is None:
            return None
        rc, cc, r_one, r_zero = res
        # Check if solved
        if all((r_one[r] | r_zero[r]) == full for r in range(N)):
            return r_one
        # Branch on line (row or col) with fewest candidates > 1
        best = None
        for r in range(N):
            l = len(rc[r])
            if l > 1 and (best is None or l < best[0]):
                best = (l, 'r', r)
        for c in range(N):
            l = len(cc[c])
            if l > 1 and (best is None or l < best[0]):
                best = (l, 'c', c)
        if best is not None and best[0] <= 12:
            _, kind, idx = best
            if kind == 'r':
                for m in rc[idx]:
                    no = list(r_one); nz = list(r_zero)
                    no[idx] = m; nz[idx] = full ^ m
                    nrc = list(rc); nrc[idx] = [m]
                    ans = solve(nrc, cc, no, nz)
                    if ans is not None:
                        return ans
            else:
                bit = 1 << idx
                for m in cc[idx]:
                    no = list(r_one); nz = list(r_zero)
                    for r in range(N):
                        if (m >> r) & 1: no[r] |= bit
                        else: nz[r] |= bit
                    ncc = list(cc); ncc[idx] = [m]
                    ans = solve(rc, ncc, no, nz)
                    if ans is not None:
                        return ans
            return None
        # Otherwise branch on an undecided cell
        for r in range(N):
            undec = full ^ (r_one[r] | r_zero[r])
            if undec:
                bit = undec & -undec
                no = list(r_one); no[r] |= bit
                ans = solve(rc, cc, no, r_zero)
                if ans is not None:
                    return ans
                nz = list(r_zero); nz[r] |= bit
                return solve(rc, cc, r_one, nz)
        return None

    sol = solve(row_cands, col_cands, [0] * N, [0] * N)
    assert sol is not None, 'Ivory mosaic failed!'
    bits = []
    for r in range(N):
        row = sol[r]
        for c in range(N):
            bits.append('1' if (row >> c) & 1 else '0')
    return ''.join(bits)


def solve_copper_ledger(rec):
    bal = rec['observations'][0]['json']
    cl = rec['observations'][1]['json']
    mr = rec['observations'][2]['json']
    rates = cl['rates']

    def conv(rate_id, amt):
        n, d = rates[rate_id]
        q, r = divmod(n * amt, d)
        return q + (1 if 2 * r >= d else 0)

    # Clock offset = raw - trusted per terminal
    off_cnt = {}
    for row in cl['clock_calibration']:
        off_cnt.setdefault(row['terminal'], Counter())[row['raw'] - row['trusted']] += 1
    offsets = {term: cnt.most_common(1)[0][0] for term, cnt in off_cnt.items()}

    # Deduplicate by id
    events = {e['id']: e for e in mr['events']}
    credits = {c['id']: c for c in cl['credits']}
    refunds = {r['id']: r for r in mr['refunds']}

    # Group credits and events by (terminal, auth, rate, settled_minor)
    ev_groups = {}
    for e in events.values():
        s_amt = conv(e['rate'], e['minor'])
        key = (e['terminal'], e['auth'], e['rate'], s_amt)
        ev_groups.setdefault(key, []).append(e)
    cr_groups = {}
    for c in credits.values():
        key = (c['terminal'], c['auth'], c['rate'], c['settled_minor'])
        t_corr = c['raw_time'] - offsets[c['terminal']]
        cr_groups.setdefault(key, []).append((t_corr, c['id'], c))

    for g in ev_groups.values():
        g.sort(key=lambda e: (e['time'], e['id']))
    for g in cr_groups.values():
        g.sort(key=lambda x: (x[0], x[1]))

    computed = dict(bal['opening'])
    pay_dest = {}
    pay_info = {}
    for key, evs in ev_groups.items():
        crs = cr_groups[key]
        assert len(evs) == len(crs), f'Mismatch group {key}: {len(evs)} vs {len(crs)}'
        for e, (ct, cid, c) in zip(evs, crs):
            assert ct in (e['time'], e['time'] + 1), f'Time mismatch for {e["id"]}: {ct} vs {e["time"]}'
            computed[e['source']] -= e['minor']
            computed[c['destination']] += c['settled_minor']
            pay_dest[e['id']] = c['destination']
            pay_info[e['id']] = e

    for r in refunds.values():
        pid = r['payment']
        e = pay_info[pid]
        dest = pay_dest[pid]
        computed[e['source']] += r['minor']
        computed[dest] -= conv(e['rate'], r['minor'])

    diffs = []
    for acc in sorted(bal['reported_close']):
        d = bal['reported_close'][acc] - computed[acc]
        if d != 0:
            diffs.append(f'{acc}:{d}')
    assert len(diffs) == 11, f'Expected 11 balance diffs, got {len(diffs)}: {diffs}'
    return ','.join(diffs)

def solve_archive_of_echoes(rec):
    import base64
    card = None
    cands_by_ord_parent = {}  # (ordinal, parent_tag) -> list of (crc, pt_bytes)
    seen = set()

    def try_decode(parent_tag, ordinal, plen, exp_crc, body, is_rev_a):
        if len(body) != plen or plen % 2 != 0:
            return
        w = (parent_tag ^ (ordinal * 29)) & 0xff
        unw = bytes(b ^ w for b in body)
        exp = bytearray()
        for i in range(0, plen, 2):
            if is_rev_a:
                cnt, val = unw[i], unw[i + 1]
            else:
                val, cnt = unw[i], unw[i + 1]
            if cnt == 0:
                return
            exp.extend([val] * cnt)
        # Undo bytewise XOR-delta coding
        pt = bytearray(len(exp))
        prev = 0
        for i, b in enumerate(exp):
            cur = b ^ prev
            pt[i] = cur
            prev = cur
        pt_b = bytes(pt)
        if (zlib.crc32(pt_b) & 0xffffffff) == exp_crc:
            key = (ordinal, parent_tag, exp_crc, pt_b)
            if key not in seen:
                seen.add(key)
                cands_by_ord_parent.setdefault((ordinal, parent_tag), []).append((exp_crc, pt_b))

    for obs in rec['observations']:
        if obs['name'] == 'directory-card.json':
            card = obs['json']
        else:
            raw = base64.b64decode(obs['base64'])
            if len(raw) < 8:
                continue
            body = raw[8:]
            # Revision A: LE parent_tag:u8, ordinal:u8, payload_length:u16, plaintext_crc32:u32
            pt_a, ord_a, plen_a, crc_a = struct.unpack_from('<BBHI', raw, 0)
            try_decode(pt_a, ord_a, plen_a, crc_a, body, True)
            # Revision B: BE plaintext_crc32:u32, ordinal:u8, parent_tag:u8, payload_length:u16
            crc_b, ord_b, pt_b, plen_b = struct.unpack_from('>IBBH', raw, 0)
            try_decode(pt_b, ord_b, plen_b, crc_b, body, False)

    nblocks = card['blocks']
    term_crc = card['terminal_crc32']
    arch_sha = card['archive_sha256']

    def dfs(step, parent_tag, acc_crc, acc_pts):
        if step == nblocks:
            if acc_crc == term_crc:
                blob = b''.join(acc_pts)
                if hashlib.sha256(blob).hexdigest() == arch_sha:
                    return blob.decode('utf-8')
            return None
        ord_val = step % 8
        for ecrc, pt_b in cands_by_ord_parent.get((ord_val, parent_tag), ()):
            acc_pts.append(pt_b)
            res = dfs(step + 1, ecrc & 0xff, ecrc, acc_pts)
            if res is not None:
                return res
            acc_pts.pop()
        return None

    ans = dfs(0, 0, None, [])
    assert ans is not None, 'Archive of echoes chain not found!'
    return ans


def solve_unglossed_register(rec):
    cl = rec['observations'][0]['json']
    li = rec['observations'][1]['json']
    lo = cl['minimum_lexeme_length']
    hi = cl['maximum_lexeme_length']
    syms = cl['symbols']
    examples = [(ex['gloss'], ex['encoded']) for ex in cl['examples']]

    # Candidate lexeme sets for each symbol from prefixes (pos 0) and suffixes (pos 2)
    cands = {s: None for s in syms}
    for g, e in examples:
        s0, s2 = g[0], g[2]
        p_set = {e[:k] for k in range(lo, hi + 1) if len(e) - k >= 2 * lo and len(e) - k <= 2 * hi}
        s_set = {e[len(e) - k:] for k in range(lo, hi + 1) if len(e) - k >= 2 * lo and len(e) - k <= 2 * hi}
        cands[s0] = p_set if cands[s0] is None else (cands[s0] & p_set)
        cands[s2] = s_set if cands[s2] is None else (cands[s2] & s_set)
        if g[0] == g[2]:
            both = {x for x in cands[s0] if e.startswith(x) and e.endswith(x) and lo <= len(e) - 2 * len(x) <= hi}
            cands[s0] &= both

    # Also propagate using middle symbol g[1]
    assigned = {}
    used_lex = set()

    def is_prefix_free_with(lx):
        for u in used_lex:
            if u.startswith(lx) or lx.startswith(u):
                return False
        return True

    # Initialize from known prefixes/suffixes; fill None with all substrings of len lo..hi
    for s in syms:
        if cands[s] is None:
            ss = set()
            for g, e in examples:
                if g[1] == s:
                    for i in range(lo, len(e) - lo + 1):
                        for l in range(lo, hi + 1):
                            if i + l <= len(e) - lo:
                                ss.add(e[i:i + l])
            cands[s] = ss

    def propagate(c_map):
        c_map = {s: set(v) for s, v in c_map.items()}
        changed = True
        while changed:
            changed = False
            # Assign singletons
            singles = {}
            for s, v in c_map.items():
                if not v:
                    return None
                if len(v) == 1:
                    singles[s] = next(iter(v))
            # Check prefix-free among singletons
            slist = list(singles.values())
            for i in range(len(slist)):
                for j in range(i + 1, len(slist)):
                    if slist[i].startswith(slist[j]) or slist[j].startswith(slist[i]):
                        return None
            # Remove prefix-conflicting candidates from non-singletons
            for s, v in c_map.items():
                if len(v) == 1:
                    continue
                nv = {x for x in v if all(not (x.startswith(u) or u.startswith(x)) for u in slist)}
                if not nv:
                    return None
                if len(nv) != len(v):
                    c_map[s] = nv
                    changed = True
            # Filter using all 3-symbol examples
            for g, e in examples:
                g0, g1, g2 = g[0], g[1], g[2]
                v0, v1, v2 = set(), set(), set()
                for x0 in c_map[g0]:
                    if not e.startswith(x0): continue
                    rem0 = e[len(x0):]
                    for x2 in c_map[g2]:
                        if not rem0.endswith(x2): continue
                        mid = rem0[:-len(x2)]
                        if mid in c_map[g1]:
                            v0.add(x0); v1.add(mid); v2.add(x2)
                for gs, vs in ((g0, v0), (g1, v1), (g2, v2)):
                    if not vs:
                        return None
                    if len(vs) < len(c_map[gs]):
                        c_map[gs] = vs
                        changed = True
        return c_map

    def solve(c_map):
        cm = propagate(c_map)
        if cm is None:
            return None
        if all(len(v) == 1 for v in cm.values()):
            return {s: next(iter(v)) for s, v in cm.items()}
        pick = min((s for s in syms if len(cm[s]) > 1), key=lambda s: len(cm[s]))
        for x in sorted(cm[pick]):
            ncm = dict(cm)
            ncm[pick] = {x}
            res = solve(ncm)
            if res is not None:
                return res
        return None

    lex = solve(cands)
    assert lex is not None, 'Unglossed register lexicon not found!'
    rev = {v: k for k, v in lex.items()}

    # Decode long inscription (prefix-free so greedy is exact)
    enc = li['encoded']
    pos = 0
    out = []
    while pos < len(enc):
        found = None
        for k in range(lo, hi + 1):
            chunk = enc[pos:pos + k]
            if chunk in rev:
                found = rev[chunk]
                pos += k
                break
        assert found is not None, f'Decode failed at pos {pos}: {enc[pos:pos+10]}'
        out.append(found)
    msg = ''.join(out)
    assert len(msg) == li['symbol_count'], f'Len mismatch: {len(msg)} != {li["symbol_count"]}'
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == li['crc32'], 'Unglossed register CRC mismatch!'
    lstr = ','.join(lex[s] for s in syms)
    return f'{msg}|{lstr}'

def solve_phase_mesh(rec):
    d = rec['observations'][0]['json']
    p = d['modulus']
    anchor_node, anchor_val = d['anchor']
    nodes = d['nodes']
    n = len(nodes)
    idx = {nd: i for i, nd in enumerate(nodes)}
    ai = idx[anchor_node]
    # delta[u][v] = phase[v] - phase[u] mod p
    delta = [[0] * n for _ in range(n)]
    for r in d['readings']:
        u, v, dv = idx[r['a']], idx[r['b']], r['delta'] % p
        delta[u][v] = dv
        delta[v][u] = (-dv) % p

    # Triangle voting from anchor to every other node
    phases = [0] * n
    phases[ai] = anchor_val % p
    for v in range(n):
        if v == ai: continue
        cnt = Counter()
        cnt[(anchor_val + delta[ai][v]) % p] += 1
        for u in range(n):
            if u == ai or u == v: continue
            cnt[(anchor_val + delta[ai][u] + delta[u][v]) % p] += 1
        phases[v] = cnt.most_common(1)[0][0]

    # One refinement pass using all neighbors
    for _ in range(3):
        changed = False
        for v in range(n):
            if v == ai: continue
            cnt = Counter((phases[u] + delta[u][v]) % p for u in range(n) if u != v)
            best = cnt.most_common(1)[0][0]
            if best != phases[v]:
                phases[v] = best
                changed = True
        if not changed:
            break

    bad = sorted(r['id'] for r in d['readings'] if (phases[idx[r['b']]] - phases[idx[r['a']]]) % p != r['delta'] % p)
    assert len(bad) == d['faults'], f'Phase mesh faults mismatch: {len(bad)} != {d["faults"]}'
    return ','.join(str(x) for x in phases) + '|' + ','.join(bad)


def solve_eight_lane_stegogram(rec):
    d = rec['observations'][0]['json']
    probes = d['probes']
    channel = d['channel']
    target_sha = d['answer_sha256']
    codewords = [_hamming74_encode(n) for n in range(16)]

    # mapping[out_bit] = (in_bit, mask_bit)
    mapping = []
    for j in range(8):
        best = None
        for i in range(8):
            same = sum(1 for x, y in probes if ((x >> i) & 1) == ((y >> j) & 1))
            if best is None or same > best[0]:
                best = (same, i, 0)
            diff = len(probes) - same
            if diff > best[0]:
                best = (diff, i, 1)
        mapping.append((best[1], best[2]))
    assert len({i for i, _ in mapping}) == 8, 'Non-bijective 8-lane bit bus!'

    nibbles = []
    for sample in channel:
        logical = 0
        for j, (i, m) in enumerate(mapping):
            bit = ((sample >> j) & 1) ^ m
            logical |= (bit << i)
        # Hamming(7,4) positions 1..7 in low bits 0..6
        word = [(logical >> k) & 1 for k in range(7)]
        best_n = min(range(16), key=lambda nib: sum(1 for k in range(7) if codewords[nib][k] != word[k]))
        nibbles.append(best_n)
    raw = bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(len(nibbles) // 2))
    ans = raw.decode('ascii')
    assert hashlib.sha256(ans.encode()).hexdigest() == target_sha, f'Eight-lane SHA mismatch: {ans!r}'
    return ans

def solve_weighted_syntax(rec):
    d = rec['observations'][0]['json']
    terms = d['terminals']
    n = len(terms)
    leaf_costs = d['leaf_costs']
    rules = d['rules']
    root = d['root']
    syms = d['symbols']

    # Group rules by (left, right)
    by_lr = {}
    for p, l, r, c in rules:
        by_lr.setdefault((l, r), []).append((p, c))

    # CYK: dp[i][j] = dict {sym: (cost, tree_str)} for span [i, j)
    dp = [[{} for _ in range(n + 1)] for _ in range(n)]
    for i in range(n):
        t = terms[i]
        for s in syms:
            dp[i][i + 1][s] = (leaf_costs[s][t], f'{s}({t})')

    for length in range(2, n + 1):
        for i in range(0, n - length + 1):
            j = i + length
            cell = dp[i][j]
            for k in range(i + 1, j):
                left_d = dp[i][k]
                right_d = dp[k][j]
                if not left_d or not right_d:
                    continue
                for lsym, (lc, lt) in left_d.items():
                    for rsym, (rc, rt) in right_d.items():
                        rlist = by_lr.get((lsym, rsym))
                        if not rlist:
                            continue
                        for psym, rcost in rlist:
                            tot = lc + rc + rcost
                            cur = cell.get(psym)
                            if cur is None or tot < cur[0]:
                                cell[psym] = (tot, f'{psym}({lt},{rt})')
                            elif tot == cur[0]:
                                tstr = f'{psym}({lt},{rt})'
                                if tstr < cur[1]:
                                    cell[psym] = (tot, tstr)
    cost, tree = dp[0][n][root]
    return f'{cost}|{tree}'


def solve_drifted_public_clocks(rec):
    import random, math
    from fractions import Fraction
    d = rec['observations'][0]['json']
    by_ch = {}
    for ch, utc, loc in d['tie_points']:
        by_ch.setdefault(ch, []).append((utc, loc))
    rng = random.Random(313)
    models = {}
    for ch, pts in by_ch.items():
        best = None
        for _ in range(500):
            p1, p2, p3 = rng.sample(pts, 3)
            x1, y1 = p1
            x2, y2 = p2
            x3, y3 = p3
            if len({x1, x2, x3}) < 3:
                continue
            # Lagrange interpolation for exact integer quadratic a*t^2 + b*t + c
            d1 = (x1 - x2) * (x1 - x3)
            d2 = (x2 - x1) * (x2 - x3)
            d3 = (x3 - x1) * (x3 - x2)
            a = Fraction(y1, d1) + Fraction(y2, d2) + Fraction(y3, d3)
            b = Fraction(-y1 * (x2 + x3), d1) + Fraction(-y2 * (x1 + x3), d2) + Fraction(-y3 * (x1 + x2), d3)
            c = Fraction(y1 * x2 * x3, d1) + Fraction(y2 * x1 * x3, d2) + Fraction(y3 * x1 * x2, d3)
            if a.denominator != 1 or b.denominator != 1 or c.denominator != 1:
                continue
            ai, bi, ci = a.numerator, b.numerator, c.numerator
            if ai <= 0:
                continue
            ok = sum(1 for t, loc in pts if ai * t * t + bi * t + ci == loc)
            if best is None or ok > best[0]:
                best = (ok, (ai, bi, ci))
            if ok >= len(pts) - 5:
                break
        assert best is not None and best[0] >= 5, f'Clock ch={ch} failed'
        models[ch] = best[1]

    out = []
    for ch, loc in d['targets']:
        a, b, c = models[ch]
        cc = c - loc
        disc = b * b - 4 * a * cc
        assert disc >= 0
        sq = math.isqrt(disc)
        assert sq * sq == disc
        t_found = None
        for sign in (1, -1):
            num = -b + sign * sq
            if num % (2 * a) == 0:
                t = num // (2 * a)
                if 0 <= t < 100000:
                    t_found = t
                    break
        assert t_found is not None, f'No root for ch={ch} loc={loc}'
        out.append(str(t_found))
    ans = ','.join(out)
    assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Drifted clocks SHA mismatch!'
    return ans

def solve_fractional_press(rec):
    d = rec['observations'][0]['json']
    alpha = d['alphabet']
    weights = d['weights']
    W = sum(weights)
    cum = [0]
    for w in weights:
        cum.append(cum[-1] + w)
    tag = int(d['tag_hex'], 16)
    den = 1 << d['denominator_power']
    L = d['length']
    # Keep exact fraction [lo, hi) scaled by den * W^step? Better: transform tag directly!
    # At each step: scaled = tag * W; find i such that cum[i] * den <= scaled < cum[i+1] * den
    # Wait: even simpler, numerator/denominator: tag_num = tag, tag_den = den
    # At step s: val = tag_num * W; find i with cum[i] * tag_den <= val < cum[i+1] * tag_den
    # Update: tag_num = val - cum[i] * tag_den; tag_den = (cum[i+1] - cum[i]) * tag_den
    # (Exact rational arithmetic with zero rounding!)
    num = tag
    tden = den
    out = []
    for _ in range(L):
        val = num * W
        # Binary search i in 0..len(weights)-1
        lo, hi = 0, len(weights) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if cum[mid] * tden <= val < cum[mid + 1] * tden:
                idx = mid
                break
            elif val < cum[mid] * tden:
                hi = mid - 1
            else:
                lo = mid + 1
        out.append(alpha[idx])
        num = val - cum[idx] * tden
        tden = weights[idx] * tden
    msg = ''.join(out)
    assert (zlib.crc32(msg.encode('ascii')) & 0xffffffff) == d['crc32'], f'Fractional press CRC mismatch: {msg!r}'
    return msg


def solve_twofold_inventory(rec):
    d = rec['observations'][0]['json']
    items = d['items']
    n = len(items)
    mid = n // 2
    tm = d['total_mass']
    tf = d['total_flux']
    tcc = tuple(d['class_counts'])
    ncls = len(tcc)

    # Encode class counts as a single packed int (each count <= 63)
    c_shifts = [i * 6 for i in range(ncls)]
    tcc_packed = sum(tcc[i] << c_shifts[i] for i in range(ncls))
    c_adds = [1 << c_shifts[it['class']] for it in items]
    masses = [it['mass'] for it in items]
    fluxes = [it['flux'] for it in items]

    left = {}
    def gen_left(i, m, f, cp, mask):
        if i == mid:
            left[(m, f, cp)] = mask
            return
        gen_left(i + 1, m, f, cp, mask)
        c = items[i]['class']
        if ((cp >> c_shifts[c]) & 63) < tcc[c]:
            gen_left(i + 1, m + masses[i], f + fluxes[i], cp + c_adds[i], mask | (1 << i))
    gen_left(0, 0, 0, 0, 0)

    found = [None]
    def gen_right(i, m, f, cp, mask):
        if found[0] is not None:
            return
        if i == n:
            key = (tm - m, tf - f, tcc_packed - cp)
            if key in left:
                found[0] = left[key] | mask
            return
        gen_right(i + 1, m, f, cp, mask)
        c = items[i]['class']
        if ((cp >> c_shifts[c]) & 63) < tcc[c]:
            gen_right(i + 1, m + masses[i], f + fluxes[i], cp + c_adds[i], mask | (1 << i))
    gen_right(mid, 0, 0, 0, 0)
    assert found[0] is not None, 'Twofold inventory not found!'
    ids = sorted(items[i]['id'] for i in range(n) if (found[0] >> i) & 1)
    return ','.join(ids)

def solve_anonymous_scans(rec):
    d = rec['observations'][0]['json']
    glob = d['global']
    need = d['matching_points']
    signed_perms = [(perm, signs) for perm in itertools.permutations(range(3)) for signs in itertools.product((-1, 1), repeat=3)]
    out = []
    for sc in sorted(d['scans'], key=lambda s: s['id']):
        lpts = sc['points']
        found = None
        for perm, signs in signed_perms:
            p0, p1, p2 = perm
            s0, s1, s2 = signs
            cnt = Counter()
            for gx, gy, gz in glob:
                for lp in lpts:
                    cnt[(gx - s0 * lp[p0], gy - s1 * lp[p1], gz - s2 * lp[p2])] += 1
            off, c = cnt.most_common(1)[0]
            if c == need:
                found = (perm, signs, off)
                break
        assert found is not None, f'Scan {sc["id"]} not aligned!'
        perm, signs, off = found
        vals = list(perm) + list(signs) + list(off)
        out.append(f'{sc["id"]}:' + ','.join(str(v) for v in vals))
    return ';'.join(out)


def solve_two_half_rounds(rec):
    d = rec['observations'][0]['json']
    F = {}
    G = {}
    for x, y in d['probes']:
        L, R = (x >> 4) & 0xf, x & 0xf
        L2, R2 = (y >> 4) & 0xf, y & 0xf
        F[R] = L ^ L2
        G[L2] = R ^ R2
    assert len(F) == 16 and len(G) == 16
    out = bytearray()
    for y in d['target']:
        L2, R2 = (y >> 4) & 0xf, y & 0xf
        R = R2 ^ G[L2]
        L = L2 ^ F[R]
        out.append((L << 4) | R)
    ans = out.decode('ascii')
    assert hashlib.sha256(ans.encode()).hexdigest() == d['answer_sha256'], 'Two half-rounds SHA mismatch!'
    return ans

def solve_threefold_budget(rec):
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    d = rec['observations'][0]['json']
    items = sorted(d['items'], key=lambda it: it['id'])
    n = len(items)
    b0, b1, b2 = d['budgets']
    c = np.array([-float(it['value']) for it in items])
    A = np.array([[float(it['costs'][k]) for it in items] for k in range(3)])
    ub = np.array([float(b0), float(b1), float(b2)])
    res = milp(c=c, integrality=np.ones(n, dtype=int), bounds=Bounds(np.zeros(n), np.ones(n)),
               constraints=LinearConstraint(A, -np.inf, ub))
    assert res.success
    opt = int(round(-res.fun))
    # Find lexicographically smallest sorted ID list achieving opt
    vals = [it['value'] for it in items]
    c0 = [it['costs'][0] for it in items]
    c1 = [it['costs'][1] for it in items]
    c2 = [it['costs'][2] for it in items]
    suf_v = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suf_v[i] = suf_v[i + 1] + vals[i]

    def dfs(i, v, u0, u1, u2, chosen):
        if v + suf_v[i] < opt:
            return None
        if i == n:
            return chosen if v == opt else None
        # Taking item i first gives a smaller ID list lexicographically
        if u0 + c0[i] <= b0 and u1 + c1[i] <= b1 and u2 + c2[i] <= b2:
            r = dfs(i + 1, v + vals[i], u0 + c0[i], u1 + c1[i], u2 + c2[i], chosen + [items[i]['id']])
            if r is not None:
                return r
        return dfs(i + 1, v, u0, u1, u2, chosen)

    chosen = dfs(0, 0, 0, 0, 0, [])
    assert chosen is not None
    return f'{opt}|' + ','.join(chosen)

SOLVERS = {
    'Latent Channel': solve_latent_channel,
    'Masked Parity Volume': solve_masked_parity_volume,
    'Fragmented Seating': solve_fragmented_seating,
    'Interference Spectrum': solve_interference_spectrum,
    'Meridian Ash: Broken Datum': solve_meridian_ash,
    'Broken Telegraph: Lost Codebook': solve_broken_telegraph,
    'Projection Calc': solve_projection_calc,
    'Glass Orchard: False Plates': solve_glass_orchard,
    'Clockwork Oracle: Scrambled Register Bus': solve_clockwork_oracle,
    'Resonance Kernel': solve_resonance_kernel,
    'Sealed Cargo': solve_sealed_cargo,
    'Unwritten Parities': solve_unwritten_parities,
    'Residue Chronicle': solve_residue_chronicle,
    'Blackout Timetable': solve_blackout_timetable,
    'Drift Register': solve_drift_register,
    'Mosaic of Salt: Damaged Tesserae': solve_mosaic_of_salt,
    'Coupled Placement': solve_coupled_placement,
    'Overlapping Export': solve_overlapping_export,
    'Violet Transit: Curfew Network': solve_violet_transit,
    'Circular Multiplication': solve_circular_multiplication,
    'Polyform Foundry': solve_polyform_foundry,
    'Numbered Shares': solve_numbered_shares,
    'Frozen Recurrence': solve_frozen_recurrence,
    'Parity Cathedral: Twin Choirs': solve_parity_cathedral,
    'Rational Refraction': solve_rational_refraction,
    'Mutual Preference': solve_mutual_preference,
    'Packed Oracle': solve_packed_oracle,
    'Exponent Ledger': solve_exponent_ledger,
    'Perspective Survey': solve_perspective_survey,
    'Scarred Inscription': solve_scarred_inscription,
    'Congruence Matrix': solve_congruence_matrix,
    'Prism Matrix': solve_prism_matrix,
    'Feedback Alphabet': solve_feedback_alphabet,
    'State Echo': solve_state_echo,
    'Field of Mirrors': solve_field_of_mirrors,
    'Postfix Scriptorium': solve_postfix_scriptorium,
    'Ghost Instrument: Coupled Sensors': solve_ghost_instrument,
    'Trellis Echo': solve_trellis_echo,
    'Red Dispatch: Shared Rig': solve_red_dispatch,
    'Sheared Codebook': solve_sheared_codebook,
    'Hidden Dendrite': solve_hidden_dendrite,
    'Fragment Pool': solve_fragment_pool,
    'Signed Road Register': solve_signed_road_register,
    'Serpentine Film': solve_serpentine_film,
    'Interaction Ghost': solve_interaction_ghost,
    'Relative Datum': solve_relative_datum,
    'Phantom Choir: Detuned Pilot': solve_phantom_choir,
    'Carved Record Trail': solve_carved_record_trail,
    'Factory Interlock': solve_factory_interlock,
    'Redundant Delta Log': solve_redundant_delta_log,
    'Sequence Alignment': solve_sequence_alignment,
    'Single-Pass Itinerary': solve_single_pass_itinerary,
    'Causal Order': solve_causal_order,
    'Rotated Bit Bus': solve_rotated_bit_bus,
    'Column Cipher': solve_column_cipher,
    'Textile Codec': solve_textile_codec,
    'Network Projection': solve_network_projection,
    'Nonlinear Parity': solve_nonlinear_parity,
    'State Bus': solve_state_bus,
    'Matching Vault': solve_matching_vault,
    'Triangular Function': solve_triangular_function,
    'Reversible Loom': solve_reversible_loom,
    'Quiet Carrier: Overlapping Frames': solve_quiet_carrier,
    'Adjacent Powers': solve_adjacent_powers,
    'Balanced Severance': solve_balanced_severance,
    'Anonymous Erasure Rows': solve_anonymous_erasure_rows,
    'Last Logbook: Anonymous Media': solve_last_logbook,
    'Composite Register': solve_composite_register,
    'Residue Mirror': solve_residue_mirror,
    'Sable Grammar: Fractured Dialects': solve_sable_grammar,
    'Circular Bloom: Repeated Islands': solve_circular_bloom,
    'Black Pendulum: Phantom Clock': solve_black_pendulum,
    'Mixed Radix': solve_mixed_radix,
    'Subset Transcript': solve_subset_transcript,
    'Trajectory Forge': solve_trajectory_forge,
    'Stripe Morgue': solve_stripe_morgue,
    'Projective Alphabet': solve_projective_alphabet,
    'Binary Lattice': solve_binary_lattice,
    'Spectrum Card': solve_spectrum_card,
    'Quadrature Watermark': solve_quadrature_watermark,
    'Feedback Cell': solve_feedback_cell,
    'Ivory Mosaic: Missing Runs': solve_ivory_mosaic,
    'Copper Ledger: Split Settlement': solve_copper_ledger,
    'Archive of Echoes: Broken Directory': solve_archive_of_echoes,
    'Unglossed Register': solve_unglossed_register,
    'Phase Mesh': solve_phase_mesh,
    'Eight-Lane Stegogram': solve_eight_lane_stegogram,
    'Weighted Syntax': solve_weighted_syntax,
    'Drifted Public Clocks': solve_drifted_public_clocks,
    'Fractional Press': solve_fractional_press,
    'Twofold Inventory': solve_twofold_inventory,
    'Anonymous Scans': solve_anonymous_scans,
    'Two Half-Rounds': solve_two_half_rounds,
    'Threefold Budget': solve_threefold_budget,
}

CACHE_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/5c37c35b-aa1e-4cd6-a696-34a60a905191/scratch/cache.pkl"

def load_cache():
    import os
    if os.path.exists(CACHE_PATH):
        with open(CACHE_PATH, 'rb') as f:
            return pickle.load(f)
    return {}

def save_cache(c):
    with open(CACHE_PATH, 'wb') as f:
        pickle.dump(c, f)

if __name__ == "__main__":
    cache = load_cache()
    prev = dispatch
    for seq in range(1, max(archives) + 1):
        try:
            pt = decrypt_seq(seq, prev, archives[seq])
        except Exception as e:
            print(f"FAIL decrypt seq={seq}: {e}")
            print(f"  prev={prev!r}")
            break
        if not pt.startswith(b'LNP3'):
            print(f"=== TERMINAL seq={seq} ===")
            print(pt.decode('utf-8', 'replace'))
            break
        recs = parse_lnp3(pt)
        if seq in cache:
            prev = cache[seq]
            print(f"seq={seq:2d} CACHED: {[r['record'] for r in recs]}")
            continue
        missing = [r['record'] for r in recs if r['record'] not in SOLVERS]
        if missing:
            print(f"=== NEW RECORD TYPES AT seq={seq} (total {len(recs)} recs) ===")
            seen = set()
            for i, r in enumerate(recs):
                if r['record'] not in SOLVERS and r['record'] not in seen:
                    seen.add(r['record'])
                    print(f"\n--- [{i}] {r['record']} ---")
                    print(r['specification'])
                    for obs in r['observations']:
                        print('  obs:', obs['name'], 'keys:', list(obs.keys()))
                        if 'json' in obs:
                            for k, v in obs['json'].items():
                                if isinstance(v, (str, int, float, bool)) or v is None:
                                    print(f"    {k}: {v!r}")
                                else:
                                    print(f"    {k}: {type(v).__name__} len={len(v)}")
                        elif 'text' in obs:
                            t = obs['text']
                            print(f"    text len={len(t)} sample={t[:300]!r}")
                        elif 'hex' in obs:
                            print(f"    hex len={len(obs['hex'])} sample={obs['hex'][:80]}")
            break
        ans_list = [SOLVERS[r['record']](r) for r in recs]
        print(f"seq={seq:2d} OK: {[r['record'] for r in recs]}")
        prev = "\n".join(ans_list)
        cache[seq] = prev
        save_cache(cache)
