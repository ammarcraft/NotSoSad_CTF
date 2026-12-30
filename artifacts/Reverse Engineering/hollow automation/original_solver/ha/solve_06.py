import base64
import json
import sys
import zlib

sys.path.insert(0, "ha")
import chain

# --- Puzzle 0: Causal Order ---
d0 = json.loads(open("ha/records/06_0_data.bin").read())[0]["json"]
events = sorted(d0["events"])
n = len(events)
idx = {e: i for i, e in enumerate(events)}
prec = d0["precedence"]
groups = d0["groups"]
target_crc = d0["order_crc32"]

# Build transitive closure
before = [0] * n
after = [0] * n
for u, v in prec:
    iu, iv = idx[u], idx[v]
    after[iu] |= 1 << iv
    before[iv] |= 1 << iu

# Floyd-Warshall with bitmasks
for k in range(n):
    for i in range(n):
        if (after[i] >> k) & 1:
            after[i] |= after[k]
        if (before[i] >> k) & 1:
            before[i] |= before[k]

lo = [before[i].bit_count() for i in range(n)]
hi = [n - 1 - after[i].bit_count() for i in range(n)]
print("R6.0 domain sizes:", [hi[i] - lo[i] + 1 for i in range(n)])
print("R6.0 group sample:", groups[0])

# Group backtracking: assign positions for each group in order of fewest valid tuples
g_info = []
for g in groups:
    mem = sorted(g["members"])
    mids = [idx[e] for e in mem]
    ssum = g["slot_sum"]
    wsum = g["weighted"]
    g_info.append((mids, ssum, wsum))

used = 0
pos_of = [-1] * n

def gen_group_tuples(mids, ssum, wsum, used_mask):
    # 4 members with weights 1,2,3,4
    # domain of each member m: range(lo[m], hi[m]+1) excluding used_mask and respecting precedence
    res = []
    doms = []
    for m in mids:
        d = []
        # Tighten lo/hi using already assigned
        l, h = lo[m], hi[m]
        for x in range(l, h + 1):
            if not ((used_mask >> x) & 1):
                d.append(x)
        doms.append(d)
    m0, m1, m2, m3 = mids
    for p0 in doms[0]:
        s0 = p0
        w0 = p0
        for p1 in doms[1]:
            if p1 == p0: continue
            if ((after[m0] >> m1) & 1) and not (p0 < p1): continue
            if ((after[m1] >> m0) & 1) and not (p1 < p0): continue
            s1 = s0 + p1
            w1 = w0 + 2 * p1
            for p2 in doms[2]:
                if p2 == p0 or p2 == p1: continue
                if ((after[m0] >> m2) & 1) and not (p0 < p2): continue
                if ((after[m2] >> m0) & 1) and not (p2 < p0): continue
                if ((after[m1] >> m2) & 1) and not (p1 < p2): continue
                if ((after[m2] >> m1) & 1) and not (p2 < p1): continue
                p3 = ssum - (s1 + p2)
                if p3 < lo[m3] or p3 > hi[m3] or p3 in (p0, p1, p2) or ((used_mask >> p3) & 1):
                    continue
                if w1 + 3 * p2 + 4 * p3 != wsum:
                    continue
                if ((after[m0] >> m3) & 1) and not (p0 < p3): continue
                if ((after[m3] >> m0) & 1) and not (p3 < p0): continue
                if ((after[m1] >> m3) & 1) and not (p1 < p3): continue
                if ((after[m3] >> m1) & 1) and not (p3 < p1): continue
                if ((after[m2] >> m3) & 1) and not (p2 < p3): continue
                if ((after[m3] >> m2) & 1) and not (p3 < p2): continue
                # Check against already assigned
                ok = True
                for m, p in ((m0, p0), (m1, p1), (m2, p2), (m3, p3)):
                    bm = before[m]
                    while bm:
                        b = (bm & -bm).bit_length() - 1
                        bm &= bm - 1
                        if pos_of[b] != -1 and not (pos_of[b] < p):
                            ok = False; break
                    if not ok: break
                    am = after[m]
                    while am:
                        a = (am & -am).bit_length() - 1
                        am &= am - 1
                        if pos_of[a] != -1 and not (p < pos_of[a]):
                            ok = False; break
                    if not ok: break
                if ok:
                    res.append((p0, p1, p2, p3))
    return res

# Solve with simple MRV over groups
ans0 = None
def bt(done_mask, used_mask):
    global ans0
    if ans0 is not None:
        return
    if done_mask == (1 << len(g_info)) - 1:
        order = [""] * n
        for i in range(n):
            order[pos_of[i]] = events[i]
        s = ",".join(order)
        if (zlib.crc32(s.encode()) & 0xFFFFFFFF) == target_crc:
            ans0 = s
        return
    best_g = None
    best_cands = None
    for gi, (mids, ssum, wsum) in enumerate(g_info):
        if (done_mask >> gi) & 1:
            continue
        cands = gen_group_tuples(mids, ssum, wsum, used_mask)
        if not cands:
            return
        if best_cands is None or len(cands) < len(best_cands):
            best_cands = cands
            best_g = gi
    mids = g_info[best_g][0]
    for tup in best_cands:
        nmask = used_mask
        for m, p in zip(mids, tup):
            pos_of[m] = p
            nmask |= 1 << p
        bt(done_mask | (1 << best_g), nmask)
        if ans0 is not None:
            return
        for m in mids:
            pos_of[m] = -1

bt(0, 0)
assert ans0 is not None
print("R6.0 SOLVED! CRC32 matched!")

# --- Puzzle 1: Mosaic of Salt: Damaged Tesserae ---
d1 = json.loads(open("ha/records/06_1_data.bin").read())
card = d1[0]["json"]
print("R6.1 card:", card)
thresh = card["threshold"]
corner_id = card["anchor"] if "anchor" in card else card["upper_left"]
size = card.get("grid", card.get("size", 7))

def parse_ppm(raw):
    # P6 binary PPM
    toks = []
    pos = 0
    while len(toks) < 4:
        while raw[pos:pos+1] in b" \t\r\n":
            pos += 1
        if raw[pos:pos+1] == b"#":
            while raw[pos:pos+1] != b"\n":
                pos += 1
            continue
        start = pos
        while raw[pos:pos+1] not in b" \t\r\n":
            pos += 1
        toks.append(raw[start:pos])
    pos += 1  # single whitespace after maxval
    assert toks[0] == b"P6"
    w, h, mv = int(toks[1]), int(toks[2]), int(toks[3])
    assert mv == 255
    px = raw[pos:]
    assert len(px) == w * h * 3
    grid = []
    for r in range(h):
        row = []
        for c in range(w):
            o = (r * w + c) * 3
            row.append((px[o], px[o+1], px[o+2]))
        grid.append(row)
    return w, h, grid

def rot90(grid):
    h = len(grid); w = len(grid[0])
    return [[grid[h - 1 - c][r] for c in range(h)] for r in range(w)]

def get_edges(grid):
    # Clockwise around tile, 22 non-corner pixels per edge:
    # top (0): row 0, c=1..w-2
    # right (1): col w-1, r=1..h-2
    # bottom (2): row h-1, c=w-2..1
    # left (3): col 0, r=h-2..1
    h = len(grid); w = len(grid[0])
    top = [grid[0][c] for c in range(1, w - 1)]
    right = [grid[r][w - 1] for r in range(1, h - 1)]
    bottom = [grid[h - 1][c] for c in range(w - 2, 0, -1)]
    left = [grid[r][0] for r in range(h - 2, 0, -1)]
    return [top, right, bottom, left]

def is_dark(edge):
    return all(ch <= 6 for px in edge for ch in px)

def edge_dist(e1, e2):
    total = 0
    for p1, p2 in zip(e1, reversed(e2)):
        total += abs(p1[0] - p2[0]) + abs(p1[1] - p2[1]) + abs(p1[2] - p2[2])
    return total

tiles = {}
for item in d1[1:]:
    tid = item["name"].split("/")[-1].replace(".ppm", "")
    raw = base64.b64decode(item["base64"])
    w, h, g = parse_ppm(raw)
    rots = []
    cur = g
    for k in range(4):
        es = get_edges(cur)
        dk = tuple(is_dark(e) for e in es)
        rots.append((es, dk))
        cur = rot90(cur)
    tiles[tid] = rots

tids = sorted(tiles.keys())
tidx = {t: i for i, t in enumerate(tids)}
# Precompute compatible states for each position (r, c)
# A state is (ti, k)
cands = [[set() for _ in range(size)] for _ in range(size)]
for r in range(size):
    for c in range(size):
        want_top = (r == 0)
        want_right = (c == size - 1)
        want_bottom = (r == size - 1)
        want_left = (c == 0)
        for ti, t in enumerate(tids):
            if r == 0 and c == 0 and t != corner_id:
                continue
            if (r != 0 or c != 0) and t == corner_id:
                continue
            for k in range(4):
                dk = tiles[t][k][1]
                if dk == (want_top, want_right, want_bottom, want_left):
                    cands[r][c].add((ti, k))

# Cache edge compatibility
compat_lr = {}
compat_tb = {}
def ok_lr(s1, s2):
    key = (s1, s2)
    if key not in compat_lr:
        e1 = tiles[tids[s1[0]]][s1[1]][0][1]  # right
        e2 = tiles[tids[s2[0]]][s2[1]][0][3]  # left
        compat_lr[key] = edge_dist(e1, e2) <= thresh
    return compat_lr[key]

def ok_tb(s1, s2):
    key = (s1, s2)
    if key not in compat_tb:
        e1 = tiles[tids[s1[0]]][s1[1]][0][2]  # bottom
        e2 = tiles[tids[s2[0]]][s2[1]][0][0]  # top
        compat_tb[key] = edge_dist(e1, e2) <= thresh
    return compat_tb[key]

# AC-3 propagation
def ac3(dom):
    changed = True
    while changed:
        changed = False
        # Unique tile elimination
        used_t = {}
        for r in range(size):
            for c in range(size):
                ts = {s[0] for s in dom[r][c]}
                if not ts:
                    return False
                if len(ts) == 1:
                    t = next(iter(ts))
                    if t in used_t:
                        return False
                    used_t[t] = (r, c)
        for r in range(size):
            for c in range(size):
                new_s = set()
                for s in dom[r][c]:
                    if s[0] in used_t and used_t[s[0]] != (r, c):
                        continue
                    if c > 0 and not any(ok_lr(p, s) for p in dom[r][c-1]):
                        continue
                    if c < size - 1 and not any(ok_lr(s, q) for q in dom[r][c+1]):
                        continue
                    if r > 0 and not any(ok_tb(p, s) for p in dom[r-1][c]):
                        continue
                    if r < size - 1 and not any(ok_tb(s, q) for q in dom[r+1][c]):
                        continue
                    new_s.add(s)
                if not new_s:
                    return False
                if len(new_s) < len(dom[r][c]):
                    dom[r][c] = new_s
                    changed = True
    return True

assert ac3(cands)
sizes = [[len(cands[r][c]) for c in range(size)] for r in range(size)]
print("R6.1 after AC3 max cand count:", max(max(row) for row in sizes))
assert all(len(cands[r][c]) == 1 for r in range(size) for c in range(size))

out = []
for r in range(size):
    for c in range(size):
        ti, k = next(iter(cands[r][c]))
        out.append(f"{tids[ti]}:{k}")
ans1 = ",".join(out)
print("R6.1 SOLVED!")

chain.save_answer(6, ans0 + "\n" + ans1)
items7 = chain.test_next(6)
print(f"RECORD 7 UNWRAPPED! {len(items7)} puzzles")
for i, (sp, dt) in enumerate(items7):
    print(f"--- R7.{i} ({len(dt)} bytes) ---")
    print(sp[:300])
