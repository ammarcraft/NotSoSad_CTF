import sys, base64, hashlib
import numpy as np
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 3, state["prev"]["3"])
print("Record 3 item count:", len(items))
for i, it in enumerate(items):
    print(f"  Item {i}: {it.get('record')}")

# --- Item 0: Serial Operators ---
o0 = items[0]["observations"][0]["json"]
p = o0["p"]
by_letter = {}
for ch, x, y in o0["probes"]:
    by_letter.setdefault(ch, []).append((x % p, y % p))
ops = {}
for ch, pts in by_letter.items():
    x1, y1 = pts[0]
    x2, y2 = pts[1]
    a = ((y2 - y1) * pow((x2 - x1) % p, p - 2, p)) % p
    b = (y1 - a * x1) % p
    for x, y in pts:
        assert (a * x + b) % p == y
    ops[ch] = (a, b)

val = o0["terminal"] % p
for ch in reversed(o0["program"]):
    a, b = ops[ch]
    val = ((val - b) * pow(a, p - 2, p)) % p
ans0 = str(val)
sha = hashlib.sha256(ans0.encode()).hexdigest()
print("Item 0:", ans0, "sha_match=", sha == o0["answer_sha256"])
assert sha == o0["answer_sha256"]

# --- Item 1: Mosaic of Salt ---
obs = items[1]["observations"]
card = obs[0]["json"]
N = card["size"]
anchor = card["anchor"]
thresh = card["threshold"]

def parse_ppm(b64):
    raw = base64.b64decode(b64)
    # P6\n24 24\n255\n<data>
    idx = 0
    tokens = []
    while len(tokens) < 4:
        while raw[idx:idx+1].isspace():
            idx += 1
        start = idx
        while not raw[idx:idx+1].isspace():
            idx += 1
        tokens.append(raw[start:idx])
    idx += 1 # single whitespace byte
    w, h = int(tokens[1]), int(tokens[2])
    arr = np.frombuffer(raw[idx:], dtype=np.uint8).reshape((h, w, 3))
    return arr

def get_edges(img):
    # Clockwise around tile, 22 non-corner pixels per edge
    # Top: left->right, Right: top->bottom, Bottom: right->left, Left: bottom->top
    top = img[0, 1:-1, :].astype(np.int32)
    right = img[1:-1, -1, :].astype(np.int32)
    bottom = img[-1, -2:0:-1, :].astype(np.int32)
    left = img[-2:0:-1, 0, :].astype(np.int32)
    return [top, right, bottom, left]

tiles = {}
for ob in obs[1:]:
    tid = ob["name"].split("/")[-1].replace(".ppm", "")
    img = parse_ppm(ob["base64"])
    # k clockwise quarter turns: np.rot90(img, -k)
    rots = []
    dark = []
    for k in range(4):
        rimg = np.rot90(img, -k)
        edges = get_edges(rimg)
        rots.append(edges)
        dark.append([bool(np.all(e <= 6)) for e in edges])
    tiles[tid] = (rots, dark)

tids = sorted(tiles.keys())
tid_idx = {t: i for i, t in enumerate(tids)}
nt = len(tids)

# Precompute edge arrays for vectorized matching
# edge_arr[t, k, side] shape (nt, 4, 4, 22, 3)
edge_arr = np.zeros((nt, 4, 4, 22, 3), dtype=np.int32)
dark_arr = np.zeros((nt, 4, 4), dtype=bool)
for i, t in enumerate(tids):
    rots, dark = tiles[t]
    for k in range(4):
        for s in range(4):
            edge_arr[i, k, s] = rots[k][s]
            dark_arr[i, k, s] = dark[k][s]

# Precompute adjacency compatibility:
# right_ok[(ti, ki)] = list of (tj, kj) where side 1 (right) of (ti,ki) matches reversed side 3 (left) of (tj,kj)
# down_ok[(ti, ki)] = list of (tj, kj) where side 2 (bottom) matches reversed side 0 (top)
flat_e = edge_arr.reshape(nt * 4, 4, 22, 3)
flat_d = dark_arr.reshape(nt * 4, 4)

def build_compat(s1, s2):
    # only non-dark interior edges can match
    a = flat_e[:, s1, :, :].reshape(nt*4, 66)
    b = flat_e[:, s2, ::-1, :].reshape(nt*4, 66)
    ok_d_a = ~flat_d[:, s1]
    ok_d_b = ~flat_d[:, s2]
    compat = [[] for _ in range(nt*4)]
    for i in range(nt*4):
        if not ok_d_a[i]:
            continue
        dists = np.abs(b - a[i]).sum(axis=1)
        js = np.where((dists <= thresh) & ok_d_b)[0]
        # exclude same tile
        ti = i // 4
        js = [int(j) for j in js if j // 4 != ti]
        js.sort(key=lambda j: dists[j])
        compat[i] = js
    return compat

right_compat = build_compat(1, 3)
down_compat = build_compat(2, 0)

# Find anchor orientation (top=0 dark, left=3 dark, right=1 not dark, bottom=2 not dark)
ai = tid_idx[anchor]
start_states = []
for k in range(4):
    st = ai * 4 + k
    if flat_d[st, 0] and flat_d[st, 3] and not flat_d[st, 1] and not flat_d[st, 2]:
        start_states.append(st)
print("Anchor start states:", [(s//4, s%4) for s in start_states])

# Classify tiles by border mask for pruning
# For any cell (r, c): required dark mask = (r==0, c==N-1, r==N-1, c==0)
grid = [-1] * (N * N)
used = [False] * nt

def req_dark(r, c):
    return (r == 0, c == N - 1, r == N - 1, c == 0)

# Precompute states valid for each (r, c) mask
valid_for_mask = {}
for m_t in (False, True):
    for m_r in (False, True):
        for m_b in (False, True):
            for m_l in (False, True):
                m = (m_t, m_r, m_b, m_l)
                valid_for_mask[m] = set(
                    st for st in range(nt*4)
                    if tuple(bool(x) for x in flat_d[st]) == m
                )

# Build right_compat_by_mask? Simple set intersection is plenty fast.
sols = []
def bt(pos):
    if pos == N * N:
        sols.append(list(grid))
        return len(sols) >= 2
    r, c = divmod(pos, N)
    m = req_dark(r, c)
    vm = valid_for_mask[m]
    if c > 0 and r > 0:
        cand = [s for s in right_compat[grid[pos - 1]] if s in vm]
        down_set = set(down_compat[grid[pos - N]])
        cand = [s for s in cand if s in down_set]
    elif c > 0:
        cand = [s for s in right_compat[grid[pos - 1]] if s in vm]
    elif r > 0:
        cand = [s for s in down_compat[grid[pos - N]] if s in vm]
    else:
        cand = [s for s in start_states if s in vm]
    for st in cand:
        ti = st // 4
        if used[ti]:
            continue
        used[ti] = True
        grid[pos] = st
        if bt(pos + 1):
            return True
        used[ti] = False
    return False

bt(0)
print(f"Found {len(sols)} mosaic solution(s)")
assert len(sols) == 1
ans1 = ",".join(f"{tids[st // 4]}:{st % 4}" for st in sols[0])
print("Item 1 ok, len=", len(ans1))

# Save answers so far and check items 2+
if len(items) == 2:
    nxt = arc.record_answer(recs, 3, [ans0, ans1])
    print("SUCCESS! Record 4 decrypted!")
    for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
        print(f"  Item {k}: {it.get('record')}")
else:
    with open("/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch/rec3_partial.txt", "w") as f:
        f.write(ans0 + "\n" + ans1)
    print("Saved partial answers for items 0, 1.")
