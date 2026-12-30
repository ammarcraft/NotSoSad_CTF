import sys, json, itertools, random
import numpy as np
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
items = arc.decrypt_record(recs, 1, arc.DISPATCH)

# --- Item 0: Polyform Foundry ---
f = items[0]["observations"][0]["json"]
W, H = f["width"], f["height"]
holes = set(tuple(p) for p in f["holes"])
pieces = f["pieces"]
anchors = {k: tuple(v) for k, v in f["anchors"].items()}

def symmetries(cells):
    pts = [tuple(c) for c in cells]
    seen = set()
    res = []
    for sx in (1, -1):
        for sy in (1, -1):
            for swap in (False, True):
                t = []
                for x, y in pts:
                    nx, ny = (y*sy, x*sx) if swap else (x*sx, y*sy)
                    t.append((nx, ny))
                mx = min(p[0] for p in t)
                my = min(p[1] for p in t)
                norm = tuple(sorted((p[0]-mx, p[1]-my) for p in t))
                if norm not in seen:
                    seen.add(norm)
                    res.append(norm)
    return res

def cell_bit(x, y):
    return 1 << (y * W + x)

board_mask = 0
for y in range(H):
    for x in range(W):
        if (x, y) not in holes:
            board_mask |= cell_bit(x, y)

# Build valid placements per piece containing its anchor
pids = sorted(pieces.keys())
placements = {}
for pid in pids:
    ax, ay = anchors[pid]
    plist = []
    seen_m = set()
    for sym in symmetries(pieces[pid]):
        # Each cell (cx, cy) in sym could align with (ax, ay)
        for cx, cy in sym:
            dx, dy = ax - cx, ay - cy
            m = 0
            ok = True
            coords = []
            for px, py in sym:
                gx, gy = px + dx, py + dy
                if not (0 <= gx < W and 0 <= gy < H) or (gx, gy) in holes:
                    ok = False
                    break
                m |= cell_bit(gx, gy)
                coords.append((gx, gy))
            if ok and m not in seen_m:
                seen_m.add(m)
                coords.sort(key=lambda c: (c[1], c[0]))
                plist.append((m, coords))
    placements[pid] = plist

# Backtracking with MRV on pieces (or cells)
sol = {}
def solve_poly(used_mask, rem_pids):
    if not rem_pids:
        return used_mask == board_mask
    # Pick piece with fewest valid placements
    best_pid = None
    best_opts = None
    for pid in rem_pids:
        opts = [o for o in placements[pid] if not (o[0] & used_mask)]
        if not opts:
            return False
        if best_opts is None or len(opts) < len(best_opts):
            best_opts = opts
            best_pid = pid
            if len(best_opts) == 1:
                break
    nxt = [p for p in rem_pids if p != best_pid]
    for m, coords in best_opts:
        sol[best_pid] = coords
        if solve_poly(used_mask | m, nxt):
            return True
    del sol[best_pid]
    return False

assert solve_poly(0, pids), "Polyform failed"
ans0 = "|".join(f"{pid}:" + ",".join(f"{x}.{y}" for x, y in sol[pid]) for pid in pids)
print("ANS0 ok, len=", len(ans0))

# --- Item 1: Interaction Ghost ---
s = items[1]["observations"][0]["json"]
nfeat = s["features"]
bound = s["bound"]
corrupt_n = s["corrupt_rows"]
rows = s["rows"]
target_inliers = len(rows) - corrupt_n

X_base = np.array([[1] + r["features"] for r in rows], dtype=np.float64)
y_all = np.array([r["output"] for r in rows], dtype=np.float64)
ids = [r["id"] for r in rows]

rng = random.Random(42)
ans1 = None
for i, j in itertools.combinations(range(nfeat), 2):
    inter = np.array([r["features"][i] * r["features"][j] for r in rows], dtype=np.float64)
    A = np.column_stack([X_base, inter])
    for _ in range(5000):
        idx = rng.sample(range(len(rows)), 8)
        As = A[idx]
        if abs(np.linalg.det(As)) < 1e-6:
            continue
        w = np.linalg.solve(As, y_all[idx])
        wi = np.rint(w).astype(np.int64)
        if np.any(np.abs(wi) > bound):
            continue
        if np.all(np.abs(w - wi) < 1e-5):
            preds = (A @ wi).astype(np.int64)
            bad = [ids[k] for k in range(len(rows)) if preds[k] != int(y_all[k])]
            if len(bad) == corrupt_n:
                bad.sort()
                ans1 = f"{i},{j}|" + ",".join(str(x) for x in wi) + "|" + ",".join(bad)
                print("FOUND ANS1:", ans1)
                break
    if ans1:
        break

assert ans1 is not None, "Interaction Ghost failed"
nxt = arc.record_answer(recs, 1, [ans0, ans1])
print("SUCCESS! Record 2 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
