import hashlib
import json
import sys

sys.path.insert(0, "ha")
import chain

# --- Puzzle 0: Polyform Foundry ---
d0 = json.loads(open("ha/records/07_0_data.bin").read())[0]["json"]
W, H = d0["width"], d0["height"]
holes = {tuple(h) for h in d0["holes"]}
pieces = d0["pieces"]
anchors = {k: tuple(v) for k, v in d0["anchors"].items()}
pids = sorted(pieces.keys())

# Cell indexing (non-hole cells)
cells = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]
cidx = {c: i for i, c in enumerate(cells)}
ncells = len(cells)

def orientations(pts):
    seen = set()
    for sx in (1, -1):
        for rot in range(4):
            res = []
            for x, y in pts:
                tx, ty = x * sx, y
                for _ in range(rot):
                    tx, ty = -ty, tx
                res.append((tx, ty))
            mx = min(x for x, y in res)
            my = min(y for x, y in res)
            norm = tuple(sorted((x - mx, y - my) for x, y in res))
            seen.add(norm)
    return list(seen)

# For each piece, generate valid placements covering its anchor
piece_opts = []
for pi, pid in enumerate(pids):
    pts = [tuple(p) for p in pieces[pid]]
    ax, ay = anchors[pid]
    opts = []
    seen_masks = set()
    for ori in orientations(pts):
        for ox, oy in ori:
            dx, dy = ax - ox, ay - oy
            placed = []
            mask = 0
            ok = True
            for px, py in ori:
                gx, gy = px + dx, py + dy
                if (gx, gy) not in cidx:
                    ok = False
                    break
                placed.append((gx, gy))
                mask |= 1 << cidx[(gx, gy)]
            if ok and mask not in seen_masks:
                seen_masks.add(mask)
                opts.append((mask, tuple(sorted(placed, key=lambda t: (t[1], t[0])))))
    piece_opts.append(opts)

# Exact cover with MRV on pieces (since all 20 must be placed)
chosen = [None] * len(pids)
sols = []

def solve_ec(used_cells, done_pieces):
    if len(sols) >= 2:
        return
    if done_pieces == (1 << len(pids)) - 1:
        if used_cells == (1 << ncells) - 1:
            sols.append(chosen[:])
        return
    # Also check MRV: pick piece with fewest valid options
    best_pi = None
    best_opts = None
    for pi in range(len(pids)):
        if (done_pieces >> pi) & 1:
            continue
        cur = [o for o in piece_opts[pi] if (o[0] & used_cells) == 0]
        if not cur:
            return
        if best_opts is None or len(cur) < len(best_opts):
            best_opts = cur
            best_pi = pi
    for mask, placed in best_opts:
        chosen[best_pi] = placed
        solve_ec(used_cells | mask, done_pieces | (1 << best_pi))
        if len(sols) >= 2:
            return

solve_ec(0, 0)
assert len(sols) == 1, f"Found {len(sols)} solutions"
sol = sols[0]
ans0 = "|".join(
    f"{pids[pi]}:" + ",".join(f"{x}.{y}" for x, y in sol[pi])
    for pi in range(len(pids))
)
print("R7.0 SOLVED uniquely!")

# --- Puzzle 1: Overlapping Export ---
d1 = json.loads(open("ha/records/07_1_data.bin").read())[0]["json"]
print("R7.1 keys:", list(d1.keys()))
N = 101
recs = d1["records"]
arr = [None] * N
for start, rot, vals in recs:
    L = len(vals)
    unrot = vals[-rot % L:] + vals[:-rot % L:]
    for i, v in enumerate(unrot):
        idx = (start + i) % N
        if arr[idx] is None:
            arr[idx] = v
        else:
            assert arr[idx] == v, f"Conflict at {idx}"
assert all(v is not None for v in arr)
ans1 = ",".join(str(arr[i]) for i in d1["indices"])
assert hashlib.sha256(ans1.encode()).hexdigest() == d1["answer_sha256"]
print("R7.1 SHA256 verified!")

chain.save_answer(7, ans0 + "\n" + ans1)
items8 = chain.test_next(7)
print(f"RECORD 8 UNWRAPPED! {len(items8)} puzzles")
for i, (sp, dt) in enumerate(items8):
    print(f"--- R8.{i} ({len(dt)} bytes) ---")
    print(sp[:300])
