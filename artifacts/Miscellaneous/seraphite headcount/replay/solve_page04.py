import json
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_04.txt").read_text())
f = data["evidence"][0]["json"]
W, H = f["width"], f["height"]
holes = {tuple(h) for h in f["holes"]}
pieces = f["pieces"]
anchors = {k: tuple(v) for k, v in f["anchors"].items()}

# Valid board cells
valid = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]
cell_to_bit = {c: i for i, c in enumerate(valid)}
ALL_CELLS = (1 << len(valid)) - 1
print(f"Board: {W}x{H}, holes={len(holes)}, valid={len(valid)}, sum_pieces={sum(len(v) for v in pieces.values())}")

# Verify no anchor in holes
for pid, a in anchors.items():
    assert a in cell_to_bit, f"Anchor {pid}: {a} not valid"

def orientations(cells):
    seen = set()
    pts = [tuple(p) for p in cells]
    for flip in (1, -1):
        for rot in range(4):
            cur = []
            for x, y in pts:
                tx, ty = x, flip * y
                for _ in range(rot):
                    tx, ty = -ty, tx
                cur.append((tx, ty))
            mx = min(p[0] for p in cur)
            my = min(p[1] for p in cur)
            norm = tuple(sorted((p[0] - mx, p[1] - my) for p in cur))
            seen.add(norm)
    return list(seen)

# Generate valid placements for each piece (must cover its anchor, no holes, no other piece's anchor!)
other_anchors_map = {}
anchor_set = set(anchors.values())
piece_names = sorted(pieces.keys())
placements = {}

for pid in piece_names:
    anc = anchors[pid]
    forbidden = holes | (anchor_set - {anc})
    plist = []
    seen_masks = set()
    for ori in orientations(pieces[pid]):
        for ox, oy in ori:
            dx, dy = anc[0] - ox, anc[1] - oy
            placed = [(x + dx, y + dy) for x, y in ori]
            ok = True
            mask = 0
            for px, py in placed:
                if not (0 <= px < W and 0 <= py < H) or (px, py) in forbidden:
                    ok = False
                    break
                mask |= (1 << cell_to_bit[(px, py)])
            if ok and mask not in seen_masks:
                seen_masks.add(mask)
                plist.append((mask, tuple(placed)))
    placements[pid] = plist
    print(f"  {pid} (size {len(pieces[pid])}, anchor {anc}): {len(plist)} placements")

# Exact cover backtracking (MRV on pieces first)
solutions = []

def solve(used_mask, rem_pieces, chosen):
    if not rem_pieces:
        if used_mask == ALL_CELLS:
            solutions.append(dict(chosen))
        return
    # Filter compatible placements & pick piece with fewest options
    best_pid = None
    best_opts = None
    for pid in rem_pieces:
        opts = [p for p in placements[pid] if (p[0] & used_mask) == 0]
        if not opts:
            return
        if best_opts is None or len(opts) < len(best_opts):
            best_opts = opts
            best_pid = pid
    next_rem = [p for p in rem_pieces if p != best_pid]
    for mask, cells in best_opts:
        chosen[best_pid] = cells
        solve(used_mask | mask, next_rem, chosen)
        del chosen[best_pid]
        if len(solutions) >= 2:
            return

solve(0, piece_names, {})
print(f"Solutions found: {len(solutions)}")
sol = solutions[0]

# Verify
seen = set()
for pid, cells in sol.items():
    assert anchors[pid] in cells
    for c in cells:
        assert c not in seen and c not in holes
        seen.add(c)
assert len(seen) == len(valid)
print("ALL EXACT COVER CONSTRAINTS VERIFIED!")

# Format: id:x.y,x.y,... sorted by row (y) then column (x), pieces in ID order joined by |
def fmt_answer(sol, sort_by_yx=True):
    parts = []
    for pid in sorted(sol.keys()):
        if sort_by_yx:
            cs = sorted(sol[pid], key=lambda p: (p[1], p[0]))
        else:
            cs = sorted(sol[pid], key=lambda p: (p[0], p[1]))
        parts.append(pid + ":" + ",".join(f"{x}.{y}" for x, y in cs))
    return "|".join(parts)

for sort_by_yx in (True, False):
    ans = fmt_answer(sol, sort_by_yx)
    print(f"Trying sort_by_yx={sort_by_yx}: {ans[:80]}...")
    try:
        text, sha = decrypt_and_save(5, ans)
        print(f"\nPAGE 5 DECRYPT OK! (sort_by_yx={sort_by_yx}) sha={sha}")
        print(text)
        break
    except Exception as e:
        print(f"  Failed: {e}")
