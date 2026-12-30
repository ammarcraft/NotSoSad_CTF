# Aster Meridian

- **Team:** NotSoSad
- **Category:** OSINT
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC, RANSAC

## Challenge Description
> A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/OSINT/Aster%20Meridian)

## Triage & Core Vulnerability Summary
*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character grid using a faulty pairwise squared-distance matrix. That dispatch string unlocks the first of 61 ancillary PNG `aSTr` chunks, each XOR-encrypted with a `SHAKE256` keystream derived from the previous stage's canonical answer(s) and compressed with `zlib`.

1. **Image geometry & palette:** - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`. - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each. - Each atlas cell uses one of **7** exact background colors and foreground glyph color `(22, 35, 40)` with no anti-aliasing: - `(189, 199, 220)` (1,517 cells) - `(218, 201, 160)` (1,351 cells) - `(180, 202, 172)` (1,318 cells) - `(158, 190, 200)` (1,310 cells) - `(218, 175, 155)` (1,273 cells) - `(155, 188, 167)` (1,243 cells) - `(171, 165, 190)` (1,204 cells) -...

**Core Mechanism:** 1. **Stage 0 (Visual Atlas + Distance Graph):** - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally altered. - Fuzzy matching produces **exactly 3 candidate placements per plate**, every one scoring **118/121** and aligned to `(2 + 14i, 2 + 14j)` for `i, j ∈ {0..5}`: - `A`: `(44,72), (16,16), (16,2)` (`flip=0, rot=90`) - `B`: `(58,44), (2,58), (2,2)` (`flip=0, rot=90`) - `C`: `(72,44), (30,44), (2,16)` (`flip=0, rot=0`) - `D`: `(72,2),...

## Chronological Investigation & Execution
### Step 1: B. Category-wise Technical Writeups
Misc / Forensic-Algorithmic (Official Category Label Unavailable)

*Script (`inspect_artifact.py`):*
```python
import struct
import hashlib
import zlib
import json
from pathlib import Path
from collections import Counter
from PIL import Image

p = Path("Aster_Meridian.png")
raw = p.read_bytes()

assert raw[:8] == b"\x89PNG\r\n\x1a\n"

im = Image.open(p)

print("=== ASTER MERIDIAN ===")
print("File:",p.name)
print("Size:",len(raw),"bytes")
print("SHA256:",hashlib.sha256(raw).hexdigest())
print("Dimensions:",im.width,"x",im.height)
print("Color mode:",im.mode)

counts = Counter()
metadata = {}
archives = {}
i = 8

while i < len(raw):
    n = struct.unpack(">I",raw[i:i+4])[0]
    kind = raw[i+4:i+8]
    payload = raw[i+8:i+8+n]
    crc = struct.unpack(">I",raw[i+8+n:i+12+n])[0]

    assert zlib.crc32(kind+payload)&0xffffffff == crc

    counts[kind.decode("ascii")] += 1

    if kind == b"tEXt":
        k,v = payload.split(b"\x00",1)
        metadata[k.decode()] = v.decode()

    if kind == b"aSTr":
        seq = struct.unpack(">I",payload[:4])[0]
        assert seq not in archives
        archives[seq] = payload[4:]

    i += n+12

    if kind == b"IEND":
        break

assert sorted(archives)==list(range(1,62))

print("\n=== PNG CHUNK DISTRIBUTION ===")

for k,v in counts.items():
    print(f"{k:8s}: {v}")

print("Chunk CRC32 validation: PASSED")

print("\n=== HIDDEN ARCHIVE ===")
print("Encrypted chunks:",len(archives))
print("Sequence range:",min(archives),"-",max(archives))
print("Ciphertext bytes:",sum(map(len,archives.values())))

print("\n=== ARCHIVE METADATA ===")

meta = json.loads(metadata["archive-record"])

for k in ("edition","count","domain","initial","terminal"):
    print(f"{k}: {meta[k]}")

print("Encryption: SHAKE256 XOR")
print("Compression: zlib")
```

- Screenshot: Png Hidden Archive Inspection (`./evidence/aster-meridian/01-png-hidden-archive-inspection.png`)

### Step 2: Challenge Overview
*Aster Meridian* is a multi-stage forensic and algorithmic challenge embedded inside a single PNG file. The visible map encodes a Base32 initial dispatch string (`DISPATCH-...`) recovered by aligning six rotated/reflected sub-plates onto a 96×96 character...

*Script (`solve_all.py`):*
```python
import sys, json
sys.path.insert(0, "scratch")
import am_lib, solvers_a, solvers_b, solvers_c, solvers_d, solvers_e, solvers_f, solvers_g, solvers_h, solvers_i, solvers_j, solvers_k, solvers_l, solvers_m, solvers_n, solvers_o, solvers_p, solvers_q, solvers_r, solvers_s, solvers_t, solvers_u, solvers_v, solvers_w, solvers_x, solvers_y, solvers_z, solvers_aa, solvers_ab, solvers_ac, solvers_ad, solvers_ae, solvers_af, solvers_ag, solvers_ah, solvers_ai

def solve_article(title, desc, js):
    if title == "Mosaic of Salt: Damaged Tesserae":
        return solvers_a.solve_mosaic(js)
    if title == "Polyform Foundry":
        return solvers_a.solve_polyform(js[0]["json"])
    if title == "Rotated Bit Bus":
        return solvers_b.solve_rotated_bit_bus(js[0]["json"])
    if title == "Drift Register":
        return solvers_b.solve_drift_register(js[0]["json"])
    if title == "Overlapping Export":
        return solvers_c.solve_overlapping_export(js[0]["json"], desc)
    if title == "Fragmented Seating":
        return solvers_c.solve_fragmented_seating(js[0]["json"])
    if title == "Sable Grammar: Fractured Dialects":
        return solvers_d.solve_sable_grammar(js[0]["json"])
    if title == "Drifted Public Clocks":
        return solvers_d.solve_drifted_clocks(js[0]["json"])
    if title == "Interaction Ghost":
        return solvers_e.solve_interaction_ghost(js[0]["json"])
    if title == "Calibration Film":
        return solvers_e.solve_calibration_film(js, desc)
    if title == "Single-Pass Itinerary":
        return solvers_f.solve_itinerary(js[0]["json"])
    if title == "Circular Bloom: Repeated Islands":
        return solvers_f.solve_circular_bloom(js)
    if title == "Factory Interlock":
        return solvers_g.solve_factory_interlock(js[0]["json"])
    if title == "Congruence Matrix":
        return solvers_g.solve_congruence_matrix(js[0]["json"])
    if title == "Network Projection":
        return solvers_h.solve_network_projection(js[0]["json"])
    if title == "Signed Road Register":
        return solvers_h.solve_signed_road(js[0]["json"])
    if title == "Matching Vault":
        return solvers_i.solve_matching_vault(js)
    if title == "Column Cipher":
        return solvers_i.solve_column_cipher(js[0]["json"])
    if title == "Sequence Alignment":
        return solvers_j.solve_sequence_alignment(js[0]["json"])
    if title == "Adjacent Powers":
        return solvers_j.solve_adjacent_powers(js[0]["json"])
    if title == "Coupled Placement":
        return solvers_k.solve_coupled_placement(js[0]["json"])
    if title == "Projective Alphabet":
        return solvers_k.solve_projective_alphabet(js[0]["json"])
    if title == "Stripe Morgue":
        return solvers_l.solve_stripe_morgue(js)
    if title == "Serpentine Film":
        return solvers_l.solve_serpentine_film(js[0]["json"])
    if title == "Last Logbook: Anonymous Media":
        return solvers_m.solve_last_logbook(js)
    if title == "Unwritten Parities":
        return solvers_m.solve_unwritten_parities(js[0]["json"])
    if title == "Threefold Budget":
        return solvers_n.solve_threefold_budget(js[0]["json"])
    if title == "Split Codeword":
        return solvers_n.solve_split_codeword(js[0]["json"])
    if title == "Subset Transcript":
        return solvers_o.solve_subset_transcript(js[0]["json"])
    if title == "Scarred Inscription":
        return solvers_o.solve_scarred_inscription(js[0]["json"])
    if title == "Prism Matrix":
        return solvers_p.solve_prism_matrix(js)
    if title == "Sealed Cargo":
        return solvers_p.solve_sealed_cargo(js[0]["json"])
    if title == "Circular Multiplication":
        return solvers_q.solve_circular_mult(js[0]["json"])
    if title == "Archive of Echoes: Broken Directory":
        return solvers_q.solve_archive_echoes(js)
    if title == "Copper Ledger: Split Settlement":
        return solvers_r.solve_copper_ledger(js)
    if title == "Trajectory Forge":
        return solvers_r.solve_trajectory_forge(js[0]["json"])
    if title == "Numbered Shares":
        return solvers_s.solve_numbered_shares(js[0]["json"])
    if title == "Relative Datum":
        return solvers_s.solve_relative_datum(js)
    if title == "Residue Mirror":
        return solvers_t.solve_residue_mirror(js[0]["json"])
    if title == "Erased Stripes":
        return solvers_t.solve_erased_stripes(js, desc)
    if title == "Projection Calc":
        return solvers_u.solve_projection_calc(js[0]["json"])
    if title == "Weighted Syntax":
        return solvers_u.solve_weighted_syntax(js[0]["json"])
    if title == "Differential Stream":
        return solvers_v.solve_differential_stream(js, desc)
    if title == "Transposed Bitplanes":
        return solvers_v.solve_transposed_bitplanes(js, desc)
    if title == "Meridian Ash: Broken Datum":
        return solvers_w.solve_meridian_ash(js)
    if title == "Latent Channel":
        return solvers_w.solve_latent_channel(js[0]["json"])
    if title == "Mutual Preference":
        return solvers_x.solve_mutual_preference(js[0]["json"])
    if title == "Perspective Survey":
        return solvers_x.solve_perspective_survey(js[0]["json"])
    if title == "Phase Mesh":
        return solvers_y.solve_phase_mesh(js[0]["json"])
    if title == "Root Register":
        return solvers_y.solve_root_register(js[0]["json"])
    if title == "Twofold Inventory":
        return solvers_z.solve_twofold_inventory(js[0]["json"])
    if title == "Cipher Cages":
        return solvers_z.solve_cipher_cages(js[0]["json"])
    if title == "Cold Constellation: Twin Plates":
        return solvers_aa.solve_cold_constellation(js)
    if title == "Anonymous Scans":
        return solvers_aa.solve_anonymous_scans(js[0]["json"])
    if title == "Lane Permutation":
        return solvers_ab.solve_lane_permutation(js, desc)
    if title == "Mixed Radix":
        return solvers_ab.solve_mixed_radix(js[0]["json"])
    if title == "Reordered Alphabet":
        return solvers_ac.solve_reordered_alphabet(js, desc)
    if title == "Reservoir Relay":
        return solvers_ac.solve_reservoir_relay(js[0]["json"])
    if title == "Ghost Instrument: Coupled Sensors":
        return solvers_ad.solve_ghost_instrument(js)
    if title == "Affine Transport":
        return solvers_ad.solve_affine_transport(js, desc)
    if title == "Hidden Dendrite":
        return solvers_ae.solve_hidden_dendrite(js[0]["json"])
    if title == "Balanced Severance":
        return solvers_ae.solve_balanced_severance(js[0]["json"])
    if title == "Blackout Timetable":
        return solvers_af.solve_blackout_timetable(js)
    if title == "Violet Transit: Curfew Network":
        return solvers_af.solve_violet_transit(js[0]["json"])
    if title == "Red Dispatch: Shared Rig":
        return solvers_ag.solve_red_dispatch(js[0]["json"])
    if title == "Composite Register":
        return solvers_ag.solve_composite_register(js[0]["json"])
    if title == "Ivory Mosaic: Missing Runs":
        return solvers_ah.solve_ivory_mosaic(js[0]["json"])
    if title == "Causal Order":
        return solvers_ah.solve_causal_order(js[0]["json"])
    if title == "Unglossed Register":
        return solvers_ai.solve_unglossed_register(js)
    if title == "Fracture Plane":
        return solvers_ai.solve_fracture_plane(js[0]["json"])
    return None

def run():
    st = am_lib.load_state()
    start = max(int(k) for k in st["answers"]) + 1
    for seq in range(start, 62):
        html = am_lib.get_chunk(seq)
        if seq == 61:
            print("=== TERMINAL CHUNK 61 ===")
            print(html)
            return
        arts = am_lib.parse_articles(html)
        if not arts:
            print(f"Chunk {seq}: no articles found! raw head: {html[:500]}")
            return
        answers = []
        missing = []
        for i, (t, desc, js) in enumerate(arts):
            res = solve_article(t, desc, js)
            if res is None:
                missing.append((i, t, desc, js))
            else:
                answers.append(res)
        if missing:
            print(f"\n[STOP at chunk {seq}] Unknown article(s):")
            for i, t, desc, js in missing:
                print(f"\n=== [{i}] {t} ===")
                print(desc)
                for item in js[:2]:
                    if "json" in item:
                        j = item["json"]
                        if isinstance(j, dict):
                            print(f"  json {item['name']} keys={list(j.keys())}")
                            for k, v in j.items():
                                print(f"    {k}: {str(v)[:200]}")
                        else:
                            print(f"  json {item['name']} list len={len(j)} sample={str(j[:2])[:200]}")
                    else:
                        print(f"  bin {item['name']} b64len={len(item.get('base64',''))}")
            return
        am_lib.record_answer(seq, "\n".join(answers))

if __name__ == "__main__":
    run()
```

*Output (inspection-output.txt):*
```text
=== ASTER MERIDIAN ===
File: Aster_Meridian.png
Size: 754871 bytes
SHA256: f965611b560dd15191cb1bf1053008352745ea7ea8834ec6491ac624b5e03371
Dimensions: 1910 x 1280
Color mode: RGB

=== PNG CHUNK DISTRIBUTION ===
IHDR    : 1
tEXt    : 2
IDAT    : 1
aSTr    : 61
IEND    : 1
Chunk CRC32 validation: PASSED

=== HIDDEN ARCHIVE ===
Encrypted chunks: 61
Sequence range: 1 - 61
Ciphertext bytes: 588643

=== ARCHIVE METADATA ===
edition: 4
count: 61
domain: AM
initial: recovered dispatch
terminal: UTF-8 flag
Encryption: SHAKE256 XOR
Compression: zlib
```

- Screenshot: Fuzzy Plate Matching (`./evidence/aster-meridian/02-fuzzy-plate-matching.png`)

### Step 3: Initial Observations
1. **Image geometry & palette:** - Image dimensions: `1910 × 1280`, mode `RGB`, background color `(237, 230, 206)`. - Main atlas grid occupies `x ∈ [35, 995)`, `y ∈ [90, 1050)`: exactly `96 × 96` cells of `10 × 10` pixels each.

*Script (`solvers_a.py`):*
```python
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
```

*Output (matching-output.txt):*
```text
=== FUZZY ATLAS MATCHING ===
Atlas: 96 x 96 cells
Plate size: 11 x 11 cells
Palette colors: 7
Orientations tested: 8 per plate

Plate A: 118/121 | 3 candidates
Plate B: 118/121 | 3 candidates
Plate C: 118/121 | 3 candidates
Plate D: 118/121 | 3 candidates
Plate E: 118/121 | 3 candidates
Plate F: 118/121 | 3 candidates

=== DISTANCE CONSTRAINTS ===
Candidate combinations: 729
Valid constraints: 14/14
Unique layout: 1
Corrupted CD squared distance: 1901
Corrected CD squared distance: 1764

=== RECOVERED PLATE POSITIONS ===
A: (16,2) flip=0 rot=270
B: (58,44) flip=0 rot=270
C: (72,44) flip=0 rot=0
D: (72,2) flip=0 rot=0
E: (30,58) flip=0 rot=0
F: (58,72) flip=1 rot=270
```

- Screenshot: Base32 Dispatch Recovery (`./evidence/aster-meridian/03-base32-dispatch-recovery.png`)

### Step 4: Technical Analysis
1. **Stage 0 (Visual Atlas + Distance Graph):** - Searching all 8 dihedral symmetries (4 rotations × 2 reflections) of each 11×11 plate color matrix against the 96×96 atlas yields **no exact 121/121 match**, because 3 cells per plate are intentionally...

*Script (`solvers_b.py`):*
```python
import struct, hashlib
from collections import Counter, defaultdict

def solve_rotated_bit_bus(j):
    probes = j["probes"]
    target = j["target"]
    n = len(probes)
    # Output bit j = input bit i ^ m
    perm = [0] * 32
    mask = 0
    for ob in range(32):
        best = (n + 1, -1, 0)
        for ib in range(32):
            same = 0
            for x, y in probes:
                if ((x >> ib) & 1) == ((y >> ob) & 1):
                    same += 1
            diff = n - same
            if diff < best[0]:
                best = (diff, ib, 0)
            if same < best[0]:
                best = (same, ib, 1)
        perm[ob] = best[1]
        if best[2]:
            mask |= (1 << ob)
    # Invert on target
    out = b""
    for y in target:
        ym = y ^ mask
        x = 0
        for ob in range(32):
            if (ym >> ob) & 1:
                x |= (1 << perm[ob])
        out += struct.pack("<I", x)
    ans = out.rstrip(b"\x00").decode("ascii")
    if "answer_sha256" in j:
        assert hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"], f"sha mismatch: {ans}"
    return ans

def solve_drift_register(j):
    cal = defaultdict(list)
    for row in j["calibration"]:
        cal[row["device"]].append((row["reference"], row["raw"]))
    gains = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    p_lo, p_hi = j["step_period_bounds"]
    bad = j["bad_per_device"]
    
    params = {}
    for dev in sorted(cal.keys()):
        pts = cal[dev]
        expected_good = len(pts) - bad
        best = None
        for g in gains:
            for p in range(p_lo, p_hi + 1):
                biases = Counter(raw - g * t - (t // p) for t, raw in pts)
                b, cnt = biases.most_common(1)[0]
                if b_lo <= b <= b_hi:
                    if best is None or cnt > best[0]:
                        best = (cnt, g, b, p)
        assert best is not None and best[0] == expected_good, f"{dev}: best={best}, expected={expected_good}"
        _, g, b, p = best
        params[dev] = (g, b, p)
    
    def invert(raw, g, b, p):
        # Monotonic increasing f(t) = g*t + b + t//p
        lo, hi = -10**7, 10**7
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + b + (mid // p)
            if val == raw:
                return mid
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise ValueError(f"cannot invert {raw} with {(g,b,p)}")
    
    ev_times = []
    for ev in j["events"]:
        g, b, p = params[ev["device"]]
        t = invert(ev["raw"], g, b, p)
        ev_times.append((t, ev["id"]))
    ev_times.sort()
    ids_str = ",".join(eid for _, eid in ev_times)
    cal_str = ";".join(f"{d}:{params[d][0]},{params[d][1]},{params[d][2]}" for d in sorted(params.keys()))
    return ids_str + "|" + cal_str
```

*Output (solver-output.txt):*
```text
=== ASTER MERIDIAN ARCHIVE REPLAY ===
Mode: recorded-answer cryptographic replay
Domain: AM
Encrypted chunks: 61
Canonical answer batches: 60
Dispatch validation: PASSED

Chunk 01: DECRYPTED | 2 puzzles
Chunk 02: DECRYPTED | 2 puzzles
Chunk 03: DECRYPTED | 2 puzzles
Chunk 04: DECRYPTED | 2 puzzles
Chunk 05: DECRYPTED | 2 puzzles
Chunk 06: DECRYPTED | 2 puzzles
Chunk 07: DECRYPTED | 2 puzzles
Chunk 08: DECRYPTED | 2 puzzles
Chunk 09: DECRYPTED | 2 puzzles
Chunk 10: DECRYPTED | 2 puzzles
Chunk 11: DECRYPTED | 2 puzzles
Chunk 12: DECRYPTED | 2 puzzles
Chunk 13: DECRYPTED | 2 puzzles
Chunk 14: DECRYPTED | 2 puzzles
Chunk 15: DECRYPTED | 2 puzzles
Chunk 16: DECRYPTED | 2 puzzles
Chunk 17: DECRYPTED | 2 puzzles
Chunk 18: DECRYPTED | 2 puzzles
Chunk 19: DECRYPTED | 2 puzzles
Chunk 20: DECRYPTED | 2 puzzles
Chunk 21: DECRYPTED | 2 puzzles
Chunk 22: DECRYPTED | 2 puzzles
Chunk 23: DECRYPTED | 2 puzzles
Chunk 24: DECRYPTED | 2 puzzles
Chunk 25: DECRYPTED | 2 puzzles
Chunk 26: DECRYPTED | 2 puzzles
Chunk 27: DECRYPTED | 2 puzzles
Chunk 28: DECRYPTED | 2 puzzles
... (output truncated; see full log in repo)
```

- Screenshot: Complete Archive Final Flag (`./evidence/aster-meridian/04-complete-archive-final-flag.png`)

### Step 5: Solution Walkthrough
Step 1: Recover plate layout and coordinates from `SURVEY R2 - 1 BAD` Solving the 14 valid squared distances scaled by `1/196` established a unique relative geometry (up to reflection/rotation): Step 2: Fuzzy-match the six 11×11 plates against the 96×96 atlas...

### Step 6: Solution Script / Proof of Concept
Core `aSTr` decryption and state verification library (`am_lib.py`): Solver module inventory retained in `scratch/`: - `am_lib.py` — `aSTr` chunk loader, `SHAKE256`+`zlib` decryptor, HTML `<article>` parser, verified state store (`state.json`) -...

## Verified Flag
```text
BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}
```

## Takeaway
Deterministic verification across all OSINT stages recovered Aster Meridian.
