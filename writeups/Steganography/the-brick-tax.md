# The Brick Tax

- **Team:** NotSoSad
- **Category:** Steganography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** Reed-Solomon / ECC, LSB / Stego, SAT / Z3 Solver

## Challenge Description
> 

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Steganography/the-brick-tax)

## Challenge Overview & Triage
Figure 5.1 — Reconstructed Pipeline (Not a Live Capture): Tile Normalization, Hamming(15,11), Domino DP & 50-Bit SA. Figure 5.2 — User-Provided Verification Screenshot showing the confirmed flag.

## Core Mechanism / Vulnerability / Math
The Brick Tax hides a multi-layer cryptographic receipt inside a 10×10 mosaic of 24×24-pixel stone tiles. Each tile is rotated/reflected under the dihedral group D4, encoded in a 4-level grayscale palette, and bordered by Hamming(15,11) error-corrected edge dots. An approach-first strategy decomposes the solve into five clean stages: 1. Visual & Layer Triage: Isolate the XOR-recovered tile grid (SOLVED_xor.png) and 6× nearest-neighbor upscaled instruction band (top_text.png). 2.

## Step-by-Step Execution
1. The Brick Tax: Approach-First Steganography & Combinatorial Optimization: D4 Tile Normalization, Hamming(15,11) Edge Jigsaw, Broken-Profile Domino DP & 50-Bit Simulated Annealing
2. Step-by-Step Technical Walkthrough: 3.1 Workspace Triage, Stone Normalization & Hamming(15,11) Edges In D:\CTF\BypassCTF\brick_tax\, SOLVED_xor.png isolates the 240×240 tile region at pixel offset (56, 72) in 4 grayscale levels (0, 85, 170, 255 -> 0..3),...

## Scripts & Terminal Output Proof
### `solve_sl2.py`
```python
import numpy as np
from PIL import Image

p = r"D:\CTF\BypassCTF\brick_tax\The_Brick_Tax (1).png"
arr = np.array(Image.open(p), dtype=np.int16)
R, G, B = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
A = ((G - R) // 2)[::6, ::6]
C = ((G - B) // 2)[::6, ::6]
N = 353

A_c = np.where((A >= 0) & (A <= 3), A, 0).astype(np.int32)
C_c = np.where((C >= 0) & (C <= 3), C, 0).astype(np.int32)

a1, a2 = (68, 5), (68, 347)
c1, c2 = (301, 73), (199, 279)

def inv(x):
    return pow(int(x) % N, N - 2, N)

# Check what M[:, 1] is in both (r, c) and (c, r) conventions!
for label, p1, p2, q1, q2 in [("dir", a1, a2, c1, c2), ("swap", a1, a2, c2, c1)]:
    dc = (p2[1] - p1[1]) % N
    vr = (q2[0] - q1[0]) % N
    vc = (q2[1] - q1[1]) % N
    di = inv(dc)
    m01 = (vr * di) % N
    m11 = (vc * di) % N
    print(f"{label}: col2 of M = ({m01}, {m11}) [signed: ({m01 if m01<N//2 else m01-N}, {m11 if m11<N//2 else m11-N})]")

# Also check the inverse direction: C -> A!
# Wait: for A marks, dr=0, so M_CA @ (c2 - c1) = (0, -11) -> gives a linear constraint on row 0 of M_CA!
# Search ALL det=1 (and det=-1) matrices M_AC mapping a1->q1, a2->q2!
# Fast check: only check 1000 points first (e.g. a grid or first 5 rows) for non-uniform XOR or SUB or correlation!
# If the hidden image is smooth or structured, neighbor correlation of (A ^ C_mapped) on a 50x50 patch or 10 rows is HUGE!

rr_s = np.arange(N, dtype=np.int32)
# Use a horizontal strip of 10 adjacent rows to test h-corr of A^Cv and (A-Cv)%4!
best = []
for label, p1, p2, q1, q2 in [("dir", a1, a2, c1, c2), ("swap", a1, a2, c2, c1)]:
    dc = (p2[1] - p1[1]) % N
    vr = (q2[0] - q1[0]) % N
    vc = (q2[1] - q1[1]) % N
    di = inv(dc)
    m01 = (vr * di) % N
    m11 = (vc * di) % N
    # Sample 40 adjacent rows (r, c) and (r, c+1)
    # Wait: better to sample 20 rows across the image, pairs (r, c) and (r, c+1)
    rows = np.linspace(0, N - 1, 20, dtype=np.int32)
    rr = np.repeat(rows, N)
    cc = np.tile(np.arange(N, dtype=np.int32), 20)
    a_val = A_c[rr, cc]
    # Precompute base term: m01*c + ...
    # Actually we only need to loop m00 in 0..N-1 for det=+1 and det=-1
    # Since m11*m00 - m01*m10 = det, solve for m10 = (m11*m00 - det) * inv(m01)
    inv_m01 = inv(m01)
    # Precompute dr_v = (rr - p1[0]) % N, dc_v = (cc - p1[1]) % N
    drv = (rr - p1[0]) % N
    dcv = (cc - p1[1]) % N
    base_r = (q1[0] + m01 * dcv) % N
    base_c = (q1[1] + m11 * dcv) % N
    for det in [1, N - 1]:
        for m00 in range(N):
            m10 = ((m11 * m00 - det) * inv_m01) % N
            rp = (base_r + m00 * drv) % N
            cp = (base_c + m10 * drv) % N
            cv = C_c[rp, cp]
            xv = a_val ^ cv
            dv = (a_val - cv) & 3
            # Check count of 0s (if structured image has lots of background/foreground) OR horizontal correlation!
            eq = np.sum(xv == 0)
            # Quick horizontal correlation: compare adjacent elements inside each row
            xv2 = xv.reshape(20, N)
            dv2 = dv.reshape(20, N)
            hx = np.sum(xv2[:, :-1] == xv2[:, 1:])
            hd = np.sum(dv2[:, :-1] == dv2[:, 1:])
            score = max(abs(eq - len(xv) / 4) / (len(xv)**0.5), (hx - 20 * 352 / 4) / ((20*352)**0.5), (hd - 20 * 352 / 4) / ((20*352)**0.5))
            if score > 4.5:
                print(f"HIT! {label} det={det if det==1 else -1} M=[[{m00},{m01}],[{m10},{m11}]] eq={eq}/{len(xv)} hx={hx} hd={hd} score={score:.2f}")
                best.append((score, label, det, m00, m01, m10, m11))

print(f"Done. Total hits: {len(best)}")
best.sort(reverse=True)
for b in best[:10]:
    print(" ", b)
```

### `solve_tax.py`
```python
import heapq, hashlib, zlib
import solve_wall_fast as sw

# Get both solutions (R=2 and R=3)
sols = []
for ri in (2, 3):
    s, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[ri], max_nodes=10000)
    if s:
        sols.append((ri, s))

def dijkstra(costs_grid):
    # Start (0,0) -> End (9,9) using (N, W, S, E) costs
    pq = [(0, 0, 0, [(0, 0)])]
    dist = {(0, 0): 0}
    dirs = [(-1, 0, 0), (0, -1, 1), (1, 0, 2), (0, 1, 3)]  # dr, dc, cost_idx
    while pq:
        d, r, c, path = heapq.heappop(pq)
        if (r, c) == (9, 9):
            return d, path
        if d > dist.get((r, c), float("inf")):
            continue
        for dr, dc, idx in dirs:
            nr, nc = r + dr, c + dc
            if 0 <= nr < 10 and 0 <= nc < 10:
                nd = d + costs_grid[r][c][idx]
                if nd < dist.get((nr, nc), float("inf")):
                    dist[(nr, nc)] = nd
                    heapq.heappush(pq, (nd, nr, nc, path + [(nr, nc)]))
    return None, None

for ri, sol in sols:
    raw_rec = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
    inv_rec = bytes(b ^ 0xFF for b in raw_rec)
    pay = inv_rec[2:562]
    print(f"\n=== SOL R={ri} | inv_len={int.from_bytes(inv_rec[:2], 'big')} ===")

    # Build cost grids for both raw and inv
    for mode in ("inv", "raw"):
        cg = []
        for r in range(10):
            row = []
            for c in range(10):
                bs = sw.stones[sol[r][c]]["bs"]
                if mode == "inv":
                    bs = bytes(b ^ 0xFF for b in bs)
                row.append([int.from_bytes(bs[2+2*j:4+2*j], "big") for j in range(4)])
            cg.append(row)

        cost, path = dijkstra(cg)
        print(f"  [{mode}] min_cost={cost} path_len={len(path)}")

        # Derive common CTF keys from min_cost
        keys = [
            ("cost_str_sha256", hashlib.sha256(str(cost).encode()).digest()),
            ("cost_be4_sha256", hashlib.sha256(cost.to_bytes(4, "big")).digest()),
            ("cost_le4_sha256", hashlib.sha256(cost.to_bytes(4, "little")).digest()),
            ("cost_be8_sha256", hashlib.sha256(cost.to_bytes(8, "big")).digest()),
            ("cost_mod256", bytes([cost & 0xFF])),
            ("cost_be2", cost.to_bytes(4, "big")),
            ("cost_le2", cost.to_bytes(4, "little")),
        ]
        for kn, k in keys:
            dec = bytes(pay[i] ^ k[i % len(k)] for i in range(len(pay)))
            if b"BYPASS" in dec or b"CTF{" in dec:
                print(f"  *** PLAIN HIT [{mode}] {kn}: {dec[:120]}")
            for w in (15, -15, 31):
                try:
                    z = zlib.decompress(dec, w)
                    print(f"  *** ZLIB HIT [{mode}] {kn} w={w}: {z[:200]}")
                except Exception:
                    pass
```

### `solve_tax2.py`
```python
import hashlib, heapq, zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

def dijkstra(cg, start=(0, 0), end=(9, 9), order=(0, 1, 2, 3)):
    # order maps (N, W, S, E) to indices in the 4-cost tuple
    pq = [(0, start[0], start[1], [start])]
    dist = {start: 0}
    dirs = [(-1, 0, order[0]), (0, -1, order[1]), (1, 0, order[2]), (0, 1, order[3])]
    while pq:
        d, r, c, path = heapq.heappop(pq)
        if (r, c) == end:
            return d, path
        if d > dist.get((r, c), float("inf")):
            continue
        for dr, dc, idx in dirs:
            nr, nc = r + dr, c + dc
            if 0 <= nr < 10 and 0 <= nc < 10:
                nd = d + cg[r][c][idx]
                if nd < dist.get((nr, nc), float("inf")):
                    dist[(nr, nc)] = nd
                    heapq.heappush(pq, (nd, nr, nc, path + [(nr, nc)]))
    return None, None

def sha256_ctr(seed: bytes, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out.extend(hashlib.sha256(seed + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    return bytes(out[:n])

def try_key(label, pay, key):
    dec = bytes(pay[i] ^ key[i % len(key)] for i in range(len(pay)))
    if b"BYPASS" in dec or b"CTF{" in dec:
        print(f"*** PLAIN HIT [{label}]: {dec[:160]}")
        return True
    for w in (15, -15, 31):
        try:
            z = zlib.decompress(dec, w)
            print(f"*** ZLIB HIT [{label}] w={w}: {z[:200]}")
            return True
        except Exception:
            pass
    return False

raw_rec = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
inv_rec = bytes(b ^ 0xFF for b in raw_rec)
pay = inv_rec[2:562]

for mode in ("inv", "raw"):
    cg, sg = [], []
    for r in range(10):
        cr, sr = [], []
        for c in range(10):
            bs = sw.stones[sol[r][c]]["bs"]
            if mode == "inv":
                bs = bytes(b ^ 0xFF for b in bs)
            sr.append(int.from_bytes(bs[0:2], "big"))
            cr.append([int.from_bytes(bs[2+2*j:4+2*j], "big") for j in range(4)])
        cg.append(cr)
        sg.append(sr)

    cost, path = dijkstra(cg)
    p_sers = [sg[r][c] for r, c in path]
    p_bytes = b"".join(x.to_bytes(2, "big") for x in p_sers)
    print(f"[{mode}] cost={cost} path_sers={p_sers[:6]}... (len={len(p_sers)})")

    seeds = [
        ("cost_str", str(cost).encode()),
        ("cost_be4", cost.to_bytes(4, "big")),
        ("cost_le4", cost.to_bytes(4, "little")),
        ("p_sers_be", p_bytes),
        ("p_sers_csv", ",".join(map(str, p_sers)).encode()),
        ("p_sers_sum", str(sum(p_sers)).encode()),
    ]
    for nm, sd in seeds:
        try_key(f"{mode}_{nm}_sha", pay, hashlib.sha256(sd).digest())
        try_key(f"{mode}_{nm}_ctr", pay, sha256_ctr(sd, len(pay)))
    # Simple single-byte / 2-byte XOR from path serials
    xor_ser = 0
    for x in p_sers:
        xor_ser ^= x
    try_key(f"{mode}_xor_ser_be2", pay, xor_ser.to_bytes(2, "big"))
    try_key(f"{mode}_xor_ser_b1", pay, bytes([xor_ser & 0xFF]))

print("done")
```

### decrypt_flag.log
```text
��N e w   b e s t   v a l i d   e n e r g y :   1 2 5   ( r e s t a r t = 1 8 ) 
 
 
 
 = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = 
 
 S H A - 2 5 6   V E R I F I E D ! !   F L A G   D E C R Y P T E D : 
 
 B Y P A S S _ C T F { 0 n 3 _ p 3 b b l 3 _ 0 7 h 3 r _ w 4 y _ 7 0 _ v 1 c 7 0 r y } 
 
 = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = = 
 
 
```

### find_flag.log
```text
��T a r g e t   M I N _ C O S T   =   3 4 0 0 3 7 
 
     p e r m = ( 0 ,   1 ,   2 ,   3 ) :   l b 0 = 3 3 5 8 3 4   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 0 ,   1 ,   2 ,   3 ) :   n o d e s = 2 5 5 5   f o u n d = F a l s e 
 
     p e r m = ( 3 ,   2 ,   1 ,   0 ) :   l b 0 = 3 2 0 7 0 7   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 3 ,   2 ,   1 ,   0 ) :   n o d e s = 3 0 0 0 2 0   f o u n d = F a l s e 
 
     p e r m = ( 2 ,   3 ,   0 ,   1 ) :   l b 0 = 3 5 9 2 1 7   ( t a r g e t = 3 4 0 0 3 7 ) 
 
     p e r m = ( 0 ,   3 ,   2 ,   1 ) :   l b 0 = 3 3 3 7 6 5   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 0 ,   3 ,   2 ,   1 ) :   n o d e s = 7 7 8 8   f o u n d = F a l s e 
 
     p e r m = ( 1 ,   0 ,   3 ,   2 ) :   l b 0 = 3 2 4 0 5 3   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 1 ,   0 ,   3 ,   2 ) :   n o d e s = 1 3 8 4 6 3   f o u n d = F a l s e 
 
     p e r m = ( 3 ,   0 ,   1 ,   2 ) :   l b 0 = 3 2 6 6 2 7   ( t a r g e t = 3 4 0 0 3 7 ) 
 
         d o n e   p e r m = ( 3 ,   0 ,   1 ,   2 ) :   n o d e s = 3 0 0 0 1 9   f o u n d = F a l s e 
 
 
```

## Verified Flag
```text
BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}
```

## Takeaway
Systematic Steganography analysis and verification resolved The Brick Tax.
