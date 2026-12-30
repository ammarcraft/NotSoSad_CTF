import itertools
from PIL import Image
from collections import Counter

img = Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")
px = img.load()
grid = [[px[56 + c, 72 + r] // 85 for c in range(240)] for r in range(240)]

def fliplr(a): return [row[::-1] for row in a]
def rot90(a, k):
    for _ in range(k % 4):
        n = len(a)
        a = [[a[c][n - 1 - r] for c in range(n)] for r in range(n)]
    return a
def apply_d4(a, flip, k): return rot90(fliplr(a) if flip else a, k)
D4 = [(f, k) for f in (False, True) for k in range(4)]

# Extract canonical 16x16 cores for all 100 stones
cores = []
for sid in range(100):
    sr, sc = divmod(sid, 10)
    t = [grid[sr*24 + r][sc*24:(sc + 1)*24] for r in range(24)]
    bg = t[2][2]
    ep = ([t[0][c] for c in range(4, 20)] + [t[r][0] for r in range(4, 20)] +
          [t[23][c] for c in range(4, 20)] + [t[r][23] for r in range(4, 20)])
    ei = [x for x in ep if x != bg][0]
    for f, k in D4:
        u = apply_d4(t, f, k)
        if u[22][1] == bg and u[1][1] == ei:
            p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
            cores.append([[p_inv[x] for x in row[4:20]] for row in u[4:20]])
            break

print(f"Loaded {len(cores)} cores.")

# Check exact byte/word entropy at every (r, c) for all 100 stones
print("\n=== CHECK 1: Any pixel pair/quad with low cardinality? ===")
low_card = []
for r in range(16):
    for c in range(16):
        u = len({core[r][c] for core in cores})
        if u < 4:
            low_card.append((r, c, u, sorted(Counter(core[r][c] for core in cores).items())))
for item in low_card:
    print(" ", item)

# Test scan orders on a 16x16 core
def get_orders():
    orders = {}
    # D4 transforms of row-major
    for flip in (False, True):
        for k in range(4):
            coords = [[(r, c) for c in range(16)] for r in range(16)]
            tc = apply_d4(coords, flip, k)
            orders[f"d4_f{int(flip)}_k{k}_row"] = [p for row in tc for p in row]
            orders[f"d4_f{int(flip)}_k{k}_col"] = [tc[r][c] for c in range(16) for r in range(16)]
    # Snake (boustrophedon) rows and cols
    orders["snake_row"] = [(r, c if r % 2 == 0 else 15 - c) for r in range(16) for c in range(16)]
    orders["snake_col"] = [(r if c % 2 == 0 else 15 - r, c) for c in range(16) for r in range(16)]
    orders["snake_row_rev"] = orders["snake_row"][::-1]
    orders["snake_col_rev"] = orders["snake_col"][::-1]
    # 4x4 blocks
    b4 = []
    for br in range(0, 16, 4):
        for bc in range(0, 16, 4):
            for r in range(br, br+4):
                for c in range(bc, bc+4):
                    b4.append((r, c))
    orders["blk4x4_row"] = b4
    # 4-row bands col-major
    orders["band4row_col"] = [(br + dr, c) for br in (0, 4, 8, 12) for c in range(16) for dr in range(4)]
    # 4-col bands row-major
    orders["band4col_row"] = [(r, bc + dc) for bc in (0, 4, 8, 12) for r in range(16) for dc in range(4)]
    # 2x2 blocks
    orders["blk2x2"] = [(br + dr, bc + dc) for br in range(0,16,2) for bc in range(0,16,2) for dr in (0,1) for dc in (0,1)]
    return orders

def pack_first_u16(coords8, perm, lsb_quads, xor_mask, big_endian):
    vals = []
    for core in cores:
        q = [perm[core[r][c]] for r, c in coords8]
        if lsb_quads:
            b0 = q[0] | (q[1]<<2) | (q[2]<<4) | (q[3]<<6)
            b1 = q[4] | (q[5]<<2) | (q[6]<<4) | (q[7]<<6)
        else:
            b0 = (q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3]
            b1 = (q[4]<<6) | (q[5]<<4) | (q[6]<<2) | q[7]
        b0 ^= xor_mask
        b1 ^= xor_mask
        v = ((b0 << 8) | b1) if big_endian else ((b1 << 8) | b0)
        vals.append(v)
    return vals

orders = get_orders()
# First test with identity perm and 4 standard XOR masks across ALL orders, then full 24 perms on best + key orders
print("\n=== CHECK 2: Oracle scan for SERIAL U16 (0..99 or smallest max) ===")
best = []
for oname, ord_coords in orders.items():
    c8 = ord_coords[:8]
    for lsb in (False, True):
        for be in (True, False):
            for xm in (0x00, 0x55, 0xAA, 0xFF):
                for perm in itertools.permutations(range(4)):
                    vals = pack_first_u16(c8, perm, lsb, xm, be)
                    if set(vals) == set(range(100)):
                        print(f"PERFECT 0..99!! {oname} lsb={lsb} be={be} xor=0x{xm:02x} perm={perm}")
                    mx = max(vals)
                    uniq = len(set(vals))
                    if mx < 5000 and uniq >= 90:
                        best.append((mx, uniq, oname, lsb, be, xm, perm, sorted(vals)[:10]))

best.sort()
print(f"Small-max hits (mx<5000, uniq>=90): {len(best)}")
for row in best[:15]:
    print(" ", row)

# Also check if ANY order has bytes[0:2] == 0x00..0x63 at ANY offset inside the order (no perm change, just xor 0x00,0x55,0xAA,0xFF)
print("\n=== CHECK 3: Scan ALL 2-byte offsets in row-major / col-major / band4row_col for small max ===")
for oname in ["d4_f0_k0_row", "d4_f0_k0_col", "band4row_col", "band4col_row", "snake_row", "snake_col"]:
    oc = orders[oname]
    for xm in (0x00, 0x55, 0xAA, 0xFF):
        for off in range(0, 248, 4):
            c8 = oc[off:off+8]
            vals = pack_first_u16(c8, (0,1,2,3), False, xm, True)
            mx = max(vals)
            uniq = len(set(vals))
            if mx < 16384 and uniq >= 95:
                print(f"  {oname} off={off} xor=0x{xm:02x}: min={min(vals)} max={mx} uniq={uniq} first10={sorted(vals)[:10]}")
            vals_le = pack_first_u16(c8, (0,1,2,3), False, xm, False)
            mx_le = max(vals_le)
            uniq_le = len(set(vals_le))
            if mx_le < 16384 and uniq_le >= 95:
                print(f"  {oname} LE off={off} xor=0x{xm:02x}: min={min(vals_le)} max={mx_le} uniq={uniq_le} first10={sorted(vals_le)[:10]}")
print("Done.")
