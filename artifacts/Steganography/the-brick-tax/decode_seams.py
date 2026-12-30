import numpy as np
from PIL import Image
from collections import Counter

arr = np.array(Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")) // 85
grid = arr[72:312, 56:296]

CODEBOOK = [0, 3, 5, 6, 8, 11, 13, 14, 17]

def encode_h15_11_lsb(data):
    cw = [0] * 15
    d_idx = 0
    for pos in range(1, 16):
        if pos & (pos - 1):
            cw[pos - 1] = (data >> d_idx) & 1
            d_idx += 1
    for p in (1, 2, 4, 8):
        s = 0
        for pos in range(1, 16):
            if pos & p:
                s ^= cw[pos - 1]
        cw[p - 1] = s
    val = 0
    for i, b in enumerate(cw):
        val |= b << i
    return val

CB_CW = [(m, encode_h15_11_lsb(m)) for m in CODEBOOK]

def decode_edge(bits16):
    v = int("".join(str(b) for b in bits16), 2)
    dists = sorted(((v ^ cw).bit_count(), m) for m, cw in CB_CW)
    return dists[0], dists[1]

D4 = [(f, k) for f in (False, True) for k in range(4)]
def apply_d4(a, flip, k):
    return np.rot90(np.fliplr(a) if flip else a, k)

stones = []
max_d = 0
ambig = 0
dist_hist = Counter()

for sr in range(10):
    for sc in range(10):
        t = grid[sr*24:(sr+1)*24, sc*24:(sc+1)*24]
        bg = int(t[2, 2])
        ep = np.concatenate([t[0, 4:20], t[4:20, 0], t[23, 4:20], t[4:20, 23]])
        ei = [int(x) for x in ep if x != bg][0]
        for f, k in D4:
            u = apply_d4(t, f, k)
            if int(u[22, 1]) == bg and int(u[1, 1]) == ei:
                p_inv = {int(u[22,1]):0, int(u[22,22]):1, int(u[1,22]):2, int(u[1,1]):3}
                canon = np.vectorize(p_inv.get)(u)
                edges = {}
                for name, side in [
                    ("N", canon[0, 4:20]),
                    ("W", canon[4:20, 0]),
                    ("S", canon[23, 4:20]),
                    ("E", canon[4:20, 23]),
                ]:
                    bits = [1 if x != 0 else 0 for x in side]
                    (d1, m1), (d2, m2) = decode_edge(bits)
                    dist_hist[d1] += 1
                    max_d = max(max_d, d1)
                    if d1 >= 2 or d2 - d1 < 2:
                        if d2 - d1 < 2:
                            ambig += 1
                            print(f"AMBIG ({sr},{sc}) {name}: ({d1},{m1}) vs ({d2},{m2})")
                    edges[name] = m1
                # Extract core 16x16 at (4,4)
                core = canon[4:20, 4:20]
                # Pack core quads MSB first -> 64 bytes
                flat = core.ravel()
                bs = bytearray()
                for i in range(0, len(flat), 4):
                    b = (int(flat[i]) << 6) | (int(flat[i+1]) << 4) | (int(flat[i+2]) << 2) | int(flat[i+3])
                    bs.append(b)
                serial = int.from_bytes(bs[0:2], "big")
                cost = int.from_bytes(bs[2:4], "big")
                # Check alternate endianness/order just in case
                receipt = bytes(bs[4:58])
                stones.append({
                    "grid_pos": (sr, sc),
                    "edges": (edges["N"], edges["W"], edges["S"], edges["E"]),
                    "core": core,
                    "bytes": bytes(bs),
                    "serial": serial,
                    "cost": cost,
                    "receipt": receipt,
                })
                break

print(f"Total stones: {len(stones)}")
print(f"Edge dist hist: {sorted(dist_hist.items())}, max_d={max_d}, ambig={ambig}")
zero_counts = Counter(sum(1 for e in s["edges"] if e == 0) for s in stones)
print("Zero-edge count per stone (expect 4 corners=2, 32 edges=1, 64 interior=0):", sorted(zero_counts.items()))
all_e = Counter(e for s in stones for e in s["edges"])
print("Total edge value counts (internal should all be EVEN!):", sorted(all_e.items()))

# Print first 5 stones' serial, cost, receipt len, edges
print("\nFirst 5 stones:")
for s in stones[:5]:
    print(f"  pos={s['grid_pos']} edges={s['edges']} serial={s['serial']} (0x{s['serial']:04x}) cost={s['cost']} (0x{s['cost']:04x}) tail={s['bytes'][58:].hex()}")

# Check if any serial/cost values are huge or small
serials = [s["serial"] for s in stones]
costs = [s["cost"] for s in stones]
print(f"\nSerials min={min(serials)}, max={max(serials)}, sorted[:10]={sorted(serials)[:10]}, sorted[-5:]={sorted(serials)[-5:]}")
print(f"Costs min={min(costs)}, max={max(costs)}, sorted[:10]={sorted(costs)[:10]}, sorted[-5:]={sorted(costs)[-5:]}")
print(f"Unique tails (bytes[58:]): {Counter(s['bytes'][58:] for s in stones).most_common(5)}")
