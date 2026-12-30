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

def edge_candidates(bits16):
    v = int("".join(str(b) for b in bits16), 2)
    dists = sorted(((v ^ cw).bit_count(), m) for m, cw in CB_CW)
    min_d = dists[0][0]
    return [m for d, m in dists if d == min_d], dists[0][0]

D4 = [(f, k) for f in (False, True) for k in range(4)]
def apply_d4(a, flip, k):
    return np.rot90(np.fliplr(a) if flip else a, k)

stones = []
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
                # Edges: N, W, S, E as list of candidate values
                ec = []
                ed = []
                for side in (canon[0,4:20], canon[4:20,0], canon[23,4:20], canon[4:20,23]):
                    cands, md = edge_candidates([1 if x != 0 else 0 for x in side])
                    ec.append(tuple(cands))
                    ed.append(md)
                core = canon[4:20, 4:20]
                flat = core.ravel()
                bs = bytes((int(flat[i])<<6)|(int(flat[i+1])<<4)|(int(flat[i+2])<<2)|int(flat[i+3]) for i in range(0, len(flat), 4))
                stones.append({
                    "id": sr * 10 + sc,
                    "pos": (sr, sc),
                    "ec": ec, # [N, W, S, E]
                    "ed": ed,
                    "bs": bs,
                    "serial": int.from_bytes(bs[0:2], "big"),
                    "costs": [int.from_bytes(bs[2+2*i:4+2*i], "big") for i in range(4)],
                    "receipt": bs[10:64],
                })
                break

print("Checking if corner stones (with two definite 0 edges) exist:")
for s in stones:
    # count definite 0s vs possible 0s
    def0 = sum(1 for c in s["ec"] if c == (0,))
    pos0 = sum(1 for c in s["ec"] if 0 in c)
    if def0 >= 2 or (def0 >= 1 and pos0 >= 2):
        print(f"  stone {s['id']:2d} {s['pos']}: ec={s['ec']} ed={s['ed']}")

print("\nFirst 5 stones' serial, costs, receipt[:8]:")
for s in stones[:5]:
    print(f"  {s['id']:2d}: ser={s['serial']:5d} costs={s['costs']} rec[:8]={s['receipt'][:8].hex()}")

# Look at distribution of edge values in unambiguous edges
unambig_counts = Counter()
for s in stones:
    for c in s["ec"]:
        if len(c) == 1:
            unambig_counts[c[0]] += 1
print("\nUnambiguous edge counts (373 total):", sorted(unambig_counts.items()))

# Also check total possible edges for each value
possible_counts = Counter()
for s in stones:
    for c in s["ec"]:
        for v in c:
            possible_counts[v] += 1
print("Possible edge counts:", sorted(possible_counts.items()))
print("Ambiguous edges:")
for s in stones:
    for side_i, (side_name, c) in enumerate(zip("NWSE", s["ec"])):
        if len(c) > 1:
            print(f"  stone {s['id']:2d} {s['pos']} {side_name}: {c}")
