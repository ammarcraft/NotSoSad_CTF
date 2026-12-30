from PIL import Image
import zlib, struct

img = Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")
px = img.load()
grid = [[px[56 + c, 72 + r] // 85 for c in range(240)] for r in range(240)]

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
    return frozenset(m for d, m in dists if d == min_d)

def fliplr(a): return [row[::-1] for row in a]
def rot90(a, k):
    for _ in range(k % 4):
        n = len(a)
        a = [[a[c][n - 1 - r] for c in range(n)] for r in range(n)]
    return a
def apply_d4(a, flip, k): return rot90(fliplr(a) if flip else a, k)
D4 = [(f, k) for f in (False, True) for k in range(4)]

stones = []
for sr in range(10):
    for sc in range(10):
        t = [grid[sr*24 + r][sc*24:(sc + 1)*24] for r in range(24)]
        bg = t[2][2]
        ep = ([t[0][c] for c in range(4, 20)] +
              [t[r][0] for r in range(4, 20)] +
              [t[23][c] for c in range(4, 20)] +
              [t[r][23] for r in range(4, 20)])
        ei = [x for x in ep if x != bg][0]
        for f, k in D4:
            u = apply_d4(t, f, k)
            if u[22][1] == bg and u[1][1] == ei:
                p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
                canon = [[p_inv[x] for x in row] for row in u]
                sides = [
                    [canon[0][c] for c in range(4, 20)],
                    [canon[r][0] for r in range(4, 20)],
                    [canon[23][c] for c in range(4, 20)],
                    [canon[r][23] for r in range(4, 20)],
                ]
                ec = [edge_candidates([1 if x != 0 else 0 for x in s]) for s in sides]
                for i in range(4):
                    if len(ec[i]) > 1 and 0 in ec[i]:
                        ec[i] = ec[i] - {0}
                core = [canon[r][4:20] for r in range(4, 20)]
                flat = [x for row in core for x in row]
                bs = bytes((flat[i] << 6) | (flat[i+1] << 4) | (flat[i+2] << 2) | flat[i+3]
                           for i in range(0, 256, 4))
                stones.append({"id": sr*10+sc, "ec": ec, "bs": bs})
                break

val_bit = {v: 1 << i for i, v in enumerate(CODEBOOK)}
N_M = [0]*100; W_M = [0]*100; S_M = [0]*100; E_M = [0]*100
for s in stones:
    i = s["id"]
    for v in s["ec"][0]: N_M[i] |= val_bit[v]
    for v in s["ec"][1]: W_M[i] |= val_bit[v]
    for v in s["ec"][2]: S_M[i] |= val_bit[v]
    for v in s["ec"][3]: E_M[i] |= val_bit[v]

# Check serial/costs for stone 51 and its neighbors, and check if `core` bytes[0:10] have any relation across neighbors
# Wait! Also check `bs[0:64]` with single-byte XOR keys 0..255 on stone 51, 90, 19, 36
print("WAIT! Check single-byte XOR of core row 2 & 3 on stone 36 (we saw r2^r3 = 0x555555XX)!")
print("WAIT! Check if ALL 100 stones' bs[0:2] == serial are actually LITTLE-endian or BIG-endian or XORed:")
for sid in [51, 84, 61, 24, 36, 93, 9, 25, 27, 53]:
    bs = stones[sid]["bs"]
    print(f"  {sid:2d}: 0:2={bs[0:2].hex()}  2:10={bs[2:10].hex()}  10:18={bs[10:18].hex()}")

# Check if `bs` is bit-plane interleaved or if `core` has `serial` at offset 0 in `bs` AFTER reversing rows/cols?
# Wait: earlier we found a HIT when rotating core of stone 51!
# Wait: check `core` of stone 51, 84, 61, 24, 36 rotated by 0, 1, 2, 3, and transposed!
print("\nChecking all 8 orientations of stone 51's core (with MSB quads):")
def core_of(sid):
    sr, sc = divmod(sid, 10)
    t = [grid[sr*24 + r][sc*24:(sc + 1)*24] for r in range(24)]
    bg = t[2][2]
    ep = ([t[0][c] for c in range(4, 20)] + [t[r][0] for r in range(4, 20)] + [t[23][c] for c in range(4, 20)] + [t[r][23] for r in range(4, 20)])
    ei = [x for x in ep if x != bg][0]
    for f, k in D4:
        u = apply_d4(t, f, k)
        if u[22][1] == bg and u[1][1] == ei:
            p_inv = {u[22][1]: 0, u[22][22]: 1, u[1][22]: 2, u[1][1]: 3}
            canon = [[p_inv[x] for x in row] for row in u]
            return [canon[r][4:20] for r in range(4, 20)]

# Check if `r % 4` row structure is ALSO in `stone 90` if we check column `c % 4`!
for sid in [90, 51, 36]:
    c = core_of(sid)
    # Count how many 16-row pixels are in {1,2} vs {0,3} for each r%4
    rstats = [sum(1 for r in range(m, 16, 4) for cc in range(16) if ((c[r][cc]>>1)^c[r][cc])&1) for m in range(4)]
    cstats = [sum(1 for r in range(16) for cc in range(m, 16, 4) if ((c[r][cc]>>1)^c[r][cc])&1) for m in range(4)]
    print(f"stone {sid:2d}: b1^b0 by r%4={rstats}, by c%4={cstats}")
