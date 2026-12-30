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

# Check the 4 special columns: (br=4, c=14), (br=4, c=15), (br=12, c=13), (br=12, c=14)
print("=== Special columns across ALL 100 stones (q0,q1,q2,q3) ===")
for br, c in [(4, 14), (4, 15), (12, 13), (12, 14)]:
    vals = [(core[br][c], core[br+1][c], core[br+2][c], core[br+3][c]) for core in cores]
    # Check bit counts of each position
    print(f"band {br//4} c={c}:")
    for i in range(4):
        print(f"  q[{i}]: {sorted(Counter(v[i] for v in vals).items())}")
    # Check if (q[0],q[1],q[2]) as a 6-bit int is bounded or sparse!
    b6 = [(v[0]<<4)|(v[1]<<2)|v[2] for v in vals]
    print(f"  q[0..2] as 6-bit: min={min(b6)} max={max(b6)} uniq={len(set(b6))}")
    # Check as single byte
    bs = [(v[0]<<6)|(v[1]<<4)|(v[2]<<2)|v[3] for v in vals]
    print(f"  as byte: min=0x{min(bs):02x} max=0x{max(bs):02x} top5={[hex(x) for x,_ in Counter(bs).most_common(5)]}")
    # Check bit0 and bit1 of q[2] vs q[1]
    print(f"  (q[1],q[2]): {sorted(Counter((v[1],v[2]) for v in vals).items())[:8]}")

# OH!! Check if q[0..2] in band 1 c=14,15 IS a valid ASCII or small number in base-4/2!
# Print the FIRST 10 stones' raw `q0..q3` for band 1 c=14,15 and band 3 c=13,14
print("\n=== First 10 stones at (4..7, 14) and (4..7, 15) ===")
for sid in range(10):
    c = cores[sid]
    q14 = [c[4+i][14] for i in range(4)]
    q15 = [c[4+i][15] for i in range(4)]
    print(f"  sid={sid:2d}: c14={q14} c15={q15}  c14_b1={[(x>>1)&1 for x in q14]} c14_b0={[x&1 for x in q14]}")

# Check `core` bit-planes (b1 = MSB plane 32 bytes, b0 = LSB plane 32 bytes)
print("\n=== Check row-major bytes of b1 plane and b0 plane separately ===")
for plane_name, fn in [("b1 (x>>1)", lambda x: (x>>1)&1), ("b0 (x&1)", lambda x: x&1)]:
    b_all = []
    for core in cores:
        bits = [fn(core[r][c]) for r in range(16) for c in range(16)]
        bs = bytes(int("".join(str(b) for b in bits[i:i+8]), 2) for i in range(0, 256, 8))
        b_all.append(bs)
    # Check if any byte is constant or small
    print(f"Plane {plane_name}:")
    for o in range(32):
        vs = [bs[o] for bs in b_all]
        if max(vs) < 128 or len(set(vs)) < 20:
            print(f"  off={o:2d}: min={min(vs)} max={max(vs)} uniq={len(set(vs))}")

# Check stone 51's b1 and b0 planes as hex
print("\n=== Stone 51 (TL) bit planes ===")
for plane_name, fn in [("b1", lambda x: (x>>1)&1), ("b0", lambda x: x&1)]:
    bits = [fn(cores[51][r][c]) for r in range(16) for c in range(16)]
    bs = bytes(int("".join(str(b) for b in bits[i:i+8]), 2) for i in range(0, 256, 8))
    print(f"  {plane_name}: {bs.hex()}")
