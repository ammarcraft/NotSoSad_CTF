import sys, io, contextlib, json, hashlib, zlib
from PIL import Image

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

sys.path.insert(0, r"d:\CTF\BypassCTF\brick_tax")
with contextlib.redirect_stdout(io.StringIO()):
    import solve_wall_fast as sw

sol = None
for ti, top in enumerate(sw.top_s):
    for bi, bot in enumerate(sw.bot_s):
        for li, left in enumerate(sw.left_s):
            for ri, right in enumerate(sw.right_s):
                s, n = sw.solve_fast(top, bot, left, right, max_nodes=10000)
                if s is not None:
                    sol = s
                    break
            if sol: break
        if sol: break
    if sol: break

cores = {}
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
            cores[sid] = [[p_inv[x] for x in row[4:20]] for row in u[4:20]]
            break

PERM = (0, 3, 2, 1)

def decode_stone_54_rev(core):
    # Read forward interleaved, then reverse -> exact JSON chunk!
    out = bytearray()
    for c in range(14):
        for br, n in ((0, 14), (4, 14), (8, 13), (12, 13)):
            if c < n:
                q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
                out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out[::-1])

# Check stone 88 vs stone 10!
print("stone 88 decoded:", decode_stone_54_rev(cores[88]))
print("stone 10 decoded:", decode_stone_54_rev(cores[10]))

# Swap (2, 8) and (6, 1) in sol
sol[2][8], sol[6][1] = sol[6][1], sol[2][8]

# Read full receipt in reverse col-major order: c=9..0, r=9..0
full = b"".join(decode_stone_54_rev(cores[sol[r][c]]) for c in range(9, -1, -1) for r in range(9, -1, -1))
rlen = int.from_bytes(full[:2], "big")
print(f"\nReceipt length U16 BE = {rlen} (0x{rlen:04x})")
receipt_bytes = full[2:2+rlen]
print("=== RECEIPT TEXT ===")
print(receipt_bytes.decode("utf-8", errors="replace"))

# Parse JSON and check the exact header packing (the 10 leftover bytes!)
print("\n=== CHECKING 10 HEADER BYTES (SERIAL U16 / 4 COST U16 BE) ===")
# Notice earlier the 10 leftover columns were (band0: 14,15; band1: 14,15; band2: 13,14,15; band3: 13,14,15)
# Wait: earlier we saw band1 c=14,15 and band3 c=13,14 had q[3]=0 -> after PERM=(0,3,2,1) & dr=(3,2,1,0), MSB=00 (<64)!
def get_hdr10(core):
    out = bytearray()
    for br, start in ((0, 14), (4, 14), (8, 13), (12, 13)):
        for c in range(start, 16):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            out.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(out)

for name, (r, c) in [("TL(0,0)", (0,0)), ("(0,1)", (0,1)), ("(0,4)", (0,4)), ("TR(0,9)", (0,9)), ("BL(9,0)", (9,0)), ("BR(9,9)", (9,9))]:
    sid = sol[r][c]
    h = get_hdr10(cores[sid])
    print(f"  {name} sid={sid:2d}: {h.hex()}  bytes={list(h)}")
