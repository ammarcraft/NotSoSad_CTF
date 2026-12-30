import sys, io, contextlib, zlib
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

def decode_stone(core):
    # Extract the 54 receipt bytes and 10 header bytes (2+2+3+3)
    rec = bytearray()
    for br, n in ((0, 14), (4, 14), (8, 13), (12, 13)):
        for c in range(n):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            rec.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    hdr = bytearray()
    for br, start in ((0, 14), (4, 14), (8, 13), (12, 13)):
        for c in range(start, 16):
            q = [PERM[core[br + dr][c]] for dr in (3, 2, 1, 0)]
            hdr.append((q[0]<<6) | (q[1]<<4) | (q[2]<<2) | q[3])
    return bytes(hdr), bytes(rec)

# Print ALL 100 stones' decoded 54B receipts in col-major order! (Only the 63 striped ones first to read!)
print("=== Decoding 10x10 wall: checking `rec` in col-major order ===")
cm_all = b"".join(decode_stone(cores[sol[r][c]])[1] for c in range(10) for r in range(10))
print(f"First U16 BE length: {int.from_bytes(cm_all[:2], 'big')}")
# Check col 9 (the last 10 stones!)
print("\n=== Last column (col 9) decoded 54B receipts ===")
for r in range(10):
    sid = sol[r][9]
    hdr, rec = decode_stone(cores[sid])
    print(f"  ({r},9) sid={sid:2d}: {rec!r}")

print("\n=== Col 4 decoded 54B receipts ===")
for r in range(10):
    sid = sol[r][4]
    hdr, rec = decode_stone(cores[sid])
    print(f"  ({r},4) sid={sid:2d}: {rec!r}")

print("\n=== Look for BYPASS_CTF in ENTIRE decoded 5400B (col-major & row-major) ===")
rm_all = b"".join(decode_stone(cores[sol[r][c]])[1] for r in range(10) for c in range(10))
for name, buf in [("col-major", cm_all), ("row-major", rm_all)]:
    for pat in (b"BYPASS", b"CTF{", b"{", b"flag", b"receipt"):
        idx = buf.find(pat)
        if idx != -1:
            print(f"  {name} found {pat} at {idx}: {buf[max(0,idx-10):idx+60]!r}")

# Check zlib on col-major and row-major starting at byte 2 (after U16 BE length 1858)!
for name, buf in [("col-major", cm_all), ("row-major", rm_all)]:
    rlen = int.from_bytes(buf[:2], "big")
    payload = buf[2:2+rlen]
    print(f"\n{name} payload len={len(payload)}, head={payload[:16].hex()}")
    for wb in (15, -15, 31):
        try:
            d = zlib.decompress(payload, wb)
            print(f"  ZLIB OK wb={wb}: {d[:200]!r}")
        except Exception as e:
            pass
