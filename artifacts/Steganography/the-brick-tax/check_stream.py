import zlib
import solve_wall_fast as sw

sol = next(
    s
    for t in sw.top_s
    for b in sw.bot_s
    for l in sw.left_s
    for ri in sw.right_s
    for s, n in [sw.solve_fast(t, b, l, ri, max_nodes=10000)]
    if s
)

raw = b"".join(sw.stones[sol[r][c]]["bs"][10:64] for r in range(10) for c in range(10))
inv = bytes(b ^ 0xFF for b in raw)
pay = inv[2:562]

# 1. Rolling XOR: pay[i] ^ (i + k) & 0xFF and pay[i] ^ ((i * m + k) & 0xFF)
for nm, data in [("inv", inv[2:562]), ("raw", raw[2:562])]:
    for k in range(256):
        out = bytes(data[i] ^ ((i + k) & 0xFF) for i in range(len(data)))
        if b"BYPASS" in out or b"CTF{" in out:
            print("ROLL+ HIT", nm, hex(k), out[:120])
        out2 = bytes(data[i] ^ ((k - i) & 0xFF) for i in range(len(data)))
        if b"BYPASS" in out2 or b"CTF{" in out2:
            print("ROLL- HIT", nm, hex(k), out2[:120])

# 2. Check if inv[2:562] is XORed with 0x55 or 0xAA on alternating bytes
for k0, k1 in [(0x00, 0x55), (0x55, 0x00), (0x00, 0xAA), (0xAA, 0x00), (0x55, 0xAA), (0xAA, 0x55), (0x00, 0xFF), (0xFF, 0x00)]:
    d = bytes(pay[i] ^ (k0 if i % 2 == 0 else k1) for i in range(len(pay)))
    pr = sum(1 for x in d if 32 <= x < 127)
    if pr > 320 or b"BYPASS" in d or b"CTF{" in d:
        print(f"ALT ({hex(k0)},{hex(k1)}) print={pr}/560: {d[:60]!r}")
    for w in (15, -15, 31):
        try:
            print(f"ALT ZLIB ({hex(k0)},{hex(k1)}) w={w}:", zlib.decompress(d, w)[:120])
        except Exception:
            pass

# 3. Check raw U16 BE/LE interpretation of pay (is it a list of 2-byte numbers?)
print("\ninv[2:562] first 20 bytes raw:", pay[:20].hex())
print("inv[2:562] XOR 0x55:", bytes(b ^ 0x55 for b in pay[:20]).hex())
print("inv[2:562] XOR 0xAA:", bytes(b ^ 0xAA for b in pay[:20]).hex())
print("done")
