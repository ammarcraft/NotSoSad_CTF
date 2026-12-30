import collections, math, zlib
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

pay = open("receipt_row.bin", "rb").read()
c = collections.Counter(pay)
print(f"receipt_row.bin: {len(pay)} bytes, unique={len(c)}/256")
print("Most common 15:", [(hex(k), v) for k, v in c.most_common(15)])

# Check if all bytes XORed with some k are strictly in Base64 / Hex / ASCII
for k in range(256):
    d = bytes(b ^ k for b in pay)
    if all(x in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n" for x in d):
        print("BASE64 HIT k=", hex(k), d[:80])
    if all(x in b"0123456789abcdefABCDEF\r\n " for x in d):
        print("HEX HIT k=", hex(k), d[:80])
    if d[:4] in (b"\x89PNG", b"GIF8", b"PK\x03\x04", b"RIFF", b"BM"):
        print("FILE SIG HIT k=", hex(k), d[:16])

# Check if bytes[2:10] (4 costs) + serial are different if we check ALL 560 bytes in raw vs inv
# Specifically check for embedded flag regex or long ASCII runs in receipt_row.bin (no XOR)
import re
runs = re.findall(rb"[ -~]{6,}", pay)
print("ASCII runs >=6 in raw receipt_row.bin:", runs[:10])
inv_runs = re.findall(rb"[ -~]{6,}", bytes(b ^ 0xFF for b in pay))
print("ASCII runs >=6 in ~receipt_row.bin:", inv_runs[:10])
