import zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

# Build inv receipt (5400 bytes) and per-stone metadata
raw_rec = bytearray()
inv_rec = bytearray()
per_stone_ser = bytearray()
per_stone_ser_xor = bytearray()

for r in range(10):
    for c in range(10):
        bs = sw.stones[sol[r][c]]["bs"]
        ibs = bytes(b ^ 0xFF for b in bs)
        raw_rec.extend(bs[10:64])
        inv_rec.extend(ibs[10:64])
        ser_b = ibs[0:2]
        for i in range(54):
            per_stone_ser.append(ibs[10 + i] ^ ser_b[i % 2])
            per_stone_ser_xor.append(ibs[10 + i] ^ ser_b[0] ^ ser_b[1])

pay = bytes(inv_rec[2:562])

cands = [
    ("pay_raw", bytes(raw_rec[2:562])),
    ("pay_inv", pay),
    ("per_stone_ser", bytes(per_stone_ser[2:562])),
    ("per_stone_ser_xor", bytes(per_stone_ser_xor[2:562])),
    ("idx_xor", bytes(pay[i] ^ (i & 0xFF) for i in range(len(pay)))),
    ("idx_sub", bytes((pay[i] - i) & 0xFF for i in range(len(pay)))),
    ("idx_add", bytes((pay[i] + i) & 0xFF for i in range(len(pay)))),
    ("nib_swap", bytes(((b & 0x0F) << 4) | (b >> 4) for b in pay)),
    ("xor_55", bytes(b ^ 0x55 for b in pay)),
    ("xor_aa", bytes(b ^ 0xAA for b in pay)),
    ("bit_rev", bytes(int(f"{b:08b}"[::-1], 2) for b in pay)),
]

for nm, d in cands:
    if b"BYPASS" in d or b"CTF{" in d:
        print(f"*** PLAIN HIT [{nm}]:", d[:160])
    for w in (15, 31):
        try:
            z = zlib.decompress(d, w)
            print(f"*** ZLIB HIT [{nm}] w={w}:", z[:200])
        except Exception:
            pass
    # Also test single-byte XOR against zlib headers 78 9c / 78 01 / 78 da
    for k in range(256):
        if d[0] ^ k == 0x78 and (d[1] ^ k) in (0x01, 0x5E, 0x9C, 0xDA):
            dec = bytes(b ^ k for b in d)
            try:
                z = zlib.decompress(dec, 15)
                print(f"*** ZLIB+XOR HIT [{nm}] k={hex(k)}:", z[:200])
            except Exception:
                pass
print("done")
