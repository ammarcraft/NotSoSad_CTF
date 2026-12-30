import hashlib, zlib
import solve_wall_fast as sw

sol, _ = sw.solve_fast(sw.top_s[2], sw.bot_s[0], sw.left_s[0], sw.right_s[2], max_nodes=10000)

stones_inv = [bytes(b ^ 0xFF for b in sw.stones[sol[r][c]]["bs"]) for r in range(10) for c in range(10)]

# 1. Ascending serial order
by_ser = sorted(stones_inv, key=lambda b: int.from_bytes(b[:2], "big"))
rec_ser = b"".join(b[10:64] for b in by_ser)
n_ser = int.from_bytes(rec_ser[:2], "big")
print(f"by_serial: len={n_ser} hdr={rec_ser[2:10].hex()} hit={b'BYPASS' in rec_ser or b'CTF{' in rec_ser}")

# 2. Per-stone SHA-256 stream mask (row-major)
def test_mask(name, key_fn):
    out = bytearray()
    for ibs in stones_inv:
        k = key_fn(ibs)
        stream = hashlib.sha256(k).digest() + hashlib.sha256(k + b"\x01").digest()
        for i in range(54):
            out.append(ibs[10 + i] ^ stream[i])
    pay = bytes(out[2:562])
    n = int.from_bytes(out[:2], "big")
    hit = b"BYPASS" in out or b"CTF{" in out
    print(f"{name:16s}: len={n:5d} hdr={pay[:8].hex()} hit={hit}")
    if hit:
        print("  *** PLAIN:", out[:200])
    for w in (15, 31):
        try:
            print(f"  *** ZLIB w={w}:", zlib.decompress(pay, w)[:200])
        except Exception:
            pass

test_mask("sha_ser_cost", lambda b: b[:10])
test_mask("sha_ser", lambda b: b[:2])
test_mask("sha_cost", lambda b: b[2:10])
test_mask("sha_ser_str", lambda b: str(int.from_bytes(b[:2], "big")).encode())
print("done")
