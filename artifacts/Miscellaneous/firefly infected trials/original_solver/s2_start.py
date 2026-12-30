import hashlib
import json
import struct
import zlib
from pathlib import Path

BASE = Path("/home/gulshan/.gemini/antigravity/brain/66f41621-3e87-4776-b701-43fc4e10ac70/scratch/firefly")
ARCH2 = BASE / "archive_decrypted.json"
S2_DIR = BASE / "set2"
S2_PT = S2_DIR / "plaintexts"
S2_ANS = S2_DIR / "answers"
S2_PT.mkdir(parents=True, exist_ok=True)
S2_ANS.mkdir(parents=True, exist_ok=True)

def solve_gf2(mask_rows, obs_block):
    # Each equation: (mask_rows[row] >> bit) * x_bit = parity (mod 2)
    # Represent augmented row as Python int with rhs at bit 64
    pivots = {}
    for row_idx, parity in obs_block:
        m = int(mask_rows[row_idx], 16)
        r = m | (parity << 64)
        for col in range(63, -1, -1):
            if (r >> col) & 1:
                if col in pivots:
                    r ^= pivots[col]
                else:
                    pivots[col] = r
                    break
        else:
            if (r >> 64) & 1:
                raise ValueError("Inconsistent GF(2) system!")
    assert len(pivots) == 64, f"Underdetermined GF(2) system: rank={len(pivots)}"
    # Back-substitute
    cols = sorted(pivots.keys())
    for i, col in enumerate(cols):
        for other in cols[i + 1:]:
            if (pivots[other] >> col) & 1:
                pivots[other] ^= pivots[col]
    val = 0
    for col in range(64):
        if (pivots[col] >> 64) & 1:
            val |= (1 << col)
    # Verify all equations
    for row_idx, parity in obs_block:
        m = int(mask_rows[row_idx], 16)
        assert ((m & val).bit_count() & 1) == parity
    return val

def decrypt_s2(seq, prev_str):
    data = json.loads(ARCH2.read_text(encoding="utf-8"))
    cfg = data["configuration"]
    domain = cfg["domain"].encode("ascii")
    ct = bytes.fromhex(data["archive"][seq - 1])
    ks = hashlib.shake_256(domain + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(comp)
    text = raw.decode("utf-8")
    (S2_PT / f"R{seq:02d}.txt").write_text(text, encoding="utf-8")
    return text

if __name__ == "__main__":
    data = json.loads(ARCH2.read_text(encoding="utf-8"))
    cfg = data["configuration"]
    mask_rows = data["mask_rows"]
    obs = data["observations"]
    print(f"mask_rows={len(mask_rows)}, observations={len(obs)}, archive_len={len(data['archive'])}")
    print("type(obs[0]):", type(obs[0]), "len:", len(obs[0]), "sample:", obs[0][:3] if isinstance(obs[0], list) else obs[0])
    # Decode each block
    raw = bytearray()
    for bi, block in enumerate(obs):
        val = solve_gf2(mask_rows, block)
        raw.extend(struct.pack("<Q", val))
    dispatch_bytes = bytes(raw[:cfg["dispatch_bytes"]])
    crc = zlib.crc32(dispatch_bytes) & 0xFFFFFFFF
    print(f"Recovered dispatch ({len(dispatch_bytes)} bytes): {dispatch_bytes!r}")
    print(f"CRC32: {crc} (expected {cfg['dispatch_crc']})")
    assert crc == cfg["dispatch_crc"]
    dispatch_str = dispatch_bytes.decode("utf-8")
    (S2_ANS / "R00_dispatch.txt").write_text(dispatch_str, encoding="utf-8")
    r1 = decrypt_s2(1, dispatch_str)
    print(f"\nR01 length: {len(r1)}")
    print("R01 preview:")
    print(r1[:2500])
