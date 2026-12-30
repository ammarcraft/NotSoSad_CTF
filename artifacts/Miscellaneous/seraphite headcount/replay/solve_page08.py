import itertools
import json
import zlib
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_08.txt").read_text())
card = data["evidence"][0]["json"]
W = card["width"]
N = W * W
known = {int(k): int(v) for k, v in card["known"].items()}
unknown = [i for i in range(N) if i not in known]
unk_idx = {cell: i for i, cell in enumerate(unknown)}
m = len(unknown)
print(f"W={W}, N={N}, known={len(known)}, unknown={m}, parities={len(card['parities'])}")

# Build augmented matrix rows as Python int bitmasks (bit i = unknown i, bit m = rhs)
rows = []
for p in card["parities"]:
    rhs = p["parity"]
    mask = 0
    for c in p["cells"]:
        if c in known:
            rhs ^= known[c]
        else:
            mask |= (1 << unk_idx[c])
    if mask == 0:
        assert rhs == 0, "Inconsistent equation!"
    else:
        rows.append(mask | (rhs << m))

# Gauss-Jordan elimination over GF(2)
pivots = {}  # col -> row
for r in rows:
    while r:
        # lowest set bit below m
        low = r & -r
        col = low.bit_length() - 1
        if col >= m:
            assert col > m, "Inconsistent system!"
            break
        if col in pivots:
            r ^= pivots[col]
        else:
            pivots[col] = r
            break

# Back-substitute to RREF
pcols = sorted(pivots.keys(), reverse=True)
for c in pcols:
    rc = pivots[c]
    for c2 in pcols:
        if c2 != c and (pivots[c2] >> c) & 1:
            pivots[c2] ^= rc

free_cols = [c for c in range(m) if c not in pivots]
print(f"Rank={len(pivots)}/{m}, free vars={len(free_cols)}")

target_crc = card["checksum"]
solutions = []
for vals in itertools.product((0, 1), repeat=len(free_cols)):
    x = [0] * m
    for fc, fv in zip(free_cols, vals):
        x[fc] = fv
    for c in pcols:
        rc = pivots[c]
        v = (rc >> m) & 1
        # xor with any free vars in rc
        for fc in free_cols:
            if (rc >> fc) & 1:
                v ^= x[fc]
        x[c] = v
    bits = [str(known[i] if i in known else x[unk_idx[i]]) for i in range(N)]
    s = "".join(bits)
    crc = zlib.crc32(s.encode("ascii")) & 0xFFFFFFFF
    if crc == target_crc:
        solutions.append(s)

print(f"CRC-matching solutions: {len(solutions)}")
assert len(solutions) == 1
answer = solutions[0]
# Verify every parity
for p in card["parities"]:
    got = 0
    for c in p["cells"]:
        got ^= int(answer[c])
    assert got == p["parity"]
print("ALL PARITIES & CRC32 VERIFIED!")
print("ANSWER:", answer)
text, sha = decrypt_and_save(9, answer)
print(f"\nPAGE 9 DECRYPT OK! sha={sha}")
print(text)
