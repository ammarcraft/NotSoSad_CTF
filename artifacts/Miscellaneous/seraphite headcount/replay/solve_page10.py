import json
import random
import zlib
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_10.txt").read_text())
ls = data["evidence"][0]["json"]
examples = ls["examples"]
ct = ls["ciphertext"]
target_crc = ls["crc32"]
print(f"Examples: {len(examples)}, CT len: {len(ct)}, target CRC32: {target_crc}")

# Monomials of degree <= 2 on 8 bits (1 + 8 + 28 = 37)
monos = [0] + [1 << i for i in range(8)] + [(1 << i) | (1 << j) for i in range(8) for j in range(i + 1, 8)]
M = len(monos)
assert M == 37

def feat(x):
    mask = 0
    for idx, mo in enumerate(monos):
        if (x & mo) == mo:
            mask |= (1 << idx)
    return mask

feats = [feat(x) for x, _ in examples]

def eval_anf(anf, f):
    return (anf & f).bit_count() & 1

def solve_gf2(row_feats, row_ys):
    # Returns anf int if full rank and consistent, else None
    pivots = {}
    for f, y in zip(row_feats, row_ys):
        r = f | (y << M)
        while r:
            low = r & -r
            col = low.bit_length() - 1
            if col >= M:
                return None
            if col in pivots:
                r ^= pivots[col]
            else:
                pivots[col] = r
                break
    if len(pivots) < M:
        return None
    pcols = sorted(pivots.keys(), reverse=True)
    for c in pcols:
        rc = pivots[c]
        for c2 in pcols:
            if c2 != c and (pivots[c2] >> c) & 1:
                pivots[c2] ^= rc
    anf = 0
    for c in pcols:
        if (pivots[c] >> M) & 1:
            anf |= (1 << c)
    return anf

rng = random.Random(0)
anfs = []
indices = list(range(len(examples)))
for bit in range(8):
    ys = [(y >> bit) & 1 for _, y in examples]
    best = (0, None)
    for trial in range(500):
        samp = rng.sample(indices, M)
        anf = solve_gf2([feats[i] for i in samp], [ys[i] for i in samp])
        if anf is None:
            continue
        agree = sum(1 for i in indices if eval_anf(anf, feats[i]) == ys[i])
        if agree > best[0]:
            best = (agree, anf)
        if agree >= len(examples) - 25:
            # Verify against all rows with extra check using 37 agreeing rows? Actually >= 170/195 by random deg-2 poly is astronomically unique!
            pass
    # Confirm by taking all agreeing rows
    agree_cnt, anf = best
    wrong = [i for i in indices if eval_anf(anf, feats[i]) != ys[i]]
    print(f"Bit {bit}: agree {agree_cnt}/{len(examples)}, wrong={len(wrong)}, indices={wrong}")
    anfs.append(anf)

# Check wrong samples overall (should each have <= 1 wrong bit)
all_wrong = {}
for i, (x, y) in enumerate(examples):
    pred = 0
    for bit in range(8):
        if eval_anf(anfs[bit], feats[i]):
            pred |= (1 << bit)
    if pred != y:
        all_wrong[i] = (x, y, pred, (y ^ pred).bit_count())
print(f"Total corrupted examples: {len(all_wrong)} (max Hamming error: {max((v[3] for v in all_wrong.values()), default=0)})")

# Compute full permutation table 0..255
perm = []
for x in range(256):
    f = feat(x)
    out = 0
    for bit in range(8):
        if eval_anf(anfs[bit], f):
            out |= (1 << bit)
    perm.append(out)

assert len(set(perm)) == 256, "Not a bijection!"
inv = [0] * 256
for x, y in enumerate(perm):
    inv[y] = x

pt_bytes = bytes(inv[b] for b in ct)
msg = pt_bytes.decode("ascii")
crc = zlib.crc32(pt_bytes) & 0xFFFFFFFF
print(f"Decrypted msg: {msg!r}")
print(f"CRC32: {crc} (expected {target_crc})")
assert crc == target_crc

ans = msg + "|" + bytes(perm).hex()
print("ANSWER:", ans)
text, sha = decrypt_and_save(11, ans)
print(f"\nPAGE 11 DECRYPT OK! sha={sha}")
print(text)
