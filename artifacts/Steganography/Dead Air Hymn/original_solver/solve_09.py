import sys, zlib
from collections import Counter
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 9, state["prev"]["9"])

# --- Item 0: Fractional Press ---
pr = items[0]["observations"][0]["json"]
alpha = pr["alphabet"]
weights = pr["weights"]
total_w = sum(weights)
cum = [0]
for w in weights:
    cum.append(cum[-1] + w)
tag_num = int(pr["tag_hex"], 16)
tag_den = 1 << pr["denominator_power"]
plen = pr["length"]

# Exact integer arithmetic decoding:
# At each step, we maintain num / den representing (tag - lo) / (hi - lo)
num, den = tag_num, tag_den
out = []
for _ in range(plen):
    # Find symbol i such that cum[i]/total_w <= num/den < cum[i+1]/total_w
    scaled = (num * total_w) // den
    # binary search or linear scan (32 symbols)
    sym = None
    for i in range(len(alpha)):
        if cum[i] <= scaled < cum[i + 1]:
            sym = i
            break
    assert sym is not None
    out.append(alpha[sym])
    # new (num, den) = (num*total_w - cum[sym]*den, weights[sym]*den)
    num = num * total_w - cum[sym] * den
    den = weights[sym] * den
ans0 = "".join(out)
crc = zlib.crc32(ans0.encode("utf-8")) & 0xFFFFFFFF
assert crc == pr["crc32"], f"{crc} != {pr['crc32']}"
print("Item 0:", ans0)

# --- Item 1: Matching Vault ---
left = items[1]["observations"][0]["json"]["records"]
right_obj = items[1]["observations"][1]["json"]
right = right_obj["records"]
cal = right_obj["calibration"]
cfaults = right_obj["calibration_faults"]

# Find for each right axis j: (src_axis, sign, offset) matching max calibration vectors
perm = [-1] * 5
signs = [0] * 5
offsets = [0] * 5
for j in range(5):
    best = (0, None, None, None)
    for src in range(5):
        for sgn in (1, -1):
            cnt = Counter(b[j] - sgn * a[src] for a, b in cal)
            off, freq = cnt.most_common(1)[0]
            if freq > best[0]:
                best = (freq, src, sgn, off)
    freq, src, sgn, off = best
    perm[j] = src
    signs[j] = sgn
    offsets[j] = off
assert sorted(perm) == [0, 1, 2, 3, 4]
bad_cal = sum(1 for a, b in cal if [signs[j] * a[perm[j]] + offsets[j] for j in range(5)] != b)
assert bad_cal == cfaults
print(f"Transform: perm={perm} signs={signs} offsets={offsets} bad_cal={bad_cal}")

# Match left -> right (4 of 5 channels agree)
pairs = []
for lr in left:
    sig_t = [signs[j] * lr["signature"][perm[j]] + offsets[j] for j in range(5)]
    matches = []
    for rr in right:
        agree = sum(1 for j in range(5) if sig_t[j] == rr["signature"][j])
        if agree == 4:
            matches.append(rr["id"])
    assert len(matches) == 1, f"{lr['id']} -> {matches}"
    pairs.append((lr["id"], matches[0]))
pairs.sort()
assert len(set(r for _, r in pairs)) == len(right)
ans1 = ",".join(f"{l}:{r}" for l, r in pairs)
print("Item 1 ok, len=", len(ans1))

nxt = arc.record_answer(recs, 9, [ans0, ans1])
print("SUCCESS! Record 10 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
