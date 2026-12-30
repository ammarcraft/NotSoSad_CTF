import itertools
import json
from collections import Counter
from notebook_lib import decrypt_and_save, PT_DIR

data = json.loads((PT_DIR / "page_12.txt").read_text())
cl = data["evidence"][0]["json"]
G = [tuple(p) for p in cl["global"]]
need = cl["matching_points"]

signed_perms = []
for perm in itertools.permutations(range(3)):
    for signs in itertools.product((1, -1), repeat=3):
        signed_perms.append((perm, signs))

parts = []
for scan in sorted(cl["scans"], key=lambda s: s["id"]):
    sid = scan["id"]
    L = [tuple(p) for p in scan["points"]]
    found = []
    for perm, signs in signed_perms:
        cnt = Counter()
        for lx, ly, lz in L:
            loc = (lx, ly, lz)
            rx = signs[0] * loc[perm[0]]
            ry = signs[1] * loc[perm[1]]
            rz = signs[2] * loc[perm[2]]
            for gx, gy, gz in G:
                cnt[(gx - rx, gy - ry, gz - rz)] += 1
        t, c = cnt.most_common(1)[0]
        if c >= need:
            found.append((c, perm, signs, t))
    print(f"{sid}: found={found}")
    assert len(found) == 1
    c, perm, signs, t = found[0]
    assert c == need
    # Check signs formatting: "their signs (positive sign as 1)" -> 1 or -1
    nums = list(perm) + list(signs) + list(t)
    parts.append(f"{sid}:" + ",".join(str(x) for x in nums))

ans = ";".join(parts)
print("\nANSWER:", ans)
text, sha = decrypt_and_save(13, ans)
print(f"\nPAGE 13 DECRYPT OK! sha={sha}")
print(text)
