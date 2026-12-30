import json, zlib, bisect
from lib import decrypt_page, preview

p9 = json.load(open("page9.json"))
d = p9["evidence"][0]["json"]

alpha = d["alphabet"]
weights = d["weights"]
length = d["length"]
num = int(d["tag_hex"], 16)
den = 1 << d["denominator_power"]
target_crc = d["crc32"]

cum = [0]
for w in weights:
    cum.append(cum[-1] + w)
W = cum[-1]

out = []
for _ in range(length):
    num *= W
    q = num // den
    i = bisect.bisect_right(cum, q) - 1
    out.append(alpha[i])
    num -= cum[i] * den
    den *= weights[i]

ans9 = "".join(out)
assert (zlib.crc32(ans9.encode("utf-8")) & 0xFFFFFFFF) == target_crc, "CRC32 mismatch!"
print("ANS9:", ans9)

# Unlock Page 10
txt = decrypt_page(10, ans9)
open("page10.json", "w").write(txt)
print("\n===== PAGE 10 =====")
d10 = json.loads(txt)
print("DESC:", d10.get("description"))
ev10 = d10.get("evidence", [])
print(f"Evidence count: {len(ev10)}")
for e in ev10[:6]:
    print(f"--- {e.get('name')} ---")
    for k, v in e.items():
        if k != "name":
            print(k, ":", json.dumps(preview(v), indent=2))
if len(ev10) > 6:
    print(f"... and {len(ev10)-6} more")
