import sys, json
from lib import decrypt_page, preview

n = int(sys.argv[1])
ans = sys.argv[2]
txt = decrypt_page(n, ans)
open(f"page{n}.json", "w").write(txt)
print(f"===== PAGE {n} =====")
try:
    d = json.loads(txt)
    print("DESC:", d.get("description"))
    ev = d.get("evidence", [])
    print(f"Evidence count: {len(ev)}")
    for e in ev[:6]:
        name = e.get("name")
        print(f"--- {name} ---")
        for k, v in e.items():
            if k != "name":
                print(k, ":", json.dumps(preview(v), indent=2))
    if len(ev) > 6:
        print(f"... and {len(ev)-6} more")
except Exception:
    print(txt)
