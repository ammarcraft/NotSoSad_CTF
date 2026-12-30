import json
import base64
from pathlib import Path

path = Path("original_solver/ledger.json")
data = json.loads(path.read_text())
page = data["notebook"]["pages"][0]
body = page["body"]

print("[+] Original Base64 length:", len(body))
print("[+] Original length modulo 4:", len(body) % 4)

if len(body) == 2335:
    body = body[:461] + "0" + body[461:]
    print("[+] Restored missing character: 0")
    print("[+] Character position: 461")
elif len(body) == 2336:
    print("[+] Body already repaired")
else:
    raise SystemExit("Unexpected body length")

decoded = base64.b64decode(body, validate=True)

page["body"] = body
path.write_text(json.dumps(data, indent=2))

print("[+] Corrected Base64 length:", len(body))
print("[+] Corrected length modulo 4:", len(body) % 4)
print("[+] Decoded ciphertext bytes:", len(decoded))
print("[+] Base64 decoding: PASS")
print("[+] Repaired ledger.json saved")
