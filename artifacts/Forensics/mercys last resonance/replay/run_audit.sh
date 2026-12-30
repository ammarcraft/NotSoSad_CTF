#!/bin/bash
set -euo pipefail

echo "=== POLYNOMIAL RECOVERY ==="
python3 -u mercy/recover_polys.py > polynomial-output.txt 2>&1
tail -n 4 polynomial-output.txt

echo
echo "=== ROUTE RECONSTRUCTION ==="
python3 -u mercy/solve_route.py > route-output.txt 2>&1

grep -E '^Found|^Solution' route-output.txt

python3 - <<'PY'
import json
from pathlib import Path

log = Path("route-output.txt").read_text()
raw = log.split("PLAINTEXT RECOVERED:", 1)[1].lstrip()
obj, end = json.JSONDecoder().raw_decode(raw)

Path("mercy/audit.json").write_text(raw[:end])

print("Audit JSON extracted successfully")
print("Audit constraints:", len(obj["rows"]))
PY

echo
echo "=== CROSS-BANK PHASE AUDIT ==="
python3 -u mercy/solve_audit.py > audit-output.txt 2>&1

grep -E 'max bank span|Best weighted|Best sequence|Ledger sha256' audit-output.txt
