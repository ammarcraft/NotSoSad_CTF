import json
from pathlib import Path
import solver_lib as S

state = json.loads(Path("state.json").read_text())
prev = Path("dispatch.txt").read_text().strip()

assert prev == state["0"]
assert all(str(i) in state for i in range(18))

ctrl, archives = S.load_archives()

assert ctrl["domain"] == "SR"
assert sorted(archives) == list(range(1,19))

print("=== SHAKE256 ARCHIVE REPLAY ===")
print("Domain:",ctrl["domain"])
print("Encrypted layers:",len(archives))
print("Mode: cached canonical answers")
print()

total = 0

for seq in range(1,18):
    raw = S.decode_layer_raw(ctrl,archives,seq,prev)
    records = S.parse_lnp3(raw)

    assert len(records)==2
    total += len(records)
    prev = state[str(seq)]

    if seq == 1 or seq % 3 == 0 or seq == 17:
        print(f"Layers 1-{seq:02d}: DECRYPTED | Records: {total}")

flag = S.decode_layer_raw(ctrl,archives,18,prev).decode()

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")

print("\nTechnical records recovered:",total)
print("Layers decrypted: 18/18")
print("\n=== FINAL FLAG ===")
print(flag)
