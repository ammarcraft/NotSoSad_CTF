import json
from pathlib import Path
import lib

state = json.loads(Path("state.json").read_text())["prevs"]
prev = Path("dispatch.txt").read_text().strip()

assert prev == lib.DISPATCH
assert all(str(i) in state for i in range(1,19))

cts = lib.load_cts()
assert len(cts) == 19

print("=== ENCRYPTED ARCHIVE REPLAY ===")
print("Encrypted layers:", len(cts))
print("Mode: cached canonical answers")
print()

total = 0

for seq in range(1,19):
    raw = lib.decrypt_layer(cts[seq-1],seq,prev)
    records = lib.parse_lnp3(raw)

    assert len(records) == 2
    total += len(records)

    prev = state[str(seq)]
    assert isinstance(prev,str)

    if seq == 1 or seq % 3 == 0:
        print(f"Layers 1-{seq:02d}: DECRYPTED | Records: {total}")

flag = lib.decrypt_layer(cts[18],19,prev).decode()

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")

print("\nTechnical records recovered:",total)
print("Layers decrypted: 19/19")
print("\n=== FINAL FLAG ===")
print(flag)
