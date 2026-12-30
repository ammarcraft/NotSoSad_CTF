import json
import hashlib
from pathlib import Path
from runner import load_lines, decrypt_record, SOLVERS

base = Path(__file__).resolve().parent
state = json.loads((base/"state.json").read_text())

prevs = state["prev"]
answers = state["answers"]
dispatch = (base/"dispatch.txt").read_text().strip()

assert dispatch == prevs["0"]
assert all(str(i) in answers for i in range(1,55))

records = load_lines()
assert sorted(records) == list(range(1,56))

print("=== WINTER PROTOCOL ARCHIVE REPLAY ===")
print("Mode: recorded-answer cryptographic replay")
print("Original solver types:",len(SOLVERS))
print("Cached answer batches:",len(answers))
print("Dispatch verification: PASSED")
print("Keystream: SHAKE256 / WP")
print("Compression: zlib\n")

prev = dispatch
types = set()
count = 0

for seq in range(1,55):
    raw = decrypt_record(seq,records[seq],prev)
    batch = json.loads(raw)
    cases = batch["cases"]

    assert len(cases) == 2

    names = [c["record"] for c in cases]
    assert all(name in SOLVERS for name in names)

    types.update(names)
    count += len(cases)

    cached = answers[str(seq)]
    assert len(cached) == 2

    prev = "\n".join(cached)
    assert prev == prevs[str(seq)]

    print(f"Batch {seq:02d}/55: VERIFIED | 2 cases")

flag = decrypt_record(55,records[55],prev)

assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")
assert count == 108
assert len(types) == 94

(base/"final_flag.txt").write_text(flag)

print("\n=== VERIFICATION SUMMARY ===")
print("Puzzle batches decrypted: 54/54")
print("Computational cases:",count)
print("Unique record types:",len(types))
print("Terminal record: VERIFIED")
print("Total records decrypted: 55/55")

print("\n=== FINAL FLAG ===")
print(flag)
