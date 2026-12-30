import json
from pathlib import Path
from driver import load_plx, unpack_stage

state = json.loads(Path("state.json").read_text())
prevs = state["prevs"]

streams = load_plx()

assert sorted(streams) == list(range(1,56))

dispatch = Path("dispatch.txt").read_text().strip()
assert prevs["1"] == dispatch

print("=== PLX4 ARCHIVE REASSEMBLY ===")
print("Complete streams:", len(streams))
print("Total ciphertext bytes:", sum(map(len,streams.values())))
print("Initial dispatch verification: PASSED")
print("Mode: original cached-answer replay\n")

total = 0

for seq in range(1,56):
    records, payload = unpack_stage(seq,prevs[str(seq)])

    if seq < 55:
        assert records is not None
        assert len(records) == 2
        total += len(records)

        print(f"Stage {seq:02d}: 2 records | DECRYPTED")

    else:
        assert records is None

        print("\n=== STAGE 55 TERMINAL ===")
        print("Total technical records:", total)
        print("Successfully decrypted stages:", seq)
        print("FLAG:", payload.decode())

assert total == 108
