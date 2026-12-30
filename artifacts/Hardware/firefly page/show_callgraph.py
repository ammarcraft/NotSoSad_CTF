import re
from pathlib import Path

lines = {}

for line in Path("replay/disassembly.txt").read_text().splitlines():
    m = re.match(r"\s*([0-9a-f]+):", line)
    if m:
        lines[int(m.group(1), 16)] = line.strip()

def show(addresses):
    for a in addresses:
        print(lines[a])

print("=== RESET ENTRY ===")
show([0x8, 0xc])

print("\n=== DECOY AND REAL ROUTINE CALLS ===")
show([0x128, 0x12a, 0x12c, 0x130, 0x132, 0x134])

print("\n=== REAL PAYLOAD DECRYPTION ===")
show([0x13a, 0x13c, 0x13e, 0x140, 0x142, 0x144])

print("\n=== MMIO TRANSMISSION ===")
show([0x14c, 0x150, 0x152, 0x156, 0x158, 0x15a])

print("\nDecoy buffer: SP+0x04 (discarded)")
print("Real buffer:  SP+0x44 (transmitted)")
print("MMIO destination: 0x40000000")
