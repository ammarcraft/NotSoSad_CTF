# Firefly Pager

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, VCD / Logic Trace, ELF / Binary RE

## Challenge Description
> A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still "transmits", and the Fireflies clearly trusted it with something. One routine inside produces the device's one-time code.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Hardware/firefly%20page)

## Triage & Core Vulnerability Summary
`firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The challenge tests static control-flow/data-flow analysis from the reset vector to distinguish between a decoy routine whose output is discarded on the stack and the real ARX-based stream cipher routine whose output is written byte-by-byte to the MMIO transmit register at `0x40000000`.

1. Listing the archive confirmed a single firmware file of 417 bytes: - `handout/firefly_pager.bin` (417 bytes, `0x1a1`) 2. Parsing the first two little-endian 32-bit words of the ARM Cortex-M0 vector table gave: - Initial Stack Pointer (`SP`): `0x20004000` - Reset Vector: `0x00000009` (code address `0x00000008`, Thumb bit `= 1`) 3. A raw hex dump (`xxd`) showed compact Thumb code up to `0x0163`, followed by two data blobs starting at `0x0164` (`0x1c` bytes) and `0x0180` (`0x21` bytes to EOF `0x01a1`).

**Core Mechanism:** Tracing execution from the reset vector (`0x0008`) revealed the full call graph and confirmed which buffer actually reaches the MMIO output address `0x40000000`: - **Entry (`0x0008`):** Executes `bl 0x00f8` (`main`), then loops forever on `b 0x000c`. - **Seed derivation (`0x00f8`–`0x0124`):** Builds a 4-byte sequence on the stack via repeated subtraction: - `b0 = 0xde` - `b1 = 0xde - 0x1e = 0xc0` - `b2 = 0xc0 - 0x13 = 0xad` - `b3 = 0xad - 0x6b = 0x42` - Packs them big-endian into `r4 = 0xdec0ad42`.

## Chronological Investigation & Execution
### Step 1: 1. firefly pager
**Points:** 150 **Author:** Jack Sparrow

*Script (`inspect_firmware.py`):*
```python
import struct
import hashlib
from pathlib import Path

p = Path("replay/handout/firefly_pager.bin")
data = p.read_bytes()

sp, reset = struct.unpack_from("<II", data)

print("=== RAW FIRMWARE INSPECTION ===")
print("Filename:", p.name)
print("Size:", len(data), "bytes")
print("SHA256:", hashlib.sha256(data).hexdigest())
print("Architecture: ARM Cortex-M0")
print("Load address: 0x00000000")

print("\n=== INTERRUPT VECTOR TABLE ===")
print(f"Initial SP:    0x{sp:08x}")
print(f"Reset vector:  0x{reset:08x}")
print(f"Entry address: 0x{reset & ~1:08x}")
print("Thumb mode:", bool(reset & 1))

print("\n=== EMBEDDED DATA REGIONS ===")
print("Decoy blob: 0x0164 - 0x017f")
print("Real blob:  0x0180 - 0x01a0")
print("Decoy bytes:", data[0x164:0x180].hex())
print("Real bytes: ", data[0x180:].hex())
```

- Screenshot: Firmware Vector Table (`./evidence/firefly-pager/01-firmware-vector-table.png`)

### Step 2: Challenge Overview
`firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side.

*Script (`solve.py`):*
```python
from pathlib import Path

data = Path("replay/handout/firefly_pager.bin").read_bytes()

M = 0xffffffff

def rotl(x, n):
    x &= M
    return ((x << n) | (x >> (32-n))) & M

def quarter_round(s):
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 16)
    s[2] = (s[2] + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 12)
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 8)
    s[2] = (s[2] + s[1] * 0 + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 7)

b0 = 0xde
b1 = (b0 - 0x1e) & 255
b2 = (b1 - 0x13) & 255
b3 = (b2 - 0x6b) & 255

seed = int.from_bytes(bytes([b0,b1,b2,b3]), "big")

print("=== SEED RECONSTRUCTION ===")
print("Seed bytes:", bytes([b0,b1,b2,b3]).hex(" "))
print(f"Seed: 0x{seed:08x}")

decoy_key = (seed ^ 0x5a5a5a5a) & 255
decoy = bytes(b ^ decoy_key for b in data[0x164:0x180])

print("\n=== DECOY ROUTINE: 0x0078 ===")
print(f"XOR key: 0x{decoy_key:02x}")
print("Decoded:", decoy.decode())
print("Destination: unused stack buffer")

s = [seed, 0x6f707265, 0x9e3779b9 ^ seed, 0x61746f72]

print("\n=== REAL ARX ROUTINE: 0x0098 ===")
print("Initial state:", " ".join(f"{x:08x}" for x in s))
print("Rotation constants: 16, 12, 8, 7")
print("Initial quarter-rounds: 4")

for _ in range(4):
    quarter_round(s)

ks = bytearray()

for i in range(0x21):
    idx = i & 3
    shift = ((i >> 2) & 3) * 8
    ks.append((s[idx] >> shift) & 255)

    if idx == 3:
        quarter_round(s)

ct = data[0x180:0x1a1]
pt = bytes(c ^ k for c,k in zip(ct,ks))

assert pt.startswith(b"BYPASS_CTF{")
assert pt.endswith(b"}")

print("Keystream bytes:", len(ks))
print("Decrypted bytes:", len(pt))
print("Firmware MMIO destination: 0x40000000")

print("\n=== FINAL FLAG ===")
print(pt.decode())
```

*Output (solver-output.txt):*
```text
=== SEED RECONSTRUCTION ===
Seed bytes: de c0 ad 42
Seed: 0xdec0ad42

=== DECOY ROUTINE: 0x0078 ===
XOR key: 0x18
Decoded: BYPASS_CTF{WR0NG_D3C0Y_PATH}
Destination: unused stack buffer

=== REAL ARX ROUTINE: 0x0098 ===
Initial state: dec0ad42 6f707265 40f7d4fb 61746f72
Rotation constants: 16, 12, 8, 7
Initial quarter-rounds: 4
Keystream bytes: 33
Decrypted bytes: 33
Firmware MMIO destination: 0x40000000

=== FINAL FLAG ===
BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}
```

- Screenshot: Thumb Callgraph Mmio (`./evidence/firefly-pager/02-thumb-callgraph-mmio.png`)

### Step 3: Initial Observations
1. Listing the archive confirmed a single firmware file of 417 bytes: - `handout/firefly_pager.bin` (417 bytes, `0x1a1`) 2. Parsing the first two little-endian 32-bit words of the ARM Cortex-M0 vector table gave: - Initial Stack Pointer (`SP`): `0x20004000` -...

*Script (`show_callgraph.py`):*
```python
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
```

- Screenshot: Arx Decryption Final Flag (`./evidence/firefly-pager/03-arx-decryption-final-flag.png`)

### Step 4: Technical Analysis
Tracing execution from the reset vector (`0x0008`) revealed the full call graph and confirmed which buffer actually reaches the MMIO output address `0x40000000`: - **Entry (`0x0008`):** Executes `bl 0x00f8` (`main`), then loops forever on `b 0x000c`.

### Step 5: Solution Walkthrough
Step 1: Inspect the archive and raw binary Extracted `handout/firefly_pager.bin` from `handout.zip`, checked available reversing tools, and dumped the binary with `xxd`.

### Step 6: Result
Running the emulation script produced: The decoy output (`BYPASS_CTF{WR0NG_D3C0Y_PATH}`) is discarded in stack buffer `sp+0x4`, whereas the real ARX routine decrypts the 33-byte buffer transmitted to `0x40000000`. **Flag:** `BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}`

## Verified Flag
```text
BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}
```

## Takeaway
Deterministic verification across all Hardware stages recovered Firefly Pager.
