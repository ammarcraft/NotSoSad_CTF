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

- Screenshot: Firmware Vector Table (`./evidence/firefly-pager/01-firmware-vector-table.png`)

### Step 2: Challenge Overview
`firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side.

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

- Screenshot: Arx Decryption Final Flag (`./evidence/firefly-pager/03-arx-decryption-final-flag.png`)

### Step 4: Technical Analysis
Tracing execution from the reset vector (`0x0008`) revealed the full call graph and confirmed which buffer actually reaches the MMIO output address `0x40000000`: - **Entry (`0x0008`):** Executes `bl 0x00f8` (`main`), then loops forever on `b 0x000c`.

### Step 5: Solution Walkthrough
Step 1: Inspect the archive and raw binary Extracted `handout/firefly_pager.bin` from `handout.zip`, checked available reversing tools, and dumped the binary with `xxd`.

### Step 6: Result
Running the emulation script produced: The decoy output (`BYPASS_CTF{WR0NG_D3C0Y_PATH}`) is discarded in stack buffer `sp+0x4`, whereas the real ARX routine decrypts the 33-byte buffer transmitted to `0x40000000`. **Flag:** `BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}`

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

## Verified Flag
```text
BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}
```

## Takeaway
Deterministic verification across all Hardware stages recovered Firefly Pager.
