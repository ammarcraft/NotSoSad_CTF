# Jackson Gatekeeper

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, GF(2) / Linear Algebra, RANSAC, Heap / ROP Pwn

## Challenge Description
> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/jackson%20gatekeeper)

## Triage & Core Vulnerability Summary
`Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROT`, `DUP`, `SWAP`, `DROP`, `MUL`, `NEG`, `SELECT`, `JNZ`). 2. A 21-page encrypted notebook (`notebook.pages`). Pages 1–20 are single-puzzle JSON payloads verified by per-page SHA-256; page 21 is the literal flag.

Inspecting the header revealed: - Magic bytes `4a 47 41 54 45 34 00` (`JGATE4\x00`), followed by a little-endian `uint32` length (`215,872`). - JSON manifest at offsets `11..215,883` containing `possible_operations`, `rule`, `token`, `modules` (5 modules, 20 total programs), `program_bytes` (`7200`), and `notebook` (`salt: 392618473b3b71b7cd9200c40c6c9268`, 21 pages). - Trailing raw bytecode of exactly `7,200` bytes (`215,883..223,083`).

**Core Mechanism:** 1. **Primary VM token recovery:** Each instruction is 3 bytes: `opcode:u8`, `arg:u16le`. Arithmetic is modulo `65536` with 8 registers (`0..7`). Every operation except `JNZ` advances PC by 1. Calibration entries `[before_stack, before_regs, before_pc] -> [after_stack, after_regs, after_pc]` uniquely identify the 16-opcode bijection for each of the 5 modules. Executing all 20 programs to `pc == words`, serializing the terminal `[stack, registers, pc]` triples as compact ASCII JSON, and taking lowercase SHA-256 produces the initial token: 2.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
`Jackson_Gatekeeper.bin` is a `JGATE4` container combining: 1. A 16-bit stack-and-register VM bytecode stream (`7,200` bytes) split across 5 modules / 20 programs, where each module has its own unknown permutation of 16 opcodes (`PUSH`, `LOAD`, `SAVE`, `ADD`,...

*Script (`inspect_jg.py`):*
```python
import hashlib
import struct
import json
from pathlib import Path

b = Path("Jackson_Gatekeeper.bin").read_bytes()
assert b[:7] == b"JGATE4\x00"

n = struct.unpack_from("<I", b, 7)[0]
doc = json.loads(b[11:11+n])
code = b[11+n:]

print("=== JACKSON GATEKEEPER ===")
print("Magic:", b[:7])
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())
print("Manifest:", n, "bytes")
print("Bytecode:", len(code), "bytes")
print("VM modules:", len(doc["modules"]))
print("Notebook pages:", len(doc["notebook"]["pages"]))
print("Container parsed successfully.")
```

- Screenshot: Jgate4 Container Inspection (`./evidence/jackson-gatekeeper/01-jgate4-container-inspection.png`)

### Step 2: Initial Observations
Inspecting the header revealed: - Magic bytes `4a 47 41 54 45 34 00` (`JGATE4\x00`), followed by a little-endian `uint32` length (`215,872`).

*Output (Terminal Output 1):*
```text
36a03859e1ba77603d20912c10459768954a942d8751f89c2588959d49616e21
```

- Screenshot: Vm Token Recovery (`./evidence/jackson-gatekeeper/02-vm-token-recovery.png`)

### Step 3: Technical Analysis
1. **Primary VM token recovery:** Each instruction is 3 bytes: `opcode:u8`, `arg:u16le`. Arithmetic is modulo `65536` with 8 registers (`0..7`). Every operation except `JNZ` advances PC by 1.

- Screenshot: Original Final Flag (`./evidence/jackson-gatekeeper/03-original-final-flag.png`)

### Step 4: Solution Walkthrough
1. **Parse `JGATE4`, calibrate all 5 modules, and compute token:** Executed `jg/chain.py`, which verified unique opcode bijections across all 5 modules, ran all 20 programs, and decrypted page 1 (`SHA-256` verified). 2.

### Step 5: Solution Script / Proof of Concept
Core harness preserved at `jg/chain.py`: Execution:

### Step 6: Result
After solving page 20 (`32c34bab76f620f51ce1a8ba7446ba80`), page 21 decrypted cleanly with matching SHA-256: **Flag:** `BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}`

## Verified Flag
```text
BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Jackson Gatekeeper.
