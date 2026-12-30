# Pittsburgh Checkpoint

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. The controller seems to have been used for something beyond ordinary checkpoint operations.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/pittsburgh%20checkpoint)

## Triage & Core Vulnerability Summary
`Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles: 1. **Layer 1 (`CVM9`)**: Nine independent 16-bit register VM modules, each with permuted physical registers and opcodes. Recovering each module's register and opcode mappings, executing all 27 embedded programs, and hashing their terminal states derives a key to decrypt an embedded `CVM3` image. 2.

Inspecting the uploaded file revealed a 522,128-byte binary starting with the magic `CVM9`, followed by a 4-byte little-endian header length (`0x0003233e` = `205630` bytes) and a UTF-8 JSON header describing: - `format`: `CVM9 fabricated 16-bit register controller, no executable system calls` - `operations`: 16-bit unsigned instruction set (`MOV`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `ROL`, `MUL`, `LOADI`, `LOAD`, `STORE`, `SWAP`, `JNZ`, `CMPLT`, `ADC`, `NOT`) operating modulo `65536` over 8 registers and 16 memory cells.

**Core Mechanism:** - **Layer 1 (`CVM9`)**: Each module publishes `logical_register_fingerprints` and `physical_probe` pairs, which immediately establish a unique bijection between physical and logical register indices. Grouping the 64 calibration snapshots by opcode byte and simulating each of the 16 candidate operations narrows each opcode down to valid candidates; backtracking with MRV (minimum remaining values) yields the unique opcode bijection per module. The `token` is the lowercase hex SHA-256 of the compact ASCII JSON array of all 27 terminal `[registers, memory, pc]` states.

## Chronological Investigation & Execution
### Step 1: B. Category-wise Technical Writeups
Reverse Engineering (Category Label Unavailable in Prompt)

- Screenshot: Cvm9 Container Inspection (`./evidence/pittsburgh-checkpoint/01-cvm9-container-inspection.png`)

### Step 2: 1. Pittsburgh Checkpoint
**Points:** 150 **Author:** jasuskixd

*Output (Terminal Output 1):*
```text
-rw-r--r-- 1 gulshan-yadav gulshan-yadav 522128 Dec 27 19:42 .../media_1798380722508_f25e2b7b.cvm
.../media_1798380722508_f25e2b7b.cvm: data
```

- Screenshot: Extracted Cvm3 Verification (`./evidence/pittsburgh-checkpoint/02-extracted-cvm3-verification.png`)

### Step 3: Challenge Overview
`Pittsburgh_Checkpoint.cvm` is a multi-stage container wrapping three nested layers of custom virtual machines and cryptographic/algorithmic puzzles: 1.

*Output (Terminal Output 2):*
```text
Magic: b'CVM9', size: 522128
Title: 'Pittsburgh Checkpoint', format: 'CVM9 fabricated 16-bit register controller, no executable system calls'
Bytecode len: 15552, ciphertext len: 300938
Programs executed: 27
Computed token: 2b8810c49ae0c9006777d5cf3a5b588e5004806e125e67a5b79ff304282f1de2
Decrypted size: 304122 (expected 304122)
SHA256 match: True (ff38d8f1565bdfe6aab97fc8d312244dd4bdb5365c46619f3c4934266c962aca)
Saved to .../scratch/extracted_Pittsburgh_Checkpoint.cvm
First 64 bytes: b'CVM3HEAD\x00\x00\x01\x7fCV3; 80 unsigned byte cells; mod 256.\nASMB: logical['
```

- Screenshot: Original Dispatch Verification (`./evidence/pittsburgh-checkpoint/03-original-dispatch-verification.png`)

### Step 4: Initial Observations
Inspecting the uploaded file revealed a 522,128-byte binary starting with the magic `CVM9`, followed by a 4-byte little-endian header length (`0x0003233e` = `205630` bytes) and a UTF-8 JSON header describing: - `format`: `CVM9 fabricated 16-bit register...

*Output (Terminal Output 3):*
```text
Mismatch at  0: L=(0, 50, 11) P=(182, 168, 202) xors=(ca,84,a3)
Mismatch at 11: L=(1, 7, 61) P=(51, 197, 203) xors=(ca,34,f8)
Mismatch at 22: L=(5, 71, 51) P=(195, 160, 207) xors=(ca,84,93)
Mismatch at 33: L=(2, 22, 45) P=(146, 213, 223) xors=(dd,84,f8)
Mismatch at 44: L=(6, 35, 32) P=(167, 216, 203) xors=(cd,84,f8)
Total pairs: 48
```

- Screenshot: Original Final Flag (`./evidence/pittsburgh-checkpoint/04-original-final-flag.png`)

### Step 5: Technical Analysis
- **Layer 1 (`CVM9`)**: Each module publishes `logical_register_fingerprints` and `physical_probe` pairs, which immediately establish a unique bijection between physical and logical register indices.

### Step 6: Solution Walkthrough
Step 1 — Initial file inspection and header parsing Inspected file metadata and parsed the little-endian JSON header length (`205630` bytes) to map out the `CVM9` structure: Parsing the header confirmed `Magic: b'CVM9>#\x03\x00'`, `hdr_len_le: 205630`,...

*Script (`inspect_cvm.py`):*
```python
import hashlib
import struct
import json
from pathlib import Path

b = Path("Pittsburgh_Checkpoint.cvm").read_bytes()
assert b[:4] == b"CVM9"

n = struct.unpack_from("<I", b, 4)[0]
doc = json.loads(b[8:8+n])

print("=== PITTSBURGH CHECKPOINT ===")
print("Magic:", b[:4])
print("File size:", len(b), "bytes")
print("SHA256:", hashlib.sha256(b).hexdigest())
print("JSON header:", n, "bytes")
print("VM modules:", len(doc["modules"]))
print("Programs:", sum(len(m["programs"]) for m in doc["modules"]))
print("Bytecode:", doc["bytecode_length"], "bytes")
print("Container parsed successfully.")
```

## Verified Flag
```text
BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Pittsburgh Checkpoint.
