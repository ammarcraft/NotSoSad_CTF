# Hollow Automation

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, GF(2) / Linear Algebra, RANSAC, DSP / Audio

## Challenge Description
> `Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string. 2.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/hollow%20automation)

## Challenge Overview & Triage
`Hollow_Automaton.cvm` is a custom `CVM3HEAD` container that embeds: 1. A primary 80-cell byte VM (`ASMB`, `TRCE`, `PROG`, `TERM`) whose initial state contains a CRC32-protected dispatch string. 2. A 55-record chained archive (`ARCI` manifest and `ARCV` ciphertext stream). Records 1–54 each decrypt to a `zlib`-compressed multi-TLV `CVM4` bundle containing two `SPEC`/`DATA` puzzle pairs; record 55 decrypts directly to the UTF-8 flag.

Parsing `Hollow_Automaton.cvm` yielded the following section layout: End offset matched total file size exactly (`1,652,222` bytes).

## Core Mechanism / Vulnerability / Math
1. Primary VM decoding: Physical instructions map to logical `(opcode, a, b)` via: - `logical_opcode = physical[2] ^ 0x5C` - `logical_a = physical[1] ^ 0xA3` - `logical_b = physical[0] ^ 0x9F` Of the 48 `ASMB` rows, 5 rows contain single-byte mismatches (rows 0, 11, 22, 33, 44) and 43 match exactly. The 7 logical opcodes are `0: ROL`, `1: ADD`, `2: MUL (2b+1)`, `3: MIX (cell[a] += cell[b])`, `4: XOR`, `5: XORMIX (cell[a] ^= cell[b])`, and `6: SWAP`. 2.

## Step-by-Step Execution
1. Solve record 21 (`Feedback Cell` / `Mutual Preference`): - Verified `Feedback Cell` answer `43821` against `answer_sha256`. - Enumerated all stable bijections for the 9×9 `Mutual Preference` instance (`3` found), yielding unique minimum-cost vector:
2. Solve record 22 (`Coupled Placement` / `Parity Cathedral: Twin Choirs`): - Compiled and ran `ha/solve_22_0.py` → `ha/qap.c` → `ha/qap`: - Interpolated and factored the twin degree-7 polynomials over $\mathbb{F}_{65537}$ from the 36 surviving rows (27 clean, 9 corrupted).

## Scripts & Terminal Output Proof
### Command
```python
# Key derivation & record unwrapping from ha/chain.py
def unwrap_record(seq, previous, arcv_list=None):
    if arcv_list is None:
        arcv_list = parse_arcv(parse_sections()["ARCV"])
    ct = arcv_list[seq - 1]
    h_in = b"HA" + struct.pack(">I", seq) + previous.encode("utf-8")
    ks = hashlib.shake_256(h_in).digest(len(ct))
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(pt_comp)
    items = parse_cvm4(raw)
    return items
```

### Command
```bash
python3 ha/chain.py
# VM OK: 100 traces, 6500 insns, CRC=708401F5
# Dispatch: DISPATCH-152035707A662EA746BBDF89044EC6E2688DB81D7845FC40
# ARCV count: 55
```

### Terminal Output 1
```text
VM OK: 100 traces, 6500 insns, CRC=708401F5
   Dispatch: DISPATCH-152035707A662EA746BBDF89044EC6E2688DB81D7845FC40
   ARCV count: 55
```

### Terminal Output 3
```text
cost=6493 count=1 nodes=433
     7,8,5,2,9,1,3,10,6,0,4
```

## Evidence & Screenshots
- Cvm3 Container Inspection (`./evidence/hollow-automation/01-cvm3-container-inspection.png`)
- Recovered Solver And Answers (`./evidence/hollow-automation/02-recovered-solver-and-answers.png`)
- Vm Verification Dispatch (`./evidence/hollow-automation/03-vm-verification-dispatch.png`)
- Original Final Flag (`./evidence/hollow-automation/04-original-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}
```

## Takeaway
Deterministic verification across all Reverse Engineering layers recovered Hollow Automation.
