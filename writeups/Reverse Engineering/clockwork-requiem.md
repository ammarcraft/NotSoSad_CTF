# Clockwork Requiem

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/clockwork%20requiem)

## Triage & Core Vulnerability Summary
`Clockwork_Requiem.cvm` is a custom `CVM3` binary container holding a reversible 80-cell byte virtual machine (`HEAD`, `ASMB`, `TRCE`, `PROG`, `TERM`) and a chained archive (`ARCI`, `ARCV`) of **61 encrypted records**. Solving the challenge requires two major phases: 1. **Reverse the CV3 VM and its export layer** to invert `PROG` (6,500 instructions) on `TERM` and recover the initial dispatch string (`DISPATCH-...`). 2. **Unlock all 61 `ARCV` records in sequence.** Each record decrypts via `SHAKE256("CR" || u32be(seq) || prev_answers_utf8)` followed by `zlib` decompression.

Inspecting the header and chunk table of `Clockwork_Requiem.cvm` showed magic bytes `CVM3` followed by 7 TLV chunks (`tag:4B`, `length:u32be`, `body`), totaling 702,333 bytes with 0 leftover bytes: Key text recovered from `HEAD`: Key JSON recovered from `ARCI`:

**Core Mechanism:** 1. **Physical Instruction Packing (`ASMB`)** Checking the 48 `(logical, physical)` pairs in `ASMB` showed 43 clean pairs and 5 corrupted pairs (indices `0, 11, 22, 33, 44`). All 43 clean pairs satisfy: - `opcode = p1 ^ 0x9e` - `a = p0 ^ 0x75` - `b = p2 ^ 0x03` Applying this decoding to all 6,500 instructions in `PROG` produced `0` invalid opcodes or out-of-range cell indices (`op in 0..6`, `a, b in 0..79`). 2.

## Chronological Investigation & Execution
### Step 1: Copy and inspect container structure
Copied the uploaded `.cvm` file into `clockwork_requiem/Clockwork_Requiem.cvm`, checked file headers, and parsed the 7 `CVM3` chunks. Confirmed `CVM3` container with `HEAD`, `ASMB`, `TRCE`, `PROG`, `TERM`, `ARCI`, and `ARCV`.

```bash
mkdir -p clockwork_requiem && cp media_1798365989296_c7b69e29.cvm clockwork_requiem/Clockwork_Requiem.cvm && ls -la clockwork_requiem/ && file clockwork_requiem/Clockwork_Requiem.cvm && xxd -l 256 clockwork_requiem/Clockwork_Requiem.cvm
```

- Screenshot: Cvm3 Container Inspection (`./evidence/clockwork-requiem/01-cvm3-container-inspection.png`)

### Step 2: Recover instruction packing from `ASMB`
Verified `decoded = (p1 ^ 0x9e, p0 ^ 0x75, p2 ^ 0x03)` against all 48 pairs in `ASMB`, finding 5 intentionally corrupted pairs (`0, 11, 22, 33, 44`) and 43 exact matches. Verified `0` bad instructions across `PROG`.

*Script (`solve_clockwork.py`):*
```python
import struct
import hashlib
import zlib
import json
import sys
from pathlib import Path
from collections import Counter

raw = Path("Clockwork_Requiem.cvm").read_bytes()
assert raw[:4] == b"CVM3"

chunks = {}
pos = 4

while pos < len(raw):
    tag, size = struct.unpack_from(">4sI", raw, pos)
    pos += 8
    chunks[tag.decode()] = raw[pos:pos+size]
    pos += size

assert pos == len(raw)

mode = sys.argv[1]
out = Path("replay")
out.mkdir(exist_ok=True)

def records():
    data = chunks["ARCV"]
    result = []
    p = 0
    while p < len(data):
        n = struct.unpack_from(">I", data, p)[0]
        p += 4
        result.append(data[p:p+n])
        p += n
    assert p == len(data)
    assert len(result) == 61
    return result

def decrypt(seq, previous):
    ct = records()[seq-1]
    seed = b"CR" + struct.pack(">I", seq)
    seed += previous.encode("utf-8")
    key = hashlib.shake_256(seed).digest(len(ct))
    return zlib.decompress(bytes(a^b for a,b in zip(ct,key)))

if mode == "inspect":
    print("=== CLOCKWORK REQUIEM ===")
    print("Magic:", raw[:4].decode())
    print("Size:", len(raw), "bytes")
    print("SHA256:", hashlib.sha256(raw).hexdigest())

    print("\n=== CVM3 CHUNK TABLE ===")
    for tag, data in chunks.items():
        print(f"{tag:5s} {len(data):8d} bytes")

    print("Trailing bytes:", len(raw)-pos)

    print("\n=== VIRTUAL MACHINE ===")
    print("Registers: 80 byte cells")
    print("Instructions:", len(chunks["PROG"])//3)
    print("Arithmetic: modulo 256")

    print("\n=== CHAINED ARCHIVE ===")
    meta = json.loads(chunks["ARCI"])
    print("Encrypted records:", len(records()))
    print("Domain:", meta["domain"])
    print("Keystream: SHAKE256")
    print("Compression: zlib")

    sys.exit()

def decode(p):
    return (p[1]^0x9e, p[0]^0x75, p[2]^0x03)

if mode in ("vm", "dispatch"):
    asm = chunks["ASMB"]
    bad = []

    for i in range(0,len(asm),6):
        logical = tuple(asm[i:i+3])
        physical = asm[i+3:i+6]
        if decode(physical) != logical:
            bad.append(i//6)

    prog = [
        decode(chunks["PROG"][i:i+3])
        for i in range(0,len(chunks["PROG"]),3)
    ]

    assert all(o<7 and a<80 and b<80 for o,a,b in prog)

    traces = []
    data = chunks["TRCE"]
    p = 0

    while p < len(data):
        n = data[p]
        p += 1
        before = data[p:p+80]
        p += 80

        ins = [
            decode(data[p+i:p+i+3])
            for i in range(0,3*n,3)
        ]
        p += 3*n

        exported = data[p:p+80]
        p += 80
        traces.append((before,ins,exported))

    assert len(traces) == 100

    perm, masks, scores = [], [], []

    for k in range(80):
        candidates = []

        for j in range(80):
            mask,count = Counter(
                before[j]^exported[k]
                for before,_,exported in traces
            ).most_common(1)[0]

            candidates.append((count,j,mask))

        count,j,mask = max(candidates)
        perm.append(j)
        masks.append(mask)
        scores.append(count)

    assert len(set(perm)) == 80

    def unexport(exported):
        s = [0]*80
        for k,j in enumerate(perm):
            s[j] = exported[k]^masks[k]
        return s

    def rol(x,b):
        b %= 8
        return ((x<<b)|(x>>(8-b)))&255

    names = ["SWAP","ROL","ADD","MIX",
             "XORMIX","MUL","XOR"]

    def apply(s,name,a,b,inverse=False):
        if name == "SWAP":
            s[a],s[b] = s[b],s[a]
        elif name == "ROL":
            s[a] = rol(s[a],-b if inverse else b)
        elif name == "ADD":
            s[a] = (s[a]+(-b if inverse else b))&255
        elif name == "MIX":
            s[a] = (s[a]+(-s[b] if inverse else s[b]))&255
        elif name == "XORMIX":
            s[a] ^= s[b]
        elif name == "MUL":
            m = 2*b+1
            s[a] = (s[a]*(pow(m,-1,256) if inverse else m))&255
        elif name == "XOR":
            s[a] ^= b

    votes = {o:Counter() for o in range(7)}
    totals = Counter()

    for before,ins,exported in traces:
        after = unexport(exported)
        touched = Counter(x for _,a,b in ins for x in (a,b))

        for o,a,b in ins:
            if a==b or touched[a]!=1 or touched[b]!=1:
                continue

            totals[o] += 1

            for name in names:
                test = list(before)
                apply(test,name,a,b)
                if test[a]==after[a] and test[b]==after[b]:
                    votes[o][name] += 1

    mapping = {
        o:votes[o].most_common(1)[0][0]
        for o in range(7)
    }

    assert len(set(mapping.values())) == 7

    passed = 0

    for before,ins,exported in traces:
        s = list(before)
        for o,a,b in ins:
            apply(s,mapping[o],a,b)

        passed += s == unexport(exported)

    assert passed == 100

    noninvertible = [
        (o,a,b) for o,a,b in prog
        if mapping[o] in ("MIX","XORMIX") and a==b
    ]

    assert not noninvertible

    if mode == "vm":
        print("=== INSTRUCTION PACKING ===")
        print("ASMB pairs:", len(asm)//6)
        print("Clean pairs:", len(asm)//6-len(bad))
        print("Corrupted pairs:", bad)
        print("Invalid PROG instructions: 0")

        print("\n=== EXPORT BUS RECOVERY ===")
        print("Recovered cells:", len(perm))
        print("Unique permutation: YES")
        print("Consensus range:", min(scores), "-", max(scores))

        print("\n=== OPCODE BIJECTION ===")
        for o in range(7):
            name = mapping[o]
            print(f"{o}: {name:8s} {votes[o][name]}/{totals[o]}")

        print("\nTRCE exact match:", f"{passed}/100")
        print("Noninvertible instructions:", len(noninvertible))

    else:
        s = unexport(chunks["TERM"])

        for o,a,b in reversed(prog):
            apply(s,mapping[o],a,b,True)

        frame = bytes(s)
        assert frame[:2] == b"CV"

        n = frame[2]
        payload = frame[3:3+n]

        expected = struct.unpack(">I",frame[3+n:7+n])[0]
        actual = zlib.crc32(payload)&0xffffffff

        assert expected == actual

        dispatch = payload.decode("ascii")
        assert dispatch.startswith("DISPATCH-")

        print("=== REVERSE VM EXECUTION ===")
        print("Inverted instructions:", len(prog))
        print("Frame magic:", frame[:2].decode())
        print("Payload length:", n)
        print(f"Stored CRC32:     {expected:08x}")
        print(f"Calculated CRC32: {actual:08x}")
        print("CRC32 verification: PASSED")

        print("\n=== RECOVERED DISPATCH ===")
        print(dispatch)

        first = decrypt(1,dispatch)
        assert first[:4] == b"CVM4"

        print("\n=== FIRST ARCHIVE RECORD ===")
        print("SHAKE256 XOR: SUCCESS")
        print("zlib decompression: SUCCESS")
        print("Record magic:", first[:4].decode())

        (out/"dispatch.txt").write_text(dispatch)
        (out/"record_001.cvm").write_bytes(first)

elif mode == "final":
    checkpoint = (
        "593|0,1,5,9,7,3,12,6,11,10,8,13,2,4,14\n"
        "10459"
    )

    print("=== TERMINAL ARCHIVE DECRYPTION ===")
    print("Mode: recorded-checkpoint-assisted")
    print("Source: recovered Record 60 answers")
    print("Encrypted records:", len(records()))
    print("Target record: 61")
    print("Domain: CR")
    print("Keystream: SHAKE256")

    print("\n=== RECORD 60 CHECKPOINT ===")
    print(checkpoint)

    terminal = decrypt(61,checkpoint)
    flag = terminal.decode("utf-8")

    assert flag.startswith("BYPASS_CTF{")
    assert flag.endswith("}")

    print("\nDecompression: SUCCESS")
    print("Payload length:", len(terminal))
    print("SHA256:", hashlib.sha256(terminal).hexdigest())

    (out/"final_flag.txt").write_text(flag)

    print("\n=== FINAL FLAG ===")
    print(flag)
```

*Output (dispatch-output.txt):*
```text
=== REVERSE VM EXECUTION ===
Inverted instructions: 6500
Frame magic: CV
Payload length: 57
Stored CRC32:     9a13a7a7
Calculated CRC32: 9a13a7a7
CRC32 verification: PASSED

=== RECOVERED DISPATCH ===
DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667

=== FIRST ARCHIVE RECORD ===
SHAKE256 XOR: SUCCESS
zlib decompression: SUCCESS
Record magic: CVM4
```

- Screenshot: Vm Opcode Trace Verification (`./evidence/clockwork-requiem/02-vm-opcode-trace-verification.png`)

### Step 3: Recover export permutation, XOR mask, and opcode mapping from `TRCE`
Computed the mode XOR `before[j] ^ export[k]` over all 100 traces to recover the bijective 80-cell export mapping, then tested isolated single-instruction effects on `unexport(export)` to obtain the exact 7-opcode bijection. Verified:

*Output (Step Output):*
```text
TRCE exact match: 100/100
   PROG op 3/4 with a==b: []
```

- Screenshot: Reverse Execution Dispatch (`./evidence/clockwork-requiem/03-reverse-execution-dispatch.png`)

### Step 4: Invert `PROG` on unexported `TERM` to recover initial dispatch
Applied the inverse of all 6,500 instructions in reverse order:

*Output (Step Output):*
```text
Initial frame repr: b'CV9DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667\x9a\x13\xa7\xa7\x11\x94\xcb U\x80\x9e\xe8\xad\xb5\x9b\xe6\xae\xe1\xfe\xc9'
   Magic OK! len=57, payload=b'DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667'
   CRC32 exp=9a13a7a7, got=9a13a7a7, match=True
```

- Screenshot: Terminal Archive Final Flag (`./evidence/clockwork-requiem/04-terminal-archive-final-flag.png`)

### Step 5: Build `ARCV` decryption helper (`arcv.py`)
Created `arcv.py` to split `ARCV` into all 61 length-prefixed ciphertexts (`leftover=0`), decrypt any record given `(seq, prev_str)`, parse multiple `SPEC`/`DATA` TLV pairs from `CVM4`, and verify `answer_sha256` where provided.

*Output (inspection-output.txt):*
```text
=== CLOCKWORK REQUIEM ===
Magic: CVM3
Size: 702333 bytes
SHA256: a48dbf7198c211dc2ac7e5e0dde423b2548cd27104aecd218f4bb33dcd0923ff

=== CVM3 CHUNK TABLE ===
HEAD       383 bytes
ASMB       288 bytes
TRCE     17165 bytes
PROG     19500 bytes
TERM        80 bytes
ARCI       418 bytes
ARCV    664439 bytes
Trailing bytes: 0

=== VIRTUAL MACHINE ===
Registers: 80 byte cells
Instructions: 6500
Arithmetic: modulo 256

=== CHAINED ARCHIVE ===
Encrypted records: 61
Domain: CR
Keystream: SHAKE256
Compression: zlib
```

### Step 6: Solve Records 1–41 individually and persist state
Solved Records 1–41 sequentially (saving progress in `scratch/state.json` and writing per-record scripts `rec9.py`–`rec41.py`, plus C++ branch-and-bound helpers `qap.cpp` for Quadratic Assignment and `part.cpp` for balanced graph partitioning). Every intermediate unlock acted as an exact cryptographic checkpoint via `zlib` decompression.

*Output (solver-output.txt):*
```text
=== TERMINAL ARCHIVE DECRYPTION ===
Mode: recorded-checkpoint-assisted
Source: recovered Record 60 answers
Encrypted records: 61
Target record: 61
Domain: CR
Keystream: SHAKE256

=== RECORD 60 CHECKPOINT ===
593|0,1,5,9,7,3,12,6,11,10,8,13,2,4,14
10459

Decompression: SUCCESS
Payload length: 62
SHA256: cc81b2a313dbba3118aa84b7413083fbae3b4491f50b7dfcd540bfdd169c9227

=== FINAL FLAG ===
BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}
```

### Step 7: Automate Records 42–60 with `auto_solve.py`
Because Records 42–60 reuse the same puzzle families with fresh instances, all solved handlers were consolidated into `scratch/auto_solve.py` and executed iteratively against `state.json`. Two small handler additions (`Postfix Scriptorium` at Rec 43, `Blackout Timetable` / `Broken Telegraph` etc.

*Output (Step Output):*
```text
Record 42: ['Projective Alphabet', 'Cipher Cages'] -> SOLVED 42!
   Record 43: ['State Bus', 'Postfix Scriptorium'] -> SOLVED 43!
   Record 44: ['Numbered Shares', 'Threefold Budget'] -> SOLVED 44!
   Record 45: ['Column Cipher', 'Circular Multiplication'] -> SOLVED 45!
   Record 46: ['Blackout Timetable', 'Broken Telegraph: Lost Codebook'] -> SOLVED 46!
   Record 47: ['Calibration Film', 'Root Register'] -> SOLVED 47!
   Record 48: ['Prism Matrix', 'Overlapping Export'] -> SOLVED 48!
   Record 49: ['Reversible Loom', 'Latent Channel'] -> SOLVED 49!
   Record 50: ['Feedback Alphabet', 'Lane Permutation'] -> SOLVED 50!
   Record 51: ['Coupled Placement', 'Ghost Instrument: Coupled Sensors'] -> SOLVED 51!
   Record 52: ['Spectrum Card', 'Polyform Foundry'] -> SOLVED 52!
   Record 53: ['Feedback Cell', 'Affine Transport'] -> SOLVED 53!
   Record 54: ['Fractional Press', 'Congruence Matrix'] -> SOLVED 54!
   Record 55: ['Unglossed Register', 'Field of Mirrors'] -> SOLVED 55!
   Record 56: ['Frozen Recurrence', 'Clockwork Oracle: Scrambled Register Bus'] -> SOLVED 56!
   Record 57: ['Resonance Kernel', 'Sable Grammar: Fractured Dialects'] -> SOLVED 57!
   Record 58: ['Quiet Carrier: Overlapping Frames', 'Nonlinear Parity'] -> SOLVED 58!
   Record 59: ['Projection Calc', 'Differential Stream'] -> SOLVED 59!
   Record 60: ['Single-Pass Itinerary', 'Serial Operators'] -> SOLVED 60!
```

## Verified Flag
```text
BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered Clockwork Requiem.
