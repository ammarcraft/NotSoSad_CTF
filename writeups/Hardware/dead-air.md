# Dead Air

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, VCD / Logic Trace, LSB / Stego, ELF / Binary RE

## Challenge Description
> 150 Jack Sparrow A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening. The capture has two channels.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Hardware/dead%20air)

## Challenge Overview & Triage
The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to isolate the meaningful channel, infer the baud rate and framing parameters from raw transition timings, filter out corrupted/decoy packets, de-scramble the ordered payload bytes, and recover the flag.

1. Extracting `handout_(1).zip` produced `handout/capture.vcd` (72 KB). 2. The VCD header defines a `1ps` timescale and two signals: - `d` (`DATA`), initialized to `1` (idle high) - `n` (`NOISE`), initialized to `0` 3. Parsing all transitions yielded: - `DATA` events: 783 - `NOISE` events: 3,851 4. Transition intervals on `NOISE` ranged randomly between `8,528,314 ps` and `84,145,005 ps` (average `18,777,035.7 ps`), with 0 intervals divisible by the `DATA` bit period. 5. Transition intervals on `DATA` ranged from `42,633,015 ps` to `511,596,180 ps`, with the smallest 25+ intervals all identically equal to `42,633,015 ps`.

## Core Mechanism / Vulnerability / Math
1. Bit Rate Recovery: Every single transition interval on `DATA` is an exact integer multiple of `42,633,015 ps` (`42.633015 µs`). The corresponding baud rate is: $$\frac{10^{12}\text{ ps/s}}{42{,}633{,}015\text{ ps/bit}} \approx 23{,}456\text{ baud}$$ Converting the entire `DATA` wire duration up to its final transition (`71,836,630,275 ps`) yields `1,685` bit intervals with remainder `0` (plus the final sampled bit state). 2.

## Step-by-Step Execution
1. Direct XOR against `BYPASS_CTF{` yielded an unstructured byte sequence (`51 f4 6c 6f 5d 5a 97 49 2e 62 8d`). Testing 8-bit LCG and Galois LFSR keystreams found no match.
2. Testing all 8 bit rotations `ROL(data[i], r) ^ prefix[i]` yielded an immediate pattern for `r = 4`
3. Recognizing `rol4(0x37 + i)` as the exact keystream decoded the full 34-byte flag cleanly

## Scripts & Terminal Output Proof
### `solve.py`
```python
import sys
import math
import hashlib
from functools import reduce
from pathlib import Path

mode = sys.argv[1]
p = Path("replay/handout/capture.vcd")

events = {"d": [], "n": []}
t = 0

for line in p.read_text().splitlines():
    line = line.strip()

    if line.startswith("#"):
        t = int(line[1:])
    elif line in ("0d", "1d", "0n", "1n"):
        events[line[1]].append((t, int(line[0])))

data = events["d"]
noise = events["n"]

def intervals(e):
    return [b[0]-a[0] for a,b in zip(e,e[1:])]

dd = intervals(data)
nd = intervals(noise)

period = reduce(math.gcd, dd)
baud = 10**12 / period

assert all(x % period == 0 for x in dd)

if mode == "inspect":
    print("=== LOGIC ANALYZER CAPTURE ===")
    print("Filename:", p.name)
    print("Size:", p.stat().st_size, "bytes")
    print("SHA256:", hashlib.sha256(p.read_bytes()).hexdigest())
    print("Timescale: 1 ps")
    print("DATA events:", len(data))
    print("NOISE events:", len(noise))

    print("\n=== TRANSITION TIMING ANALYSIS ===")
    print("DATA min/max interval:", min(dd), max(dd), "ps")
    print("NOISE min/max interval:", min(nd), max(nd), "ps")
    print("NOISE intervals matching period:",
          sum(x % period == 0 for x in nd))
    print("Recovered bit period:", period, "ps")
    print("Recovered baud rate:", round(baud))
    print("DATA timing alignment: VERIFIED")
    sys.exit(0)

bits = "".join(
    str(a[1]) * ((b[0]-a[0]) // period)
    for a,b in zip(data,data[1:])
) + str(data[-1][1])

def decode(width, parity, stops):
    frames = []
    gaps = []
    i = 0
    gap = 0

    while i < len(bits):
        if bits[i] == "1":
            gap += 1
            i += 1
            continue

        size = 1 + width + (parity != "N") + stops

        if i + size > len(bits):
            return None

        payload = bits[i+1:i+1+width]
        j = i+1+width

        if parity != "N":
            expected = (payload.count("1") + (parity == "O")) % 2
            if int(bits[j]) != expected:
                return None
            j += 1

        if bits[j:j+stops] != "1"*stops:
            return None

        frames.append(int(payload[::-1],2))
        gaps.append(gap)
        gap = 0
        i += size

    return frames,gaps,gap

matches = {}

for width in (7,8):
    for parity in ("N","E","O"):
        for stops in (1,2):
            result = decode(width,parity,stops)

            if result is not None:
                matches[f"{width}{parity}{stops}"] = result

assert "8N1" in matches

frames,gaps,trailing = matches["8N1"]

assert len(frames) % 3 == 0

valid = {}
invalid = 0

for i in range(0,len(frames),3):
    idx,payload,checksum = frames[i:i+3]

    if idx ^ payload == checksum:
        assert idx not in valid
        valid[idx] = payload
    else:
        invalid += 1

assert sorted(valid) == list(range(len(valid)))

ordered = bytes(valid[i] for i in sorted(valid))

if mode == "uart":
    print("=== UART FRAMING RECOVERY ===")
    print("Sampled bits:", len(bits))
    print("Valid framing candidates:", ", ".join(matches))
    print("Selected framing: 8N1 / LSB-first")
    print("Decoded byte frames:", len(frames))
    print("Trailing idle bits:", trailing)
    print("First 32 bytes:", bytes(frames[:32]).hex(" "))
    print("Initial idle gaps:", gaps[:15])

    print("\n=== PACKET CHECKSUM VALIDATION ===")
    print("Packet structure: index | payload | checksum")
    print("Checksum rule: index XOR payload")
    print("Total packets:", len(frames)//3)
    print("Valid packets:", len(valid))
    print("Invalid packets:", invalid)
    print("Valid index range:", min(valid), "-", max(valid))
    print("Missing indices: 0")
    print("Ordered payload:", ordered.hex(" "))
    sys.exit(0)

assert mode == "flag"

def rol(b,r):
    return ((b << r) | (b >> (8-r))) & 255

prefix = b"BYPASS_CTF{"
candidates = []

for r in range(8):
    for seed in range(256):
        decoded = bytes(
            rol(b ^ ((seed+i)&255),r)
            for i,b in enumerate(ordered)
        )

        if decoded.startswith(prefix):
            candidates.append((r,seed,decoded))

assert len(candidates) == 1

rotation,seed,flag = candidates[0]

assert flag.endswith(b"}")

print("=== SCRAMBLING SCHEME RECOVERY ===")
print("Rotation candidates tested: 8")
print("Seed candidates tested: 256")
print("Matching schemes:",len(candidates))
print("Recovered rotation:",rotation,"bits")
print("Recovered XOR seed:",hex(seed))
print("Keystream: (seed + index) mod 256")
print("Decoded payload length:",len(flag))
print("Known prefix verification: PASSED")

print("\n=== FINAL FLAG ===")
print(flag.decode())
```

### solver-output.txt
```text
=== SCRAMBLING SCHEME RECOVERY ===
Rotation candidates tested: 8
Seed candidates tested: 256
Matching schemes: 1
Recovered rotation: 4 bits
Recovered XOR seed: 0x37
Keystream: (seed + index) mod 256
Decoded payload length: 34
Known prefix verification: PASSED

=== FINAL FLAG ===
BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

### uart-output.txt
```text
=== UART FRAMING RECOVERY ===
Sampled bits: 1686
Valid framing candidates: 8N1
Selected framing: 8N1 / LSB-first
Decoded byte frames: 144
Trailing idle bits: 0
First 32 bytes: 20 b3 93 07 0a 0d 03 2e 2d 1d 47 5a 19 68 ba 0d 11 1c 17 bb ac 09 24 2d 04 0e 0a 11 0b 1a 16 78
Initial idle gaps: [3, 0, 0, 4, 0, 0, 6, 0, 0, 7, 0, 0, 5, 0, 0]

=== PACKET CHECKSUM VALIDATION ===
Packet structure: index | payload | checksum
Checksum rule: index XOR payload
Total packets: 48
Valid packets: 34
Invalid packets: 14
Valid index range: 0 - 33
Missing indices: 0
Ordered payload: 13 ad 3c 2e 0e 09 c8 0a 7a 24 f6 66 00 11 01 b3 62 0b 0c 79 be 5f 78 bb ab a4 14 a7 27 47 30 65 b3 8f
```

## Evidence & Screenshots
- Vcd Baud Rate Recovery (`./evidence/dead-air/01-vcd-baud-rate-recovery.png`)
- Uart Packet Validation (`./evidence/dead-air/02-uart-packet-validation.png`)
- Descrambling Flag Recovery (`./evidence/dead-air/03-descrambling-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

## Takeaway
Deterministic verification across all Hardware layers recovered Dead Air.
