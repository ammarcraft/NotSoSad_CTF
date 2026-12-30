# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope:** This document recovers the solution performed in this conversation (`dead air`). No live infrastructure was accessed, no unverified claims of platform acceptance are made, and no external challenge solutions were fabricated.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| dead air | Hardware / Forensics / Misc *(Official category unavailable)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}`) | Terminal outputs & Python scripts in conversation history |

---

## B. Category-wise Technical Writeups

# Hardware / Forensics / Misc (Official Category Unavailable)

## 1. dead air

### Challenge Description

> **dead air**  
> 150  
> Jack Sparrow
>
> A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening.
>
> The capture has two channels. One of them is the wire that matters. The other is just the city at night.
>
> Nobody told you the speed of the line, the size of a packet, or how the bytes are scrambled. You have the raw transitions and nothing else. Figure out the rest from the shape of the signal itself.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**
- `handout_(1).zip` (containing `handout/capture.vcd`, 72 KB)

---

### Solution

#### Challenge Overview

The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to isolate the meaningful channel, infer the baud rate and framing parameters from raw transition timings, filter out corrupted/decoy packets, de-scramble the ordered payload bytes, and recover the flag.

#### Tools Used

- `unzip` (extracting `handout_(1).zip`)
- `ls`, `head`, `tail` (inspecting extracted file structure and VCD header/tail)
- `python3` (transition timing analysis, UART decoding, packet validation, and de-scrambling)

#### Initial Observations

1. Extracting `handout_(1).zip` produced `handout/capture.vcd` (72 KB).
2. The VCD header defines a `1ps` timescale and two signals:
   - `d` (`DATA`), initialized to `1` (idle high)
   - `n` (`NOISE`), initialized to `0`
3. Parsing all transitions yielded:
   - `DATA` events: **783**
   - `NOISE` events: **3,851**
4. Transition intervals on `NOISE` ranged randomly between `8,528,314 ps` and `84,145,005 ps` (average `18,777,035.7 ps`), with **0** intervals divisible by the `DATA` bit period.
5. Transition intervals on `DATA` ranged from `42,633,015 ps` to `511,596,180 ps`, with the smallest 25+ intervals all identically equal to `42,633,015 ps`.

#### Technical Analysis

1. **Bit Rate Recovery:**  
   Every single transition interval on `DATA` is an exact integer multiple of `42,633,015 ps` (`42.633015 µs`). The corresponding baud rate is:
   $$\frac{10^{12}\text{ ps/s}}{42{,}633{,}015\text{ ps/bit}} \approx 23{,}456\text{ baud}$$
   Converting the entire `DATA` wire duration up to its final transition (`71,836,630,275 ps`) yields `1,685` bit intervals with remainder `0` (plus the final sampled bit state).

2. **UART Framing:**  
   Testing standard UART parameters (`start`, `data_bits` ∈ {7, 8}, `parity` ∈ {None, E, O}, `stop_bits` ∈ {1, 2}) with LSB-first bit order produced a clean, zero-error match for **8N1** (start bit `0`, 8 data bits LSB-first, no parity, 1 stop bit `1`), decoding the entire stream into **144 byte frames** with **0 trailing gap bits**.

3. **Packet Structure & Integrity Filtering:**  
   Inspecting inter-frame idle-high (`1`) gaps showed a repeating pattern of `[3–7 idle bits, 0 idle bits, 0 idle bits]`. Grouping into **3-byte packets** `[index, payload, checksum]` gave **48 packets**. Checking the simple XOR checksum `index ^ payload == checksum` identified:
   - **34 valid packets** with every consecutive index `0x00` through `0x21` (`0..33`) present exactly once.
   - **14 invalid packets** (including 4 duplicate indices `4, 6, 25, 29` and 10 out-of-range indices `35, 38, 39, 40, 49, 50, 51, 53, 56, 57`).

4. **Payload Scrambling:**  
   XORing the 34 ordered payload bytes directly with the known prefix `BYPASS_CTF{` produced no simple linear/LFSR/LCG relation. However, testing bit rotations `ROL(data[i], r) ^ prefix[i]` for `r` ∈ `0..7` immediately revealed a structured keystream at `r = 4` (nibble swap):
   ```
   [115, 131, 147, 163, 179, 195, 211, 227, 243, 4, 20]
   = [0x73, 0x83, 0x93, 0xa3, 0xb3, 0xc3, 0xd3, 0xe3, 0xf3, 0x04, 0x14]
   ```
   Each step increases by `0x10`, except `0xf3 → 0x04`, which happens because the keystream before nibble-swapping is simply `(0x37 + index) & 0xff`:
   - `rol4(0x3f) = 0xf3`
   - `rol4(0x40) = 0x04`

   Therefore, the encoding scheme is:
   $$\text{payload}_i = \operatorname{rol4}(\text{plaintext}_i) \oplus \big((0\text{x}37 + i) \bmod 256\big)$$
   and the inverse (since `rol4` is an involution that distributes over XOR) is:
   $$\text{plaintext}_i = \operatorname{rol4}(\text{payload}_i) \oplus \operatorname{rol4}\big((0\text{x}37 + i) \bmod 256\big)$$

---

#### Solution Walkthrough

##### Step 1: Extract and inspect the VCD capture

The archive was extracted into `dead_air/` and inspected to identify the timescale, signal names, and sample counts.

```bash
ls -la && mkdir -p "dead_air" && unzip -o "/home/gulshan-yadav/.gemini/antigravity/brain/0aabc601-171d-4eb5-a112-b19044048df7/.user_uploaded/media_1798363607589_5a9b2f92.zip" -d "dead_air" && ls -la "dead_air"
ls -lh "dead_air/handout/capture.vcd" && head -n 50 "dead_air/handout/capture.vcd" && echo "---" && tail -n 30 "dead_air/handout/capture.vcd"
```

Relevant header output:

```text
$timescale 1ps $end
$scope module logic $end
$var wire 1 d DATA $end
$var wire 1 n NOISE $end
$upscope $end
$enddefinitions $end
#0
$dumpvars
1d
0n
$end
```

##### Step 2: Analyze transition intervals and recover the bit period

Parsing transitions for both wires revealed that `DATA` has `783` events with a minimum delta of `42633015 ps`, while `NOISE` has `3851` events with irregular intervals and zero divisibility by `42633015 ps`.

```text
DATA events: 783, NOISE events: 3851
DATA min/max diff (ps): 42633015 511596180
All diffs exact multiples of 42633015: True
Max diff in bits: 12
Total duration in bits: 1685 rem: 0
Bitstring length: 1685
```

```text
NOISE count: 3851
NOISE min/max diff (ps): 8528314 84145005
NOISE avg diff (ps): 18777035.704935066
Any diff divisible by 42633015: 0
```

This confirmed `DATA` as the real signal running at `1e12 / 42633015 ≈ 23,456 baud` and `NOISE` as city-noise distraction.

##### Step 3: Detect UART framing parameters

Sampling the `DATA` bitstring (including the final transition value) against candidate UART formats returned a single exact match across the entire capture:

```text
MATCH! start=0 data=8 parity=None stop=1 -> 144 frames
  First 32 hex: 20 b3 93 07 0a 0d 03 2e 2d 1d 47 5a 19 68 ba 0d 11 1c 17 bb ac 09 24 2d 04 0e 0a 11 0b 1a 16 78
```

##### Step 4: Group frames into 3-byte packets and validate checksums

Inter-frame idle-high gap counts confirmed a fixed 3-byte packet length with `3` to `7` idle bits between packets:

```text
Total frames: 144, trailing gap bits: 0
Gaps: [3, 0, 0, 4, 0, 0, 6, 0, 0, 7, 0, 0, 5, 0, 0, ...]
```

Checking `packet[0] ^ packet[1] == packet[2]` separated the packets into:
- **Valid:** `34` packets covering every index `0..33` with no gaps or duplicates.
- **Invalid:** `14` packets failing checksum verification.

Sorted valid payload bytes (`0..33`):

```text
13 ad 3c 2e 0e 09 c8 0a 7a 24 f6 66 00 11 01 b3 62 0b 0c 79 be 5f 78 bb ab a4 14 a7 27 47 30 65 b3 8f
```

##### Step 5: Identify and invert the scrambling scheme

1. Direct XOR against `BYPASS_CTF{` yielded an unstructured byte sequence (`51 f4 6c 6f 5d 5a 97 49 2e 62 8d`). Testing 8-bit LCG and Galois LFSR keystreams found no match.
2. Testing all 8 bit rotations `ROL(data[i], r) ^ prefix[i]` yielded an immediate pattern for `r = 4`:

```text
ROL 4 match: ks=[115, 131, 147, 163, 179, 195, 211, 227, 243, 4, 20]
```

3. Recognizing `rol4(0x37 + i)` as the exact keystream decoded the full 34-byte flag cleanly:

```text
data[i] ^ (0x37 + i): BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

---

#### Solution Script / Proof of Concept

Combined reproduction script reflecting the exact decoding logic used in the conversation:

```python
with open('dead_air/handout/capture.vcd') as f:
    lines = f.read().splitlines()

d_events = []
t = 0
for line in lines:
    if line.startswith('#'):
        t = int(line[1:])
    elif line == '0d' or line == '1d':
        d_events.append((t, int(line[0])))

bit_t = 42633015  # ps per bit (~23,456 baud)
bits = []
for i in range(len(d_events) - 1):
    val = d_events[i][1]
    count = (d_events[i + 1][0] - d_events[i][0]) // bit_t
    bits.append(str(val) * count)
bitstr = ''.join(bits) + str(d_events[-1][1])

# Decode 8N1 UART frames (start=0, 8 data bits LSB-first, stop=1)
frames = []
i = 0
while i < len(bitstr):
    if bitstr[i] == '0':
        data = bitstr[i + 1:i + 9]
        assert bitstr[i + 9] == '1'
        frames.append(int(data[::-1], 2))
        i += 10
    else:
        i += 1

# Group into 3-byte packets [index, payload, checksum] and filter valid ones
valid = {}
for k in range(0, len(frames), 3):
    idx, payload, chk = frames[k], frames[k + 1], frames[k + 2]
    if (idx ^ payload) == chk:
        valid[idx] = payload

# De-scramble: rol4(payload) ^ rol4((0x37 + idx) & 0xff)
def rol4(b):
    return ((b << 4) | (b >> 4)) & 0xff

flag = ''.join(
    chr(rol4(valid[idx]) ^ rol4((0x37 + idx) & 0xff))
    for idx in sorted(valid)
)
print(flag)
```

---

#### Result

Applying the recovered bit period (`42,633,015 ps` ≈ `23,456 baud`), 8N1 UART framing, XOR-checksum packet filtering (`index ^ payload == checksum`), and nibble-swap + incrementing XOR de-scrambling (`rol4(payload) ^ rol4((0x37 + index) & 0xff)`) recovered the complete 34-character flag from indices `0..33`.

No platform-submission acceptance screenshot or confirmation message exists in this conversation history.

**Flag:**

`BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}`

---

## C. Missing Information

The following items are unavailable in this conversation history and should be filled in manually if needed for the final consolidated team submission:

1. **Official category name** for `dead air` (not included in the pasted challenge prompt; inferred as `Hardware / Forensics / Misc`).
2. **Submission acceptance evidence** (no screenshot or message confirming acceptance by the BYPASS CTF 2026 platform exists in this conversation).
3. **Original archive retention:** The extracted `dead_air/` directory is no longer present at the workspace root during this recovery pass (all data above was recovered directly from the conversation history's exact command outputs).
