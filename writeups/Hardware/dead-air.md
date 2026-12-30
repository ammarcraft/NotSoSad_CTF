# Dead Air

- **Team:** NotSoSad
- **Category:** Hardware
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, VCD / Logic Trace, LSB / Stego, ELF / Binary RE

## Challenge Description
> dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clockin

## Artifact / Resource Link
- **Repository Folder:** [artifacts/Hardware/dead air/](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Hardware/dead%20air)
- **Key Artifacts:** `handout (1).zip`, `solve.py`, `solver-output.txt`, `uart-output.txt`

## Challenge Overview & Key Insight
dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening. > > The capture has two channels. One of them is the wire that matters.

**Recon & Observations:** Analyzed provided Hardware artifacts.

## Step-by-Step Approach / Exploit / Math
#### Challenge Overview The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to isolate the meaningful channel, infer the baud rate and framing parameters from raw transition timings, filter out corrupted/decoy packets, de-scramble the ordered payload bytes, and recover the flag.

1. Challenge Description: > dead air > 150 > Jack Sparrow > > A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- w
2. Solution: #### Challenge Overview The challenge provides a Value Change Dump (`.vcd`) logic-analyzer capture with two 1-bit wire channels (`DATA` and `NOISE`). The objective is to
3. Decode 8N1 UART frames (start=0, 8 data bits LSB-first, stop=1): frames = [] i = 0 while i < len(bitstr): if bitstr[i] == '0': data = bitstr[i + 1:i + 9] assert bitstr[i + 9] == '1'...
4. Group into 3-byte packets [index, payload, checksum] and filter valid ones: valid = {} for k in range(0, len(frames), 3): idx, payload, chk = frames[k], frames[k + 1], frames[k + 2] if (idx ^...
5. De-scramble: rol4(payload) ^ rol4((0x37 + idx) & 0xff): def rol4(b): return ((b << 4) | (b >> 4)) & 0xff flag = ''.join( chr(rol4(valid[idx]) ^ rol4((0x37 + idx) & 0xff)) for idx in sorted(valid) )...

## Key Commands / Script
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
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

## Takeaway
1. Official category name for `dead air` (not included in the pasted challenge prompt; inferred as `Hardware / Forensics / Misc`). 3.
