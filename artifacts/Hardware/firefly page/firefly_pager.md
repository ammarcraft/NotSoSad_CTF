# BYPASS CTF 2026 — Recovered Technical Writeups

> **Scope Note:** This document recovers only the challenge solved within this conversation (`95dc439a-1c4d-497d-a1d3-7665287f7748`). Formatting follows the structure requested for the official writeup submission and the workspace reference PDF (`Round 1/Writeup/BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`). No competition platform submission or acceptance confirmation exists in this conversation.
>
> **File Naming Note:** An existing `BYPASS_CTF_2026_Recovered_Writeups.md` file in the workspace already contains the recovered writeup for a separate conversation (`Overlook Milepost`). To avoid overwriting it, this export was saved separately as `BYPASS_CTF_2026_Recovered_Writeups_firefly_pager.md` for consolidation.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| firefly pager | Reverse Engineering (official category label unavailable in prompt) | Solved — Complete Documentation | Yes (`BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}`) | Full hex dump (`xxd`), ARMv6-M Thumb disassembly output, Python emulation output for both decoy and real routines |

---

## B. Category-wise Technical Writeups

# Reverse Engineering (Official Category Unavailable)

## 1. firefly pager

**Points:** 150  
**Author:** Jack Sparrow

### Challenge Description

> A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still "transmits", and the Fireflies clearly trusted it with something. One routine inside produces the device's one-time code. Another routine, sitting right next to it and just as polished, produces nothing that is ever sent anywhere -- but it looks exactly like the real thing if you stop reading too early.
>
> Find the code that is actually reached from reset, not the code that merely compiles.
>
> Target: `handout/firefly_pager.bin` -- a raw ARM Cortex-M0 (Thumb) firmware image, no OS, no symbols. Load address `0x0`. There is no real hardware for this: reverse it statically, or emulate it (Ghidra + emulator of your choice, or Unicorn). If you emulate: the device "sends" its output by writing one byte at a time to address `0x40000000`.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Archive: `handout.zip` (uploaded to conversation as `media_1798363449080_9b664270.zip`)
- Firmware binary: `handout/firefly_pager.bin` (417 bytes / `0x1a1` bytes; raw ARM Cortex-M0 Thumb binary, load address `0x0`)

### Solution

#### Challenge Overview

`firefly_pager.bin` is a bare-metal, 417-byte ARM Cortex-M0 (ARMv6-M Thumb) firmware image containing two decryption routines side by side. The challenge tests static control-flow/data-flow analysis from the reset vector to distinguish between a decoy routine whose output is discarded on the stack and the real ARX-based stream cipher routine whose output is written byte-by-byte to the MMIO transmit register at `0x40000000`.

#### Tools Used

- Linux utilities: `ls`, `unzip`, `xxd`, `objdump` (checked targets; x86-64 only, no ARM target installed)
- Python 3 standard library: `struct` (custom ARMv6-M Thumb-1 disassembler and behavioral emulator)

Note: `arm-none-eabi-objdump`, `llvm-objdump`, `gdb-multiarch`, `capstone`, and `unicorn` were checked and were not available in the environment, so a minimal Python Thumb-1 disassembler and emulator were written directly against the binary.

#### Initial Observations

1. Listing the archive confirmed a single firmware file of 417 bytes:
   - `handout/firefly_pager.bin` (417 bytes, `0x1a1`)
2. Parsing the first two little-endian 32-bit words of the ARM Cortex-M0 vector table gave:
   - Initial Stack Pointer (`SP`): `0x20004000`
   - Reset Vector: `0x00000009` (code address `0x00000008`, Thumb bit `= 1`)
3. A raw hex dump (`xxd`) showed compact Thumb code up to `0x0163`, followed by two data blobs starting at `0x0164` (`0x1c` bytes) and `0x0180` (`0x21` bytes to EOF `0x01a1`).

#### Technical Analysis

Tracing execution from the reset vector (`0x0008`) revealed the full call graph and confirmed which buffer actually reaches the MMIO output address `0x40000000`:

- **Entry (`0x0008`):** Executes `bl 0x00f8` (`main`), then loops forever on `b 0x000c`.
- **Seed derivation (`0x00f8`–`0x0124`):** Builds a 4-byte sequence on the stack via repeated subtraction:
  - `b0 = 0xde`
  - `b1 = 0xde - 0x1e = 0xc0`
  - `b2 = 0xc0 - 0x13 = 0xad`
  - `b3 = 0xad - 0x6b = 0x42`
  - Packs them big-endian into `r4 = 0xdec0ad42`.
- **Decoy path (`0x0078`, called at `0x012c`):**
  - Calls helper `0x006e` which XORs the seed with `0x5a5a5a5a`.
  - Takes the low byte (`uxtb r0, r0` → `0x18`) and XORs it across `0x1c` (28) bytes loaded from `0x0164`, storing the result in stack buffer `sp+0x4`.
  - This stack buffer is **never read or written to `0x40000000`**.
  - Decoding it yields `BYPASS_CTF{WR0NG_D3C0Y_PATH}`.
- **Real path (`0x0098`, called at `0x0134`):**
  - Initializes a 4-word (128-bit) state on the stack:
    - `s[0] = seed` (`0xdec0ad42`)
    - `s[1] = 0x6f707265`
    - `s[2] = 0x9e3779b9 ^ seed`
    - `s[3] = 0x61746f72`
  - Runs 4 rounds of the ChaCha-style ARX quarter-round (`0x0018`, using rotate-left helper `0x0010` implemented as `rors r0, (32 - r1)`):
    - `s[0] += s[1]; s[3] = rotl(s[0] ^ s[3], 16)`
    - `s[2] += s[3]; s[1] = rotl(s[2] ^ s[1], 12)`
    - `s[0] += s[1]; s[3] = rotl(s[0] ^ s[3], 8)`
    - `s[2] += s[3]; s[1] = rotl(s[2] ^ s[1], 7)`
  - Generates `0x21` (33) keystream bytes into stack buffer `sp+0x20`:
    - For `i = 0..0x20`: `ks[i] = (s[i & 3] >> (((i >> 2) & 3) * 8)) & 0xff`.
    - Whenever `(i & 3) == 3`, calls the quarter-round (`0x0018`) again to advance the state.
- **Decryption and MMIO transmit (`0x0138`–`0x015e`):**
  - XORs the `0x21` ciphertext bytes at `0x0180` with the keystream at `sp+0x20`, saving the plaintext into `sp+0x44`.
  - Computes `r2 = 0x80 << 23 = 0x40000000`.
  - Loops `0x21` times, reading one byte from `sp+0x44` and executing `str r0, [r2, #0x0]` to transmit each byte to `0x40000000`, then halts with `wfi` / `b 0x015c`.

Note that the decoy routine is actually **called** from `main` (at `0x012c`), which makes it easy to mistake for the real output during superficial static analysis; however, data-flow analysis confirms only the buffer derived from `0x0098` is passed to the MMIO write loop at `0x014c`–`0x015a`.

#### Solution Walkthrough

##### Step 1: Inspect the archive and raw binary

Extracted `handout/firefly_pager.bin` from `handout.zip`, checked available reversing tools, and dumped the binary with `xxd`.

```bash
ls -la && unzip -l /home/gulshan-yadav/.gemini/antigravity/brain/95dc439a-1c4d-497d-a1d3-7665287f7748/.user_uploaded/media_1798363449080_9b664270.zip
```

```text
Archive:  /home/gulshan-yadav/.gemini/antigravity/brain/95dc439a-1c4d-497d-a1d3-7665287f7748/.user_uploaded/media_1798363449080_9b664270.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
        0  2026-12-27 05:01   handout/
      417  2026-12-27 05:01   handout/firefly_pager.bin
---------                     -------
      417                     2 files
```

```bash
mkdir -p firefly_pager && unzip -o /home/gulshan-yadav/.gemini/antigravity/brain/95dc439a-1c4d-497d-a1d3-7665287f7748/.user_uploaded/media_1798363449080_9b664270.zip -d firefly_pager && which arm-none-eabi-objdump llvm-objdump objdump gdb-multiarch python3; python3 -c "
for mod in ['capstone', 'unicorn']:
    try:
        __import__(mod)
        print(mod, 'available')
    except ImportError:
        print(mod, 'NOT available')
" && xxd firefly_pager/handout/firefly_pager.bin
```

Relevant `xxd` tail showing the two embedded data regions (`0x0164` and `0x0180`):

```text
00000160: 8001 0000 5a41 4859 4b4b 475b 4c5e 634f  ....ZAHYKKG[L^cO
00000170: 4a28 565f 475c 2b5b 2841 4748 594c 5065  J(V_G\+[(AGHYLPe
00000180: dae4 8817 e6fe d801 f116 6332 e9ea 3f9e  ..........c2..?.
00000190: 0b6f 3557 f937 38c9 9589 8ed8 02c7 d56a  .o5W.78........j
000001a0: 3c                                       <
```

##### Step 2: Parse the Cortex-M0 vector table

Read the initial stack pointer and reset vector from offset `0x0000` and checked `objdump -i` supported targets.

```bash
python3 -c "
import struct
data = open('firefly_pager/handout/firefly_pager.bin', 'rb').read()
print('File length:', len(data), hex(len(data)))
sp, reset = struct.unpack_from('<II', data, 0)
print(f'Initial SP: 0x{sp:08x}')
print(f'Reset vector: 0x{reset:08x} (addr 0x{reset & ~1:08x}, thumb={reset & 1})')
" && objdump -i | head -n 20
```

Output:

```text
File length: 417 0x1a1
Initial SP: 0x20004000
Reset vector: 0x00000009 (addr 0x00000008, thumb=1)
```

##### Step 3: Disassemble the Thumb-1 code (`0x0008`–`0x0163`)

Because no ARM disassembler was installed, wrote and ran a Python ARMv6-M Thumb-1 disassembler over `0x0008`–`0x0164`. Key instructions recovered:

```text
0008: f000 f876  bl      0x00f8
000c: e7fe       b       0x000c
...
0010: 2320       movs    r3, #0x20          ; rotl(r0, r1) helper
0012: 1a5b       subs    r3, r3, r1
0014: 41d8       rors    r0, r3
0016: 4770       bx      lr
...
0078: b510       push    {r4, lr}           ; decoy XOR routine (reads @0x0164, len 0x1c)
...
0098: b57f       push    {r0, r1, r2, r3, r4, r5, r6, lr}  ; real ARX stream cipher
...
00f8: b530       push    {r4, r5, lr}       ; main()
...
0128: a901       add     r1, sp, #0x4       ; decoy output -> sp+0x4 (unused)
012a: ad08       add     r5, sp, #0x20      ; keystream buffer -> sp+0x20
012c: f7ff ffa4  bl      0x0078
0130: 0029       lsls    r1, r5, #0
0132: 0020       lsls    r0, r4, #0
0134: f7ff ffb0  bl      0x0098
0138: 2300       movs    r3, #0x0
013a: 4c09       ldr     r4, [pc, #0x24]  ; @0x0160 = 0x00000180
013c: a911       add     r1, sp, #0x44      ; decrypted flag -> sp+0x44
013e: 5d1a       ldrb    r2, [r3, r4]
0140: 5ce8       ldrb    r0, [r5, r3]
0142: 4042       eors    r2, r0
0144: 545a       strb    r2, [r3, r1]
0146: 3301       adds    r3, #0x1
0148: 2b21       cmp     r3, #0x21
014a: d1f8       bne     0x013e
014c: 2280       movs    r2, #0x80
014e: 2300       movs    r3, #0x0
0150: 05d2       lsls    r2, r2, #23        ; r2 = 0x40000000
0152: 5cc8       ldrb    r0, [r1, r3]       ; read from sp+0x44
0154: 3301       adds    r3, #0x1
0156: 6010       str     r0, [r2, #0x0]     ; transmit byte to 0x40000000
0158: 2b21       cmp     r3, #0x21
015a: d1fa       bne     0x0152
015c: bf30       wfi
015e: e7fd       b       0x015c
```

##### Step 4: Emulate both routines in Python

Reimplemented the seed construction, decoy XOR loop (`0x0078`), and real ARX quarter-round keystream generator (`0x0098`) in Python to recover and compare both outputs.

#### Solution Script / Proof of Concept

```python
data = open('firefly_pager/handout/firefly_pager.bin', 'rb').read()

M = 0xFFFFFFFF

def rotl(x, n):
    x &= M
    return ((x << n) | (x >> (32 - n))) & M

def quarter_round(s):
    # 0x0018(r0=&s[0], r1=&s[1], r2=&s[2], r3=&s[3])
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 16)
    s[2] = (s[2] + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 12)
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 8)
    s[2] = (s[2] + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 7)

# Verify seed construction at 0x00fe..0x0124
b0 = 0xde
b1 = (b0 - 0x1e) & 0xff
b2 = (b1 - 0x13) & 0xff
b3 = (b2 - 0x6b) & 0xff
seed = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
print(f'Seed: 0x{seed:08x} (bytes: {b0:02x} {b1:02x} {b2:02x} {b3:02x})')

# Decoy at 0x0078
decoy_key = (seed ^ 0x5a5a5a5a) & 0xff
decoy = bytes(b ^ decoy_key for b in data[0x164:0x164+0x1c])
print('Decoy (unused):', decoy)

# Real routine at 0x0098
s = [seed, 0x6f707265, (0x9e3779b9 ^ seed) & M, 0x61746f72]
for _ in range(4):
    quarter_round(s)

ks = bytearray()
for i in range(0x21):
    idx = i & 3
    shift = ((i >> 2) & 3) * 8
    ks.append((s[idx] >> shift) & 0xff)
    if idx == 3:
        quarter_round(s)

ct = data[0x180:0x180+0x21]
pt = bytes(c ^ k for c, k in zip(ct, ks))
print('Real output (0x40000000):', pt)
```

#### Result

Running the emulation script produced:

```text
Seed: 0xdec0ad42 (bytes: de c0 ad 42)
Decoy (unused): b'BYPASS_CTF{WR0NG_D3C0Y_PATH}'
Real output (0x40000000): b'BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}'
```

The decoy output (`BYPASS_CTF{WR0NG_D3C0Y_PATH}`) is discarded in stack buffer `sp+0x4`, whereas the real ARX routine decrypts the 33-byte buffer transmitted to `0x40000000`.

**Flag:**

`BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}`

---

## C. Missing Information

- **Official Challenge Category:** Not explicitly stated in the original challenge prompt (classified here as Reverse Engineering based on the firmware analysis task).
- **Platform Acceptance Confirmation:** No scoreboard screenshot or platform submission acceptance message exists in this conversation.
- **Extracted Binary Artifact Status:** The extracted copy `firefly_pager/handout/firefly_pager.bin` is no longer present in the workspace directory (as of `2026-12-29`), so a SHA-256 checksum of the raw binary was not computed or fabricated. The original upload path in this conversation's metadata is `/home/gulshan-yadav/.gemini/antigravity/brain/95dc439a-1c4d-497d-a1d3-7665287f7748/.user_uploaded/media_1798363449080_9b664270.zip`.
- **Screenshots:** None exist in this conversation; terminal outputs and script results serve as the recorded evidence.
