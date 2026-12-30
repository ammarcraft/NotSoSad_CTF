# BYPASS CTF 2026 — Recovered Technical Writeups

> **Note:** This document recovers and documents only the challenge solved within this conversation session (**The Machine That Never Ran**). Platform acceptance of the flag was not recorded in this conversation; only local binary verification output is available.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| The Machine That Never Ran | Reverse Engineering *(inferred — not stated in prompt)* | Solved — Complete Documentation | Yes | Local terminal outputs, ELF disassembly, `.rodata` hex dump, Python simulation script, and local binary flag output |

---

## B. Category-wise Technical Writeups

# Reverse Engineering

## 1. The Machine That Never Ran

**Points:** 250  
**Author:** devjr

### Challenge Description

> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but someone rebuilt it in software.
>
> The attached program is the machine. Run it: it shows a tray that was set up and never wound, and asks for the tray after the spring is wound and allowed to run down. Feed it the correct resting tray and it prints the flag.
>
> Figure out how the machine steps.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**
- `the-machine` (ELF 64-bit LSB executable, x86-64, statically linked, stripped, 26,712 bytes)

### Solution

#### Challenge Overview

The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each visited gear. After 7 turns, the user must supply the final 5×6 orientation grid (digits `0`–`3` and `.` for empty cells) to receive the flag.

#### Tools Used

- `ls`, `file` — file inspection
- `readelf` — ELF section headers and entry point lookup
- `strings` — quick extraction of embedded text and grid layout strings
- `objdump` (Intel syntax) — disassembly of `main` and the recursive step function, and `.rodata` hex dump
- `python3` (with `subprocess`) — re-implementation of the simulation logic and automated verification against the binary

#### Initial Observations

Running `file` on the attached binary identified it as a small, statically linked, stripped 64-bit x86-64 ELF executable (26,712 bytes). Running it directly with empty input printed the starting tray and prompt:

```text
THE MACHINE THAT NEVER RAN

The tray was set up and never wound. Starting positions:

000231
223222
12032.
223123
3033.0

The plunger strikes cell (2,0) on its marked face, once per turn.
Wind the spring 7 turns and let it run down.
Enter the resting tray: 5 lines of 6 characters (keep '.' for empty cells).

incorrect
```

Inspecting strings in `.rodata` immediately revealed five 6-character row strings containing only `X`, `L`, `B`, `F`, and `.`:
- `XLBBXX`
- `XBLLBX`
- `FXBBFL`
- `XFFX.B`
- `XLXXF.`

A critical detail observed during disassembly was that these rows are **not** ordered sequentially in the string table; the program references them through a pointer table at `0x10003b0`.

#### Technical Analysis

1. **Entry point and `main` (`0x1002d90` / `0x1002dd0`)**:
   - The starting orientations `rot[5][6]` are copied from `.rodata` (`0x1000330`–`0x100039f`) into `.bss` (`0x10085b0`–`0x100861f`), with `0x1008620` zeroed.
   - The board row pointer table at `0x10003b0` maps row indices `0..4` to:
     - Row 0 (`0x1000459`): `XLBBXX`
     - Row 1 (`0x1000460`): `XBLLBX`
     - Row 2 (`0x100047d`): `XLXXF.`
     - Row 3 (`0x100046b`): `FXBBFL`
     - Row 4 (`0x1000476`): `XFFX.B`
   - After printing the starting tray and prompt, `main` runs a loop (unrolled) of **7 turns**. Before each turn, it zeroes the 5×6 `hits` array at `0x1008630` and calls `0x1003780(r=2, c=0, d=3, fr=0, fc=0, has_from=0)`.

2. **Direction tables (`.rodata`)**:
   - `dr` (`0x1000200`): `[-1, 0, 1, 0]` (`0=Up, 1=Right, 2=Down, 3=Left`)
   - `dc` (`0x1000240`): `[0, 1, 0, -1]`

3. **Gear port mapping (jump table at `0x1000270`, indexed by `ch - 0x42`)**:
   - `'B'` (index `0`, `0x10037dc`): `{(rot + 0) & 3, (rot + 1) & 3}` (2 ports — bend)
   - `'F'` (index `4`, `0x10037f0`): `{(rot + 3) & 3, (rot + 0) & 3, (rot + 1) & 3}` (3 ports — fork)
   - `'L'` (index `10`, `0x10037e6`): `{(rot + 0) & 3, (rot + 2) & 3}` (2 ports — line)
   - `'X'` (index `22`, `0x1003812`): `{0, 1, 2, 3}` (4 ports — cross)
   - `'.'`: empty cell (ignored)

4. **Stepping function (`0x1003780`)**:
   - Returns immediately if `(r, c)` is out of bounds (`r >= 5` or `c >= 6`), the cell is `.`, the incoming face `d` is not in the cell's pre-rotation port set, or `hits[r][c] > 1` (each cell can be triggered at most twice per turn).
   - Checks the four orthogonal neighbors `(r + dr[k], c + dc[k])` to determine `has_adj`: true if any in-bounds neighbor already has `hits[nr][nc] > 0` during the current turn and is **not** the caller cell `(fr, fc)` (when `has_from != 0`).
   - Computes `twist = (hits[r][c] == 1) || has_adj`.
   - Increments `hits[r][c]` by 1.
   - Rotates the gear using `rot = (rot + 1 + 2 * twist) & 3`:
     - Normal step (`twist == 0`): clockwise (`+1 mod 4`).
     - Twisted step (`twist == 1`): counter-clockwise (`+3 mod 4`).
   - Using the **pre-rotation** port set, iterates outgoing directions `(d + 1) & 3`, `(d + 2) & 3`, `(d + 3) & 3` in clockwise order; for each direction present in the port set, recursively invokes `step(r + dr[nd], c + dc[nd], nd ^ 2, r, c, 1)`.

The name of the flag directly reflects the `has_adj` rule: whether a cell twists depends on whether an adjacent cell (other than its caller) has already moved during the current turn.

#### Solution Walkthrough

1. **Inspect binary format and initial behavior**: Checked file metadata with `ls`/`file` and ran the binary to capture the starting orientation tray and task description.
   ```bash
   file the-machine
   echo "" | ./the-machine
   ```
   Confirmed the binary is a stripped, statically linked 64-bit ELF and obtained the 5×6 starting orientation tray (`000231` / `223222` / `12032.` / `223123` / `3033.0`).

2. **Identify sections and embedded data**: Inspected ELF sections with `readelf -S`, extracted strings with `strings`, and located the entry point with `readelf -h`.
   - Entry point: `0x1002d90`
   - Embedded gear-type row strings found in `.rodata`.

3. **Disassemble `main` and the step function**: Used `objdump -d -M intel` on `0x1002d90–0x1003c00` and dumped `.rodata` (`0x1000190–0x1000560`) with `objdump -s -j .rodata`.
   - Identified the call sequence of 7 turns to `0x1003780(2, 0, 3, 0, 0, 0)` with `0x1008630` (`hits[5][6]`) zeroed before each turn.
   - Reconstructed the gear port jump table, `dr`/`dc` offset tables, rotation formula, per-turn hit cap (`<= 1` before increment), adjacent-hit twist condition, and pre-rotation recursive propagation order.

4. **Re-implement and verify the simulation in Python**:
   - The first simulation run mistakenly ordered the grid rows in raw string-pool order (`XLBBXX`, `XBLLBX`, `FXBBFL`, `XFFX.B`, `XLXXF.`), causing the `.` positions in rows 2–4 not to match the binary's printed starting positions and returning `incorrect`.
   - Correcting the row order using the pointer table at `0x10003b0` (`XLBBXX`, `XBLLBX`, `XLXXF.`, `FXBBFL`, `XFFX.B`) matched the binary's printed starting tray exactly (`12032.`, `223123`, `3033.0`) and produced the winning resting tray.

#### Solution Script / Proof of Concept

```python
import subprocess

grid = [
    "XLBBXX",
    "XBLLBX",
    "XLXXF.",
    "FXBBFL",
    "XFFX.B",
]

start_rot = [
    [0,0,0,2,3,1],
    [2,2,3,2,2,2],
    [1,2,0,3,2,0],
    [2,2,3,1,2,3],
    [3,0,3,3,0,0],
]

print("Start check:")
for r in range(5):
    s = "".join("." if grid[r][c] == "." else str(start_rot[r][c]) for c in range(6))
    print(s)

dr = [-1, 0, 1, 0]
dc = [0, 1, 0, -1]

def ports(ch, r):
    if ch == 'B':
        return {(r + 0) & 3, (r + 1) & 3}
    elif ch == 'L':
        return {(r + 0) & 3, (r + 2) & 3}
    elif ch == 'F':
        return {(r + 3) & 3, (r + 0) & 3, (r + 1) & 3}
    elif ch == 'X':
        return {0, 1, 2, 3}
    return set()

rot = [row[:] for row in start_rot]

def step(r, c, d, fr, fc, has_from):
    if not (0 <= r < 5 and 0 <= c < 6):
        return
    ch = grid[r][c]
    if ch == '.':
        return
    p = ports(ch, rot[r][c])
    if d not in p:
        return
    h = hits[r][c]
    if h > 1:
        return
    has_adj = False
    for k in range(4):
        nr, nc = r + dr[k], c + dc[k]
        if 0 <= nr < 5 and 0 <= nc < 6:
            if hits[nr][nc] > 0 and (not has_from or nr != fr or nc != fc):
                has_adj = True
                break
    twist = 1 if (h == 1 or has_adj) else 0
    hits[r][c] = h + 1
    rot[r][c] = (rot[r][c] + 1 + 2 * twist) & 3
    for off in (1, 2, 3):
        nd = (d + off) & 3
        if nd in p:
            step(r + dr[nd], c + dc[nd], nd ^ 2, r, c, True)

for turn in range(7):
    hits = [[0]*6 for _ in range(5)]
    step(2, 0, 3, 0, 0, False)

ans = "\n".join(
    "".join("." if grid[r][c] == "." else str(rot[r][c]) for c in range(6))
    for r in range(5)
)
print("\nComputed resting tray:")
print(ans)

proc = subprocess.run(
    ["./the-machine"],
    input=(ans + "\n").encode(),
    capture_output=True,
)
print("\nBinary output:")
print(proc.stdout.decode())
```

#### Result

After 7 turns, the computed resting tray was:

```text
100331
301132
22303.
222210
3010.0
```

Passing this tray to `./the-machine` produced:

```text
THE MACHINE THAT NEVER RAN

The tray was set up and never wound. Starting positions:

000231
223222
12032.
223123
3033.0

The plunger strikes cell (2,0) on its marked face, once per turn.
Wind the spring 7 turns and let it run down.
Enter the resting tray: 5 lines of 6 characters (keep '.' for empty cells).

BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}
```

*(Evidence note: Local execution output verified above; no platform submission screenshot or scoreboard confirmation is present in this conversation.)*

**Flag:**

`BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}`

---

## C. Missing Information

The following items were not present in this conversation and should be verified or added manually when consolidating the final team submission:

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`)**: Mentioned in the request prompt, but not attached in this conversation or present in the workspace root. The writeup follows the explicit Markdown structure given in the prompt instead.
2. **Official Challenge Category**: Not specified in the original challenge prompt; categorized here as **Reverse Engineering** based on the task nature. Verify against the BYPASS CTF 2026 platform.
3. **Platform Acceptance Evidence**: This conversation contains local binary verification output printing the flag, but no screenshot or log confirming flag submission/acceptance on the competition platform.
4. **Screenshots**: No screenshots exist in this conversation; terminal outputs are included as evidence.
