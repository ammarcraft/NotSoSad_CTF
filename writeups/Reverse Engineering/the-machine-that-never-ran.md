# The Machine That Never Ran

- **Team:** NotSoSad
- **Category:** Reverse Engineering
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** RSA, LSB / Stego, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but someone rebuilt it in software. The attached program is the machine.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Reverse%20Engineering/the%20machine%20that%20never%20ran)

## Triage & Core Vulnerability Summary
The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each visited gear. After 7 turns, the user must supply the final 5×6 orientation grid (digits `0`–`3` and `.` for empty cells) to receive the flag.

Running `file` on the attached binary identified it as a small, statically linked, stripped 64-bit x86-64 ELF executable (26,712 bytes). Running it directly with empty input printed the starting tray and prompt: Inspecting strings in `.rodata` immediately revealed five 6-character row strings containing only `X`, `L`, `B`, `F`, and `.`: - `XLBBXX` - `XBLLBX` - `FXBBFL` - `XFFX.B` - `XLXXF.` A critical detail observed during disassembly was that these rows are **not** ordered sequentially in the string table; the program references them through a pointer table at `0x10003b0`.

**Core Mechanism:** 1. **Entry point and `main` (`0x1002d90` / `0x1002dd0`)**: - The starting orientations `rot[5][6]` are copied from `.rodata` (`0x1000330`–`0x100039f`) into `.bss` (`0x10085b0`–`0x100861f`), with `0x1008620` zeroed. - The board row pointer table at `0x10003b0` maps row indices `0..4` to: - Row 0 (`0x1000459`): `XLBBXX` - Row 1 (`0x1000460`): `XBLLBX` - Row 2 (`0x100047d`): `XLXXF.` - Row 3 (`0x100046b`): `FXBBFL` - Row 4 (`0x1000476`): `XFFX.B` - After printing the starting tray and prompt, `main` runs a loop (unrolled) of **7 turns**.

## Chronological Investigation & Execution
### Step 1: 1. The Machine That Never Ran
**Points:** 250 **Author:** devjr

- Screenshot: Binary And Starting Tray (`./evidence/the-machine-that-never-ran/01-binary-and-starting-tray.png`)

### Step 2: Challenge Overview
The provided binary simulates a 5×6 grid of rotating mechanical gears (`B`, `L`, `F`, `X`, and empty `.` cells). On each turn, a plunger strikes cell `(2, 0)` on its left face (`d = 3`), propagating pulses through connected gear ports and rotating each...

*Output (Terminal Output 1):*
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

- Screenshot: Embedded Gear Layout (`./evidence/the-machine-that-never-ran/02-embedded-gear-layout.png`)

### Step 3: Initial Observations
Running `file` on the attached binary identified it as a small, statically linked, stripped 64-bit x86-64 ELF executable (26,712 bytes).

*Output (Terminal Output 2):*
```text
100331
301132
22303.
222210
3010.0
```

- Screenshot: Simulation And Final Flag (`./evidence/the-machine-that-never-ran/03-simulation-and-final-flag.png`)

### Step 4: Technical Analysis
1. **Entry point and `main` (`0x1002d90` / `0x1002dd0`)**: - The starting orientations `rot[5][6]` are copied from `.rodata` (`0x1000330`–`0x100039f`) into `.bss` (`0x10085b0`–`0x100861f`), with `0x1008620` zeroed.

*Output (Terminal Output 3):*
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

### Step 5: Solution Walkthrough
1. **Inspect binary format and initial behavior**: Checked file metadata with `ls`/`file` and ran the binary to capture the starting orientation tray and task description.

### Step 6: Result
After 7 turns, the computed resting tray was: Passing this tray to `./the-machine` produced: **Flag:** `BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}`

*Script (`solve_machine.py`):*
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

## Verified Flag
```text
BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}
```

## Takeaway
Deterministic verification across all Reverse Engineering stages recovered The Machine That Never Ran.
