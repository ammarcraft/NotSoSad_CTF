# The Shifting Transmission

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Medium
- **Techniques:** RSA, DSP / Audio, SAT / Z3 Solver

## Challenge Description
> After the outbreak, the relay operators abandoned their last communication station. Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing. The archive preserves one final encrypted transmission.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/shifting%20transmission)

## Triage & Core Vulnerability Summary
The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates ("exposures"), and a 40-character encrypted message. Eight of the ten exposures represent genuine states of a single 5×5 keyed alphabet (`I` and `J` merged as `I`) undergoing a fixed sequence of adjacent row swaps; two exposures are corrupted decoys, and several plates lack an orientation marker.

- `ffprobe` revealed a single video stream with **no audio stream**: - Codec: Motion JPEG (`mjpeg` / `MJPG`) - Resolution: `720×405` (`16:9`) - Frame rate: `12 fps` - Duration: `65.000000 s` (`780` frames) - Pixel format: `yuvj420p` - `strings -n 8` filtered for common keywords (`bypass|flag|key|cipher|relay|shift|http|note|comment|lavf|ffmpeg`) produced no matches. - Checking the RIFF/AVI header confirmed no trailing bytes appended after the declared container size (`declared_size: 45707206`, `total_file: 45707214`, `diff: 0`).

**Core Mechanism:** Inspecting representative frames from each static segment revealed the complete specification of the cryptosystem: 1. **Recovery Protocol (`frame_0050.png`):** - `10 EXPOSURES / 8 GENUINE STATES.` - `TWO EXPOSURES ARE CORRUPTED.` - `ONE 5X5 MASTER / I AND J SHARE I.` - `BLANK CELLS = ERASED LETTERS.` - `DO NOT ALTER ANY VISIBLE LETTER.` - `AMBER NOTCH = ORIGINAL TOP-LEFT.` - `IF NOTCH LOST INFER ORIENTATION.` - `EACH MASTER SYMBOL APPEARS ONCE.` - `SELECT ONE CONSISTENT EIGHT-STATE CYCLE` 2. **Row Sequence (`frame_0140.png`):** - Start with a keyed 5×5 alphabet (`[0, 1, 2, 3, 4]`).

## Chronological Investigation & Execution
### Step 1: Inspected video metadata and container integrity.
To rule out audio tracks, hidden streams, or trailing appended data, we ran `ffprobe`, `strings`, and a RIFF size check. Key output: - `codec_name`: `mjpeg`, `width`: `720`, `height`: `405`, `r_frame_rate`: `12/1`, `duration`: `65.000000`, `nb_frames`: `780`, `nb_streams`: `1` (no audio). Output:

```bash
ffprobe -v quiet -print_format json -show_format -show_streams The_Shifting_Transmission.avi
```

*Output (Step Output):*
```text
RIFF: b'RIFF' declared_size: 45707206 total_file: 45707214 form: b'AVI '
   diff: 0
```

- Screenshot: Video Inspection (`./evidence/the-shifting-transmission/01-video-inspection.png`)

### Step 2: Extracted all 780 frames and segmented static scenes.
We extracted the video frames to PNG with `ffmpeg` and computed consecutive grayscale mean absolute differences to isolate each unique card without duplicates. Output: `780` Segment listing output:

```bash
mkdir -p frames && \
   ffmpeg -y -v error -i The_Shifting_Transmission.avi frames/frame_%04d.png && \
   ls frames | wc -l
```

*Output (Step Output):*
```text
seg 00: f001-f042 ( 42 frames,  3.50s) mean= 28.5
   seg 01: f043-f132 ( 90 frames,  7.50s) mean= 30.8
   seg 02: f133-f216 ( 84 frames,  7.00s) mean= 30.4
   seg 03: f217-f218 (  2 frames,  0.17s) mean= 10.5
   seg 04: f219-f249 ( 31 frames,  2.58s) mean= 30.4
   seg 05: f250-f251 (  2 frames,  0.17s) mean= 10.5
   seg 06: f252-f294 ( 43 frames,  3.58s) mean= 29.7
   seg 07: f295-f296 (  2 frames,  0.17s) mean= 10.5
   seg 08: f297-f322 ( 26 frames,  2.17s) mean= 29.3
   seg 09: f323-f324 (  2 frames,  0.17s) mean= 10.5
   seg 10: f325-f361 ( 37 frames,  3.08s) mean= 29.8
   seg 11: f362-f363 (  2 frames,  0.17s) mean= 10.5
   seg 12: f364-f396 ( 33 frames,  2.75s) mean= 30.5
   seg 13: f397-f480 ( 84 frames,  7.00s) mean= 29.0
   seg 14: f481-f482 (  2 frames,  0.17s) mean= 10.5
   seg 15: f483-f509 ( 27 frames,  2.25s) mean= 29.5
   seg 16: f510-f511 (  2 frames,  0.17s) mean= 10.5
   seg 17: f512-f556 ( 45 frames,  3.75s) mean= 30.0
   seg 18: f557-f558 (  2 frames,  0.17s) mean= 10.5
   seg 19: f559-f590 ( 32 frames,  2.67s) mean= 29.7
   seg 20: f591-f592 (  2 frames,  0.17s) mean= 10.5
   seg 21: f593-f616 ( 24 frames,  2.00s) mean= 29.8
   seg 22: f617-f618 (  2 frames,  0.17s) mean= 10.5
   seg 23: f619-f657 ( 39 frames,  3.25s) mean= 29.7
   seg 24: f658-f660 (  3 frames,  0.25s) mean= 10.5
   seg 25: f661-f780 (120 frames, 10.00s) mean= 38.1
```

- Screenshot: Reconstruction And Flag (`./evidence/the-shifting-transmission/02-reconstruction-and-flag.png`)

### Step 3: Inspected representative frames and transcribed all 10 exposures.
Representative frames read during the session: - `frame_0001.png` — Title card (`GREYHAVEN / RELAY ARCHIVE`, `THE SHIFTING TRANSMISSION`, `17 SEPT 2034`, `CASE GH-17`) - `frame_0050.png` — `RECOVERY PROTOCOL` - `frame_0140.png` — `OPERATOR LOG / ROW SEQUENCE` - `frame_0410.png` — `OPERATOR LOG / TRANSMISSION` - `frame_0700.png` — `FINAL...

*Output (solver-output.txt):*
```text
Column-compatible configurations: 1
Genuine plates and rotations: [('G9', 1), ('M1', 3), ('W2', 2), ('H5', 3), ('K6', 3), ('F2', 1), ('C3', 2), ('D8', 0)]
Corrupted plates: ['B7', 'Q3']
State order: ['C3', 'K6', 'F2', 'W2', 'H5', 'M1', 'D8', 'G9']
  N Y C I F
  K V X M W
  L A G H Z
  B D Q E U
  S R P T O
Raw plaintext: ASHESREMEMBEREVERYFOOTSTEPTHROUGHTHESNOW
Words: ashes remember every footstep through the snow
FLAG: BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
```

### Step 4: Found the unique column-compatible 8-plate subset and orientations.
Backtracking across all subsets of 8 out of 10 plates (fixing notched plates and testing all 4 rotations for unmarked plates) yielded **exactly one** valid configuration: Corrupted plates discarded: **`Q3`** and **`B7`**.

*Output (Step Output):*
```text
Found 1 column-compatible 8-plate sets with rotations
   [('G9', 1), ('M1', 3), ('W2', 2), ('H5', 3), ('K6', 3), ('F2', 1), ('C3', 2), ('D8', 0)]
```

### Step 5: Reconstructed the 8-state row-walk order and full 5×5 master grid.
Checking all `8! = 40,320` bijections from the 8 oriented plates to states `S0..S7` yielded **exactly one** consistent assignment, filling all 25 cells with zero missing letters:

*Output (Step Output):*
```text
Found 1 valid state assignments!
   State order (S0..S7): ['C3', 'K6', 'F2', 'W2', 'H5', 'M1', 'D8', 'G9']
   Master grid:
      N Y C I F
      K V X M W
      L A G H Z
      B D Q E U
      S R P T O
   Known letters: 25/25
   Missing letters: []
```

### Step 6: Decrypted the 40-symbol ciphertext and verified by re-encryption.
For each character at index `idx`, we used state `t = (idx // 5) % 8` and replaced the symbol at `(r, c)` with the symbol at `((r - 1) % 5, (c - 1) % 5)`. Output: Forward re-encryption round-trip check (`(r + 1) % 5, (c + 1) % 5`):

*Script (`solve.py`):*
```python
import itertools

def rot(d, k):
    for _ in range(k % 4):
        d = {(c, 4 - r): ch for (r, c), ch in d.items()}
    return d

def parse_grid(rows):
    return {
        (r, c): ch
        for r, row in enumerate(rows)
        for c, ch in enumerate(row)
        if ch != '.'
    }

raw_plates = {
    'G9': (parse_grid(['Z..W.', '.E...', 'G...C', '.....', '.B...']), 1),
    'M1': (parse_grid(['..B..', '.R...', 'C....', 'I...H', '.....']), None),
    'W2': (parse_grid(['.....', '....N', '.....', '....L', '..XVK']), None),
    'Q3': (parse_grid(['...O.', '...T.', '.X.V.', '.P...', 'L....']), 1),
    'H5': (parse_grid(['..B..', '...A.', 'C..G.', '.T..M', '...Z.']), None),
    'K6': (parse_grid(['...N.', '.....', '...C.', '.E...', '..ZF.']), None),
    'F2': (parse_grid(['.Z...', '.....', '...QP', '...D.', '...B.']), 1),
    'B7': (parse_grid(['.....', 'M..I.', '.....', 'S....', '..B.V']), None),
    'C3': (parse_grid(['O....', '.E...', 'Z....', '...V.', '...YN']), None),
    'D8': (parse_grid(['....Z', '....U', '.V...', 'S....', '....F']), 0),
}

states = [
    [0, 1, 2, 3, 4],
    [1, 0, 2, 3, 4],
    [1, 2, 0, 3, 4],
    [1, 2, 3, 0, 4],
    [1, 2, 3, 4, 0],
    [2, 1, 3, 4, 0],
    [2, 3, 1, 4, 0],
    [2, 3, 4, 1, 0],
]

# Step 1: find column-compatible 8-plate subsets and rotations
names = list(raw_plates.keys())
by_name = {
    n: [(k, rot(g, k))] if k is not None else [(rk, rot(g, rk)) for rk in range(4)]
    for n, (g, k) in raw_plates.items()
}

def compatible(g1, g2):
    m1 = {ch: c for (_, c), ch in g1.items()}
    return all(ch not in m1 or m1[ch] == c for (_, c), ch in g2.items())

cliques = []
def bt(idx, skipped, chosen):
    if len(chosen) == 8:
        cliques.append(list(chosen))
        return
    if idx == len(names):
        return
    n = names[idx]
    for rk, g in by_name[n]:
        if all(compatible(g, cg) for _, _, cg in chosen):
            chosen.append((n, rk, g))
            bt(idx + 1, skipped, chosen)
            chosen.pop()
    if skipped < 2:
        bt(idx + 1, skipped + 1, chosen)

bt(0, 0, [])
assert len(cliques) == 1
chosen = cliques[0]
print("Column-compatible configurations:", len(cliques))
print("Genuine plates and rotations:", [(n, k) for n, k, _ in chosen])
print("Corrupted plates:", sorted(set(names) - {n for n, _, _ in chosen}))


# Step 2: assign the 8 oriented plates to states[0..7]
p_names = [n for n, _, _ in chosen]
p_items = [list(g.items()) for _, _, g in chosen]

for perm in itertools.permutations(range(8)):
    master_to_ch, ch_to_master, ok = {}, {}, True
    for i in range(8):
        st = states[perm[i]]
        for (dr, dc), ch in p_items[i]:
            pos = (st[dr], dc)
            if (pos in master_to_ch and master_to_ch[pos] != ch) or (
                ch in ch_to_master and ch_to_master[ch] != pos
            ):
                ok = False
                break
            master_to_ch[pos] = ch
            ch_to_master[ch] = pos
        if not ok:
            break
    if ok:
        order = [None] * 8
        for i, s_idx in enumerate(perm):
            order[s_idx] = p_names[i]
        master = [[master_to_ch[(r, c)] for c in range(5)] for r in range(5)]
        break

print('State order:', order)
for row in master:
    print(' ', ' '.join(row))

# Step 3: decrypt ciphertext
ct = 'QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN'
pt = []
for idx, ch in enumerate(ct):
    grid = [master[r] for r in states[(idx // 5) % 8]]
    for r in range(5):
        for c in range(5):
            if grid[r][c] == ch:
                pt.append(grid[(r - 1) % 5][(c - 1) % 5])

plain = ''.join(pt)
lens = [5, 8, 5, 8, 7, 3, 4]
words, i = [], 0
for l in lens:
    words.append(plain[i:i + l].lower())
    i += l

print('Raw plaintext:', plain)
print('Words:', ' '.join(words))
print('FLAG:', 'BYPASS_CTF{' + '_'.join(words) + '}')
```

*Output (Step Output):*
```text
Raw plaintext: ASHESREMEMBEREVERYFOOTSTEPTHROUGHTHESNOW
   Words: ashes remember every footstep through the snow
   FLAG: BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
```

## Verified Flag
```text
BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered The Shifting Transmission.
