# BYPASS CTF 2026 — Solution Recovery and Technical Writeup

> **Note:** The workspace directory `/home/gulshan/Downloads/ctf/Shifting Transition` was not present at writeup generation time, and the referenced `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was not attached to this session. Structure, formatting, and technical depth follow the prompt's specification strictly. Only information directly verified in this conversation is included.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| The Shifting Transmission | Unavailable (Misc / Forensics / Crypto — not labeled in prompt) | Solved — Complete Documentation | Yes (`BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}`) | Terminal outputs, Python scripts, extracted video frame inspections (15 PNG frames viewed in session) |

*Platform acceptance status:* **Unavailable** — the conversation does not contain confirmation that the flag was submitted to or accepted by the competition platform.

---

## B. Category-wise Technical Writeups

# Uncategorized (Crypto / Forensics / Misc)

## 1. The Shifting Transmission

### Challenge Description

> **The Shifting Transmission**  
> **Points:** 150  
> **Author:** 4N5H-007
>
> After the outbreak, the relay operators abandoned their last communication station.
>
> Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing.
>
> The archive preserves one final encrypted transmission. Reassemble the relay's changing key and recover what the survivors were trying to say.
>
> Everything you need is inside the video.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- `The_Shifting_Transmission.avi` (45,707,214 bytes, workspace folder `/home/gulshan/Downloads/ctf/Shifting Transition`)

### Solution

#### Challenge Overview

The challenge provides a 65-second Motion JPEG AVI video containing an intro sequence, protocol instructions, ten damaged 5×5 cipher plates ("exposures"), and a 40-character encrypted message. Eight of the ten exposures represent genuine states of a single 5×5 keyed alphabet (`I` and `J` merged as `I`) undergoing a fixed sequence of adjacent row swaps; two exposures are corrupted decoys, and several plates lack an orientation marker. The objective is to identify the 8 valid exposures, orient and order them to reconstruct the full 5×5 master grid, and decrypt the 40-symbol transmission to recover the flag.

#### Tools Used

- `ls`, `strings` (basic file and embedded-string inspection)
- `ffprobe` / `ffmpeg` (video stream inspection and frame extraction)
- `python3` with:
  - `struct`, `os` (AVI container boundary check)
  - `numpy`, `PIL` (Pillow) (frame-to-frame difference analysis)
  - `itertools` (constraint search over plate subsets, rotations, and state permutations)

*(Note: `cv2` was checked during setup and was not installed; `numpy` + `PIL` were used instead.)*

#### Initial Observations

- `ffprobe` revealed a single video stream with **no audio stream**:
  - Codec: Motion JPEG (`mjpeg` / `MJPG`)
  - Resolution: `720×405` (`16:9`)
  - Frame rate: `12 fps`
  - Duration: `65.000000 s` (`780` frames)
  - Pixel format: `yuvj420p`
- `strings -n 8` filtered for common keywords (`bypass|flag|key|cipher|relay|shift|http|note|comment|lavf|ffmpeg`) produced no matches.
- Checking the RIFF/AVI header confirmed no trailing bytes appended after the declared container size (`declared_size: 45707206`, `total_file: 45707214`, `diff: 0`).
- Frame-to-frame mean absolute grayscale difference analysis partitioned the 780 frames into **26 constant segments**: static content cards separated by 2–3-frame transition frames (`mean = 10.5`).

#### Technical Analysis

Inspecting representative frames from each static segment revealed the complete specification of the cryptosystem:

1. **Recovery Protocol (`frame_0050.png`):**
   - `10 EXPOSURES / 8 GENUINE STATES.`
   - `TWO EXPOSURES ARE CORRUPTED.`
   - `ONE 5X5 MASTER / I AND J SHARE I.`
   - `BLANK CELLS = ERASED LETTERS.`
   - `DO NOT ALTER ANY VISIBLE LETTER.`
   - `AMBER NOTCH = ORIGINAL TOP-LEFT.`
   - `IF NOTCH LOST INFER ORIENTATION.`
   - `EACH MASTER SYMBOL APPEARS ONCE.`
   - `SELECT ONE CONSISTENT EIGHT-STATE CYCLE`

2. **Row Sequence (`frame_0140.png`):**
   - Start with a keyed 5×5 alphabet (`[0, 1, 2, 3, 4]`).
   - First row walks down 4 times via adjacent swaps with the row directly below.
   - Then the new top row walks down 3 times using the same adjacent swaps.
   - Columns **never** move.
   - Exact row index mappings `S[t][display_row] = master_row`:
     - `S0`: `[0, 1, 2, 3, 4]`
     - `S1`: `[1, 0, 2, 3, 4]`
     - `S2`: `[1, 2, 0, 3, 4]`
     - `S3`: `[1, 2, 3, 0, 4]`
     - `S4`: `[1, 2, 3, 4, 0]`
     - `S5`: `[2, 1, 3, 4, 0]`
     - `S6`: `[2, 3, 1, 4, 0]`
     - `S7`: `[2, 3, 4, 1, 0]`

3. **Transmission Rule (`frame_0410.png`):**
   - Five letters per state, in order (after state 8, return to state 1).
   - **Encryption:** move one row **down** and one column **right**, wrapping modulo 5.
   - **Decryption:** move one row **up** and one column **left**, wrapping modulo 5 (`(r - 1) % 5, (c - 1) % 5`).

4. **Final Transmission (`frame_0700.png`):**
   - Ciphertext (40 symbols): `QYUOY XOFOF ROXOG FXPSK NFYFO IFWCN KEUFU OVAKN`
   - Word lengths: `5-8-5-8-7-3-4`
   - Format: lowercase, words joined with `_`, wrapped in `BYPASS_CTF{...}`

Because columns are invariant across all 8 genuine states, checking column consistency across subsets of 8 exposures (respecting fixed amber-notch orientations and trying all 4 rotations for unmarked plates) uniquely eliminates the 2 corrupted exposures (`Q3` and `B7`) and uniquely pins the orientation of every genuine plate. Testing all `8! = 40,320` assignments of the 8 oriented plates to states `S0..S7` then uniquely recovers both the state order and all 25 symbols of the master 5×5 grid.

#### Solution Walkthrough

1. **Inspected video metadata and container integrity.**  
   To rule out audio tracks, hidden streams, or trailing appended data, we ran `ffprobe`, `strings`, and a RIFF size check.

   ```bash
   ffprobe -v quiet -print_format json -show_format -show_streams The_Shifting_Transmission.avi
   ```

   Key output:
   - `codec_name`: `mjpeg`, `width`: `720`, `height`: `405`, `r_frame_rate`: `12/1`, `duration`: `65.000000`, `nb_frames`: `780`, `nb_streams`: `1` (no audio).

   ```bash
   python3 -c "
   import struct, os
   f = open('The_Shifting_Transmission.avi', 'rb')
   riff, size, form = struct.unpack('<4sI4s', f.read(12))
   print('RIFF:', riff, 'declared_size:', size, 'total_file:', os.path.getsize('The_Shifting_Transmission.avi'), 'form:', form)
   print('diff:', os.path.getsize('The_Shifting_Transmission.avi') - (size + 8))
   "
   ```

   Output:
   ```text
   RIFF: b'RIFF' declared_size: 45707206 total_file: 45707214 form: b'AVI '
   diff: 0
   ```

2. **Extracted all 780 frames and segmented static scenes.**  
   We extracted the video frames to PNG with `ffmpeg` and computed consecutive grayscale mean absolute differences to isolate each unique card without duplicates.

   ```bash
   mkdir -p /home/gulshan/.gemini/antigravity/brain/e9ec5a65-a365-43ec-bd7c-3a1b53366637/scratch/frames && \
   ffmpeg -y -v error -i The_Shifting_Transmission.avi /home/gulshan/.gemini/antigravity/brain/e9ec5a65-a365-43ec-bd7c-3a1b53366637/scratch/frames/frame_%04d.png && \
   ls /home/gulshan/.gemini/antigravity/brain/e9ec5a65-a365-43ec-bd7c-3a1b53366637/scratch/frames | wc -l
   ```

   Output: `780`

   Segment listing output:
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

3. **Inspected representative frames and transcribed all 10 exposures.**  
   Representative frames read during the session:
   - `frame_0001.png` — Title card (`GREYHAVEN / RELAY ARCHIVE`, `THE SHIFTING TRANSMISSION`, `17 SEPT 2034`, `CASE GH-17`)
   - `frame_0050.png` — `RECOVERY PROTOCOL`
   - `frame_0140.png` — `OPERATOR LOG / ROW SEQUENCE`
   - `frame_0410.png` — `OPERATOR LOG / TRANSMISSION`
   - `frame_0700.png` — `FINAL TRANSMISSION` (`QYUOY XOFOF ROXOG FXPSK NFYFO IFWCN KEUFU OVAKN`, word lengths `5-8-5-8-7-3-4`)
   - Exposure frames: `frame_0225.png` (`G9`), `frame_0260.png` (`M1`), `frame_0305.png` (`W2`), `frame_0335.png` (`Q3`), `frame_0375.png` (`H5`), `frame_0490.png` (`K6`), `frame_0520.png` (`F2`), `frame_0565.png` (`B7`), `frame_0600.png` (`C3`), `frame_0630.png` (`D8`)

   `[Evidence placeholder: Existing session images frame_0001.png, frame_0050.png, frame_0140.png, frame_0410.png, and frame_0700.png showing title, rules, and ciphertext]`

   `[Evidence placeholder: Existing session images frame_0225.png, frame_0260.png, frame_0305.png, frame_0335.png, frame_0375.png, frame_0490.png, frame_0520.png, frame_0565.png, frame_0600.png, and frame_0630.png showing the ten 5x5 exposure plates]`

   Transcribed raw grids (as displayed in video) and amber-notch orientation status:

   | Plate | Notch / Fixed Rotation (90° CW steps) | Raw Rows |
   |---|---|---|
   | `G9` | Bottom-left (`1`) | `Z..W.`, `.E...`, `G...C`, `.....`, `.B...` |
   | `M1` | Lost (`None`) | `..B..`, `.R...`, `C....`, `I...H`, `.....` |
   | `W2` | Lost (`None`) | `.....`, `....N`, `.....`, `....L`, `..XVK` |
   | `Q3` | Bottom-left (`1`) | `...O.`, `...T.`, `.X.V.`, `.P...`, `L....` |
   | `H5` | Lost (`None`) | `..B..`, `...A.`, `C..G.`, `.T..M`, `...Z.` |
   | `K6` | Lost (`None`) | `...N.`, `.....`, `...C.`, `.E...`, `..ZF.` |
   | `F2` | Bottom-left (`1`) | `.Z...`, `.....`, `...QP`, `...D.`, `...B.` |
   | `B7` | Lost (`None`) | `.....`, `M..I.`, `.....`, `S....`, `..B.V` |
   | `C3` | Lost (`None`) | `O....`, `.E...`, `Z....`, `...V.`, `...YN` |
   | `D8` | Top-left (`0`) | `....Z`, `....U`, `.V...`, `S....`, `....F` |

   *(Manual sanity check immediately spotted that marked plate `Q3` disagreed with marked plate `F2` on column of `P` (`1` vs `2`) and with marked plate `D8` on column of `V` (`2` vs `1`), proving at least one marked plate was corrupted.)*

4. **Found the unique column-compatible 8-plate subset and orientations.**  
   Backtracking across all subsets of 8 out of 10 plates (fixing notched plates and testing all 4 rotations for unmarked plates) yielded **exactly one** valid configuration:

   ```text
   Found 1 column-compatible 8-plate sets with rotations
   [('G9', 1), ('M1', 3), ('W2', 2), ('H5', 3), ('K6', 3), ('F2', 1), ('C3', 2), ('D8', 0)]
   ```

   Corrupted plates discarded: **`Q3`** and **`B7`**.

5. **Reconstructed the 8-state row-walk order and full 5×5 master grid.**  
   Checking all `8! = 40,320` bijections from the 8 oriented plates to states `S0..S7` yielded **exactly one** consistent assignment, filling all 25 cells with zero missing letters:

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

6. **Decrypted the 40-symbol ciphertext and verified by re-encryption.**  
   For each character at index `idx`, we used state `t = (idx // 5) % 8` and replaced the symbol at `(r, c)` with the symbol at `((r - 1) % 5, (c - 1) % 5)`.

   Output:
   ```text
   Raw plaintext: ASHESREMEMBEREVERYFOOTSTEPTHROUGHTHESNOW
   Words: ashes remember every footstep through the snow
   FLAG: BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}
   ```

   Forward re-encryption round-trip check (`(r + 1) % 5, (c + 1) % 5`):
   ```text
   Match: True
   Got:      QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN
   Expected: QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN
   ```

#### Solution Script / Proof of Concept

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

print('FLAG:', 'BYPASS_CTF{' + '_'.join(words) + '}')
```

#### Result

Applying the inverse shift (`-1` row, `-1` col mod 5) across the reconstructed 8-state cycle recovered the 40-letter plaintext `ASHESREMEMBEREVERYFOOTSTEPTHROUGHTHESNOW`, formatted using the specified word lengths (`5-8-5-8-7-3-4`) as `ashes_remember_every_footstep_through_the_snow`. Forward re-encryption reproduced the exact ciphertext `QYUOYXOFOFROXOGFXPSKNFYFOIFWCNKEUFUOVAKN` (`Match: True`).

**Flag:**

`BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}`

---

## C. Missing Information

The following items are unavailable from this conversation and should be recovered manually if needed for the final team PDF:

1. **Official challenge category label** for *The Shifting Transmission* (not included in the prompt text).
2. **Reference PDF** (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`) was not attached in this conversation, so exact visual styling/layout conventions from last year's PDF could not be inspected.
3. **Platform submission confirmation** showing that `BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}` was accepted by the scoreboard.
4. **Original artifact file & extracted PNGs**: `/home/gulshan/Downloads/ctf/Shifting Transition` was not accessible at writeup generation time, so if you want to embed the actual PNG images in the final PDF (rather than the evidence placeholders above), re-extract the key frames (`frame_0001.png`, `frame_0050.png`, `frame_0140.png`, `frame_0410.png`, `frame_0700.png`, and the 10 exposure frames) from `The_Shifting_Transmission.avi`.
