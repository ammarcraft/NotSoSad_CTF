# BYPASS CTF 2026 — The Ladder Tax

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| The Ladder Tax | Steganography | Solved — Complete Documentation | Yes (`BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}`) | Exact terminal outputs, SHA-256 verification matches, C++ DP solver (`solve_dp.cpp`), Python LLL/HNP solver (`solve_hnp.py`), background task log (`task-105.log`), and recovered Hadamard banner image (in conversation) |

> **Note:** Competition platform acceptance of the recovered flag is **not** evidenced in this conversation history.

---

## B. Category-wise Technical Writeups

# Steganography

## 1. The Ladder Tax

**Points:** 150  
**Author:** `jasuskixd`

### Challenge Description

> Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording.
>
> Flag format: `BYPASS_CTF{...}`
>
> fyi, these images are ai generated, we ran out of memes xD

**Provided Resources:**

- `The_Ladder_Tax.png` — `9,654,177`-byte APNG (`960×960`, RGB, 8-bit, 129 frames), originally located at `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and copied to `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/The_Ladder_Tax.png`.
- Note: The copy initially uploaded through the chat interface (`media_1798366135131_287f30ea.jpg`) was re-encoded by the uploader into a stripped quality-85 baseline JPEG (`345,550` bytes), destroying all APNG frames and lossless steganographic data.

---

### Solution

#### Challenge Overview

`The Ladder Tax` is a multi-stage steganography, tomography, combinatorial optimization, and lattice-cryptanalysis challenge packaged inside a single 129-frame Animated PNG (APNG):

1. **Hadamard Exposure Unmixing (Frames 1–8):** Recover 8 binary planes hidden across 8 unordered `R = -B` exposure frames, revealing a plain-text specification banner and two SHA-256-verified JSON shards (`LDR0` and `LDR1`).
2. **PNG Scanline Filter Log Extraction:** Concatenate the PNG scanline filter type bytes (base-5 digits) of Frame 0 and exposures `201..208` to recover **250** exact anchor cells `(y, x, value)`.
3. **Finite-Field Radon Tomography (`GF(43)`, Frames 9–128):** Decode 120 rung projection frames (40 delay labels × 3 copies), repair majority/all-disagreeing damage using the common total `58551`, unshuffle the 32 unlabeled slopes in `7..42` against the 250 anchors, identify the 4 missing slopes, and solve a `250 × 168` linear system to reconstruct the exact `43×43` 6-bit integer grid `M`.
4. **Constrained Shortest-Path Dynamic Programming:** Find the minimum-cost path (primary, then secondary) from `[0, 0]` to `[42, 42]` using exact ladder move counts (`4` right, `6` down), `22` direction changes, and landing stamp sum `≡ 5 (mod 11)`, then decrypt the outer HMAC-SHA256 CTR envelope.
5. **Hidden Number Problem (HNP) with Outliers (`p = 2^61 - 1`):** Recover the 6-element vector `z` from 36 truncated linear residues (missing the lower 37 bits, with 2 replaced outliers) using Kannan embedding and LLL lattice reduction, then decrypt the inner HMAC-SHA256 CTR envelope to recover the flag.

#### Tools Used

- `python3`
  - Standard library: `struct`, `zlib`, `io`, `itertools`, `hashlib`, `hmac`, `json`, `random`, `collections`
  - `Pillow` (`PIL.Image`)
  - `NumPy` (`numpy`)
- `g++` (`-O3`) for exact constrained shortest-path DP (`solve_dp.cpp`)
- `file`, `strings`, `ls`, `find`

#### Initial Observations

- **Initial chat upload failure (significant diagnostic finding):** Inspecting `media_1798366135131_287f30ea.jpg` showed standard IJG quality-85 quantization tables (`scale = 30`), only markers `SOI → DQT → SOF0 → DHT → SOS → EOI` with `0` trailing bytes, no magic signatures, and normal JPEG ringing in contrast-stretched/YCbCr/FFT views. Switching to the unmodified original file (`The_Ladder_Tax.png`) revealed the APNG container.
- **APNG Structure (`The_Ladder_Tax.png`, `9,654,177` bytes, `261` chunks, `0` trailing bytes after `IEND`):**
  - `IHDR`: `960×960`, bit depth `8`, color type `2` (RGB)
  - `acTL`: `num_frames = 129`, `num_plays = 0`
  - **Frame `0`:** `960×960 @(0, 0)`, `delay = 100/100`, baseline image (`IDAT = 2,032,192` bytes)
  - **Frames `1–8`:** `576×176 @(64, 300)`, unique delays `201..208` (`/100`), unordered in stream order
  - **Frames `9–128`:** `72×264 @(64, 128)`, `120` frames covering `40` unique delay labels in `1..44` (missing `[17, 21, 32, 37]`), with **exactly 3 copies** per label.

#### Technical Analysis

1. **Orthogonal Hadamard Exposures (Frames 1–8):**
   Differencing each frame `1..8` against Frame 0 crop `[300:476, 64:640]` showed exact `2×2`-uniform blocks with `G = 0`, `R = -B`, and `R ∈ {-8, -6, -4, -2, 0, 2, 4, 6, 8}` (so `R // 2 ∈ [-4, 4]`). All 8 frames had identical `R // 2` parity (`mod 2`). Testing all `128` sign vectors `w ∈ {±1}^8` (`w[0] = 1`) yielded exactly **8** orthogonal Hadamard vectors where `(stack * w).sum(axis=0)` collapsed to the binary set `{-4, 4}`.
   - The vector `[1, 1, 1, 1, 1, -1, -1, -1]` rendered an `88×288` monochrome specification banner (`FIREFLY SURVEY / REGISTER 43`).
   - XORing 4-plane subsets of the 8 binary planes recovered both SHA-256-verified JSON shards (`LDR0` and `LDR1`), concatenated into `spec.json` (`4,282` bytes).

2. **Filter Log Anchors:**
   The PNG scanline filter type digits (`0..4`) across Frame 0 (`960` lines) and exposures `201..208` (`8 × 176 = 1,408` lines) form a `2,368`-digit base-5 stream:
   - First 4 base-5 digits → `anchor_count = 250`
   - Next `250 × 8` base-5 digits → `(y * 43 + x) * 64 + value` (exact ground-truth cells in `M`).

3. **Finite-Field Radon Tomography (`GF(43)`):**
   Frames `9–128` are `72×264` (`12×44` modules of uniform `6×6` blocks, `R - B ∈ {-3, +3}`, `G = 0`). Each frame encodes:
   - Row `0`: two 6-bit unsigned integers `a, b` (MSB first)
   - Rows `1..43`: 12-bit unsigned bin sums for rung `j` at bin `(a * j + b) mod 43`.
   Delay labels `1..7` correspond to slopes `s = 0..6`, and label `44` is the horizontal `y` projection (`common exact total = 58551`). Unanchored labels have 2 bins where all 3 copies disagree; filtering pairs that sum to the missing remainder from `58551` uniquely repaired all `40/40` labels (`0` ambiguous).
   Since each projection contributes `(P((x + s*y) mod 43) - 43*μ) / 43` to `M[y, x] - μ`, subtracting the 8 known slopes from the 250 anchors leaves a residual matching the 32 unanchored labels. Rectangular Hungarian assignment + 2-opt swaps minimized the residual squared error (`24844.82 → 6633.52`, `std = 5.150`), identifying the 4 missing slopes as `[9, 17, 25, 36]`. Solving the full-rank `250 × 168` linear system recovered the 4 missing projections with `max |err| = 0.000000` and reconstructed the exact integer matrix `M` (`0..63`, sum `58551`, `0/250` anchor mismatches, exact match on all 40 observed projections).

4. **Constrained Shortest-Path DP:**
   With `N = 43`, `lr ∈ [0, 4]`, `ld ∈ [0, 6]`, `turns ∈ [0, 22]`, `dir ∈ {R, D}`, and `stamp mod 11 ∈ [0, 10]`, the state space has `43 × 43 × 5 × 7 × 23 × 2 × 11 = 32,659,510` states, which runs quickly in C++ (`-O3`) by packing `(primary << 32) | secondary` into a single `uint64_t` and storing parent transitions in 1 byte per state.

5. **Hidden Number Problem (HNP) with Outliers:**
   Each observation gives the top `24` bits of `sum_j (t_ij * z_j) mod (2^61 - 1)` (missing lower 37 bits), with 2 corrupted outliers out of 36. Sampling a random subset of `m = 20` equations avoids both outliers with probability `C(34, 20) / C(36, 20) ≈ 0.19`. Constructing a 27-dimensional Kannan embedding lattice (`S_u = 2^25`, `K = 2^61`) and running LLL immediately recovered the exact vector `z` on Trial 1.

#### Solution Walkthrough

1. **Locate the intact APNG and parse chunk metadata**

   Copied `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` into the workspace and parsed the PNG/APNG chunk sequence (`IHDR`, `acTL`, `fcTL`, `IDAT`, `fdAT`, `IEND`).

   Key output:

   ```text
   IHDR: 960x960 bd=8 ct=2
   acTL: num_frames=129 num_plays=0
     frame   0: seq=  0 960x960 @(0,0) delay=100/100 dop=0 bop=0
     frame   1: seq=  1 576x176 @(64,300) delay=202/100 dop=0 bop=0
     ...
     frame   8: seq= 15 576x176 @(64,300) delay=203/100 dop=0 bop=0
     frame   9: seq= 17 72x264 @(64,128) delay=8/100 dop=0 bop=0
     ...
     frame 128: seq=255 72x264 @(64,128) delay=23/100 dop=0 bop=0
   ```

   Delay frequency check for frames `9–128`: `40` unique labels in `1..44`, each appearing exactly `3` times, missing `[17, 21, 32, 37]`.

2. **Extract the 8 Hadamard planes and recover `spec.json`**

   Computed `diff = (frame - base)[::2, ::2, 0] // 2` for frames `1–8` sorted by delay `201..208`, checked all 128 sign vectors `w ∈ {±1}^8` (`w[0] = 1`), and extracted the 8 binary planes (`{-4, 4}`).

   - Plane 7 (`[1, 1, 1, 1, 1, -1, -1, -1]`) yielded the readable instruction image (`f18_combo1.png`).

   `[Evidence placeholder: Existing rendered image f18_combo1.png read during conversation showing "FIREFLY SURVEY / REGISTER 43" specification text]`

   - Testing all 70 size-4 XOR combinations of the 8 planes recovered both shards with valid SHA-256 digests:

   ```text
   FOUND LDR1 comb=(0, 3, 5, 6) inv=0 len=2141 sha256_ok=True
   FOUND LDR0 comb=(1, 2, 3, 4) inv=0 len=2141 sha256_ok=True
   Joined length: 4282
   ```

   The joined JSON was saved to `spec.json`, containing the full specification for `prime = 43`, `scan`, `survey`, `envelope`, and `sealed`.

3. **Decode the filter log anchors and 120 rung projection frames**

   Decompressed `IDAT`/`fdAT` scanlines to extract the filter type byte of every scanline across Frame 0 and exposures `201..208`, decoded base-5 integers, and parsed the 120 `72×264` frames (`6×6` modules, polarity `R - B > 0`):

   ```text
   Filter log length: 2368 Anchor count: 250
   Parsed 250 anchors! First 5: [(10, 21, 43), (39, 18, 43), (20, 26, 62), (34, 32, 15), (14, 18, 52)]
   frame 9 diff R/G/B uniq: [-3, 3] [0] [-3, 3]
   frame 9 6x6 block std max: 0.0
   Anchor labels check (polarity d>0):
     lbl= 1: bad=0, total=58551
     lbl= 2: bad=0, total=58551
     lbl= 3: bad=0, total=58551
     lbl= 4: bad=0, total=58551
     lbl= 5: bad=0, total=58551
     lbl= 6: bad=0, total=58551
     lbl= 7: bad=0, total=58551
     lbl=44: bad=0, total=58551
   ```

4. **Repair projections, match shuffled slopes, and reconstruct `M`**

   Repaired all 32 unanchored labels uniquely using exact total `58551`, saved `data.npz`, and ran Hungarian assignment + 2-opt swaps against the anchor residual:

   ```text
   Uniquely repaired: 40/40, ambiguous: 0
   Initial std(av-mu): 17.63474252718196 After subtracting 8 known slopes: 16.080920176335844 expected: 15.951224791959906
   After subtracting Hungarian 32 slopes, residual std: 9.96867529248867 expected for TRUE match: 5.317074930653302
   Initial err=24844.82
   Iter 0: err=13859.87, std=7.413, missing=[9, 20, 25, 36]
   Iter 1: err=8867.81, std=5.955, missing=[9, 17, 25, 42]
   Iter 2: err=6633.52, std=5.150, missing=[9, 17, 25, 36]
   Iter 3: err=6633.52, std=5.150, missing=[9, 17, 25, 36]
   ```

   Solved the `250 × 168` linear least-squares system for the 4 missing slopes `[9, 17, 25, 36]` and reconstructed `M`:

   ```text
   Missing slopes: [9, 17, 25, 36]
   Linear system rank=168/168, max |err|=0.000000, rms err=0.000000
   M min=-0.0000 max=63.0000 max |M - round(M)|=0.000000
   M_int min=0 max=63 sum=58551 (expected 58551)
   Anchor mismatches: 0/250
   ALL 40 projections + 250 anchors verified EXACTLY!
   ```

   Saved the exact matrix to `grid.txt`.

5. **Solve the constrained shortest-path DP and decrypt the outer envelope**

   Compiled and executed `solve_dp.cpp` (`g++ -O3`):

   ```text
   BEST primary=237 secondary=31603 best_d=1
     d=0: 1022202248735 (238, 32287)
     d=1: 1017907280755 (237, 31603)
   ```

   Recovered optimal route (`path.json`, length `65`):

   ```json
   [[0,0,0],[1,0,0],[1,1,0],[2,1,0],[3,1,0],[3,2,0],[3,3,0],[3,4,0],[3,5,0],[3,6,0],[4,6,0],[5,6,0],[5,7,0],[5,8,0],[6,8,0],[9,8,1],[12,8,1],[13,8,0],[13,9,0],[13,10,0],[13,11,0],[14,11,0],[14,12,0],[15,12,0],[15,13,0],[15,16,1],[16,16,0],[19,16,1],[20,16,0],[23,16,1],[24,16,0],[25,16,0],[26,16,0],[27,16,0],[28,16,0],[31,16,1],[31,17,0],[31,18,0],[31,19,0],[31,22,1],[31,23,0],[31,26,1],[31,27,0],[32,27,0],[33,27,0],[36,27,1],[37,27,0],[37,28,0],[38,28,0],[38,29,0],[38,30,0],[38,31,0],[38,32,0],[38,33,0],[39,33,0],[40,33,0],[40,34,0],[40,35,0],[40,36,0],[41,36,0],[41,37,0],[41,38,0],[41,41,1],[41,42,0],[42,42,0]]
   ```

   Independently verified all constraints and decrypted `spec['sealed']` using `key = SHA256(compact_path_json)` and HMAC-SHA256 CTR stream:

   ```text
   Verified: len=65 lr=4 ld=6 turns=22 stamp%11=5 prim=237 sec=31603
   SHA256 match: True 2e6107010c8ce672c6bc6baca7f7a9cb38b5652e05b77fac1ce1205d9c2fa122
   ```

   The decrypted JSON (`inner.json`) specified the HNP register over `p = 2^61 - 1` with 36 quantized observations (`floor((sum_j t_ij * z_j mod p) / 2^37)`) and 2 replaced outliers.

6. **Recover `z` via LLL lattice reduction and decrypt the flag**

   Executed `solve_hnp.py` using a 27-dimensional Kannan embedding lattice (`m = 20`, `S_u = 2^25`, `K = 2^61`). Output from `task-105.log`:

   ```text
   Trial 1: FOUND z=[35900510938410147, 1710646391533624967, 737954183725865737, 1497640478797869895, 938270050401056517, 2177549792023700243], good=34/36!
   Outlier indices (1-based): [20, 27]
   SHA256 match: True (ffed46d5df098cd3c67a12f312b05e5304870d9b7c8ff1210a6bc3e18e412444)
   FLAG: BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}
   ```

#### Solution Script / Proof of Concept

**Constrained Shortest-Path DP Solver (`solve_dp.cpp`):**

```cpp
#include <bits/stdc++.h>
using namespace std;

static const int N = 43;
static const int LR_MAX = 4;
static const int LD_MAX = 6;
static const int T_MAX = 22;
static const int S_MOD = 11;
static const uint64_t INF = ~0ULL;

// Dimensions: [43][43][5][7][23][2][11]
static const size_t S1 = 11;
static const size_t S2 = 2 * S1;
static const size_t S3 = 23 * S2;
static const size_t S4 = 7 * S3;
static const size_t S5 = 5 * S4;
static const size_t S6 = 43 * S5;
static const size_t TOT = 43 * S6;

inline size_t idx(int r, int c, int lr, int ld, int t, int d, int st) {
    return (size_t)r * S6 + (size_t)c * S5 + (size_t)lr * S4 + (size_t)ld * S3 + (size_t)t * S2 + (size_t)d * S1 + (size_t)st;
}

int main() {
    int M[N][N];
    FILE *f = fopen("/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/grid.txt", "r");
    if (!f) { perror("grid.txt"); return 1; }
    for (int r = 0; r < N; r++)
        for (int c = 0; c < N; c++)
            if (fscanf(f, "%d", &M[r][c]) != 1) return 2;
    fclose(f);

    int stamp[N][N], base_p[N][N], base_s[N][N];
    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            int v = M[r][c];
            int prod = (r + 1) * (c + 1);
            stamp[r][c] = (prod ^ v) % 11;
            base_p[r][c] = v % 16;
            base_s[r][c] = ((131 * r + 197 * c + 53 * v) ^ prod) % 997;
        }
    }

    vector<uint64_t> dp(TOT, INF);
    vector<uint8_t> par(TOT, 0);

    auto init_move = [&](int nr, int nc, int lr, int ld, int dir, int lad) {
        if (nr >= N || nc >= N) return;
        uint64_t p = base_p[nr][nc] + (lad ? 4 : 0);
        uint64_t s = base_s[nr][nc];
        uint64_t cost = (p << 32) | s;
        int st = stamp[nr][nc];
        size_t id = idx(nr, nc, lr, ld, 0, dir, st);
        if (cost < dp[id]) {
            dp[id] = cost;
            par[id] = (uint8_t)(4 | (lad << 1) | dir);
        }
    };

    init_move(0, 1, 0, 0, 0, 0);
    init_move(1, 0, 0, 0, 1, 0);
    if (M[0][0] & 16) init_move(0, 3, 1, 0, 0, 1);
    if (M[0][0] & 32) init_move(3, 0, 0, 1, 1, 1);

    for (int r = 0; r < N; r++) {
        for (int c = 0; c < N; c++) {
            if (r == 0 && c == 0) continue;
            int can_lr = (M[r][c] & 16) != 0;
            int can_ld = (M[r][c] & 32) != 0;

            struct Move { int nr, nc, dlr, dld, ndir, lad; };
            Move moves[4];
            int nm = 0;
            if (c + 1 < N) moves[nm++] = {r, c + 1, 0, 0, 0, 0};
            if (r + 1 < N) moves[nm++] = {r + 1, c, 0, 0, 1, 0};
            if (can_lr && c + 3 < N) moves[nm++] = {r, c + 3, 1, 0, 0, 1};
            if (can_ld && r + 3 < N) moves[nm++] = {r + 3, c, 0, 1, 1, 1};
            if (nm == 0) continue;

            for (int lr = 0; lr <= LR_MAX; lr++) {
                for (int ld = 0; ld <= LD_MAX; ld++) {
                    for (int t = 0; t <= T_MAX; t++) {
                        for (int d = 0; d < 2; d++) {
                            size_t base_id = idx(r, c, lr, ld, t, d, 0);
                            for (int st = 0; st < S_MOD; st++) {
                                uint64_t cur = dp[base_id + st];
                                if (cur == INF) continue;
                                for (int mi = 0; mi < nm; mi++) {
                                    const auto &mv = moves[mi];
                                    int nlr = lr + mv.dlr;
                                    int nld = ld + mv.dld;
                                    int nt = t + (mv.ndir != d ? 1 : 0);
                                    if (nlr > LR_MAX || nld > LD_MAX || nt > T_MAX) continue;
                                    int nst = st + stamp[mv.nr][mv.nc];
                                    if (nst >= S_MOD) nst -= S_MOD;
                                    uint64_t add = ((uint64_t)(base_p[mv.nr][mv.nc] + (mv.lad ? 4 : 0)) << 32) | (uint64_t)base_s[mv.nr][mv.nc];
                                    uint64_t ncst = cur + add;
                                    size_t nid = idx(mv.nr, mv.nc, nlr, nld, nt, mv.ndir, nst);
                                    if (ncst < dp[nid]) {
                                        dp[nid] = ncst;
                                        par[nid] = (uint8_t)((mv.lad << 1) | d);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    uint64_t best = INF;
    int best_d = -1;
    for (int d = 0; d < 2; d++) {
        uint64_t val = dp[idx(42, 42, 4, 6, 22, d, 5)];
        if (val < best) { best = val; best_d = d; }
    }
    if (best == INF) {
        fprintf(stderr, "NO SOLUTION FOUND!\n");
        return 3;
    }
    uint32_t bp = (uint32_t)(best >> 32);
    uint32_t bs = (uint32_t)(best & 0xffffffffULL);
    fprintf(stderr, "BEST primary=%u secondary=%u best_d=%d\n", bp, bs, best_d);

    vector<array<int,3>> path;
    int r = 42, c = 42, lr = 4, ld = 6, t = 22, d = best_d, st = 5;
    while (true) {
        uint8_t info = par[idx(r, c, lr, ld, t, d, st)];
        int pd = info & 1;
        int lad = (info >> 1) & 1;
        int first = (info >> 2) & 1;
        path.push_back({r, c, lad});
        if (first) break;
        int pst = (st - stamp[r][c] + 110) % 11;
        int pt = t - (pd != d ? 1 : 0);
        int pr = r, pc = c, plr = lr, pld = ld;
        if (d == 0) { pc -= (lad ? 3 : 1); plr -= lad; }
        else { pr -= (lad ? 3 : 1); pld -= lad; }
        r = pr; c = pc; lr = plr; ld = pld; t = pt; d = pd; st = pst;
    }
    path.push_back({0, 0, 0});
    reverse(path.begin(), path.end());

    putchar('[');
    for (size_t i = 0; i < path.size(); i++) {
        if (i) putchar(',');
        printf("[%d,%d,%d]", path[i][0], path[i][1], path[i][2]);
    }
    putchar(']');
    putchar('\n');
    return 0;
}
```

**HNP Lattice Solver (`solve_hnp.py`):**

```python
import json, hashlib, hmac, struct, random
import numpy as np

inner = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/inner.json'))
path = json.load(open('/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/path.json'))

p = (1 << 61) - 1
q_obs = inner['observed']
assert len(q_obs) == 36

T = []
for i in range(1, 37):
    cell = path[i]
    row = []
    for j in range(6):
        msg = json.dumps([i, cell, j], separators=(',', ':')).encode('ascii')
        h = hashlib.sha256(msg).digest()[:8]
        row.append(1 + (int.from_bytes(h, 'big') % (p - 1)))
    T.append(row)

def lll_int(basis, delta=0.99):
    n, m = len(basis), len(basis[0])
    B = [list(map(int, row)) for row in basis]
    Bstar = [[0.0] * m for _ in range(n)]
    mu = [[0.0] * n for _ in range(n)]
    Bnorm = [0.0] * n

    def gso(start=0):
        for i in range(start, n):
            v = [float(x) for x in B[i]]
            for j in range(i):
                denom = Bnorm[j]
                if denom == 0.0:
                    mu[i][j] = 0.0
                    continue
                mu_ij = sum(v[c] * Bstar[j][c] for c in range(m)) / denom
                mu[i][j] = mu_ij
                for c in range(m):
                    v[c] -= mu_ij * Bstar[j][c]
            Bstar[i] = v
            Bnorm[i] = sum(x * x for x in v)

    gso(0)
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                r = int(round(mu[k][j]))
                Bk, Bj = B[k], B[j]
                for c in range(m):
                    Bk[c] -= r * Bj[c]
                muk, muj = mu[k], mu[j]
                muk[j] -= r
                for l in range(j):
                    muk[l] -= r * muj[l]
        if Bnorm[k] >= (delta - mu[k][k - 1] ** 2) * Bnorm[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            gso(k - 1)
            k = max(k - 1, 1)
    return B

def verify_z(z):
    if any(not (0 <= x < p) for x in z):
        return -1
    return sum(1 for i in range(36) if ((sum(T[i][j] * z[j] for j in range(6)) % p) >> 37) == q_obs[i])

rng = random.Random(42)
indices = list(range(36))
S_u = 1 << 25
K = 1 << 61

for trial in range(1, 50):
    sub = sorted(rng.sample(indices, 20))
    m = len(sub)
    dim = m + 7
    basis = []
    for ii, idx in enumerate(sub):
        row = [0] * dim
        row[ii] = p * S_u
        basis.append(row)
    for j in range(6):
        row = [0] * dim
        for ii, idx in enumerate(sub):
            row[ii] = T[idx][j] * S_u
        row[m + j] = 1
        basis.append(row)
    emb = [0] * dim
    for ii, idx in enumerate(sub):
        emb[ii] = -((q_obs[idx] << 37) + (1 << 36)) * S_u
    emb[m + 6] = K
    basis.append(emb)

    red = lll_int(basis, delta=0.99)
    for row in red:
        if abs(row[m + 6]) == K:
            sgn = 1 if row[m + 6] > 0 else -1
            z_cand = [(sgn * row[m + j]) % p for j in range(6)]
            good = verify_z(z_cand)
            if good >= 30:
                print(f'Trial {trial}: FOUND z={z_cand}, good={good}/36!')
                outliers = [i+1 for i in range(36) if ((sum(T[i][j]*z_cand[j] for j in range(6))%p)>>37) != q_obs[i]]
                print(f'Outlier indices (1-based): {outliers}')
                mat = json.dumps(z_cand, separators=(',', ':')).encode('ascii')
                key = hashlib.sha256(mat).digest()
                ct = bytes.fromhex(inner['sealed']['ciphertext'])
                stream = b''.join(hmac.new(key, struct.pack('>I', c), hashlib.sha256).digest() for c in range((len(ct)+31)//32))
                pt = bytes(a ^ b for a, b in zip(ct, stream))
                h = hashlib.sha256(pt).hexdigest()
                print(f'SHA256 match: {h == inner["sealed"]["sha256"]} ({h})')
                print(f'FLAG: {pt.decode("utf-8", errors="replace")}')
                raise SystemExit(0)
```

#### Result

Every intermediate layer verified cleanly by cryptographic digest:

- `LDR0` & `LDR1` shards: SHA-256 verified (`True`)
- Grid `M` reconstruction: `0/250` anchor mismatches, `40/40` exact projection matches, `rank = 168/168`, `max |err| = 0.000000`
- Outer envelope (`spec.json → inner.json`): SHA-256 matched `2e6107010c8ce672c6bc6baca7f7a9cb38b5652e05b77fac1ce1205d9c2fa122`
- HNP vector `z`: `34/36` exact matches (outliers at 1-based indices `[20, 27]`)
- Inner envelope (`inner.json → flag`): SHA-256 matched `ffed46d5df098cd3c67a12f312b05e5304870d9b7c8ff1210a6bc3e18e412444`

**Flag:**

`BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}`

---

## C. Missing Information

- **Original files removed from disk:** `/home/gulshan-yadav/Downloads/The_Ladder_Tax.png` and `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/ladder_tax/` (containing `spec.json`, `data.npz`, `grid.txt`, `path.json`, `inner.json`, `solve_dp.cpp`, `solve_hnp.py`, and extracted frame PNGs such as `f18_combo1.png`) are no longer present on the filesystem.
- **Competition platform submission confirmation:** No screenshot or text confirming platform acceptance of `BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}` appears in this conversation.
- **Consolidated filename note:** Because `/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/BYPASS_CTF_2026_Recovered_Writeups.md` already exists in the workspace containing a writeup from a different challenge (*Overlook Milepost*), this writeup was exported separately to avoid overwriting it.
