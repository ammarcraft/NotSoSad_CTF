# BYPASS CTF 2026 — Recovered Technical Writeups

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| WLF Roll Call | Miscellaneous *(unconfirmed — not explicitly stated in original prompt)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}`) | Yes — Original CSV, decrypted Stage 2 CSV, Python solvers, cached verified outputs, SHA-256 checks, and terminal execution logs |

> **Scope note:** This document covers the challenge solved in this conversation (`WLF Roll Call`). Platform acceptance status is not recorded in the conversation history and is therefore not claimed here.

---

## B. Category-wise Technical Writeups

# Miscellaneous *(Category not explicitly stated in prompt)*

## 1. WLF Roll Call

### Challenge Description

> **WLF Roll Call**
> 150
> Author: jasuskixd
>
> The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. The surviving entries sometimes appear inconsistent when considered alone. Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- Uploaded CSV file: `WLF_Roll_Call.csv` (373,089 bytes; 45 CSV rows with columns `type`, `number`, `data`).

---

### Solution

#### Challenge Overview

*WLF Roll Call* is a two-stage chained puzzle-and-decryption archive:

1. **Stage 1 (`WLF_Roll_Call.csv`):** 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`). Each solved record's canonical JSON output is hashed with SHA-256 to derive the BLAKE2b stream cipher key that decrypts the next sealed page. Page 36 decrypts to an ASCII token that unlocks an embedded base64 + HMAC-SHA256 + zlib archive containing `WLF Roll Call.csv` (315,421 bytes).
2. **Stage 2 (`WLF Roll Call.csv`):** An initial 9×9 Sudoku paired with 57 glyph lookup records yields a `DISPATCH-...` string. That string seeds a 19-step `SHAKE256` + zlib decryption chain (`seq` 1–19). Sequences 1–18 each contain two algorithmic, combinatorial, cryptographic, or geometric reconstruction records; their canonical answers joined with `\n` (no trailing newline) decrypt the next sequence. Sequence 19 is the terminal UTF-8 flag.

Because every stage is cryptographically chained (SHA-256 plaintext digests in Stage 1; valid zlib decompression + CSV/JSON parsing + SHA-256/CRC32 checks in Stage 2), an incorrect answer immediately breaks decryption of the subsequent stage.

#### Tools Used

- **Python 3** (standard library: `base64`, `csv`, `hashlib`, `hmac`, `heapq`, `itertools`, `json`, `math`, `os`, `random`, `struct`, `zlib`)
- **NumPy** (`numpy`) — used for vectorized bitmask operations, PPM image edge-distance matrices, and 2D/3D linear least-squares / radical-plane solves
- No external SAT/SMT solvers (`z3`, `pysat`, `ortools`, `sympy`) were installed in the environment; all solvers were written natively in Python/NumPy.

#### Initial Observations

Inspecting the uploaded `WLF_Roll_Call.csv` showed 45 rows across five record types:

| Row `type` | Count | Purpose |
|---|---|---|
| `register` | 1 | Metadata specifying Stage 1 BLAKE2b stream cipher and canonical JSON key derivation |
| `district` | 1 | Plaintext first puzzle (`C01`) |
| `sealed` | 35 | Encrypted records for pages 2–36 |
| `archive` | 1 | Metadata for the embedded Stage 2 archive |
| `archive_data` | 7 | Base64 fragments of the encrypted Stage 2 archive |

Metadata from `register #0`:
```json
{
  "key": "SHA256(canonical JSON of previous solved record result); compact JSON separators=(',',':'), ensure_ascii=true, no trailing newline.",
  "nonce": "hex",
  "stream_block": "BLAKE2b(data=nonce || counter:u32be,key=key,digest_size=32)",
  "counter": "starts at zero per page; concatenate 32-byte blocks, truncate to ciphertext length",
  "ciphertext": "hex bytes XOR stream",
  "digest": "SHA256 plaintext hex",
  "content": "Each recovered page is one UTF-8 JSON puzzle record. The final page is the ASCII archive token; restore the attached archive from the terminal row.",
  "title": "WLF Roll Call"
}
```

Metadata from `archive #0`:
```json
{
  "token_encoding": "ASCII text",
  "key": "SHA256(token)",
  "nonce": "7cb3d697e41ee27af82521b82f991761",
  "stream": "HMAC-SHA256(key, nonce || uint32 big-endian counter starting at zero), concatenated and truncated",
  "operation": "XOR ciphertext with stream; zlib inflate",
  "sha256": "1b62c5723efbe7348f21d23a2250474c903d23918d25b2bb03fe9fca263f24bf",
  "bytes": 315421,
  "filename": "WLF Roll Call.csv",
  "archive_data": "Concatenate the base64 text in archive_data rows in ascending number order, then base64 decode."
}
```

#### Technical Analysis

1. **Stage 1 Key Schedule:**
   - `key = SHA256(json.dumps(prev_result, separators=(',', ':'), ensure_ascii=True).encode('utf-8'))`
   - `stream = BLAKE2b(nonce || u32be(0), key=key, digest_size=32) || BLAKE2b(nonce || u32be(1), key=key, digest_size=32) || ...`
   - `plaintext = ciphertext XOR stream[:len(ciphertext)]`
   - Verified against each page's `digest` (SHA-256 hex).

2. **Embedded Archive Extraction:**
   - Concatenated the 7 `archive_data` rows in ascending `number` order and base64-decoded.
   - `key = SHA256(token_ascii)` with fixed nonce `7cb3d697e41ee27af82521b82f991761`.
   - `stream = HMAC-SHA256(key, nonce || u32be(counter))` concatenated and XORed with the decoded archive, then decompressed with `zlib.decompress`.
   - Output SHA-256 matched `1b62c5723efbe7348f21d23a2250474c903d23918d25b2bb03fe9fca263f24bf` (315,421 bytes).

3. **Stage 2 Key Schedule (`WLF Roll Call.csv`):**
   - `control` row specifies 19 stages (`domain = "WC"`, 1-based `sequence`).
   - `stream = SHAKE256("WC" || u32be(seq) || prev_utf8).digest(len(ct))`
   - `plaintext = zlib.decompress(ct XOR stream).decode('utf-8')`
   - Initial `prev_utf8` is the `DISPATCH-...` string read from the solved 9×9 Sudoku via the 57 `glyph` records.
   - Each subsequent `prev_utf8` is the canonical answers of the sequence's records in printed order, joined by `\n` (no trailing newline).

#### Solution Walkthrough

##### Step 1 — Solve Stage 1 (`C01`–`C35`) and Recover Archive Token

All 35 sealed records were exported to `sealed_data.py` and solved sequentially using `solve.py` / `solve_all.py`, caching verified canonical results in `solved.json`:

| Page | ID | District | Solver Function (`solve_all.py`) |
|---|---|---|---|
| 1 | `C01` | Watchtower census | `solve_skyscrapers` |
| 2 | `C02` | Ranked bunkrooms | `solve_futoshiki` |
| 3 | `C03` | Alternating dormitory | `solve_binairo` |
| 4 | `C04` | Isolation rooms | `solve_star_battle` |
| 5 | `C05` | Rectangular inspection zones | `solve_shikaku` |
| 6 | `C06` | Minefield census | `solve_minesweeper` |
| 7 | `C07` | Shelter camps | `solve_tents` |
| 8 | `C08` | Witness census | `solve_witness` |
| 9 | `C09` | Locker sequence | `solve_locker` |
| 10 | `C10` | Ration arithmetic | `solve_ration` |
| 11 | `C11` | Cross-file identifiers | `solve_crossfile` |
| 12 | `C12` | Flooded dock | `solve_battleship` |
| 13 | `C13` | Footbridge census | `solve_hashi` |
| 14 | `C14` | Mirror survey | `solve_mirrors` |
| 15 | `C15` | Ration sums | `solve_kakuro` |
| 16 | `C16` | Quarantine boundary | `solve_slitherlink` |
| 17 | `C17` | Watch positions | `solve_nqueens` |
| 18 | `C18` | Warehouse domino register | `solve_dominosa` |
| 19 | `C19` | Evacuation path | `solve_hidato` |
| 20 | `C20` | Allocation cages | `solve_kenken` |
| 21 | `C21` | Paired identities | `solve_paired` |
| 22 | `C22` | Shift-color registry | `solve_shift_color` |
| 23 | `C23` | Diagonal register | `solve_sudoku_x` |
| 24 | `C24` | Damaged shelter blueprint | `solve_nonogram` |
| 25 | `C25` | Marked wall register | `solve_kropki` |
| 26 | `C26` | Torn adjacency totals | `solve_pair_sums` |
| 27 | `C27` | Interlocking identity registry | `solve_interlocking` |
| 28 | `C28` | Three-color census mosaic | `solve_mosaic` |
| 29 | `C29` | Watch order comparisons | `solve_watch_order` |
| 30 | `C30` | Emergency lamp placement | `solve_akari` |
| 31 | `C31` | Duplicate-name quarantine | `solve_hitori` |
| 32 | `C32` | Confiscated locker sums | `solve_locker_sums` |
| 33 | `C33` | Neighborhood tally image | `solve_tally` |
| 34 | `C34` | Evacuation line offsets | `solve_offsets` |
| 35 | `C35` | Parity witness census | `solve_parity` |

*Notable fix during Stage 1:* `solve_all.py` initially raised `SyntaxError` in `solve_locker` because `nonlocal used` appeared after `used` was referenced; moving `nonlocal used` to the top of the nested function fixed it. On page 36, `decrypt_page` attempted `json.loads()` and raised `JSONDecodeError` because the terminal page is raw ASCII text rather than JSON.

Decrypting page 36 directly verified the digest and recovered the archive token:

```text
Page 36 sha256: ee9490337d7581aaafbc08a0304cbc68af022588bbfb7db617209e1ea08d21ba expected: ee9490337d7581aaafbc08a0304cbc68af022588bbfb7db617209e1ea08d21ba
Page 36 raw: 'f100ed2f81cdd4ee66b0ff44fa386ae2e4d5b94ae5de6074bc848ed94c0e2ba3'
```

##### Step 2 — Decrypt and Inflate the Embedded Stage 2 Archive

Using the recovered token `f100ed2f81cdd4ee66b0ff44fa386ae2e4d5b94ae5de6074bc848ed94c0e2ba3`, the 7 base64 `archive_data` rows from `WLF_Roll_Call.csv` were decoded, XORed with the HMAC-SHA256 counter stream, and inflated with zlib to produce `WLF Roll Call.csv`:

```text
size: 315421 bytes
sha256: 1b62c5723efbe7348f21d23a2250474c903d23918d25b2bb03fe9fca263f24bf
```

Both byte length and SHA-256 matched the `archive #0` metadata exactly.

##### Step 3 — Solve Stage 2 Initial Sudoku and Recover the Dispatch String

`WLF Roll Call.csv` contains 106 rows: `control` (1), `grid` (9), `glyph` (57), and `archive` (39). Running `stage2_init.py` solved the 9×9 Sudoku via bitmask MRV backtracking and indexed into the 57 `glyph` records in numeric order:

```text
DISPATCH: DISPATCH-401A2A1E84018525306FDEF2CA79570BDF68DC09BB695500
```

This decrypted Sequence 1 cleanly.

##### Step 4 — Iteratively Solve Stage 2 Sequences 1–18

Each decrypted sequence was solved incrementally in `stage2_solve.py` (with standalone test scripts `test_ivory.py` and `test_mosaic.py` for Sequence 8) and cached in `stage2_cache.json`:

| Seq | Rec 0 | Rec 1 | Key Technique / Notable Fixes |
|---|---|---|---|
| 1 | State Bus (`observations.json`) | Scarred Inscription (`inscriptions.json`) | State/register recovery (`answer_sha256` verified); edit distance ≤ 2 + CRC32 verification |
| 2 | Sealed Cargo (`cargo.json`) | Cipher Cages (`cages.json`) | Constrained packing/cargo solver; cage constraint solver |
| 3 | Fragmented Seating (`seating.json`) | Single-Pass Itinerary (`itinerary.json`) | Seating CSP; Hamiltonian/single-pass route reconstruction |
| 4 | Walking Survey (`observations.json`) | Blackout Timetable (`gate-experiments.json`, `network.json`) | Survey recovery (`answer_sha256` verified); timetable/gate inference |
| 5 | Twofold Inventory (`inventory.json`) | Alias Notebooks (`observations.json`) | Meet-in-the-middle subset sum; Hamming-distance-11 alias matching (`answer_sha256` verified) |
| 6 | Interference Spectrum (`spectrum-graph.json`) | Balanced Severance (`partition.json`) | Branch-and-bound min-cost graph coloring; vectorized NumPy quota-filtered min-cut |
| 7 | Factory Interlock (`job-shop.json`) | Matching Vault (`left-register.json`, `right-register.json`) | A* + DFS lex-smallest job-shop scheduling; affine axis-permutation record matching |
| 8 | Ivory Mosaic: Missing Runs (`damaged-clues.json`) | Mosaic of Salt: Damaged Tesserae (50 files: `mural-card.json` + 49 `.ppm` tiles) | 24×24 nonogram DP propagator + quadrant/diagonal counts + MRV backtracking (0.68s, 1 sol); 7×7 rotated PPM mural edge-matching with bitmask backtracking (0.00s, 1 sol) |
| 9 | Copper Ledger: Split Settlement (`balances.json`, `clearing.json`, `merchant.json`) | Threefold Budget (`budgets.json`) | Clock calibration + deduplication + ordered credit matching + refund reversal; 3D 0-1 knapsack branch-and-bound with 1D DP upper bounds |
| 10 | Unglossed Register (`compound-lexicon.json`, `long-inscription.json`) | Drift Register (`clock-register.json`) | Iterative prefix-free 3-symbol lexicon pruning + CRC32 check; modal offset search for `gain*t + bias + floor(t/period)` + binary search inversion |
| 11 | Cold Constellation: Twin Plates (`catalog.json`, `plate.json`) | Sable Grammar: Fractured Dialects (`parallel-corpus.json`) | Complex 2D similarity hypothesis search on fiducials + least-squares refinement; automated affix/word-order/stem induction |
| 12 | Mutual Preference (`preferences.json`) | Causal Order (`chronology.json`) | Min-cost stable matching; 4-record block permutation solver + CRC32 verification |
| 13 | Locked Circuit: Clockwork Labyrinth (`labyrinth.json`) | Red Dispatch: Shared Rig (`schedule.json`) | State-space Dijkstra over `(r, c, collected, opened, switches, t mod 5)`; crew pair precomputation + bitmask branch-and-bound |
| 14 | Hidden Dendrite (`echo-ranges.json`) | Meridian Ash: Broken Datum (`control-points.json`, `surveys.json`) | Modal ultrametric recovery + binary merge tree; 2D signed-permutation frame recovery + circle intersection (19 hits) |
| 15 | Adjacent Powers (`observations.json`) | Anisotropic Survey (`observations.json`) | Direct `p(b)=c` inversion (`answer_sha256` verified); scaled/swapped translation voting |
| 16 | Reservoir Relay (`reservoir.json`) | Coupled Placement (`placement.json`) | SPFA successive-shortest-augmenting-path min-cost flow; QAP MRV branch-and-bound |
| 17 | Polyform Foundry (`foundry.json`) | Weighted Syntax (`parse.json`) | Anchored bitmask exact cover; minimum-cost CYK DP with lex tie-breaking |
| 18 | Relative Datum (`beacon-ranges.json`, `relative-control.json`) | Sequence Alignment (`alignment.json`) | BFS 3D signed-permutation frame recovery + radical-plane sphere intersection; backward Needleman-Wunsch DP + greedy `D < I < M` walk |

*Notable fixes during Stage 2 (Sequences 8–18):*
- **Seq 8 Rec 0 (*Ivory Mosaic*):** `propagate_line_dp` initially failed to mark the mandatory gap cell after a placed run as `can0`, returning 0 solutions. Adding `can0 |= (1 << end)` fixed it immediately (unique solution in 0.68s).
- **Seq 8 Rec 1 (*Mosaic of Salt*):** `np.sum([1 << j ...])` overflowed 64-bit NumPy integers for 196 states; switching to Python's arbitrary-precision `sum()` fixed it (unique solution in 0.00s).
- **Seq 11 Rec 1 (*Sable Grammar*):** Selecting the most frequent 2-char suffix per tense collided with noun number suffixes (`or`, `il`). Filtering for suffixes unique to a single tense resolved the verb tense suffixes cleanly.
- **Seq 18 Rec 0 (*Relative Datum*):** Direct `F0`-only transform recovery missed frames `F2` and `F4` (which only tied transitively). Replacing the single pass with BFS propagation across all frame-pair ties recovered all 5 transforms and the beacon `(63, -477, -851)`.

##### Step 5 — Decrypt Terminal Sequence 19

Running `stage2_solve.py` after adding the Sequence 18 solvers produced:

```text
[Seq 18 rec 0] Solved Relative Datum: 63,-477,-851|01T02,01T07,01T11,03T02,03T07,03T11,12T02,12T07...
[Seq 18 rec 1] Solved Sequence Alignment: 194|MMMMMMMMDMMMMMDMMDMMMMMMDMMMMMMMMMMDMMDMMMMMMIIMMMMMMMMI...

=== SEQUENCE 19 (TERMINAL?) ===
BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}
```

#### Solution Script / Proof of Concept

Core Stage 1 decryption helper (`solve.py` / `solve_all.py`):

```python
import hashlib, json, struct

def canonical_json(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

def decrypt_page(prev_result, sealed_rec):
    key = hashlib.sha256(canonical_json(prev_result)).digest()
    nonce = bytes.fromhex(sealed_rec['nonce'])
    ct = bytes.fromhex(sealed_rec['ciphertext'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(ct):
        h = hashlib.blake2b(nonce + struct.pack('>I', counter), key=key, digest_size=32).digest()
        stream.extend(h)
        counter += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    assert hashlib.sha256(pt).hexdigest() == sealed_rec['digest']
    return json.loads(pt.decode('utf-8'))
```

Core Stage 2 decryption helper (`stage2_init.py` / `stage2_solve.py`):

```python
import base64, hashlib, struct, zlib

def decrypt_stage(domain, seq, prev_text, b64_data):
    ct = base64.b64decode(b64_data)
    inp = domain.encode('ascii') + struct.pack('>I', seq) + prev_text.encode('utf-8')
    stream = hashlib.shake_256(inp).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, stream))
    return zlib.decompress(comp).decode('utf-8')
```

All complete solver scripts and verified intermediate caches are preserved in the workspace (originally created in `wlf_roll_call/` and currently located under `Round 1/ctf/wlf_roll_call/`):
- `sealed_data.py` — extracted Stage 1 sealed records (`2`–`36`)
- `solve.py`, `solve_all.py` — Stage 1 solver suite (`C01`–`C35`)
- `solved.json` — verified Stage 1 results
- `WLF Roll Call.csv` — decrypted Stage 2 archive (315,421 bytes, SHA-256 verified)
- `stage2_init.py` — Stage 2 9×9 Sudoku & dispatch string solver
- `stage2_solve.py` — Stage 2 runner and solvers for all 36 records (Sequences 1–18)
- `test_ivory.py`, `test_mosaic.py` — Sequence 8 standalone solvers imported by `stage2_solve.py`
- `stage2_cache.json` — verified Stage 2 answers (Sequences 1–18) and terminal flag (Sequence 19)

Command used to run the final stage (original path during solving):
```bash
python3 "/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/stage2_solve.py"
```

#### Result

Every chained puzzle in Stage 1 (`C01`–`C35` → Page 36 token → `WLF Roll Call.csv`) and Stage 2 (Sudoku dispatch → Sequences 1–18 → Sequence 19) decrypted cleanly with exact hash/digest/CRC32 verification. Sequence 19 yielded the final flag.

**Flag:**

`BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}`

---

## C. Missing Information

The following items are not present in the available conversation history and should be recovered manually if needed for the final team submission:

1. **Official challenge category** — Not stated in the original prompt or attached CSV (inferred as *Miscellaneous* based on challenge structure, pending confirmation from the scoreboard).
2. **Platform acceptance evidence** — No screenshot or confirmation message showing the flag was accepted by the BYPASS CTF 2026 platform is present in this conversation.
3. **Screenshots** — No screenshots were attached or generated during this conversation; documentation relies on verified terminal outputs, hashes, and scripts.
4. **Hardcoded path update** — After the workspace was reorganized into `Round 1/ctf/wlf_roll_call/`, the hardcoded `STAGE2_CSV` path inside `stage2_init.py` and `stage2_solve.py` still points to the old `wlf_roll_call/` location if re-run directly.
