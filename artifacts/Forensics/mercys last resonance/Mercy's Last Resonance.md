# BYPASS CTF 2026 — Solution Recovery and Technical Writeup

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Mercy's Last Resonance | Forensics / DSP & Cryptography *(official platform category tag not stated)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}`) | Yes (terminal outputs, 6 Python scripts, intermediate JSON/NPY artifacts, SHA-256 envelope verifications) |

---

## B. Category-wise Technical Writeups

# Forensics / DSP & Cryptography

## 1. Mercy's Last Resonance

### Challenge Description

> **Mercy's Last Resonance**
> **150**
> **Author:** jasuskixd
>
> In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.
>
> Flag format: `BYPASS_CTF{...}`

**Provided Resources:**
- `Mercys_Last_Resonance.wav.tar.gz` (compressed archive extracting to `Mercys_Last_Resonance.wav`, 21,206,522 bytes)

### Solution

#### Challenge Overview

`Mercys_Last_Resonance.wav` is a two-channel (I/Q) 24 kHz PCM16 audio recording containing a multi-stage digital signal processing, algebraic error-correction, graph routing, modular constraint optimization, and lattice cryptanalysis pipeline. The first 137.2 seconds (`3,292,800` frames) encode a zlib-compressed JSON specification across 980 Reed–Solomon–protected chirp pages. That specification describes how to synchronize, calibrate, and deconvolve 240 out-of-order MIMO receiver passes in the remaining `2,008,560` frames, recover polynomial frequency sweeps, and sequentially unlock three HMAC-SHA256–encrypted envelopes (`sealed_audit`, `sealed_polarity_ledger`, and `final_envelope`) to obtain the flag.

#### Tools Used

- `tar` (archive extraction)
- `python3` with standard library modules: `wave`, `struct`, `zlib`, `json`, `hmac`, `hashlib`, `itertools.combinations`, `fractions.Fraction`
- Third-party Python libraries: `numpy`, `mpmath`

#### Initial Observations

1. Extracting `Mercys_Last_Resonance.wav.tar.gz` produced `Mercys_Last_Resonance.wav` (`21,206,522` bytes).
2. Inspecting the WAV header revealed:
   - **Channels:** 2 (stereo)
   - **Sample width:** 2 bytes (signed PCM16, little-endian)
   - **Sample rate:** `24000` Hz
   - **Total frames:** `5,301,360` (`220.89` seconds)
   - **Custom RIFF chunk:** `MRCY` (size `1,029` bytes at offset `44`), containing a JSON object (`"station": "MERCY / SLC / diagnostic sweep archive"`) with a `"register"` specification and `"capture_offset_frames": 3292800`.
3. Measuring RMS energy over 10-second windows showed two distinct regions:
   - Frames `0` to `3,292,800`: constant-envelope I/Q signal (`rms ≈ 1096.0`, `max = 1550`), corresponding to `980 * 35 * 96 = 3,292,800` frames (the 980 register pages).
   - Frames `3,292,800` to `5,301,360`: higher-amplitude signal (`rms ≈ 5151–10993`, `max = 32767`), corresponding to `240 * 8369 = 2,008,560` frames (24 banks × 10 receiver passes).

#### Technical Analysis

The challenge consists of five sequential layers, each verified cryptographically or algebraically before proceeding to the next:

1. **Chirp-Modulated Register & Reed–Solomon ($\mathbb{F}_{257}$):**
   Each of the 980 pages contains 35 symbols of 96 frames (`3,360` frames/page). Symbols `0..256` are encoded as linear frequency chirps $z[n] = A \exp(i\phi[n])$ with $\phi[n+1]-\phi[n] = \frac{2\pi}{24000}(700 + 320a + 250b\cdot n/96)$ where $\text{symbol} = 17a + b$. Because the initial phase is unknown and quadrature orientation may be conjugated per page, matched-filter correlation magnitude $|\langle z, \text{ref}_{a,b}\rangle|$ against both $z$ and $\overline{z}$ identifies the orientation via the `pilot = 256` symbol. Each page stores a base-257 index (`low + 257 * high`) and 32 evaluations at $x \in [1, 32]$ of a degree-at-most-23 polynomial over $\mathbb{F}_{257}$ with at most 4 altered symbols, which is uniquely decoded via Berlekamp–Welch.

2. **Out-of-Order MIMO Pass Synchronization & Deconvolution:**
   The second region (`3,292,800..5,301,360`) holds 240 passes of `8,369` frames. Each pass has an unknown lag (`0..31`) and one of 8 quadrature wirings (axis swap and independent sign flips). Matching `sync_iq` (11 frames) recovers both lag and wiring; the following 2 frames encode `(bank, receiver)`. Each pass includes 3 replicas of 5-frame impulse responses (`impulse_iq = [2500, 0]`) for 8 sources across tap lags `0, 1, 2`, with at most one damaged replica per `(source, receiver)`. Taking the median across the 3 replicas yields exact 3-tap MIMO channel matrices $M_0, M_1, M_2 \in \mathbb{C}^{10 \times 8}$. Frame-by-frame least squares over the $\ge 8$ non-erased (`!= [32767, 32767]`) receivers, subtracting $M_1 S[n-1] + M_2 S[n-2]$, recovers exact integer-IQ source signals $S_s[n]$ with zero residual.

3. **Warped-Clock Polynomial Frequency Sweeps & Route Checksums:**
   Each source $S_s[n]$ has 4 live segments separated by 3 zero-amplitude gaps. Instantaneous frequency follows $f(u) = P(u) / (1 + \rho_{\text{quarters}} u / 4)$ where $u = x + \text{clock}\cdot x(1-x)/16$, $x = n/8192$, $\text{clock} \in \{-3,\dots,3\}$, and $P(u) = \sum_{k=0}^d c_k u^k$ with $c_k \in 16^k \mathbb{Z}$. Fitting $(16u)^k$ over all `(clock, rho_quarters)` candidates yields exact integer coefficients. Within each bank, exactly 4 pairs of numerators differ by $\pm g \prod (16u - r_j)$ with integer roots in `[1, 15]`, defining directed edges (`source = r_first - 1`, `destination = r_last - 12`, `area_ticks` = $12\sum |\int_{r_j}^{r_{j+1}} D(x)\,dx|$). A depth-first search from `start = 2` (bank 0) to `finish = 1` (bank 23) matching the two modular checksums (`mod 65521 == 18769` and `mod 65519 == 31463`) yields a unique 24-edge route that decrypts `sealed_audit`.

4. **Cross-Bank Phase Audit (Dynamic Programming):**
   `sealed_audit` specifies 113 modular arithmetic constraints (`sum`, `difference`, `product`, `sum_twice`) between pairs of banks with `right_bank - left_bank <= 2`. Minimizing the weighted disagreement (`48`) over the 8 lexicographically sorted numerator equations per bank via dynamic programming (state `(choice[b-1], choice[b])`) yields the optimal sequence and decrypts `sealed_polarity_ledger`.

5. **Subset-Sum Polarity Recovery via LLL:**
   `sealed_polarity_ledger` selects 56 authenticated edge records (3 smallest from banks `0..7`, 2 smallest from banks `8..23`), assigns each a 192-bit weight $w_e$ from the first 24 bytes of `SHA-256(compact_json(e))`, and provides the exact 196-bit target sum `69752255953940420707029292134640983032037590546727247913773` of $\sum b_e w_e$ for $b_e \in \{0, 1\}$. Because the density $56 / 192 \approx 0.29$ is well below the CJLOSS threshold, LLL lattice reduction on the $57 \times 58$ CJLOSS matrix recovers the exact binary polarity vector, which decrypts `final_envelope`.

*(Note on tooling during step 5: `sympy.Matrix.lll()` raised an `AssertionError` on 192-bit weights due to internal precision handling, so an incremental high-precision LLL implementation using `mpmath` with `N_scale = 1024` was used instead.)*

#### Solution Walkthrough

1. **Extract the archive and inspect the WAV structure and `MRCY` RIFF chunk.**
   ```bash
   mkdir -p mercy && tar -tzvf /home/gulshan/.gemini/antigravity/brain/25bbe6da-73d4-4024-9cf0-f20615b9690c/.user_uploaded/media_1798298015932_a388ea42.gz && tar -xzvf /home/gulshan/.gemini/antigravity/brain/25bbe6da-73d4-4024-9cf0-f20615b9690c/.user_uploaded/media_1798298015932_a388ea42.gz -C mercy && ls -la mercy
   ```
   Inspecting the RIFF chunks with Python revealed the `MRCY` chunk containing the register parameters (`sample_rate: 24000`, `symbol_frames: 96`, `symbols_per_page: 35`, `page_count: 980`, `field: 257`, `compressed_bytes: 23514`, `capture_offset_frames: 3292800`).

2. **Demodulate the 980 pages and decode the zlib-compressed archive metadata.**
   Running `python3 mercy/decode_pages.py` correlated all 980 pages against the 257 chirp templates, repaired up to 4 errors per page via Berlekamp–Welch over $\mathbb{F}_{257}$, and decompressed `mercy/decoded_payload.bin`:
   ```text
   Decoded 980 pages! total_errs=2472, max_errs=4
   Decompressed 39314 bytes!
   ```

3. **Synchronize, calibrate, and deconvolve all 240 MIMO passes.**
   Running `python3 mercy/solve_mimo.py` recovered the wiring, lag, `(bank, receiver)` address, and 3-tap channel matrices for all 240 passes, then solved for the 8 integer-IQ source signals per bank (`mercy/sources.npy`):
   ```text
   All 240 passes (24 banks x 10 receivers) synced and calibrated!
     Bank 5 done, max_resid so far = 0.000000e+00
     Bank 11 done, max_resid so far = 0.000000e+00
     Bank 17 done, max_resid so far = 0.000000e+00
     Bank 23 done, max_resid so far = 0.000000e+00
   All 24 banks deconvolved! Overall max_resid = 0.000000e+00
   ```

4. **Recover polynomial numerators, verify intersection pairs, and decrypt `sealed_audit`.**
   `python3 mercy/recover_polys.py` verified that every bank's lattice-quantized polynomials matched `max_dev <= 0.010` and produced exactly 4 valid intersection pairs. Running `python3 mercy/solve_route.py` found the unique route from `start = 2` to `finish = 1` and decrypted `sealed_audit` (`mercy/audit.json`):
   ```text
   Found 1 valid route(s)!
   Solution 0: sha256=f169778fc446cb6a0afe4dca416fe79f2cbda036ba044d6dc52847eaec2d8007 (match=True)
   ```

5. **Solve the cross-bank phase audit DP and decrypt `sealed_polarity_ledger`.**
   Running `python3 mercy/solve_audit.py` found the optimal equation index per bank with weighted disagreement `48` and decrypted `sealed_polarity_ledger`:
   ```text
   max bank span in audit rows: 2
   Best weighted disagreement: 48 (expected 48)
   Best sequence: (6, 7, 1, 5, 4, 5, 2, 4, 7, 6, 3, 6, 7, 0, 7, 3, 4, 0, 1, 0, 1, 1, 0, 7)
   Ledger sha256=4991766f21839767dc3f7f592b8e8843f1768a59778440513f51e7fd5d0aee59 (match=True)
   ```

6. **Solve the 56-item subset-sum via LLL and decrypt `final_envelope`.**
   After exporting the 56 edge records and weights to `mercy/subset.json`, running `python3 mercy/solve_final.py` (`mpmath` LLL with `delta=0.75, dps=70, N_scale=1024`) recovered the polarity bits and decrypted the flag:
   ```text
   Bits: 11010110001111100011010011001010111010000010001010001011
   Final sha256=6f59be620a25ce6648410557097a06d1c402785a7826034feb74a1e996e432e5 (match=True)
   FLAG: BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
   ```

#### Solution Script / Proof of Concept

- **Stage 1 (`mercy/decode_pages.py`):** Chirp demodulation and Berlekamp–Welch decoding over $\mathbb{F}_{257}$.
- **Stage 2 (`mercy/solve_mimo.py`):** Pass synchronization, wiring/lag recovery, median calibration, and MIMO deconvolution.
- **Stage 3 (`mercy/recover_polys.py` & `mercy/solve_route.py`):** Clock/denominator search, polynomial recovery, intersection-pair matching, route DFS, and `sealed_audit` decryption.
- **Stage 4 (`mercy/solve_audit.py`):** Cross-bank DP solver and `sealed_polarity_ledger` decryption.
- **Stage 5 (`mercy/solve_final.py`):** `mpmath` LLL subset-sum solver and `final_envelope` decryption:

```python
import json
import hmac
import hashlib
import mpmath as mp

def lll_mpmath(B_int, delta=0.75, dps=70):
    mp.mp.dps = dps
    m = len(B_int)
    n = len(B_int[0])
    B = [list(row) for row in B_int]
    ortho = [[mp.mpf(0)] * n for _ in range(m)]
    mu = [[mp.mpf(0)] * m for _ in range(m)]
    norm2 = [mp.mpf(0)] * m

    def dot(u, v):
        return sum(a * b for a, b in zip(u, v))

    def gs_row(i):
        v = [mp.mpf(x) for x in B[i]]
        for j in range(i):
            mu[i][j] = dot(v, ortho[j]) / norm2[j]
            v = [v[c] - mu[i][j] * ortho[j][c] for c in range(n)]
        ortho[i] = v
        norm2[i] = dot(v, v)

    for i in range(m):
        gs_row(i)

    k = 1
    d_mp = mp.mpf(delta)
    while k < m:
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                q = int(mp.nint(mu[k][j]))
                if q != 0:
                    B[k] = [B[k][c] - q * B[j][c] for c in range(n)]
                    gs_row(k)
        if norm2[k] >= (d_mp - mu[k][k-1]**2) * norm2[k-1]:
            k += 1
        else:
            B[k], B[k-1] = B[k-1], B[k]
            gs_row(k - 1)
            gs_row(k)
            k = max(k - 1, 1)
        if k < m:
            gs_row(k)
    return B

def main():
    with open('mercy/subset.json') as f:
        d = json.load(f)
    weights = d['weights']
    target = d['target']
    entries = d['entries']
    n = len(weights)

    N_scale = 1024
    rows_m = []
    for i in range(n):
        row = [0] * (n + 2)
        row[i] = 2
        row[n] = N_scale * weights[i]
        rows_m.append(row)
    last = [1] * (n + 2)
    last[n] = N_scale * target
    last[n + 1] = 1
    rows_m.append(last)

    L = lll_mpmath(rows_m, delta=0.75, dps=70)

    sol_bits = None
    for row in L:
        if row[n] == 0 and abs(row[n + 1]) == 1:
            for sgn in (1, -1):
                cand = [(1 - sgn * row[i]) // 2 for i in range(n)]
                if all(x in (0, 1) for x in cand):
                    if sum(c * w for c, w in zip(cand, weights)) == target:
                        sol_bits = cand
                        break
            if sol_bits is not None:
                break

    assert sol_bits is not None, "Subset sum solution not found!"
    print("Bits:", "".join(map(str, sol_bits)))

    final_entries = []
    for e, bit in zip(entries, sol_bits):
        e2 = list(e)
        if bit == 1:
            e2[3], e2[4] = e2[4], e2[3]
        final_entries.append(e2)

    mat = json.dumps(final_entries, separators=(',', ':')).encode('ascii')
    key = hashlib.sha256(mat).digest()
    ct = bytes.fromhex("be764b7ebdb3b0ddbef7ab575c671ba542c58a69da32fd88de350e1b66c7444f859062fe064a4990ca755c3913498842f0147d")
    expected_sha = "6f59be620a25ce6648410557097a06d1c402785a7826034feb74a1e996e432e5"
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hmac.new(key, ctr.to_bytes(4, 'big'), hashlib.sha256).digest())
        ctr += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    sha = hashlib.sha256(pt).hexdigest()
    print(f"Final sha256={sha} (match={sha == expected_sha})")
    print("FLAG:", pt.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    main()
```

#### Result

Every intermediate and final cryptographic envelope matched its embedded SHA-256 digest:
- `sealed_audit`: `f169778fc446cb6a0afe4dca416fe79f2cbda036ba044d6dc52847eaec2d8007` (`match=True`)
- `sealed_polarity_ledger`: `4991766f21839767dc3f7f592b8e8843f1768a59778440513f51e7fd5d0aee59` (`match=True`)
- `final_envelope`: `6f59be620a25ce6648410557097a06d1c402785a7826034feb74a1e996e432e5` (`match=True`)

*(Note: No platform submission acceptance confirmation is present in this conversation.)*

**Flag:**

`BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}`

---

## C. Missing Information

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Not attached or present in the workspace/uploaded files, so formatting followed the structure specified in Section 3 of the prompt.
2. **Official Platform Category Tag:** The original challenge prompt did not specify the platform category name (only title, `150` points, author `jasuskixd`, description, and flag format).
3. **Platform Submission Confirmation:** No screenshot or message confirming flag acceptance on the CTF platform is present in this conversation.
4. **Original `@drive:` Link/ID:** The `@drive:` reference in the initial prompt had no URL or ID; the challenge archive was provided directly as an uploaded file (`Mercys_Last_Resonance.wav.tar.gz`).
