# BYPASS CTF 2026 (Online Round) — Recovered Technical Writeups

> **Documentation Scope:** Recovered strictly from the available conversation history, solver scripts, and recorded terminal outputs. No competition platform submission confirmation is present in the conversation, and no live challenge infrastructure was accessed.

---

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
|---|---|---|---|---|
| Marlene's Ledger | Cryptography *(category label not explicitly stated in original prompt)* | Solved — Complete Documentation | Yes (`BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}`) | Exact calibration token, all 24 SHA-256-verified decrypted pages, solver scripts, and terminal outputs (Note 5 full 1755-char answer string was passed in-memory and not printed verbatim to stdout) |

---

## B. Category-wise Technical Writeups

# Cryptography

## 1. Marlene's Ledger

- **Author:** `jasuskixd`
- **Points:** `100`
- **Category:** Cryptography *(not explicitly labeled in the prompt; inferred from challenge content)*

### Challenge Description

> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**
- Inline JSON payload (`"title": "Marlene's Ledger"`) containing:
  - `calibration`: four mathematical recovery tasks (finite-field linear system with erasures, corrupted polynomial over $\mathbb{F}_{65537}$, Chinese Remainder Theorem, and subset power-sum moments over $\mathbb{F}_{257}$).
  - `token`: specification to hash the compact ASCII JSON array of the four calibration answers with SHA-256 (lowercase hex).
  - `notebook`: `format: "sealed field notes"`, `salt: "346bd15ff5bc0cbaf0a497a99a4772e8"`, decryption rule, and 24 `pages` (`number`, base64 `body`, and plaintext `sha256`).
- No external filenames or URLs were provided.

### Solution

#### Challenge Overview

The challenge is a sequential chain of 1 calibration stage plus 23 mathematical/cryptographic field notes guarding a 24th final page containing the flag. Every page is encrypted with a keystream derived from the exact canonical answer of the preceding record. Because each decrypted page is validated against its declared SHA-256 digest before advancing, any error immediately halts the chain and every solved step is cryptographically verified.

#### Tools Used

- **Python 3** (standard library only):
  - `json`, `hashlib`, `hmac`, `base64`, `zlib`, `struct`
  - `random`, `itertools.combinations`, `collections.Counter`
- Intermediate workspace files created in the scratch directory: `ledger.json`, `ledger_util.py`, `solve_cal.py`, and `solve_n1.py` through `solve_n23.py`.

#### Initial Observations

- Each page `n` (1-based) is decrypted via:
  1. `key = SHA256(UTF-8(previous_answer) || bytes.fromhex("346bd15ff5bc0cbaf0a497a99a4772e8"))`
  2. Keystream blocks: `HMAC-SHA256(key, uint16be(n) || uint32be(counter))` starting at `counter = 0`
  3. XOR the keystream against the base64-decoded `body`
  4. `zlib.decompress(...)` and verify the output SHA-256 against `page["sha256"]`
- For page 1, `previous_answer` is the SHA-256 hex digest of the compact ASCII JSON array of the four calibration answers. For pages 2–24, `previous_answer` is the exact canonical answer string from the preceding note with no trailing newline.
- All base64 bodies except page 1 had length divisible by 4. Page 1 had length `2335` (`2335 % 4 == 3`) and ended in `LpdBY/`.

#### Technical Analysis

Every puzzle in the chain is a classic algebraic, coding-theoretic, or symmetric-cryptanalysis problem with small-to-moderate parameters:

- **Faulty linear systems over $\mathbb{F}_p$, $\mathbb{F}_2$, $\mathbb{F}_{2^8}$, and $\mathbb{Z}$**: Solved cleanly with randomized consensus (RANSAC) using minimal full-rank subsets, followed by verification against exact fault counts.
- **Faulty polynomials over $\mathbb{F}_{p}$**: Solved directly with Berlekamp–Welch decoding (finding $N(x)$ and monic error locator $E(x)$ with $N(x_i) = y_i E(x_i)$ and dividing $Q = N / E$).
- **Modular reconstruction (CRT)**: Recovered via standard Chinese Remainder Theorem, combined with brute-force subset selection or SHA-256 verification when channels contain faults.
- **Discrete logarithm, factorization, and combinatorics**: Small parameters allowed direct lookup tables ($\mathbb{F}_{65537}^*$), Cantor–Zassenhaus factorization ($\mathbb{F}_{1000003}[x]$), weighted CYK dynamic programming, constraint propagation on prefix-free codes, and $17+17$ meet-in-the-middle search.

**Important anomaly resolved during Page 1 decryption:**  
Appending `=` to Page 1's base64 body produced a valid zlib header (`78da75586b73d436`), confirming the calibration token was correct, but decompression failed at compressed byte `348` (`invalid distance too far back`). Testing single-character base64 insertions located a missing `'0'` at index `461` (`cand = body[:461] + '0' + body[461:]`). Restoring that character produced valid JSON matching the declared SHA-256 digest (`83896d40d3dc7eb4afc24fd5c6eb914f69da4f698887ed57b725e3c7262a8896`).

#### Solution Walkthrough

##### Step 1: Solve the Calibration Stage and Derive the Native Token

1. **Linear register ($\mathbb{F}_{257}$):** For each of the 4 outputs, discarded `null` erasures and solved the overdetermined linear system over $\mathbb{F}_{257}$ via Gaussian elimination:
   ```text
   [[97, 131, 32, 256, 22, 196], [122, 197, 201, 254, 231, 184], [20, 11, 114, 253, 60, 250], [134, 251, 138, 8, 246, 208]]
   ```
2. **Damaged polynomial ($\mathbb{F}_{65537}$, degree bound `6`, `5` corrupt rows):** Applied Berlekamp–Welch decoding over the 18 `[x, y]` points:
   ```text
   [[56577, 2498, 16265, 103, 62389, 62203, 61280], [4, 6, 8, 12, 13]]
   ```
3. **Residue seal (CRT):** Combined residues `[68, 38, 95, 22, 53]` modulo `[101, 103, 107, 109, 113]`:
   ```text
   12888184656
   ```
4. **Subset moments ($\mathbb{F}_{257}$):** Enumerated all $\binom{12}{6} = 924$ subsets of size 6 and matched all power sums $k = 1 \dots 6$:
   ```text
   [0, 1, 2, 3, 10, 11]
   ```
5. Serialized the compact ASCII JSON array and computed its SHA-256 digest:
   ```text
   Compact: [[[97,131,32,256,22,196],[122,197,201,254,231,184],[20,11,114,253,60,250],[134,251,138,8,246,208]],[[56577,2498,16265,103,62389,62203,61280],[4,6,8,12,13]],12888184656,[0,1,2,3,10,11]]
   Token:   f7ddea4dabbab952353ab272d44057c3f9c67275041c56f4ec23fd01524f3cc2
   ```

##### Step 2: Recover and Verify Page 1 Base64 Framing

1. Running `solve_cal.py` initially raised `binascii.Error: Incorrect padding` on Page 1.
2. Checking lengths of all 24 pages showed only Page 1 had length not divisible by 4 (`2335`, ending in `LpdBY/`).
3. Padding Page 1 with `=` yielded a valid zlib prefix (`78da75586b73d436`) but failed at compressed byte `348` (`~b64 index 464`), after partially inflating:
   `{"note":1,"description":"A fictional six-channel encoder works over the field on the calibration card...`
4. Brute-forcing single base64 character insertion across indices `340..469` found an exact SHA-256 match at `k=461, ch=0`.
5. This patch was integrated into `ledger_util.py`, enabling seamless sequential decryption of Notes 1–24.

##### Step 3: Solve Notes 1 through 23 Sequentially

Each note below was decrypted using the preceding answer, solved with a dedicated script (`solve_n1.py`–`solve_n23.py`), verified against its internal checksum/SHA-256 (when provided), and confirmed by successfully decrypting and SHA-256-verifying the subsequent page.

| Note | Problem Summary | Solving Technique | Key Recovered Result / Output |
|---|---|---|---|
| **1** | 6-channel permuted affine encoder over $\mathbb{F}_{31}$ with 3 label faults, 9 sample faults, and CBC-like chaining | Majority vote on `channel_labels` → perm `(5, 3, 2, 1, 4, 0)`; RANSAC on 7-row subsets; inverted affine map & unchained feedback; CRC-32 `527116268` matched | `J52ZABIUTI4SH3SRSNDIXLZW6APPWUL45NX2LINI52TDRJ3D4V6S4SOXDSAPGZMAGDFUH3VBY4QXV4\|K05,K10,K18,K23,K25,K26,K27,K30,K35` |
| **2** | Order-11 linear recurrence over $\mathbb{F}_{65537}$, 70 traces, 1 altered post-seed value per trace | RANSAC on index `11` (`60/70` inliers); verified all 70 traces had exactly 1 altered post-seed value; forecast 32 steps | `11557,57936,22014,45240,426,6567,16089,56709,43601,38229,41496\|47635,55411,14634,17761,20588,8200,59106,38634,13488,20767,7879,15142,20657,11742,39286,57646,23498,33528,27773,8664,36449,3714,47042,48421,4960,39042,51516,2839,59979,61980,40492,24010` |
| **3** | 20-bit invertible affine map over $\mathbb{F}_2$ with sparse output bit faults (`max_faults_per_output_bit = 9`) | RANSAC per output bit over 21-row subsets (95 traces), inverted $20 \times 20$ matrix over $\mathbb{F}_2$, decrypted 47 blocks | `030e6,b562f,f490b,4bbd6,6591c,b6696,49f38,b903f,401e6,32898,414e8,013a6,a2fe2,34849,a63b2,67038,a702f,e835f,53b75,21728,b3b40,1e8f6,18530,91c43,53530,efe13,6ccea,cd6df,0e019,0d01c,4e2df,8c72a,94958,8768b,46cc0,0c7e4,07076,8e5d1,23cfa,66995,d749e,936a3,7c7b7,fdec2,18c0e,b6278,e2ea2` |
| **4** | Unknown prime `p`, affine tag relabeling `(gain, bias)`, and unordered pairs `{P(x), Q(x)}` of degree `8` with `8` corrupt rows | Filtered primes in `prime_interval` (`p = 65539`, 5 register faults); majority slope/intercept (`gain = 23288, bias = 11866`); Berlekamp–Welch on $S = P+Q$ (deg 8) and $R = PQ$ (deg 16); polynomial sqrt of $S^2 - 4R$ from leading term down | `65539,23288,11866\|1461,40302,20371,29584,41839,47409,13617,56460,52027\|9073,23919,21017,52733,38655,47697,33716,53582,30500\|306,16332,19800,23604,25001,56328,57858,61076` |
| **5** | 55-node complete graph of phase differences mod `257`, anchored at `['R00', 214]`, `260` altered edges | Triangle-consensus majority voting across `(a, c, b)` paths to recover all clean pairwise differences and flag exactly `260/1485` altered edges | Full canonical string length: `1755` characters *(exact full string was passed in-memory to decrypt Note 6; not printed verbatim to stdout)* |
| **6** | Modular clock bank reporting `(gain*x + bias) mod p` with 2 faults per channel and 5 corrupt capture channels ($x < 2^{150}$) | Majority-pair affine recovery per channel; random 15-of-24-channel CRT subsets checked against target SHA-256 (found in 381 trials) | `1233340750076291987966686893235735894481165963\|C02,C11,C15,C18,C22` |
| **7** | Weighted binary grammar parsing over 22 terminals, 4 nonterminals (`A..D`), 47 rules, root `A` | Weighted CYK DP minimizing `(cost, serialized_tree)` for lexicographical tie-breaking | `96\|A(A(A(D(B(C(2),B(0)),D(B(0),D(B(1),D(B(C(2),B(D(3),D(B(1),D(B(0),D(3))))),D(B(1),D(3)))))),B(1)),D(B(0),D(B(C(2),B(1)),D(B(D(2),C(2)),D(3))))),D(B(1),D(B(0),D(B(1),D(0)))))` |
| **8** | Triangular 24-bit map: $y_i = x_i \oplus c_i \oplus L_i(x_{<i}) \oplus (x_a \land x_b)$ | Tested all $\binom{i}{2}$ quadratic pairs per bit, solved GF(2) linear system against 360 probes, inverted bit-by-bit; SHA-256 matched | `QYJGNS8E7GC9CBE5KPZVDLN9WBQZ6QW3` |
| **9** | 34-bit vector with 15 set bits matching weighted sum `8127537494` and cubed 1-based index sum `163299` | $17+17$ meet-in-the-middle hash table on `(count, sum, check)` (131,054 left keys); SHA-256 matched | `0,3,4,6,8,9,11,12,16,19,22,29,30,32,33` |
| **10** | Stateful periodic stream `c[i] = m[i] + k[i mod period] + a*c[i-1] mod 251`, `period` in `5..10`, shared `IV` | Exhaustive scan over `(period, a)` with mode voting for `k[r]` and `IV` → `period=10, a=92, errs=2, iv=233 (9/9)`; SHA-256 matched | `4RFGTFMLU399BCDMNE6AL95AQ2SAKLAM` |
| **11** | 2-round 4-bit nibble Feistel: $L' = L \oplus F(R)$, $R' = R \oplus G(L')$ | Direct recovery of $F(R) = L \oplus L'$ and $G(L') = R \oplus R'$ (`swap=False`, both 16/16 unambiguous); SHA-256 matched | `9B9DUXE64WBWHG3KSMB6YK9XE75WHTRY` |
| **12** | 7 tables of 18 linear congruences in 5 integers, 3 false rows per table | RANSAC per table (5-row subsets), then CRT across all 7 prime moduli; SHA-256 matched | `362103544,486938205,796808472,531808364,346012095` |
| **13** | Stateful affine cipher over $\mathbb{F}_{257}$: $y = ax+b+S$, $S \leftarrow 3S+5x+y$ | Tracked symbolic coefficients of $S$ in `(a, b, S0)` and solved linear system → `a=91, b=117, S0=116`; SHA-256 matched | `FXDV2WFPZK2VNPKBS876TW3CQZLLQWM4` |
| **14** | Monic degree-9 splitting polynomial over $\mathbb{F}_{257}$, 5 false evaluations | Berlekamp–Welch decoding on 27 points, evaluated at all 257 field elements to collect 9 roots; SHA-256 matched | `11,28,30,45,101,108,112,159,215` |
| **15** | Invertible 7×7 affine map over $\mathbb{F}_{2^8}$ (`x^8+x^4+x^3+x+1`), 11 probes with 1 false cell | RANSAC per output coordinate over 8-probe subsets (41 probes); verified `11/41` bad probes; inverted matrix over $\mathbb{F}_{2^8}$; SHA-256 matched | `RQX5CLQP22EENQZDNSAP2SWPQWWSLTAS5VJBKHY5EK7UTXJB` |
| **16** | Order-9 recurrence over $\mathbb{F}_{257}$, 11 authentic / 4 false streams, last 24 of 120 values given | Solved recurrence per stream, took majority `(39,75,119,53,35,28,256,130,248)` (`11/15`), ran backward to index `0`; SHA-256 matched | `44,179,243,189,146,157,39,112,6` |
| **17** | Prefix-free variable-length code (len 2–4, 32 symbols), 224 3-symbol examples without boundaries | Iterative constraint propagation + prefix-free pruning (32/32 solved); greedy decode of 140 symbols; CRC-32 `3416122008` matched | `4DHLQBR5WTQ6KUMP8CTUGU8BVQSNDBR7B26XCV49E9FLR2C8GCZM4XCEPEZVD7YJC4W2EJRKRZ4VLLTZYBPHKYR5ZA2UU7ZHBVC8GAXVGEY423ZA5SGRT2T3WV9JMJ6KNA4JCDLXCFFA\|qhh,xc,bhqx,ua,rgds,bedf,bb,dh,chk,fhak,ss,qed,ugf,zv,cqbz,dn,rknt,uv,kuxg,uuam,fcxd,yrd,wzte,zca,kt,akgb,ckdw,cekk,ggs,ywsz,hk,wjv` |
| **18** | Integer affine model (intercept + 6 linear + 1 interaction $x_a x_b$), bound `15`, 14 corrupt rows | Tested all $\binom{6}{2}=15$ pairs with RANSAC mod $10^9+7$; found `(0,3)` and signed coeffs `[13,0,13,-8,9,1,6,-4]` with 14 bad rows | `0,3\|13,0,13,-8,9,1,6,-4\|I01,I02,I03,I04,I06,I07,I16,I23,I28,I32,I33,I35,I39,I41` |
| **19** | 13×13 binary image with 63 missing cells and 104 trusted XOR parity equations | Gaussian elimination over $\mathbb{F}_2$ for 63 unknowns; CRC-32 `1203952061` matched | `0110000011101000010100011100010010111101100011101000111100110010101001001110011101100101001111110010111001101101111001101110111100011110001101010010101010110001110000011` |
| **20** | 8-channel discrete log / RSA-like exponent mod `65537` with base `3` | Built full 65,536-entry dlog table for generator `3`, inverted odd exponents mod `65536`, decrypted 32 ASCII bytes; SHA-256 matched | `RAHS2F5YBAKMM8D2P8377C4XMUZSH5BK` |
| **21** | 12 rows mod `1009..1069` with root sum/product, quadratic tag, and cubic tag ($x < 2^{105}$) | Exhaustive per-prime residue check (unique `v` per row) + CRT; SHA-256 matched | `36233971877203104693602698051923` |
| **22** | Monic degree-9 polynomial splitting over $\mathbb{F}_{1000003}$ | Cantor–Zassenhaus root finding; SHA-256 matched | `3565,108459,400716,414503,537598,692667,724716,814042,943882` |
| **23** | 32-bit affine map (permuted bit $\oplus$ common parity $\oplus$ constant), `17/100` single-bit faults | RANSAC per output bit over 33-probe subsets over $\mathbb{F}_2$; verified `17/100` bad probes; inverted $32 \times 32$ matrix; decrypted 12 little-endian 32-bit words; SHA-256 matched | `KRKP5X477YEB2SWGB23BYDUQUNY4TSU5RATZ6J5AZKXCDW4M` |

##### Step 4: Decrypt Page 24 (Final Flag)

Using Note 23's exact canonical answer (`KRKP5X477YEB2SWGB23BYDUQUNY4TSU5RATZ6J5AZKXCDW4M`) to decrypt page 24 via `solve_n23.py`, inflating the zlib payload, and checking its SHA-256 digest (`0354c69f5071b4cb88e4dded8763e797643df46288837a27d97fbec54a9a8e66`) produced the literal flag:

```text
Bad probes: 17/100
ANSWER 23: KRKP5X477YEB2SWGB23BYDUQUNY4TSU5RATZ6J5AZKXCDW4M

=== FLAG (PAGE 24) ===
BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}
```

#### Solution Script / Proof of Concept

Core decryption helper from `ledger_util.py`:

```python
import json, hashlib, hmac, base64, zlib, struct

def decrypt_page(n, prev_answer, data, salt_bytes):
    page = data['notebook']['pages'][n - 1]
    assert page['number'] == n
    key = hashlib.sha256(prev_answer.encode('utf-8') + salt_bytes).digest()
    ct = base64.b64decode(page['body'])
    ks = bytearray()
    c = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack('>HI', n, c), hashlib.sha256).digest())
        c += 1
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(pt_comp)
    assert hashlib.sha256(pt).hexdigest() == page['sha256']
    return pt.decode('utf-8')
```

Final decryption step from `solve_n23.py`:

```python
page = DATA['notebook']['pages'][23]
assert page['number'] == 24
key = hashlib.sha256(ans23.encode('utf-8') + SALT).digest()
ct = base64.b64decode(page['body'])
ks = bytearray()
c = 0
while len(ks) < len(ct):
    ks.extend(hmac.new(key, struct.pack('>HI', 24, c), hashlib.sha256).digest())
    c += 1
pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
assert hashlib.sha256(pt).hexdigest() == page['sha256']
print(pt.decode('utf-8'))
```

Commands executed to run each stage:

```bash
python3 /home/gulshan/.gemini/antigravity/brain/f9bd291e-6a0c-4f51-b9cd-2c447f1f1beb/scratch/solve_cal.py
python3 /home/gulshan/.gemini/antigravity/brain/f9bd291e-6a0c-4f51-b9cd-2c447f1f1beb/scratch/solve_n1.py
# ... sequentially through ...
python3 /home/gulshan/.gemini/antigravity/brain/f9bd291e-6a0c-4f51-b9cd-2c447f1f1beb/scratch/solve_n23.py
```

#### Result

All 24 pages of the notebook were decrypted sequentially with every page passing its declared SHA-256 integrity check. Decrypting Page 24 yielded the exact flag string matching the required `BYPASS_CTF{...}` format. No platform submission confirmation is available in this conversation.

**Flag:**

`BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}`

---

## C. Missing Information

The following items are not available in the recovered conversation/environment and should be verified or supplied manually if needed for the final team submission:

1. **Reference PDF (`BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`):** Referenced in the prompt, but not attached or present in the accessible workspace during writeup generation. The writeup follows the exact structure specified in the prompt instead.
2. **Official Challenge Category Label:** The original prompt for *Marlene's Ledger* did not include an explicit category name (listed here as `Cryptography` based on content).
3. **Original Challenge Attachment Filename:** The JSON payload was pasted directly into the chat prompt; no original `.json` filename or download URL was recorded.
4. **Full Verbatim Note 5 Answer String:** `solve_n5.py` printed only `ANSWER 5 (len): 1755` and passed the full string directly into `decrypt_page(6, ans5)`. If the exact 1,755-character string is needed for archival appendices, re-run `solve_n5.py` against the original `ledger.json`.
5. **Workspace Directory Availability:** After a server restart, `/home/gulshan/Downloads/ctf/Shifting Transition` was no longer present, so the exported Markdown file was saved to the conversation artifact directory instead.
6. **Screenshots:** No screenshots exist in this conversation; all evidence consists of recorded script outputs and SHA-256-verified plaintexts.
7. **Platform Acceptance Proof:** No confirmation screenshot or message from the BYPASS CTF 2026 platform is present in the conversation history.
