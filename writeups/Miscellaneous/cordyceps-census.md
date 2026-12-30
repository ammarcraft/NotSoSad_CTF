# Cordyceps Census

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** GF(2) / Linear Algebra, DSP / Audio

## Challenge Description
> Byte-level inspection of Cordyceps_Census.csv confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF sequences, zero null/empty columns, and zero non-ASCII or zero-width Unicode...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/Miscellaneous/cordyceps-census/Cordyceps_Census.csv)

## Triage & Core Vulnerability Summary
Byte-level inspection of `Cordyceps_Census.csv` confirms a clean 1,779,901-byte UTF-8 file without BOM, with pure LF line endings (253 LF characters, trailing LF present), zero CRLF sequences, zero null/empty columns, and zero non-ASCII or zero-width Unicode characters. The 253 total rows consist of the 3-column header (`type, index, value`) followed by 252 data rows partitioned into four record types: 9 Sudoku grid rows, 57 glyph selectors, archive parameters, and 55 chained stage entries.

**Core Mechanism:** Solving the standard 9×9 Sudoku grid via backtracking assigns a unique digit 1–9 to every cell `(r, c)`. The 57 glyph selectors index into that solved grid to recover the initial dispatch string, which seeds a 55-stage SHAKE256-chained archive decrypted sequentially to reveal the final flag.

## Chronological Investigation & Execution
### Step 1: CSV Integrity Triage & Pipeline Architecture
Validate encoding, line endings, and record partitioning of `Cordyceps_Census.csv` before decoding. The diagram below illustrates the full reconstructed pipeline from CSV triage through Sudoku dispatch recovery and the 55-stage SHAKE256 archive chain.

- Screenshot: Figure 6.1 — Reconstructed Pipeline (Not a Live Capture): CSV Triage, Sudoku Dispatch & 55-Stage SHAKE256 Chain (`./evidence/cordyceps-census/01-pipeline-diagram.png`)

### Step 2: Sudoku Dispatch, 55-Stage SHAKE256 Chain & Verification
Solve the 9×9 Sudoku grid in `solve_initial_dispatch()` via backtracking, map all 57 glyph selectors to form the initial dispatch, and sequentially decrypt all 55 chained stages to recover and confirm the flag.

- Screenshot: Figure 6.2 — User-Provided Verification Screenshot showing the confirmed flag (`./evidence/cordyceps-census/02-flag-verification.png`)

## Verified Flag
```text
BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}
```

## Takeaway
Systematic Miscellaneous analysis and verification resolved Cordyceps Census.
