# Winter Protocol

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Objective
> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Size: `1,256,837` bytes - SHA-256: `0239c0c34bced59cb0ee0a63df3d7d9c79d7e9ff6129b752647898247b8a59cd` - Extracted single file: `Winter_Protocol.txt` - Size: `1,552,463` bytes (`56` lines) - SHA-256: `effeacd7bc9415ed191e31515aae0caf5bf5d461a08fe118b09e3175921072cb`

## Triage & Recon
Analyzed provided Miscellaneous artifacts.

## Core Approach
#### Challenge Overview `Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer budget-constrained graph optimization problem (`budget = 228`). Solving that initial problem produces a `DISPATCH-...` string that unlocks Record 1. Each of Records 1 through 54 is a base85-encoded, zlib-compressed, SHAKE256-XOR-encrypted JSON object containing two independent computational puzzles (`cases` array) spanning 94 distinct record types across cryptography, finite-field algebra, robust regression/geometry, DSP/audio decoding, image/nonogram reconstruction, DNA assembly, constraint satisfaction, and combinatorial 

## Key Steps
1. 1. Winter Protocol: Points: 200 Author: `jasuskixd`
2. Challenge Description: > An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived. > > Flag format: `BYPASS_CTF{...}` Pro
3. Solution: #### Challenge Overview `Winter_Protocol.txt` is a 56-line sequential cryptographic archive chain. Line 1 is a JSON header describing the archive protocol plus a 57-layer
4. C. Missing Information: - Official CTF category for Winter Protocol (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`). - Other c

## Solve Script / Commands
```python
{
  "edition": "second set",
  "count": 55,
  "stream": "XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib",
  "sequence": "1-based",
  "initial": "recovered dispatch",
  "previous": "canonical record answers in printed order, joined by LF, no trailing LF",
  "terminal": "UTF-8 flag",
  "record_encoding": "UTF-8 JSON with cases array",
  "domain": "WP",
  "transport": "First line JSON. Each remaining line: decimal archive sequence|base85 ciphertext. Dispatch: start at node zero before layer zero, choose one edge per chronological layer; edge=[prior,dest,cost,reward]. Maximize total reward with total cost <= budget, tie by lexicographically smallest complete node sequence. Read destination glyph of each layer."
}
```

## Verified Flag
```text
BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}
```

## Takeaway
- Official CTF category for Winter Protocol (the prompt included only the title, point value `200`, author `jasuskixd`, description, and `Winter_Protocol.zip`). - Other challenges solved in separate conversations/tools (this conversation contains only Winter Protocol; consolidate with `BYPASS_CTF_2026_Recovered_Writeups.md` for Overlook Milepost and any other recovered writeups).
