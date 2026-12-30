# Ferrite Cathedral

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 250
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Objective
> Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned. > Flag format: `BYPASS_CTF{...}` Provided Resources: - `Ferrite_Cathedral.zip` (826.5 KB), containing a single file: `Ferrite_Cathedral.json` (1,490,447 bytes). (The exact platform category label and challenge URL were not included in the conversation.)

## Triage & Recon
Analyzed provided Cryptography artifacts.

## Core Approach
#### Challenge Overview `Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archive. Each archive entry is decrypted by XORing its hex-encoded ciphertext with a `SHAKE256` keystream keyed by the domain string `"FC"`, the 1-based big-endian 32-bit sequence number, and the UTF-8 canonical answer from the previous stage, then inflating the result with `zlib`. Entries 1 through 60 are JSON folios, each containing two independent cryptograms/puzzles (120 total instances across 74 distinct record types). Entry 61 decrypts directly to the UTF-8 flag. #### Tools Used - Linux `bash` shell utilities: `ls`, `mkdir`

## Key Steps
1. Challenge Description: > Ferrite Cathedral (250 pts) > Author: `jasuskixd` > Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never re
2. Solution: #### Challenge Overview `Ferrite_Cathedral.json` encodes an initial noisy polynomial-based dispatch recovery problem followed by a 61-entry sequential cryptographic archi
3. C. Missing Information: - Official platform category label for `Ferrite Cathedral` (the prompt did not include a category header). - Live challenge URL (none was provided; the challenge was supp

## Solve Script / Commands
```python
import json, hashlib, struct, zlib

with open("Ferrite_Cathedral/Ferrite_Cathedral.json") as f:
    DATA = json.load(f)

ENTRIES = DATA["archive"]["entries"]
DISPATCH = "DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2"

def decrypt_entry(seq, prev):
    ct = bytes.fromhex(ENTRIES[seq - 1])
    ks = hashlib.shake_256(b"FC" + struct.pack(">I", seq) + prev.encode("utf-8")).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return json.loads(zlib.decompress(pt).decode("utf-8"))
```

## Verified Flag
```text
BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
```

## Takeaway
- Official platform category label for `Ferrite Cathedral` (the prompt did not include a category header). - Live challenge URL (none was provided; the challenge was supplied as a local ZIP archive). - Note on file location: During the session, `Ferrite_Cathedral/` was originally extracted in the workspace root; it is currently located at `Round 1/ctf/Ferrite_Cathedral/`.
