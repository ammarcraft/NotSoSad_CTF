# WLF Roll Call

- **Team:** NotSoSad
- **Category:** Miscellaneous
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** RSA, Reed-Solomon / ECC, Heap / ROP Pwn, SAT / Z3 Solver

## Objective
> WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. The surviving entries sometimes appear inconsistent when considered alone. Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed. > > Flag format: `BYPASS_CTF{...}` Provided Resources: - Uploaded CSV file: `WLF_Roll_Call.csv` (373,089 bytes; 45 CSV rows with columns `type`, `number`, `data`).

## Triage & Recon
Analyzed provided Miscellaneous artifacts.

## Core Approach
#### Challenge Overview WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfaction puzzles (`C01`–`C35`). Each solved record's canonical JSON output is hashed with SHA-256 to derive the BLAKE2b stream cipher key that decrypts the next sealed page. Page 36 decrypts to an ASCII token that unlocks an embedded base64 + HMAC-SHA256 + zlib archive containing `WLF Roll Call.csv` (315,421 bytes). 2. Stage 2 (`WLF Roll Call.csv`): An initial 9×9 Sudoku paired with 57 glyph lookup records yields a `DISPATCH-...` string. That string seeds a 19-step `SHAKE256` + zlib decryption chain (`seq` 1–19). Sequences 1–18 e

## Key Steps
1. Challenge Description: > WLF Roll Call > 150 > Author: jasuskixd > > The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their
2. Solution: #### Challenge Overview WLF Roll Call is a two-stage chained puzzle-and-decryption archive: 1. Stage 1 (`WLF_Roll_Call.csv`): 35 sequential logic and constraint-satisfact
3. C. Missing Information: The following items are not present in the available conversation history and should be recovered manually if needed for the final team submission: 3. Screenshots — No sc

## Solve Script / Commands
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

## Verified Flag
```text
BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}
```

## Takeaway
The following items are not present in the available conversation history and should be recovered manually if needed for the final team submission: 3. Screenshots — No screenshots were attached or generated during this conversation; documentation relies on verified terminal outputs, hashes, and scripts. 4. Hardcoded path update — After the workspace was reorganized into `Round 1/ctf/wlf_roll_call/`, the hardcoded `STAGE2_CSV` path inside `stage2_init.py` and `stage2_solve.py` still points to the old `wlf_roll_call/` location if re-run directly.
