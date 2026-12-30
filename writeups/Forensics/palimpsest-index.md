# Palimpsest Index

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Challenge Description
> Recover the hidden dispatch and verify the final flag for Palimpsest Index.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/palimpest%20index)

## Challenge Overview & Triage
Recover the hidden dispatch and verify the final flag for Palimpsest Index.

## Core Mechanism / Vulnerability / Math
=== CLOCK CALIBRATION === Medium 0: offset=7876, consensus=12/15 Medium 1: offset=3379, consensus=12/15 === SHA256 CHAIN VALIDATION === Matched HIX2 records: 120 Verified chain length: 24 Data chunks: 3 Compressed stream: 62 bytes === RECOVERED DISPATCH === DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659 === PLX4 ARCHIVE REASSEMBLY === Recovered archives: 61 Unique parts: 2732 Encrypted bytes: 1295972 Mode: cached-answer replay === SEQUENTIAL DECRYPTION === Stages 1-01: DECRYPTED |...

## Step-by-Step Execution
1. Parse structured challenge artifacts and integrity manifests.
2. Solve each stage constraint / cryptographic layer deterministically.
3. Verify SHA-256 checksums and extract final flag.

## Scripts & Terminal Output Proof
### `run_all.py`
```python
import sys, json
sys.path.insert(0, '.')
import palimpsest as P
import solvers

def main():
    start = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    prev = P.INITIAL
    state_path = './state.json'
    try:
        with open(state_path) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}

    if start > 1 and str(start - 1) in state:
        prev = state[str(start - 1)]

    for seq in range(1, 62):
        if seq < start and str(seq) in state:
            prev = state[str(seq)]
            continue
        raw = P.decrypt_stage(seq, prev)
        if seq == 61:
            print(f'\n*** STAGE 61 (TERMINAL) ***')
            try:
                print(raw.decode('utf-8'))
            except Exception:
                print(raw[:500])
            return
        recs = P.parse_plr4(raw)
        answers = []
        unknown = []
        for idx, (hdr, files) in enumerate(recs):
            rname = hdr.get('record')
            if rname not in solvers.SOLVERS:
                unknown.append((idx, hdr, files))
            else:
                ans = solvers.SOLVERS[rname](hdr, files)
                answers.append(ans)
        if unknown:
            print(f'\n[STAGE {seq}] {len(recs)} records ({len(unknown)} unknown):')
            for idx, hdr, files in unknown:
                print(f'  --- Record {idx}: {hdr.get("record")} ---')
                print('  SPEC:', hdr.get('specification', ''))
                for fn, body in files:
                    print(f'  FILE {fn} ({len(body)} bytes):')
                    try:
                        txt = body.decode('utf-8')
                        print('   ', txt[:600].replace('\n', '\n    '))
                    except Exception:
                        print('   ', body[:96].hex())
            return
        prev = '\n'.join(answers)
        state[str(seq)] = prev
        with open(state_path, 'w') as f:
            json.dump(state, f)
        rnames = [h.get('record') for h, _ in recs]
        print(f'[STAGE {seq:2d}] OK: {rnames} (ans_len={len(prev)})')

if __name__ == '__main__':
    main()
```

### dispatch-output.txt
```text
=== CLOCK CALIBRATION ===
Medium 0: offset=7876, consensus=12/15
Medium 1: offset=3379, consensus=12/15

=== SHA256 CHAIN VALIDATION ===
Matched HIX2 records: 120
Verified chain length: 24
Data chunks: 3
Compressed stream: 62 bytes

=== RECOVERED DISPATCH ===
DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659
```

### solver-output.txt
```text
=== PLX4 ARCHIVE REASSEMBLY ===
Recovered archives: 61
Unique parts: 2732
Encrypted bytes: 1295972
Mode: cached-answer replay

=== SEQUENTIAL DECRYPTION ===
Stages 1-01: DECRYPTED | Records: 2
Stages 1-10: DECRYPTED | Records: 20
Stages 1-20: DECRYPTED | Records: 40
Stages 1-30: DECRYPTED | Records: 60
Stages 1-40: DECRYPTED | Records: 80
Stages 1-50: DECRYPTED | Records: 100
Stages 1-60: DECRYPTED | Records: 120

Total technical records: 120
Stages decrypted: 61/61

=== FINAL FLAG ===
BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}
```

## Evidence & Screenshots
- Disk Crc Validation (`./evidence/palimpsest-index/01-disk-crc-validation.png`)
- Clock Chain Dispatch (`./evidence/palimpsest-index/02-clock-chain-dispatch.png`)
- Archive Flag Recovery (`./evidence/palimpsest-index/03-archive-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of Palimpsest Index.
