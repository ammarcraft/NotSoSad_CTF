# Ashen Testament

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`): A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted...

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/Ashen%20Testament)

## Challenge Overview & Triage
`Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`): A dual-medium, clock-offset, hash-chained record log (with decoy forks and corrupted sectors) that hides a zlib-compressed dispatch token (`DISPATCH-...`). 2. Layer 2 (`PLV4` / `PLX4` / `PLR4`): A 55-stage chained archive where each `PLX4` stream is encrypted by XORing with `SHAKE256("AT" || u32be(sequence) || previous)` and zlib-compressed.

Running `file` and `ls -lh` showed `Ashen_Testament.img` is a `2.3M` raw binary file (`data`). Dumping the first 512 bytes with `xxd -l 512` revealed a custom `ASHN2` header with a 32-byte digest and an inline format specification: Scanning 4-byte sector prefixes across all `4,530` sectors revealed: - `ASHN`: 1 sector (sector `0`) - `CLK2`: 30 sectors (sectors `22`–`1223`, 15 per medium, all CRC32-valid) - `HIX2`: 120 sectors (sectors `7`–`1332`, 5 entries per sequence `0..23`, all CRC32-valid) - `PLF2`: 288 sectors (sectors `5`–`1335`, 240 CRC32-valid = 120 per medium, 48 bad CRC) - `PLV4`: 1 descriptor spanning sectors `1339`–`1340` -...

## Core Mechanism / Vulnerability / Math
1. Layer 1 (`ASHN2` Chain): - `CLK2` gave `diff = local - reference` constant on 12/15 readings per medium (`+4311` on medium 0, `+6340` on medium 1), with 3 outliers per medium. - `PLF2` timestamps exhibited uniform integer jitter in `[-3, +3]` around `tick + offset` (with `HIX2` ticks spaced by `1200` from `190000` to `217600`). - Testing `SHA256(struct.pack('>HI', seq, tick) + id + prev + ((A + B) XOR prev))` matched 5 complete length-24 chains; only chain 2 ended with the header digest `d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88` and had `'N'` at sequence `23`.

## Step-by-Step Execution
1. Challenge Overview: `Ashen_Testament.img` is a custom 512-byte-sector forensic disk image containing two sequential layers: 1. Layer 1 (`ASHN2` / `CLK2` / `HIX2` / `PLF2`): A dual-medium, clock-offset, hash-chained record log (with decoy...
2. Initial Observations: Running `file` and `ls -lh` showed `Ashen_Testament.img` is a `2.3M` raw binary file (`data`). Dumping the first 512 bytes with `xxd -l 512` revealed a custom `ASHN2` header with a 32-byte digest and an inline format...
3. Technical Analysis: 1. Layer 1 (`ASHN2` Chain): - `CLK2` gave `diff = local - reference` constant on 12/15 readings per medium (`+4311` on medium 0, `+6340` on medium 1), with 3 outliers per medium.
4. Solution Walkthrough: Step 1: Identify file type, header, and sector layout This confirmed 512-byte big-endian sectors, the `ASHN2` header digest (`d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88`), and the record formats...
5. Solution Script / Proof of Concept: Core reusable driver used to cache `PLX4` streams, decrypt `SHAKE256` stages, and parse repeated `PLR4` records ([driver.py](file://driver.py)): (Note: Individual stage-solving scripts were executed inline via `python3...
6. Result: Every one of the 55 stages (`1`–`55`) unlocked and verified cleanly end-to-end against `Ashen_Testament.img`. Stage 55 returned the terminal UTF-8 flag: - `Stage 55` verification output: `=== STAGE 55 TERMINAL ===`...

## Scripts & Terminal Output Proof
### `recover_dispatch.py`
```python
import struct, zlib, hashlib
from pathlib import Path
from collections import defaultdict, Counter

b = Path("../Ashen_Testament.img").read_bytes()
sectors = [b[i:i+512] for i in range(0,len(b),512)]

clocks = defaultdict(list)
fragments = defaultdict(list)
headers = []

for s in sectors:
    if s[:4] == b"CLK2":
        if zlib.crc32(s[:13]) == int.from_bytes(s[13:17],"big"):
            m, ref, local = struct.unpack(">BII",s[4:13])
            clocks[m].append(local-ref)

offsets = {
    m: Counter(v).most_common(1)[0][0]
    for m,v in clocks.items()
}

for s in sectors:
    if s[:4] == b"PLF2":
        if zlib.crc32(s[:25]) == int.from_bytes(s[25:29],"big"):
            m,t = struct.unpack(">BI",s[4:9])
            q = round((t-offsets[m]-190000)/1200)
            fragments[m,q].append(s[9:25])

    if s[:4] == b"HIX2":
        if zlib.crc32(s[:82]) == int.from_bytes(s[82:86],"big"):
            headers.append(s)

records = {}

for s in headers:
    q,t = struct.unpack(">HI",s[4:10])
    prev = s[18:50]
    digest = s[50:82]

    for a in fragments[0,q]:
        for c in fragments[1,q]:
            payload = bytes(x^y for x,y in zip(a+c,prev))

            if hashlib.sha256(s[4:50]+payload).digest() == digest:
                records[digest] = (q,prev,payload)

terminal = b[6:38]
current = terminal
chain = []

while current in records:
    q,current,payload = records[current]
    chain.append((q,payload))

chain.reverse()

assert len(chain) == 24
assert [q for q,p in chain] == list(range(24))

chunks = sorted(
    (p[1],p[3:3+p[2]])
    for q,p in chain if p[:1] == b"D"
)

compressed = b"".join(p for i,p in chunks)
dispatch = zlib.decompress(compressed).decode()

Path("dispatch.txt").write_text(dispatch)
Path("chain_payload.bin").write_bytes(compressed)

print("=== HASH-CHAIN RECONSTRUCTION ===")
print("Recovered clock offsets:", offsets)
print("SHA256-verified records:", len(records))
print("Trusted chain length:", len(chain))
print("Terminal digest:", terminal.hex())
print("Data sequences:", [q for q,p in chain if p[:1] == b"D"])
print("Data chunks:", len(chunks))
print("Zlib decompression: PASSED")
print("\nRecovered dispatch:", dispatch)
```

### `driver.py`
```python
#!/usr/bin/env python3
import struct, zlib, hashlib, json, sys, os
from collections import defaultdict

IMG_PATH = '../Ashen_Testament.img'
STATE_PATH = 'state.json'

_PLX_CACHE = None

def load_plx():
    global _PLX_CACHE
    if _PLX_CACHE is not None:
        return _PLX_CACHE
    data = open(IMG_PATH, 'rb').read()
    n_sec = len(data) // 512
    plx_by_a = defaultdict(dict)
    plx_total_c = {}
    for i in range(n_sec):
        sec = data[i*512:(i+1)*512]
        if sec[:4] != b'PLX4':
            continue
        a, b, c, length = struct.unpack('>HHHH', sec[4:12])
        if 12 + length + 4 > 512:
            continue
        crc = struct.unpack('>I', sec[12+length:12+length+4])[0]
        if crc != (zlib.crc32(sec[:12+length]) & 0xffffffff):
            continue
        plx_by_a[a][b] = sec[12:12+length]
        plx_total_c[a] = c
    _PLX_CACHE = {a: b''.join(plx_by_a[a][b] for b in range(plx_total_c[a])) for a in plx_by_a}
    return _PLX_CACHE

def unpack_stage(seq, prev_str):
    plx = load_plx()
    ct = plx[seq]
    ks = hashlib.shake_256(b'AT' + struct.pack('>I', seq) + prev_str.encode('utf-8')).digest(len(ct))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    inf = zlib.decompress(pt)
    if not inf.startswith(b'PLR4'):
        return None, inf
    off = 4
    recs = []
    while off < len(inf):
        hlen, fcnt = struct.unpack('>II', inf[off:off+8])
        off += 8
        hdr = json.loads(inf[off:off+hlen].decode('utf-8'))
        off += hlen
        files = {}
        for _ in range(fcnt):
            nlen, fsz = struct.unpack('>HI', inf[off:off+6])
            off += 6
            name = inf[off:off+nlen].decode('utf-8')
            off += nlen
            body = inf[off:off+fsz]
            off += fsz
            files[name] = body
        recs.append((hdr, files))
    return recs, inf

def load_state():
    if os.path.exists(STATE_PATH):
        return json.load(open(STATE_PATH))
    return {
        "prevs": {
            "1": "DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54",
            "2": "VR6BXLVEF5XUYHQL7SL39XB3ABJSC6DF9WHVFSTZN5XS82TH\nY7CMU7TAR9NNQ99K78KM7KYDH9NBJ3PZAFVT6RGNWWX49UBZ28SB6FGYUZNDMGBYRC45SH6SU9Z6P4F8ECWXJG2N5UXZUUXF6SVNQHYVM8HK553JTUX7Q9KDWP2UL2PCD5GEHQCSVW5L7EC3UPDNDTMRX9CJU9LTNPX5RQ2LBWAN5CKDBFTM3TVA8KXLBL3KYJ8D9Z7A3B7PGYLH6WY9L7NXENBP5BUVDNR76T66AFPJ4W66WHBHFHSETAXYVGW59WMURQB6HYTW4ZAXZWJKYAXYA36DPN3WQNWTXNDF2GC8A94JLEAP6FTX64BYNE6C4J7AKJFERQUSJS3C9BT3K57ZNQZFTUDYRW3G8YPTYLNUFUX2A92C6YKDNDWAFPSUJX2JZBA8KEGJLVSEEP4EHWDV4CGNNPPLPPTJ385WGLFQCG8L6BS64QCDPPNXP2NERCFSAB4QFN5T8XHC9V2AGR7NABAJV7F6W3LEBQ354FTTFJJB7YT8B93673NPVV7U32AEL9RDG6G4LFK36G9QHEFVW4F6UZAPFXKWZZBHMS6N445CJKAEZ2GSX9UL8HCN7BFV3LXT9XTMSE3GEXVWWRRSZPKSQMPM5AFSBGWR6KNXAB9ANANQRG4AVS5JHFJ5KZBSC9PW3NHFCZX9R8CHV238RWMUGFS8UWMR9FWT5BRHJC96Q6MUZXJ3GXKLNPNCQTJMZFBLNG5U746DCLABQRZ79E3JFDYRAMAPJ2AXFAPTQN5JMQPZ545QBGVTEVNBJNQ5MSQKPJE4NYNQUCXLHNRE5ZAGUTR35MV3H86HJRRUDPXH6JXTMZ2MSGX3H4ECF4KXTJE5PSYXU75XX75VGT35RY97QNQS74VSATENYVPYDJFAZX27VRMUWWLZRCLQLCFBQH9GN6MMNPPB3YWT7D6UY79QEXLQURJEBKFFJEXPJDJF9M54U274CB9CQKRQ9E5W9EZFGTN3CLS68K7B53KNRT7NY64AF94VU9GZVGJH"
        }
    }

def save_state(st):
    json.dump(st, open(STATE_PATH, 'w'), indent=2)

def inspect(seq):
    st = load_state()
    prev = st["prevs"][str(seq)]
    recs, inf = unpack_stage(seq, prev)
    if recs is None:
        print(f"=== STAGE {seq} TERMINAL ===")
        print(inf.decode('utf-8', errors='replace'))
        return
    print(f"=== STAGE {seq}: {len(recs)} records ===")
    for i, (hdr, files) in enumerate(recs):
        print(f"\n--- Rec {i+1}: {hdr.get('record')} ---")
        print(hdr.get('specification', ''))
        for name, body in files.items():
            if len(body) <= 2000:
                try:
                    txt = body.decode('utf-8')
                    print(f"  FILE {name} ({len(body)}B):\n{txt}")
                except Exception:
                    print(f"  FILE {name} ({len(body)}B binary): {body[:64].hex()}")
            else:
                print(f"  FILE {name} ({len(body)}B): preview={body[:120]!r}")

if __name__ == '__main__':
    inspect(int(sys.argv[1]))
```

### `replay_all.py`
```python
import json
from pathlib import Path
from driver import load_plx, unpack_stage

state = json.loads(Path("state.json").read_text())
prevs = state["prevs"]

streams = load_plx()

assert sorted(streams) == list(range(1,56))

dispatch = Path("dispatch.txt").read_text().strip()
assert prevs["1"] == dispatch

print("=== PLX4 ARCHIVE REASSEMBLY ===")
print("Complete streams:", len(streams))
print("Total ciphertext bytes:", sum(map(len,streams.values())))
print("Initial dispatch verification: PASSED")
print("Mode: original cached-answer replay\n")

total = 0

for seq in range(1,56):
    records, payload = unpack_stage(seq,prevs[str(seq)])

    if seq < 55:
        assert records is not None
        assert len(records) == 2
        total += len(records)

        print(f"Stage {seq:02d}: 2 records | DECRYPTED")

    else:
        assert records is None

        print("\n=== STAGE 55 TERMINAL ===")
        print("Total technical records:", total)
        print("Successfully decrypted stages:", seq)
        print("FLAG:", payload.decode())

assert total == 108
```

### dispatch-output.txt
```text
=== HASH-CHAIN RECONSTRUCTION ===
Recovered clock offsets: {0: 4311, 1: 6340}
SHA256-verified records: 120
Trusted chain length: 24
Terminal digest: d476099a08e7d7b90ee997a85f99508132c27156ca891c4192d253d6b1c50f88
Data sequences: [3, 9, 17]
Data chunks: 3
Zlib decompression: PASSED

Recovered dispatch: DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54
```

### solver-output.txt
```text
=== PLX4 ARCHIVE REASSEMBLY ===
Complete streams: 55
Total ciphertext bytes: 1265732
Initial dispatch verification: PASSED
Mode: original cached-answer replay

Stage 01: 2 records | DECRYPTED
Stage 02: 2 records | DECRYPTED
Stage 03: 2 records | DECRYPTED
Stage 04: 2 records | DECRYPTED
Stage 05: 2 records | DECRYPTED
Stage 06: 2 records | DECRYPTED
Stage 07: 2 records | DECRYPTED
Stage 08: 2 records | DECRYPTED
Stage 09: 2 records | DECRYPTED
Stage 10: 2 records | DECRYPTED
Stage 11: 2 records | DECRYPTED
Stage 12: 2 records | DECRYPTED
Stage 13: 2 records | DECRYPTED
Stage 14: 2 records | DECRYPTED
Stage 15: 2 records | DECRYPTED
Stage 16: 2 records | DECRYPTED
Stage 17: 2 records | DECRYPTED
Stage 18: 2 records | DECRYPTED
Stage 19: 2 records | DECRYPTED
Stage 20: 2 records | DECRYPTED
Stage 21: 2 records | DECRYPTED
Stage 22: 2 records | DECRYPTED
Stage 23: 2 records | DECRYPTED
Stage 24: 2 records | DECRYPTED
Stage 25: 2 records | DECRYPTED
Stage 26: 2 records | DECRYPTED
Stage 27: 2 records | DECRYPTED
Stage 28: 2 records | DECRYPTED
Stage 29: 2 records | DECRYPTED
... (output truncated; see full log in repo)
```

## Evidence & Screenshots
- Disk Image Inspection (`./evidence/ashen-testament/01-disk-image-inspection.png`)
- Sector Clock Calibration (`./evidence/ashen-testament/02-sector-clock-calibration.png`)
- Hash Chain Dispatch (`./evidence/ashen-testament/03-hash-chain-dispatch.png`)
- Archive Flag Recovery (`./evidence/ashen-testament/04-archive-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}
```

## Takeaway
Deterministic verification across all Forensics layers recovered Ashen Testament.
