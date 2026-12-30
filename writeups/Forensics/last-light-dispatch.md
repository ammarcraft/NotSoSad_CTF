# Last Light Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** Lattice / LLL, RSA, GF(2) / Linear Algebra, Reed-Solomon / ECC

## Challenge Description
> **Last Light Dispatch** — **200** The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/last%20light%20dispatch)

## Triage & Core Vulnerability Summary
The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`). Archives 1 through 54 each contain two `LNP3`-wrapped JSON puzzle records drawn from 94 distinct problem types (combinatorial optimization, signal processing, DSP/audio decoding, finite-field algebra, binary/image forensics, graph theory, grammar induction, and reversible VM reversal).

1. `Last_Light_Dispatch.pcap` is a standard little-endian PCAP v2.4 file (`magic=0xa1b2c3d4`, `link=1` Ethernet, `snaplen=65535`) containing **4,104** Ethernet frames. 2. Every frame carries IPv4 (`0x0800`) and UDP (`proto=17`) traffic strictly in one direction: `192.0.2.11` → `198.51.100.31`. 3. Only **2** IPv4 packets are unfragmented; the remaining **4,102** packets form **2,051** two-fragment IPv4 datagrams (grouped by IPv4 Identification field). 4.

**Core Mechanism:** The `LDC3` control record specifies the entire wire format and decryption chain: Key protocol properties that made recovery deterministic: - **IPv4 Fragment Reassembly:** Each fragmented UDP datagram is split across two IPv4 fragments sharing an IP ID, often arriving out of order. Sorting fragments by `(frag_offset * 8)` and copying them into a buffer reconstructs the complete UDP header and payload. - **Integrity Filtering:** For `LDA3` records, CRC-32 over `[magic ..

## Chronological Investigation & Execution
### Step 1: Challenge Overview
The capture contains a damaged, IPv4-fragmented UDP transmission encoding a 55-stage hash-chained archive sequence. The first stage is controlled by a plaintext JSON descriptor (`LDC3`) and a CRC-protected anchor dispatch (`LDP3`).

- Screenshot: Pcap Fragmentation Analysis (`./evidence/last-light-dispatch/01-pcap-fragmentation-analysis.png`)

### Step 2: Initial Observations
1. `Last_Light_Dispatch.pcap` is a standard little-endian PCAP v2.4 file (`magic=0xa1b2c3d4`, `link=1` Ethernet, `snaplen=65535`) containing **4,104** Ethernet frames. 2.

*Output (extraction-output.txt):*
```text
Verified LDP3 anchor: DISPATCH-D8CB3FBE116CBED3C87543FE3C9C0D44580C54298F89AC54
LDA3 archives: 55 (1..55), multi-valid-crc parts: 0

Archive 1: 2 records
{
  "record": "Latent Channel",
  "specification": "A monitoring decoder assigns one hidden state per observation. Transition i to j costs transition_cost[i][j]; assigning observed symbol o to state j costs emission_cost[j][o]. The predecessor before observation zero is start and the final hidden state must equal terminal. Minimize total cost, resolving ties by the lexicographically smallest full state path.\n\nCanonical answer: optimum decimal cost, `|`, full hidden-state label sequence using the supplied state alphabet.",
  "observations": [
    {
      "name": "automaton.json",
      "json": {
        "states": "ABCDEFGH",
        "transition_cost": [
          [
            3,
            5,
            4,
            3,
            6,
            1,
            2,
            1
          ],
          [
            7,
            4,
            2,
            1,
            1,
            1,
            2,
            2
          ],
          [
            5,
... (output truncated; see full log in repo)
```

- Screenshot: Udp Reassembly Dispatch (`./evidence/last-light-dispatch/02-udp-reassembly-dispatch.png`)

### Step 3: Technical Analysis
The `LDC3` control record specifies the entire wire format and decryption chain: Key protocol properties that made recovery deterministic: - **IPv4 Fragment Reassembly:** Each fragmented UDP datagram is split across two IPv4 fragments sharing an IP ID, often...

*Output (solver-output.txt):*
```text
seq= 1 CACHED: ['Latent Channel', 'Masked Parity Volume']
seq= 2 CACHED: ['Fragmented Seating', 'Interference Spectrum']
seq= 3 CACHED: ['Meridian Ash: Broken Datum', 'Broken Telegraph: Lost Codebook']
seq= 4 CACHED: ['Projection Calc', 'Glass Orchard: False Plates']
seq= 5 CACHED: ['Clockwork Oracle: Scrambled Register Bus', 'Resonance Kernel']
seq= 6 CACHED: ['Sealed Cargo', 'Unwritten Parities']
seq= 7 CACHED: ['Residue Chronicle', 'Blackout Timetable']
seq= 8 CACHED: ['Drift Register', 'Mosaic of Salt: Damaged Tesserae']
seq= 9 CACHED: ['Coupled Placement', 'Overlapping Export']
seq=10 CACHED: ['Violet Transit: Curfew Network', 'Circular Multiplication']
seq=11 CACHED: ['Polyform Foundry', 'Numbered Shares']
seq=12 CACHED: ['Frozen Recurrence', 'Parity Cathedral: Twin Choirs']
seq=13 CACHED: ['Rational Refraction', 'Mutual Preference']
seq=14 CACHED: ['Packed Oracle', 'Exponent Ledger']
seq=15 CACHED: ['Perspective Survey', 'Scarred Inscription']
seq=16 CACHED: ['Congruence Matrix', 'Prism Matrix']
seq=17 CACHED: ['Feedback Alphabet', 'State Echo']
seq=18 CACHED: ['Field of Mirrors', 'Postfix Scriptorium']
seq=19 CACHED: ['Ghost Instrument: Coupled Sensors', 'Trellis Echo']
seq=20 CACHED: ['Red Dispatch: Shared Rig', 'Sheared Codebook']
seq=21 CACHED: ['Hidden Dendrite', 'Fragment Pool']
seq=22 CACHED: ['Signed Road Register', 'Serpentine Film']
seq=23 CACHED: ['Interaction Ghost', 'Relative Datum']
seq=24 CACHED: ['Phantom Choir: Detuned Pilot', 'Carved Record Trail']
seq=25 CACHED: ['Factory Interlock', 'Redundant Delta Log']
seq=26 CACHED: ['Sequence Alignment', 'Single-Pass Itinerary']
seq=27 CACHED: ['Causal Order', 'Rotated Bit Bus']
seq=28 CACHED: ['Column Cipher', 'Textile Codec']
seq=29 CACHED: ['Network Projection', 'Nonlinear Parity']
seq=30 CACHED: ['State Bus', 'Matching Vault']
seq=31 CACHED: ['Triangular Function', 'Reversible Loom']
seq=32 CACHED: ['Quiet Carrier: Overlapping Frames', 'Adjacent Powers']
seq=33 CACHED: ['Balanced Severance', 'Anonymous Erasure Rows']
seq=34 CACHED: ['Last Logbook: Anonymous Media', 'Composite Register']
seq=35 CACHED: ['Residue Mirror', 'Sable Grammar: Fractured Dialects']
... (output truncated; see full log in repo)
```

- Screenshot: Archive Flag Recovery (`./evidence/last-light-dispatch/03-archive-flag-recovery.png`)

### Step 4: Solution Walkthrough
Step 1: Identify file format and inspect packet distribution `file` confirmed a standard PCAP file. Because `tcpdump` returned `Permission denied` on the uploaded file path, a direct Python PCAP parser was used to inspect headers and flows.

### Step 5: Solution Script / Proof of Concept
Core extraction and reassembly (`extract.py`, 111 lines): Decryption and `LNP3` parser (`solver.py`, 6,356 lines total containing all 94 solvers): *Full solver script location:* `solver.py` *Key solver techniques used across the 94 record types:* - **MILP...

*Script (`extract.py`):*
```python
import struct, zlib, hashlib, json
from collections import defaultdict

PCAP = "../Last_Light_Dispatch.pcap"

with open(PCAP, 'rb') as f:
    f.read(24)
    frags = defaultdict(list)
    unfrags = []
    while True:
        hdr = f.read(16)
        if len(hdr) < 16: break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)
        data = f.read(incl_len)
        ip = data[14:]
        ver_ihl, tos, tot_len, ip_id, flags_frag, ttl, proto, csum = struct.unpack('!BBHHHBBH', ip[:12])
        ihl = (ver_ihl & 0x0f) * 4
        flags = flags_frag >> 13
        frag_off = (flags_frag & 0x1fff) * 8
        payload = ip[ihl:tot_len]
        if flags == 0 and frag_off == 0:
            unfrags.append((ip_id, payload))
        else:
            frags[ip_id].append((frag_off, flags, payload))

datagrams = [(ip_id, p) for ip_id, p in unfrags]
for ip_id, parts in sorted(frags.items()):
    parts.sort(key=lambda x: x[0])
    buf = bytearray()
    for off, fl, p in parts:
        if off > len(buf):
            buf.extend(b'\x00' * (off - len(buf)))
        buf[off:off+len(p)] = p
    datagrams.append((ip_id, bytes(buf)))

ldc3 = None
lda3 = defaultdict(lambda: defaultdict(list))
ldp3 = defaultdict(list)
for ip_id, full in datagrams:
    sp, dp, ulen, ucsum = struct.unpack('!HHHH', full[:8])
    body = full[8:ulen]
    magic = body[:4]
    if magic == b'LDC3':
        ldc3 = json.loads(body[4:].decode())
    elif magic in (b'LDP3', b'LDA3'):
        seq, part, total, length = struct.unpack('!HHHH', body[4:12])
        payload = body[12:12+length]
        trailer = body[12+length:12+length+4]
        crc_ok = len(trailer) == 4 and struct.unpack('!I', trailer)[0] == (zlib.crc32(body[:12+length]) & 0xffffffff)
        if crc_ok:
            if magic == b'LDP3':
                ldp3[part].append((total, payload))
            else:
                lda3[seq][part].append((total, payload))

# Verify LDP3 compressed sha256
import itertools
target = ldc3['anchor_sha256']
dispatch = None
for combo in itertools.product(*(ldp3[i] for i in range(6))):
    blob = b''.join(x[1] for x in combo)
    if hashlib.sha256(blob).hexdigest() == target:
        dispatch = zlib.decompress(blob).decode()
        print("Verified LDP3 anchor:", dispatch)
        break
assert dispatch is not None, "Failed to verify anchor!"

# Verify LDA3
multi = 0
archives = {}
for seq in sorted(lda3):
    total = next(iter(lda3[seq].values()))[0][0]
    parts = []
    for p in range(total):
        items = lda3[seq][p]
        if len(items) > 1:
            multi += 1
        parts.append(items[0][1])
    archives[seq] = b''.join(parts)

print(f"LDA3 archives: {len(archives)} (1..{max(archives)}), multi-valid-crc parts: {multi}")

# Decrypt archive 1
def decrypt_seq(seq, prev_str, ct):
    seed = b"LL" + struct.pack('!I', seq) + prev_str.encode('utf-8')
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)

def parse_lnp3(data):
    assert data[:4] == b'LNP3', f"bad magic: {data[:16]!r}"
    pos = 4
    recs = []
    while pos < len(data):
        (n,) = struct.unpack_from('<I', data, pos)
        pos += 4
        rec = json.loads(data[pos:pos+n].decode('utf-8'))
        pos += n
        recs.append(rec)
    return recs

# Save raw archives
import pickle
with open("./archives.pkl", "wb") as f:
    pickle.dump((dispatch, archives), f)

pt1 = decrypt_seq(1, dispatch, archives[1])
recs1 = parse_lnp3(pt1)
print(f"\nArchive 1: {len(recs1)} records")
for r in recs1:
    print(json.dumps(r, indent=2))
```

### Step 6: Result
Running `solver.py` verified all 54 chained archives and decrypted archive 55 directly to the flag: **Flag:** `BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}`

*Script (`inspect_pcap.py`):*
```python
import struct
import socket
import hashlib
from pathlib import Path
from collections import Counter

p = Path("Last_Light_Dispatch.pcap")
raw = p.read_bytes()

magic, major, minor, _, _, snap, link = \
    struct.unpack_from("<IHHIIII", raw)

print("=== ORIGINAL PACKET CAPTURE ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())
print("Magic:", hex(magic))
print("PCAP version:", f"{major}.{minor}")
print("Snapshot length:", snap)
print("Link type:", link, "(Ethernet)")

pos = 24
frames = 0
eth = Counter()
protocols = Counter()
flows = Counter()
frags = Counter()

while pos < len(raw):
    _, _, size, _ = struct.unpack_from("<IIII", raw, pos)
    pos += 16
    frame = raw[pos:pos+size]
    pos += size
    frames += 1

    eth[hex(struct.unpack_from("!H",frame,12)[0])] += 1

    ip = frame[14:]
    flags = struct.unpack_from("!H",ip,6)[0]

    protocols[ip[9]] += 1
    flows[(socket.inet_ntoa(ip[12:16]),
           socket.inet_ntoa(ip[16:20]))] += 1

    frags[(bool(flags & 0x2000),
           bool(flags & 0x1fff))] += 1

print("\n=== NETWORK ANALYSIS ===")
print("Total Ethernet frames:", frames)
print("EtherTypes:", dict(eth))
print("IP protocols:", dict(protocols))

for (src,dst), count in flows.items():
    print(f"Flow: {src} -> {dst} ({count} frames)")

print("\n=== IPv4 FRAGMENTATION ===")
print("Unfragmented:", frags[False,False])
print("First fragments:", frags[True,False])
print("Final fragments:", frags[False,True])
print("Expected UDP datagrams:",
      frags[False,False]+frags[True,False])

assert pos == len(raw)
print("Capture parsing: PASSED")
```

## Verified Flag
```text
BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}
```

## Takeaway
Deterministic verification across all Forensics stages recovered Last Light Dispatch.
