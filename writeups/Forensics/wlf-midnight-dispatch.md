# WLF Midnight Dispatch

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** Forensics

## Challenge Description
> Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Forensics/wlf%20midnight%20dispatch)

## Challenge Overview & Triage
Recover the hidden dispatch and verify the final flag for WLF Midnight Dispatch.

## Core Mechanism / Vulnerability / Math
=== SR9 FRAME FILTERING === Invalid CRC32: 134 Invalid epoch: 134 Invalid flow tuple: 0 === STREAM RECONSTRUCTION === Stream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK Stream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK Stream 2: mask=887ab79505543473 chunks=106 SHA256=OK Stream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK Stream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK Stream 5: mask=a === INNER PCAP REASSEMBLY === IPv4 packets: 1405 Complete UDP datagrams: 703 LDC3: 1 LDP3: 8...

## Step-by-Step Execution
1. Parse structured challenge artifacts and integrity manifests.
2. Solve each stage constraint / cryptographic layer deterministically.
3. Verify SHA-256 checksums and extract final flag.

## Scripts & Terminal Output Proof
### `recover_anchor.py`
```python
import struct
import json
import hashlib
import zlib
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from pcap_utils import reassemble

count, packets = reassemble("replay/archive.bin")

counts = Counter(d[:4] for *_,d in packets)

print("=== INNER PCAP REASSEMBLY ===")
print("IPv4 packets:",count)
print("Complete UDP datagrams:",len(packets))

for tag in (b"LDC3",b"LDP3",b"LDA3",b"FILL"):
    print(f"{tag.decode()}: {counts[tag]}")

ctrl = next(
    json.loads(d[4:])
    for *_,d in packets if d.startswith(b"LDC3")
)

parts = defaultdict(list)
archives = defaultdict(dict)
totals = {}
bad_crc = 0

for *_,d in packets:
    if d[:4] not in (b"LDP3",b"LDA3"):
        continue

    seq,part,total,n = struct.unpack_from(">HHHH",d,4)
    payload = d[12:12+n]
    crc = struct.unpack_from(">I",d,12+n)[0]

    if zlib.crc32(d[:12+n]) != crc:
        bad_crc += 1
        continue

    if d[:4] == b"LDP3":
        if payload not in parts[part]:
            parts[part].append(payload)
    else:
        assert part not in archives[seq] or archives[seq][part] == payload
        archives[seq][part] = payload
        totals[seq] = total

print("\n=== CRC32 AND ANCHOR VALIDATION ===")
print("Rejected CRC32 frames:",bad_crc)
print("Anchor parts:",len(parts))
print("Duplicate candidates:",
      {i:len(v) for i,v in sorted(parts.items()) if len(v)>1})

matches = []

for combo in product(*(parts[i] for i in sorted(parts))):
    candidate = b"".join(combo)

    if hashlib.sha256(candidate).hexdigest() == ctrl["anchor_sha256"]:
        matches.append(candidate)

assert len(matches)==1
anchor = zlib.decompress(matches[0])

assert sorted(archives)==list(range(1,19))

for seq,chunks in archives.items():
    assert sorted(chunks)==list(range(totals[seq]))

print("Anchor SHA256: VERIFIED")
print("Complete encrypted archives:",len(archives))

print("\n=== RECOVERED DISPATCH ===")
print(anchor.decode())

Path("replay/dispatch.txt").write_bytes(anchor)
```

### `recover_archive.py`
```python
import struct
import hashlib
import zlib
import json
from pathlib import Path
from collections import defaultdict
from itertools import zip_longest
from pcap_utils import reassemble

_,packets = reassemble("WLF_Midnight_Dispatch.pcap")

ctrl = next(d for *_,d in packets if d.startswith(b"SRCTRL9"))
cfg = json.loads(ctrl[8:])

flows = {f["stream"]:f for f in cfg["flows"]}
masks = {}
parts = defaultdict(dict)

for sid,f in flows.items():
    candidates = {
        bytes(x^y for x,y in zip(bytes.fromhex(a),bytes.fromhex(b)))
        for a,b in f["calibration"]
    }

    assert len(candidates)==1
    masks[sid] = candidates.pop()

bad_crc = bad_epoch = bad_tuple = 0

for src,dst,sport,dport,d in packets:
    if not d.startswith(b"SR9"):
        continue

    sid,seq,epoch,n = struct.unpack_from(">BHBH",d,3)

    assert len(d)==9+n+4

    if zlib.crc32(d[:-4]) != struct.unpack(">I",d[-4:])[0]:
        bad_crc += 1
        continue

    f = flows[sid]

    if (src,dst,sport,dport) != (
        f["src"],f["dst"],f["sport"],f["dport"]
    ):
        bad_tuple += 1
        continue

    if epoch != f["epoch"]:
        bad_epoch += 1
        continue

    idx = (seq-f["first_seq"])%65536
    mask = masks[sid]

    decoded = bytes(
        b^mask[(idx+i)%8]
        for i,b in enumerate(d[9:9+n])
    )

    assert idx not in parts[sid] or parts[sid][idx]==decoded
    parts[sid][idx] = decoded

print("=== SR9 FRAME FILTERING ===")
print("Invalid CRC32:",bad_crc)
print("Invalid epoch:",bad_epoch)
print("Invalid flow tuple:",bad_tuple)

print("\n=== STREAM RECONSTRUCTION ===")

streams = []

for sid,f in sorted(flows.items()):
    chunks = parts[sid]

    assert sorted(chunks)==list(range(len(chunks)))

    data = b"".join(chunks[i] for i in sorted(chunks))

    assert len(data)==f["length"]
    assert hashlib.sha256(data).hexdigest()==f["sha256"]

    streams.append(data)

    print(f"Stream {sid}: mask={masks[sid].hex()} chunks={len(chunks)} SHA256=OK")

compressed = bytes(
    b for row in zip_longest(*streams)
    for b in row if b is not None
)

assert len(compressed)==cfg["compressed_bytes"]

inner = zlib.decompress(compressed)
digest = hashlib.sha256(inner).hexdigest()

assert digest==cfg["archive_sha256"]

Path("replay/archive.bin").write_bytes(inner)

print("\n=== INNER PCAP RECOVERY ===")
print("Compressed bytes:",len(compressed))
print("Inflated bytes:",len(inner))
print("SHA256:",digest)
print("Archive integrity: VERIFIED")
```

### `solve_l2.py`
```python
import sys, json, zlib, hashlib, base64, struct
sys.path.insert(0, "scratch")
import solver_lib as lib

def solve_trellis_echo(recs_obs):
    by_name = {o["name"]: o["json"] for o in recs_obs}
    cap = by_name["capture.json"]
    ke = by_name["known-experiments.json"]
    n_ch = ke["output_channels"]
    mem = ke["memory"]
    state_mask = (1 << mem) - 1

    # Gather (x, out_bits) pairs
    samples = []
    for ex in ke["training"]:
        inp = ex["input"]
        out = ex["output"]
        h = 0
        for i, ch in enumerate(inp):
            b = int(ch)
            x = (h << 1) | b
            ob = [int(out[i * n_ch + c]) for c in range(n_ch)]
            samples.append((x, ob))
            h = x & state_mask

    masks = []
    pols = []
    for c in range(n_ch):
        best = None
        for m in range(1, 1 << (mem + 1)):
            for p in (0, 1):
                matches = sum(1 for x, ob in samples if ((x & m).bit_count() & 1 ^ p) == ob[c])
                if best is None or matches > best[0]:
                    best = (matches, m, p)
        masks.append(best[1])
        pols.append(best[2])
        print(f"  ch {c}: mask={best[1]} pol={best[2]} matches={best[0]}/{len(samples)}")

    # Precompute transitions
    # (state, b) -> (next_state, out_bits_tuple)
    n_states = 1 << mem
    trans = {}
    for s in range(n_states):
        for b in (0, 1):
            x = (s << 1) | b
            ns = x & state_mask
            ob = tuple(((x & masks[c]).bit_count() & 1) ^ pols[c] for c in range(n_ch))
            trans[(s, b)] = (ns, ob)

    enc = cap["encoded"]
    T = len(enc) // n_ch
    INF = 10**9
    dp = [INF] * n_states
    dp[0] = 0
    parent = []
    for t in range(T):
        obs = tuple(int(enc[t * n_ch + c]) for c in range(n_ch))
        ndp = [INF] * n_states
        par = [None] * n_states
        for s in range(n_states):
            if dp[s] >= INF:
                continue
            for b in (0, 1):
                ns, ob = trans[(s, b)]
                cost = dp[s] + sum(1 for i in range(n_ch) if ob[i] != obs[i])
                if cost < ndp[ns]:
                    ndp[ns] = cost
                    par[ns] = (s, b)
        dp = ndp
        parent.append(par)

    print(f"  Viterbi final state 0 hamming errors: {dp[0]}")
    s = 0
    bits = []
    for t in range(T - 1, -1, -1):
        ps, b = parent[t][s]
        bits.append(b)
        s = ps
    bits.reverse()
    assert bits[-mem:] == [0] * mem
    payload_bits = bits[:-mem]
    data = bytes(int("".join(str(x) for x in payload_bits[i:i+8]), 2) for i in range(0, len(payload_bits), 8))
    msg = data[:-4]
    crc_recv = struct.unpack(">I", data[-4:])[0]
    crc_calc = zlib.crc32(msg) & 0xffffffff
    assert crc_recv == crc_calc, f"CRC mismatch {crc_recv:#x} != {crc_calc:#x}"
    m_str = ",".join(str(m) for m in masks)
    p_str = "".join(str(p) for p in pols)
    return f"{msg.decode('ascii')}|{m_str}|{p_str}"

def solve_diff_stream(recs_obs):
    card = None
    frames = []
    for o in recs_obs:
        if o["name"] == "card.json":
            card = o["json"]
        else:
            raw = base64.b64decode(o["base64"])
            if len(raw) < 12:
                continue
            seq, parent_crc, plen, plain_crc = struct.unpack(">HIHI", raw[:12])
            body = raw[12:]
            if len(body) != plen:
                continue
            k = (parent_crc ^ (seq * 41)) & 255
            prev = 0
            out = bytearray()
            for b in body:
                p = b ^ prev ^ k
                out.append(p)
                prev = p
            if (zlib.crc32(out) & 0xffffffff) == plain_crc:
                frames.append((seq, parent_crc, plain_crc, bytes(out)))
    frames.sort(key=lambda x: x[0])
    cur_parent = 0
    full = bytearray()
    for i, (seq, pcrc, ccrc, data) in enumerate(frames):
        assert seq == i and pcrc == cur_parent
        full.extend(data)
        cur_parent = ccrc
    assert cur_parent == card["terminal_crc"]
    assert hashlib.sha256(full).hexdigest() == card["archive_sha256"]
    assert len(full) == card["size"]
    return full[256:256+48].decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw2 = lib.decode_layer_raw(ctrl, archives, 2, state["1"])
recs2 = lib.parse_lnp3(raw2)

a0 = solve_trellis_echo(recs2[0]["observations"])
a1 = solve_diff_stream(recs2[1]["observations"])
ans2 = a0 + "\n" + a1
print("L2 a0:", a0)
print("L2 a1:", a1)

raw3 = lib.decode_layer_raw(ctrl, archives, 3, ans2)
state["2"] = ans2
lib.save_state(state)
recs3 = lib.parse_lnp3(raw3)
print(f"\nLayer 3 decoded! len={len(raw3)}, records={len(recs3)}")
for i, r in enumerate(recs3):
    print(f"--- L3 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
```

### archive-output.txt
```text
=== SR9 FRAME FILTERING ===
Invalid CRC32: 134
Invalid epoch: 134
Invalid flow tuple: 0

=== STREAM RECONSTRUCTION ===
Stream 0: mask=be74d17bf2dee4a4 chunks=106 SHA256=OK
Stream 1: mask=e5ad8ea86470bb8c chunks=106 SHA256=OK
Stream 2: mask=887ab79505543473 chunks=106 SHA256=OK
Stream 3: mask=bd7a78dd02ce2c98 chunks=106 SHA256=OK
Stream 4: mask=cea5f0b869c5168d chunks=106 SHA256=OK
Stream 5: mask=ad7dc603292badea chunks=106 SHA256=OK
Stream 6: mask=49449e310b3ddafc chunks=106 SHA256=OK

=== INNER PCAP RECOVERY ===
Compressed bytes: 474764
Inflated bytes: 536835
SHA256: 0c9d4f007ed0ce9f779f400247f389ae48060793edd3b2652a76274846065d32
Archive integrity: VERIFIED
```

### dispatch-output.txt
```text
=== INNER PCAP REASSEMBLY ===
IPv4 packets: 1405
Complete UDP datagrams: 703
LDC3: 1
LDP3: 8
LDA3: 659
FILL: 35

=== CRC32 AND ANCHOR VALIDATION ===
Rejected CRC32 frames: 43
Anchor parts: 6
Duplicate candidates: {1: 2, 3: 2}
Anchor SHA256: VERIFIED
Complete encrypted archives: 18

=== RECOVERED DISPATCH ===
DISPATCH-E5B241C50A25B46745FF3982A11009449B701063650A22E0
```

## Evidence & Screenshots
- Pcap Fragment Reassembly (`./evidence/wlf-midnight-dispatch/01-pcap-fragment-reassembly.png`)
- Seven Stream Archive Recovery (`./evidence/wlf-midnight-dispatch/02-seven-stream-archive-recovery.png`)
- Inner Pcap Dispatch Recovery (`./evidence/wlf-midnight-dispatch/03-inner-pcap-dispatch-recovery.png`)
- Archive Flag Recovery (`./evidence/wlf-midnight-dispatch/04-archive-flag-recovery.png`)

## Verified Flag
```text
BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}
```

## Takeaway
Automated stage-by-stage verification and hash checking ensured exact recovery of WLF Midnight Dispatch.
