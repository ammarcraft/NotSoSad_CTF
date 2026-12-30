import base64
import hashlib
import json
import struct
import sys
import zlib
from collections import Counter, defaultdict

sys.path.insert(0, "ha")
import chain

d0 = json.loads(open("ha/records/09_0_data.bin").read())
card = d0[0]["json"]
cal = d0[1]["json"]

# Recover initial MTF permutation from witnesses (4 per index, >=3 correct)
by_idx = defaultdict(list)
for w in cal["witnesses"]:
    by_idx[w["index"]].extend(w["observations"])
mtf_init = []
for i in range(len(by_idx)):
    val, cnt = Counter(by_idx[i]).most_common(1)[0]
    assert cnt >= 3, (i, by_idx[i])
    mtf_init.append(val)
print("MTF table len:", len(mtf_init), "unique:", len(set(mtf_init)))

def bwt_inverse(last_col, primary):
    n = len(last_col)
    # Stable sort pairs (byte, idx)
    order = sorted(range(n), key=lambda i: (last_col[i], i))
    res = bytearray(n)
    cur = primary
    for k in range(n):
        cur = order[cur]
        res[k] = last_col[cur]
    return bytes(res)

def decode_runs_mtf(stream):
    if len(stream) % 2 != 0:
        return None
    table = list(mtf_init)
    out = bytearray()
    for i in range(0, len(stream), 2):
        cnt, idx = stream[i], stream[i + 1]
        if cnt == 0 or idx >= len(table):
            return None
        for _ in range(cnt):
            ch = table.pop(idx)
            table.insert(0, ch)
            out.append(ch)
    return bytes(out)

by_hdr = defaultdict(list)
for item in d0[2:]:
    raw = base64.b64decode(item["base64"])
    if len(raw) < 7:
        continue
    crc, usize, prev_lo = struct.unpack_from(">IHB", raw, 0)
    if usize != 69:
        continue
    by_hdr[(crc, usize, prev_lo)].append(raw[7:])

chunks = {}
for (crc, usize, prev_lo), streams in by_hdr.items():
    # Try each stream directly first, then majority-vote by length
    cands = list(streams)
    len_cnt = Counter(len(s) for s in streams)
    best_len = len_cnt.most_common(1)[0][0]
    same_len = [s for s in streams if len(s) == best_len]
    if len(same_len) >= 2:
        maj = bytes(Counter(s[i] for s in same_len).most_common(1)[0][0] for i in range(best_len))
        cands.insert(0, maj)
    found = False
    for st in cands:
        bwt = decode_runs_mtf(st)
        if bwt is None or len(bwt) != usize:
            continue
        for prim in range(usize):
            pt = bwt_inverse(bwt, prim)
            if (zlib.crc32(pt) & 0xFFFFFFFF) == crc:
                try:
                    s = pt.decode("ascii")
                except UnicodeDecodeError:
                    continue
                if len(s) == 69 and s[2] == "|" and s[:2].isdigit():
                    ci = int(s[:2])
                    chunks[ci] = (crc, prev_lo, s[3:])
                    found = True
                    break
        if found:
            break
    if not found:
        # Also try grouping by majority CRC? Print diagnostics
        print(f"Unresolved hdr crc={crc:08x} prev={prev_lo} count={len(streams)} lens={[len(s) for s in streams]}")

print("Recovered chunks:", len(chunks), sorted(chunks.keys()))
assert len(chunks) == card["parts"]
prev = 0
msg_parts = []
for ci in range(card["parts"]):
    crc, prev_lo, body = chunks[ci]
    assert prev_lo == prev, f"Chain mismatch at {ci}: {prev_lo} != {prev}"
    prev = crc & 0xFF
    msg_parts.append(body)
assert chunks[card["parts"] - 1][0] == card["terminal_crc32"]
ans0 = "".join(msg_parts)
h = hashlib.sha256(ans0.encode()).hexdigest()
assert h == card["archive_sha256"]
print("R9.0 SOLVED! SHA256 & CRC chain verified!")

# Puzzle 1 from handoff
ans1 = "322011202212120320230201032200321323|H10,H23,H24,H31,H36,H40,H45"
chain.save_answer(9, ans0 + "\n" + ans1)
items10 = chain.test_next(9)
print(f"RECORD 10 UNWRAPPED! {len(items10)} puzzles")
for i, (sp, dt) in enumerate(items10):
    print(f"--- R10.{i} ({len(dt)} bytes) ---")
    print(sp[:300])
