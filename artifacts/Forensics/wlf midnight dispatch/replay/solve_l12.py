import sys, json, zlib, struct, hashlib, collections, itertools
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def hamming74_encode(nib):
    d3 = (nib >> 3) & 1
    d5 = (nib >> 2) & 1
    d6 = (nib >> 1) & 1
    d7 = nib & 1
    p1 = d3 ^ d5 ^ d7
    p2 = d3 ^ d6 ^ d7
    p4 = d5 ^ d6 ^ d7
    return [p1, p2, d3, p4, d5, d6, d7] # 0-indexed corresponds to positions 1..7

def hamming74_decode(bits7):
    b = [0] + list(bits7)
    s1 = b[1] ^ b[3] ^ b[5] ^ b[7]
    s2 = b[2] ^ b[3] ^ b[6] ^ b[7]
    s4 = b[4] ^ b[5] ^ b[6] ^ b[7]
    syn = s1 | (s2 << 1) | (s4 << 2)
    if syn != 0:
        b[syn] ^= 1
    return (b[3] << 3) | (b[5] << 2) | (b[6] << 1) | b[7]

def solve_sheared(obs_list):
    by_name = {o["name"]: o["json"] for o in obs_list}
    cap = by_name["capture.json"]
    cal = by_name["codebook-calibration.json"]
    print("  cap keys:", list(cap.keys()), "cal keys:", list(cal.keys()))
    training = cal["training"]
    # For each exported bit position j in 0..6, find canonical idx i in 0..6 and polarity p
    perm = [None] * 7
    pol = [None] * 7
    for j in range(7):
        best = None
        for i in range(7):
            for p in (0, 1):
                matches = sum(1 for nib, obs in training if (hamming74_encode(nib)[i] ^ p) == obs[j])
                if best is None or matches > best[0]:
                    best = (matches, i, p)
        perm[j], pol[j] = best[1], best[2]
        print(f"  exp[{j}] = canon[{perm[j]}] ^ {pol[j]} ({best[0]}/{len(training)})")

    bits = [int(c) for c in cap["bits"]]
    nwords = len(bits) // 7
    # Split into 7 planes
    planes = [bits[k * nwords:(k + 1) * nwords] for k in range(7)]

    # Check if planes are in sorted tag order vs exported order
    # If planes are tagged, we know order! Otherwise try direct first
    def decode_with_plane_order(plane_order):
        out_nibs = []
        for w in range(nwords):
            canon = [0] * 7
            for exp_j in range(7):
                p_idx = plane_order[exp_j]
                canon[perm[exp_j]] = planes[p_idx][w] ^ pol[exp_j]
            out_nibs.append(hamming74_decode(canon))
        data = bytes((out_nibs[i] << 4) | out_nibs[i + 1] for i in range(0, len(out_nibs), 2))
        msg = data[:-4]
        crc_recv = struct.unpack(">I", data[-4:])[0]
        if (zlib.crc32(msg) & 0xffffffff) == crc_recv:
            return msg.decode("ascii")
        return None

    res = decode_with_plane_order(list(range(7)))
    if res is not None:
        return f"{res}|{','.join(str(x) for x in perm)}|{''.join(str(x) for x in pol)}"

    # Check if there is a plane tag order in cal or cap
    for k, v in cap.items():
        if k != "bits":
            print(f"  cap[{k}] = {v}")
    # Try all 7! = 5040 plane orders? That's super fast if needed!
    print("  Direct order failed; trying 7! plane orders...")
    for po in itertools.permutations(range(7)):
        res = decode_with_plane_order(po)
        if res is not None:
            print(f"  FOUND plane_order={po}")
            return f"{res}|{','.join(str(x) for x in perm)}|{''.join(str(x) for x in pol)}"
    raise RuntimeError("Failed Sheared Codebook")

def solve_fragment_pool(j):
    print("  fp keys:", list(j.keys()))
    frags = collections.defaultdict(dict)
    counts = {}
    for hx in j["pages"]:
        raw = bytes.fromhex(hx)
        if len(raw) < 10:
            continue
        fid, fidx, cnt = struct.unpack("<IBB", raw[:6])
        body = raw[6:-4]
        crc_recv = struct.unpack("<I", raw[-4:])[0]
        if (zlib.crc32(raw[:-4]) & 0xffffffff) != crc_recv:
            continue
        frags[fid][fidx] = body
        counts[fid] = cnt

    frames = []
    for fid, fdict in frags.items():
        cnt = counts[fid]
        if len(fdict) != cnt:
            continue
        frame = b"".join(fdict[i] for i in range(cnt))
        if len(frame) != 2 + 12 + 8 + 12 + 4:
            continue
        crc_recv = struct.unpack("<I", frame[-4:])[0]
        if (zlib.crc32(frame[:-4]) & 0xffffffff) != crc_recv:
            continue
        seq = struct.unpack("<H", frame[:2])[0]
        parent = frame[2:14]
        payload = frame[14:22]
        dig = frame[22:34]
        if hashlib.blake2s(frame[:22], digest_size=12).digest() != dig:
            continue
        frames.append((seq, parent, payload, dig))

    by_parent = {f[1]: f for f in frames}
    term = bytes.fromhex(j.get("terminal_digest") or j.get("terminal"))
    cur = b"\x00" * 12
    out = bytearray()
    seq_exp = 0
    while cur != term:
        f = by_parent[cur]
        assert f[0] == seq_exp
        out.extend(f[2])
        cur = f[3]
        seq_exp += 1
    return out.decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw12 = lib.decode_layer_raw(ctrl, archives, 12, state["11"])
recs12 = lib.parse_lnp3(raw12)

a0 = solve_sheared(recs12[0]["observations"])
print("L12 a0:", a0)
a1 = solve_fragment_pool(recs12[1]["observations"][0]["json"])
print("L12 a1:", a1)

ans12 = a0 + "\n" + a1
raw13 = lib.decode_layer_raw(ctrl, archives, 13, ans12)
state["12"] = ans12
lib.save_state(state)
recs13 = lib.parse_lnp3(raw13)
print(f"\nLayer 13 decoded! len={len(raw13)}, records={len(recs13)}")
for i, r in enumerate(recs13):
    print(f"--- L13 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
