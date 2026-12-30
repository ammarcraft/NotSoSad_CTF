import sys, json, zlib, random, itertools, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

MOD = (1 << 127) - 1

def solve_linear_mod(A, b, p):
    n = len(A)
    M = [row[:] + [b[i] % p] for i, row in enumerate(A)]
    for col in range(n):
        piv = None
        for r in range(col, n):
            if M[r][col] % p != 0:
                piv = r
                break
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], p - 2, p)
        M[col] = [(v * inv) % p for v in M[col]]
        for r in range(n):
            if r != col and M[r][col] != 0:
                f = M[r][col]
                M[r] = [(M[r][c] - f * M[col][c]) % p for c in range(n + 1)]
    return [M[r][n] for r in range(n)]

def to_signed(v, p):
    return v - p if v > p // 2 else v

def solve_resonance(obs_list):
    by_name = {o["name"]: o["json"] for o in obs_list}
    cal = by_name["impulse-calibration.json"]
    ring = by_name["shuffled-ring.json"]
    print("  ring keys:", list(ring.keys()))
    trials = cal["trials"]
    L = cal["kernel_length"]
    c_lo, c_hi = cal["coefficient_range"]
    b_lo, b_hi = cal["bias_range"]
    faults = cal["faults"]
    expected = len(trials) - faults

    rng = random.Random(7)
    found = None
    for _ in range(10000):
        sample = rng.sample(trials, L)
        A = [x[1:] + [1] for x, y in sample]
        b = [y - x[0] for x, y in sample]
        sol = solve_linear_mod(A, b, MOD)
        if sol is None:
            continue
        vals = [to_signed(v, MOD) for v in sol]
        cs = [1] + vals[:-1]
        bias = vals[-1]
        if not (b_lo <= bias <= b_hi and all(c_lo <= c <= c_hi for c in cs)):
            continue
        good = sum(1 for x, y in trials if sum(cs[k] * x[k] for k in range(L)) + bias == y)
        if good == expected:
            found = (cs, bias)
            break
    assert found is not None
    cs, bias = found
    print(f"  kernel={cs}, bias={bias}")

    samples = ring["samples"]
    n = len(samples)
    hist_init = list(ring["history_oldest_first"]) # length 8
    crc_target = ring.get("crc32") or ring.get("plaintext_crc32")
    for r in range(n):
        rot = samples[r:] + samples[:r]
        hist = list(hist_init) # oldest first
        out = bytearray()
        ok = True
        for y in rot:
            # hist[-1] is x[t-1], ..., hist[-8] is x[t-8]
            s = bias + sum(cs[k] * hist[-k] for k in range(1, L))
            x = y - s
            if not (32 <= x <= 126):
                ok = False
                break
            out.append(x)
            hist.append(x)
        if ok:
            if crc_target is None or (zlib.crc32(out) & 0xffffffff) == crc_target:
                msg = out.decode("ascii")
                param_str = ",".join(str(c) for c in cs + [bias])
                return f"{msg}|{param_str}"
    raise RuntimeError("No valid rotation found")

def build_huffman_tree(lengths):
    items = sorted(((l, ch) for ch, l in lengths.items()))
    code = 0
    prev_l = items[0][0]
    root = {}
    for l, ch in items:
        if l > prev_l:
            code <<= (l - prev_l)
            prev_l = l
        node = root
        for b in range(l - 1, -1, -1):
            bit = (code >> b) & 1
            if bit not in node:
                node[bit] = {}
            node = node[bit]
        node["ch"] = ch
        code += 1
    return root

def decode_huffman(bits, root, expected_len):
    out = []
    node = root
    for bit in bits:
        node = node.get(bit)
        if node is None:
            return None
        if "ch" in node:
            out.append(node["ch"])
            node = root
            if len(out) > expected_len:
                return None
    if node is not root or len(out) != expected_len:
        return None
    return "".join(out)

def solve_telegraph(j):
    print("  telegraph keys:", list(j.keys()))
    pl = j["partial_lengths"]
    missing_chars = sorted(k for k, v in pl.items() if v is None)
    multiset = j["erased_length_multiset"]
    lanes = j["lanes"]
    tx = [int(c) for c in j["transmitted_bits"]]
    nbits = len(tx)
    lane_len = nbits // lanes
    exp_len = j.get("plaintext_length") or j.get("length")
    crc_target = j.get("crc32") or j.get("plaintext_crc32")
    windows = j.get("burst_windows") or j.get("windows")
    print(f"  nbits={nbits} lanes={lanes} exp_len={exp_len} windows={windows} crc={crc_target}")

    # Helper to deinterleave tx bits
    def deinterleave(bits):
        # split into `lanes` chunks of size lane_len, wait check if nbits % lanes != 0
        rem = nbits % lanes
        lens = [lane_len + (1 if i < rem else 0) for i in range(lanes)]
        chunks = []
        pos = 0
        for ll in lens:
            chunks.append(bits[pos:pos+ll])
            pos += ll
        out = [0] * nbits
        for i in range(nbits):
            out[i] = chunks[i % lanes][i // lanes]
        return out

    # Precompute all burst flips for each window
    def bursts_in(w):
        s, e = w
        res = []
        for l in (2, 3, 4):
            for st in range(s, e - l + 1):
                res.append((st, l))
        return res

    b0 = bursts_in(windows[0])
    b1 = bursts_in(windows[1])
    print(f"  burst counts: {len(b0)} x {len(b1)} = {len(b0)*len(b1)}")

    # Precompute inverse map: tx_pos -> raw_pos
    rem = nbits % lanes
    lens = [lane_len + (1 if i < rem else 0) for i in range(lanes)]
    starts = [0]
    for ll in lens[:-1]:
        starts.append(starts[-1] + ll)
    raw_base = deinterleave(tx)
    def flip_map(st, l):
        out = []
        for p in range(st, st + l):
            # find which lane p is in
            ln = 0
            while ln + 1 < lanes and p >= starts[ln + 1]:
                ln += 1
            idx_in_lane = p - starts[ln]
            raw_pos = idx_in_lane * lanes + ln
            out.append(raw_pos)
        return out

    b0_m = [(st, l, flip_map(st, l)) for st, l in b0]
    b1_m = [(st, l, flip_map(st, l)) for st, l in b1]

    # Precompute unique permutations
    perms = sorted(set(itertools.permutations(multiset)))
    print(f"  unique length perms: {len(perms)}")

    # For speed, only do full decode after finding candidate bursts matching end
    for perm in perms:
        lengths = dict(pl)
        for ch, lv in zip(missing_chars, perm):
            lengths[ch] = lv
        root = build_huffman_tree(lengths)
        # First check prefix before earliest affected raw_pos? Actually ~24*2000 = 48k checks, very fast!
        raw = list(raw_base)
        for st0, l0, mp0 in b0_m:
            for rp in mp0:
                raw[rp] ^= 1
            for st1, l1, mp1 in b1_m:
                for rp in mp1:
                    raw[rp] ^= 1
                msg = decode_huffman(raw, root, exp_len)
                if msg is not None and (zlib.crc32(msg.encode("ascii")) & 0xffffffff) == crc_target:
                    print(f"  FOUND! perm={perm} b0=({st0},{l0}) b1=({st1},{l1}) msg={msg}")
                    m_str = ",".join(f"{ch}:{lengths[ch]}" for ch in missing_chars)
                    return f"{msg}|{st0}:{l0},{st1}:{l1}|{m_str}"
                for rp in mp1:
                    raw[rp] ^= 1
            for rp in mp0:
                raw[rp] ^= 1
    raise RuntimeError("Failed telegraph")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw10 = lib.decode_layer_raw(ctrl, archives, 10, state["9"])
recs10 = lib.parse_lnp3(raw10)

a0 = solve_resonance(recs10[0]["observations"])
print("L10 a0:", a0)
a1 = solve_telegraph(recs10[1]["observations"][0]["json"])
print("L10 a1:", a1)

ans10 = a0 + "\n" + a1
raw11 = lib.decode_layer_raw(ctrl, archives, 11, ans10)
state["10"] = ans10
lib.save_state(state)
recs11 = lib.parse_lnp3(raw11)
print(f"\nLayer 11 decoded! len={len(raw11)}, records={len(recs11)}")
for i, r in enumerate(recs11):
    print(f"--- L11 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
