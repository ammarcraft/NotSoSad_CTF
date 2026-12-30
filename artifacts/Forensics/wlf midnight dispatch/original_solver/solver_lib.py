import struct, collections, socket, json, zlib, hashlib, os, random

PCAP_INNER = "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch/archive.bin"
STATE_FILE = "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch/state.json"

def load_archives():
    with open(PCAP_INNER, "rb") as f:
        data = f.read()
    off = 24
    groups = collections.defaultdict(list)
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", data[off:off+16])
        off += 16
        pkt = data[off:off+incl_len]
        off += incl_len
        ip = pkt[14:]
        ihl = (ip[0] & 0x0f) * 4
        total_len = struct.unpack("!H", ip[2:4])[0]
        ident = struct.unpack("!H", ip[4:6])[0]
        flags_frag = struct.unpack("!H", ip[6:8])[0]
        frag_off = (flags_frag & 0x1fff) * 8
        proto = ip[9]
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        payload = ip[ihl:total_len]
        groups[(src, dst, ident, proto)].append((frag_off, payload))
    def reassemble(frags):
        buf = bytearray()
        for foff, pay in sorted(frags, key=lambda x: x[0]):
            if len(buf) < foff + len(pay):
                buf.extend(b"\x00" * (foff + len(pay) - len(buf)))
            buf[foff:foff+len(pay)] = pay
        return bytes(buf)
    ctrl = None
    parts = collections.defaultdict(dict)
    for k, v in groups.items():
        out = reassemble(v)
        sport, dport, ulen, ucsum = struct.unpack("!HHHH", out[:8])
        upay = out[8:ulen]
        magic = upay[:4]
        if magic == b"LDC3":
            ctrl = json.loads(upay[4:].decode())
        elif magic == b"LDA3":
            seq, part, total, plen = struct.unpack("!HHHH", upay[4:12])
            payload = upay[12:12+plen]
            crc_recv = struct.unpack("!I", upay[12+plen:12+plen+4])[0]
            if (zlib.crc32(upay[:12+plen]) & 0xffffffff) != crc_recv:
                continue
            parts[seq][part] = payload
    archives = {seq: b"".join(parts[seq][i] for i in range(len(parts[seq]))) for seq in parts}
    return ctrl, archives

def decode_layer_raw(ctrl, archives, seq, prev_str):
    comp_enc = archives[seq]
    seed = ctrl["domain"].encode("ascii") + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(comp_enc))
    dec = bytes(a ^ b for a, b in zip(comp_enc, ks))
    return zlib.decompress(dec)

def parse_lnp3(raw):
    assert raw[:4] == b"LNP3", f"Not LNP3: {raw[:20]!r}"
    pos = 4
    recs = []
    while pos < len(raw):
        rlen = struct.unpack("<I", raw[pos:pos+4])[0]
        pos += 4
        recs.append(json.loads(raw[pos:pos+rlen].decode("utf-8")))
        pos += rlen
    return recs

def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)

def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"0": "DISPATCH-E5B241C50A25B46745FF3982A11009449B701063650A22E0"}

def solve_drift_register(j):
    by_dev = collections.defaultdict(list)
    for c in j["calibration"]:
        by_dev[c["device"]].append((c["reference"], c["raw"]))
    gain_opts = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    p_lo, p_hi = j["step_period_bounds"]
    bad = j["bad_per_device"]
    params = {}
    for dev in sorted(by_dev.keys()):
        pts = by_dev[dev]
        expected_good = len(pts) - bad
        found = []
        for g in gain_opts:
            for p in range(p_lo, p_hi + 1):
                cnt = collections.Counter()
                for t, raw in pts:
                    bias = raw - g * t - (t // p)
                    if b_lo <= bias <= b_hi:
                        cnt[bias] += 1
                if cnt:
                    bias, c = cnt.most_common(1)[0]
                    if c == expected_good:
                        found.append((g, bias, p))
        assert len(found) == 1, f"{dev}: found {found}"
        params[dev] = found[0]
    def invert(raw, g, b, p):
        # raw = g*t + b + t//p, strictly increasing
        lo, hi = 0, raw - b + 1000
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + b + (mid // p)
            if val == raw:
                return mid
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise ValueError(f"Could not invert raw={raw} with {(g,b,p)}")
    events = []
    for e in j["events"]:
        dev = e["device"]
        g, b, p = params[dev]
        t = invert(e["raw"], g, b, p)
        events.append((t, e["id"]))
    events.sort()
    ids_str = ",".join(eid for _, eid in events)
    cal_str = ";".join(f"{dev}:{params[dev][0]},{params[dev][1]},{params[dev][2]}" for dev in sorted(params.keys()))
    return f"{ids_str}|{cal_str}"

def poly_solve_mod(pts, p):
    # Solve Vandermonde system for len(pts) points mod p (constant-first)
    n = len(pts)
    A = []
    for x, y in pts:
        row = [1]
        for _ in range(1, n):
            row.append((row[-1] * x) % p)
        row.append(y % p)
        A.append(row)
    for col in range(n):
        piv = None
        for r in range(col, n):
            if A[r][col] % p != 0:
                piv = r
                break
        if piv is None:
            return None
        A[col], A[piv] = A[piv], A[col]
        inv = pow(A[col][col], p - 2, p)
        A[col] = [(v * inv) % p for v in A[col]]
        for r in range(n):
            if r != col and A[r][col] != 0:
                factor = A[r][col]
                A[r] = [(A[r][c] - factor * A[col][c]) % p for c in range(n + 1)]
    return [A[r][n] for r in range(n)]

def eval_poly(coeffs, x, p):
    val = 0
    for c in reversed(coeffs):
        val = (val * x + c) % p
    return val

def solve_numbered_shares(j):
    p = j["p"]
    lookup = {}
    for x in range(1, 101):
        lookup[((x*x + 17*x + 9) % p, (x*x*x + 3*x) % p)] = x
    pts = []
    for a, b, y in j["shares"]:
        x = lookup[(a, b)]
        pts.append((x, y))
    rng = random.Random(42)
    target = j["answer_sha256"]
    for _ in range(2000):
        sample = rng.sample(pts, 12)
        coeffs = poly_solve_mod(sample, p)
        if coeffs is None:
            continue
        good = sum(1 for x, y in pts if eval_poly(coeffs, x, p) == y)
        if good >= len(pts) - 9:
            ans = ",".join(str(c) for c in coeffs)
            if hashlib.sha256(ans.encode()).hexdigest() == target:
                return ans
    raise RuntimeError("Failed to solve numbered shares")

if __name__ == "__main__":
    ctrl, archives = load_archives()
    state = load_state()
    raw1 = decode_layer_raw(ctrl, archives, 1, state["0"])
    recs1 = parse_lnp3(raw1)
    a0 = solve_drift_register(recs1[0]["observations"][0]["json"])
    a1 = solve_numbered_shares(recs1[1]["observations"][0]["json"])
    ans1 = a0 + "\n" + a1
    print("Layer 1 a0:", a0[:120], "...")
    print("Layer 1 a1:", a1)
    raw2 = decode_layer_raw(ctrl, archives, 2, ans1)
    state["1"] = ans1
    save_state(state)
    recs2 = parse_lnp3(raw2)
    print(f"\nLayer 2 decoded! len={len(raw2)}, records={len(recs2)}")
    for i, r in enumerate(recs2):
        print(f"--- L2 REC {i}: {r['record']} ---")
        print(r["specification"])
        for obs in r["observations"]:
            s = json.dumps(obs.get("json", obs))
            print(f"  obs {obs['name']} ({len(s)} chars): {s[:300]}")
