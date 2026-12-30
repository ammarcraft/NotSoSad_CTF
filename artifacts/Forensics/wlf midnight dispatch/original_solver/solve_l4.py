import sys, json, zlib, base64, struct, wave, io, math
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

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

def solve_circular_mult(j):
    p = j["p"]
    probes = j["probes"]
    n = len(probes[0][0])
    # y[i] = sum_j k[j] * x[(i-j) % n] mod p
    A = []
    b = []
    for x, y in probes:
        for i in range(n):
            row = [x[(i - j_idx) % n] % p for j_idx in range(n)]
            A.append(row)
            b.append(y[i] % p)
            if len(A) == n:
                break
        if len(A) == n:
            break
    k = solve_linear_mod(A, b, p)
    # verify on all probes
    for x, y in probes:
        for i in range(n):
            val = sum(k[j_idx] * x[(i - j_idx) % n] for j_idx in range(n)) % p
            assert val == y[i] % p
    print(f"  circular kernel verified (n={n}): {k}")
    # Build circulant matrix C where C[i][m] = k[(i-m)%n]
    C = [[k[(i - m) % n] % p for m in range(n)] for i in range(n)]
    out_bytes = bytearray()
    blocks = j.get("target") or j.get("blocks") or j.get("observations") or j.get("ciphertext")
    for blk in blocks:
        pt = solve_linear_mod(C, blk, p)
        out_bytes.extend(pt)
    return out_bytes.rstrip(b"\x00").decode("ascii")

def read_stereo_diff(b64):
    raw = base64.b64decode(b64)
    with wave.open(io.BytesIO(raw), "rb") as wf:
        sr = wf.getframerate()
        nch = wf.getnchannels()
        sw = wf.getsampwidth()
        nf = wf.getnframes()
        frames = wf.readframes(nf)
    assert nch == 2 and sw == 2
    samples = struct.unpack(f"<{nf*2}h", frames)
    diff = [samples[2*i] - samples[2*i+1] for i in range(nf)]
    return sr, diff

def goertzel(seg, sr, freq):
    w = 2.0 * math.pi * freq / sr
    coeff = 2.0 * math.cos(w)
    s0 = s1 = s2 = 0.0
    for x in seg:
        s0 = x + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return s1*s1 + s2*s2 - coeff*s1*s2

def solve_phantom_choir(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["receiver-card.json"]["json"]
    sr_p, pilot = read_stereo_diff(by_name["pilot.wav"]["base64"])
    sr_r, recv = read_stereo_diff(by_name["receiver.wav"]["base64"])
    assert sr_p == sr_r
    sr = sr_p

    # Find nonzero bursts in pilot
    nz = [1 if abs(x) > 5 else 0 for x in pilot]
    bursts = []
    i = 0
    while i < len(nz):
        if nz[i]:
            j = i
            while j < len(nz) and nz[j]:
                j += 1
            if j - i > 20:
                bursts.append((i, j, j - i))
            i = j
        else:
            i += 1
    print("  pilot bursts:", bursts)
    nom = card["nominal_pilot_samples"]
    alphas = [b[2] / n for b, n in zip(bursts, nom)]
    print("  alphas:", alphas)
    alpha = sum(alphas) / len(alphas)
    durs = [b[2] for b in bursts]
    low_f = [f / alpha for f in card["low_nominal_hz"]]
    high_f = [f / alpha for f in card["high_nominal_hz"]]
    alpha_str = card["alphabet"]
    sync = card["sync"]
    plen = card["payload_symbols"]
    total_syms = len(sync) + plen + 7
    s_lo, s_hi = card["start_interval"]

    # Also locate approximate energy start in recv
    # Actually we can just try both first_dur in (0,1) and find exact start with max sync correlation
    # First check energy envelope of recv
    nz_r = [i for i, x in enumerate(recv) if abs(x) > 50]
    print(f"  recv len={len(recv)}, first_nz={nz_r[0]}, last_nz={nz_r[-1]}, span={nz_r[-1]-nz_r[0]+1}")
    # Check sum of durations
    avg_syms = (total_syms // 2) * (durs[0] + durs[1]) + (total_syms % 2) * durs[0]
    print(f"  expected total span (even start): {avg_syms}, (odd start): {(total_syms//2)*(durs[0]+durs[1])+(total_syms%2)*durs[1]}")

    # Compute pilot bursts' exact nominal durations vs measured
    def decode_at(start, first_idx):
        # Compute symbol starts
        pos = float(start)
        syms = []
        idx = first_idx
        for k in range(total_syms):
            d_f = nom[idx] * alpha
            a = int(round(pos))
            b = int(round(pos + d_f))
            pos += d_f
            idx ^= 1
            if b > len(recv):
                return None
            seg = recv[a:b]
            li = max(range(len(low_f)), key=lambda r: goertzel(seg, sr, low_f[r]))
            hi = max(range(len(high_f)), key=lambda c: goertzel(seg, sr, high_f[c]))
            syms.append(alpha_str[li * len(high_f) + hi])
        return "".join(syms)

    # First search using coarse step on sync + exact check
    best = None
    for first_idx in (0, 1):
        # Find rough alpha from exact duration if needed
        for start in range(s_lo, s_hi + 1, 10):
            s = decode_at(start, first_idx)
            if s is None:
                continue
            if s[:len(sync)] == sync:
                msg = s[len(sync):len(sync)+plen]
                crc_str = s[len(sync)+plen:]
                crc_val = 0
                for ch in crc_str:
                    crc_val = crc_val * 32 + alpha_str.index(ch)
                if (zlib.crc32(msg.encode("ascii")) & 0xffffffff) == crc_val:
                    print(f"  FOUND exact! start={start} first_idx={first_idx} msg={msg}")
                    return msg
                if best is None:
                    best = (start, first_idx, s)

    # Fine search around first_nz
    for first_idx in (0, 1):
        for start in range(max(s_lo, nz_r[0] - 50), min(s_hi, nz_r[0] + 50) + 1):
            s = decode_at(start, first_idx)
            if s is None:
                continue
            if s[:len(sync)] == sync:
                msg = s[len(sync):len(sync)+plen]
                crc_str = s[len(sync)+plen:]
                crc_val = 0
                for ch in crc_str:
                    crc_val = crc_val * 32 + alpha_str.index(ch)
                if (zlib.crc32(msg.encode("ascii")) & 0xffffffff) == crc_val:
                    print(f"  FOUND fine! start={start} first_idx={first_idx} msg={msg}")
                    return msg
    print("  Best partial:", best)
    # Try exact float alpha from span
    for first_idx in (0, 1):
        span_est = nz_r[-1] - nz_r[0] + 1
        nom_sum = sum(nom[(first_idx + k) % 2] for k in range(total_syms))
        print(f"  first_idx={first_idx}: span_est/nom_sum = {span_est / nom_sum:.8f}")
    raise RuntimeError("Failed Phantom Choir")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw4 = lib.decode_layer_raw(ctrl, archives, 4, state["3"])
recs4 = lib.parse_lnp3(raw4)

print("L4 R0 keys:", list(recs4[0]["observations"][0]["json"].keys()))
a0 = solve_circular_mult(recs4[0]["observations"][0]["json"])
print("L4 a0:", a0)
a1 = solve_phantom_choir(recs4[1]["observations"])
print("L4 a1:", a1)

ans4 = a0 + "\n" + a1
raw5 = lib.decode_layer_raw(ctrl, archives, 5, ans4)
state["4"] = ans4
lib.save_state(state)
recs5 = lib.parse_lnp3(raw5)
print(f"\nLayer 5 decoded! len={len(raw5)}, records={len(recs5)}")
for i, r in enumerate(recs5):
    print(f"--- L5 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
