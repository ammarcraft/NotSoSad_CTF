import sys, json, zlib, base64, struct, wave, io, math, collections, hashlib
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def read_mono(b64):
    raw = base64.b64decode(b64)
    with wave.open(io.BytesIO(raw), "rb") as wf:
        sr = wf.getframerate()
        nch = wf.getnchannels()
        sw = wf.getsampwidth()
        nf = wf.getnframes()
        frames = wf.readframes(nf)
    assert nch == 1 and sw == 2
    samples = struct.unpack(f"<{nf}h", frames)
    return sr, samples

def goertzel(seg, sr, freq):
    w = 2.0 * math.pi * freq / sr
    coeff = 2.0 * math.cos(w)
    s0 = s1 = s2 = 0.0
    for x in seg:
        s0 = x + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return s1*s1 + s2*s2 - coeff*s1*s2

def solve_spectrum_card(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["terminal-card.json"]["json"]
    print("  card:", card)
    sr_t, train = read_mono(by_name["training.wav"]["base64"])
    sr_r, recv = read_mono(by_name["recording.wav"]["base64"])
    assert sr_t == sr_r
    sr = sr_t
    tsym = card["training_symbols"]
    n_t = len(tsym)
    actual_dur = len(train) / n_t
    alpha = actual_dur / card["nominal_training_samples"]
    print(f"  train len={len(train)}, actual_dur={actual_dur}, alpha={alpha}")

    cands = card["nominal_frequency_candidates"]
    scaled = [f / alpha for f in cands]
    codebook = {}
    for i, ch in enumerate(tsym):
        a = int(round(i * actual_dur))
        b = int(round((i + 1) * actual_dur))
        seg = train[a:b]
        powers = [(goertzel(seg, sr, sf), f) for sf, f in zip(scaled, cands)]
        powers.sort(reverse=True)
        f1, f2 = sorted([powers[0][1], powers[1][1]])
        codebook[ch] = (f1, f2)
    alpha_str = card["alphabet"]
    assert len(set(codebook.values())) == len(alpha_str) == 32
    print(f"  codebook unique pairs: {len(set(codebook.values()))}")

    # Precompute pair list for fast decoding
    pair_list = [(ch, codebook[ch][0] / alpha, codebook[ch][1] / alpha) for ch in alpha_str]
    all_scaled = {f: f / alpha for f in cands}

    sync = card["sync"]
    plen = card.get("payload_symbols", 64)
    total_syms = len(sync) + plen + 7
    s_lo, s_hi = card["start_interval"]

    # Locate first nonzero sample in recv
    nz_r = [i for i, x in enumerate(recv) if abs(x) > 50]
    print(f"  recv len={len(recv)}, first_nz={nz_r[0]}, last_nz={nz_r[-1]}, span={nz_r[-1]-nz_r[0]+1}")
    # Check expected span for each delta candidate
    span = nz_r[-1] - nz_r[0] + 1
    for d in card["actual_duration_delta_candidates"]:
        for scale_name, d_eff in [("raw", d), ("scaled", d * alpha)]:
            s0 = (total_syms // 2) * (actual_dur + actual_dur + d_eff) + (total_syms % 2) * actual_dur
            s1 = (total_syms // 2) * (actual_dur + actual_dur + d_eff) + (total_syms % 2) * (actual_dur + d_eff)
            print(f"  delta={d} ({scale_name}={d_eff:.2f}): span_even={s0:.1f} span_odd={s1:.1f} (actual={span})")

    # Try exact matching delta + start
    def decode_sym(seg):
        powers = {f: goertzel(seg, sr, sf) for f, sf in all_scaled.items()}
        best_ch = max(alpha_str, key=lambda ch: powers[codebook[ch][0]] + powers[codebook[ch][1]])
        return best_ch

    def decode_all(start, d_short, d_long, first_long):
        pos = float(start)
        out = []
        is_long = first_long
        for k in range(total_syms):
            d = d_long if is_long else d_short
            a = int(round(pos))
            b = int(round(pos + d))
            pos += d
            is_long = not is_long
            if b > len(recv):
                return None
            out.append(decode_sym(recv[a:b]))
        return "".join(out)

    # First check which (d, start, first_long) matches sync and CRC
    for d in card["actual_duration_delta_candidates"]:
        for d_eff in (d, d * alpha):
            for first_long in (False, True):
                exp_span = (total_syms // 2) * (2 * actual_dur + d_eff) + (total_syms % 2) * (actual_dur + (d_eff if first_long else 0))
                if abs(exp_span - span) > 100:
                    continue
                for start in range(max(s_lo, nz_r[0] - 50), min(s_hi, nz_r[0] + 50) + 1, 1):
                    # quick check sync first
                    pos = float(start)
                    is_long = first_long
                    ok = True
                    for k, sc in enumerate(sync):
                        dd = d_eff + actual_dur if is_long else actual_dur
                        a, b = int(round(pos)), int(round(pos + dd))
                        pos += dd
                        is_long = not is_long
                        if decode_sym(recv[a:b]) != sc:
                            ok = False
                            break
                    if not ok:
                        continue
                    s = decode_all(start, actual_dur, actual_dur + d_eff, first_long)
                    if s is None:
                        continue
                    msg = s[len(sync):len(sync)+plen]
                    crc_str = s[len(sync)+plen:]
                    crc_val = 0
                    for ch in crc_str:
                        crc_val = crc_val * 32 + alpha_str.index(ch)
                    if (zlib.crc32(msg.encode("ascii")) & 0xffffffff) == crc_val:
                        print(f"  FOUND! d={d} d_eff={d_eff} first_long={first_long} start={start} msg={msg}")
                        cb_str = ",".join(f"{codebook[ch][0]}/{codebook[ch][1]}" for ch in alpha_str)
                        return f"{msg}|{cb_str}"
    raise RuntimeError("Failed Spectrum Card")

def solve_lane_perm(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["card.json"]["json"]
    width = card["width"]
    faults = card["faults"]
    cal = [(bytes.fromhex(a), bytes.fromhex(b)) for a, b in card["calibration"]]
    expected = len(cal) - faults
    perm = [None] * width
    mask = [None] * width
    for col in range(width):
        found = []
        for src in range(width):
            cnt = collections.Counter(b[col] ^ a[src] for a, b in cal)
            m, c = cnt.most_common(1)[0]
            if c >= expected:
                found.append((src, m, c))
        assert len(found) == 1, f"col {col}: {found}"
        perm[col], mask[col], _ = found[0]
    print(f"  perm={perm}, mask={[hex(x) for x in mask]}")
    lanes = [base64.b64decode(by_name[f"lanes/{i}.bin"]["base64"]) for i in range(width)]
    nwords = len(lanes[0])
    out = bytearray()
    for w in range(nwords):
        word = [0] * width
        for col in range(width):
            word[perm[col]] = lanes[col][w] ^ mask[col]
        out.extend(word)
    data = bytes(out[:card["size"]])
    assert hashlib.sha256(data).hexdigest() == card["archive_sha256"]
    return data[256:256+48].decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw6 = lib.decode_layer_raw(ctrl, archives, 6, state["5"])
recs6 = lib.parse_lnp3(raw6)

a0 = solve_spectrum_card(recs6[0]["observations"])
print("L6 a0:", a0[:120], "...")
a1 = solve_lane_perm(recs6[1]["observations"])
print("L6 a1:", a1)

ans6 = a0 + "\n" + a1
raw7 = lib.decode_layer_raw(ctrl, archives, 7, ans6)
state["6"] = ans6
lib.save_state(state)
recs7 = lib.parse_lnp3(raw7)
print(f"\nLayer 7 decoded! len={len(raw7)}, records={len(recs7)}")
for i, r in enumerate(recs7):
    print(f"--- L7 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
