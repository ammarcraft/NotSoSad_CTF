import sys, json, zlib, hashlib, base64, struct
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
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
