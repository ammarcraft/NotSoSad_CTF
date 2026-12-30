import sys, json, zlib, base64, struct, hashlib, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_carved(j):
    print("  carved keys:", list(j.keys()))
    img = base64.b64decode(j["image"])
    marker = b"\x9d\x53\x52"
    pos = 0
    recs = collections.defaultdict(list)
    while True:
        idx = img.find(marker, pos)
        if idx == -1:
            break
        pos = idx + 1
        st = idx + 3
        if st + 2 + 4 + 16 + 1 > len(img):
            continue
        seq = struct.unpack(">H", img[st:st+2])[0]
        parent = img[st+6:st+22]
        plen = img[st+22]
        end_pay = st + 23 + plen
        end_dig = end_pay + 16
        end_crc = end_dig + 4
        if end_crc > len(img):
            continue
        crc_recv = struct.unpack(">I", img[end_dig:end_crc])[0]
        if (zlib.crc32(img[st:end_dig]) & 0xffffffff) != crc_recv:
            continue
        dig = img[end_pay:end_dig]
        if hashlib.sha256(img[st:end_pay]).digest()[:16] != dig:
            continue
        payload = img[st+23:end_pay]
        recs[parent].append((seq, payload, dig))
    print(f"  carved valid parent keys: {len(recs)}, total recs: {sum(len(v) for v in recs.values())}")
    term = bytes.fromhex(j.get("terminal") or j.get("terminal_digest"))
    def dfs(cur, seq_exp):
        if cur == term:
            return b""
        for seq, pl, dig in recs.get(cur, []):
            if seq == seq_exp:
                rest = dfs(dig, seq_exp + 1)
                if rest is not None:
                    return pl + rest
        return None
    res = dfs(b"\x00" * 16, 0)
    assert res is not None
    return res.decode("ascii")

def solve_affine(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["card.json"]["json"]
    ct = base64.b64decode(by_name["capture.bin"]["base64"])
    print("  affine card keys:", list(card.keys()))
    cal = card["calibration"]
    best = None
    for m in range(1, 256, 2):
        for b in range(256):
            matches = sum(1 for x, y in cal if (m * x + b) & 255 == y)
            if best is None or matches > best[0]:
                best = (matches, m, b)
    cnt, m, b = best
    print(f"  m={m}, b={b}, matches={cnt}/{len(cal)}")
    inv_m = pow(m, -1, 256)
    init = card.get("initial_feedback") or card.get("iv") or card.get("seed") or card.get("initial")
    prev = init
    out = bytearray()
    for c in ct:
        x = ((c - b) * inv_m) & 255
        out.append(x ^ prev)
        prev = c
    data = bytes(out[:card["size"]])
    assert hashlib.sha256(data).hexdigest() == card["archive_sha256"]
    return data[256:256+48].decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw14 = lib.decode_layer_raw(ctrl, archives, 14, state["13"])
recs14 = lib.parse_lnp3(raw14)

a0 = solve_carved(recs14[0]["observations"][0]["json"])
print("L14 a0:", a0)
a1 = solve_affine(recs14[1]["observations"])
print("L14 a1:", a1)

ans14 = a0 + "\n" + a1
raw15 = lib.decode_layer_raw(ctrl, archives, 15, ans14)
state["14"] = ans14
lib.save_state(state)
recs15 = lib.parse_lnp3(raw15)
print(f"\nLayer 15 decoded! len={len(raw15)}, records={len(recs15)}")
for i, r in enumerate(recs15):
    print(f"--- L15 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
