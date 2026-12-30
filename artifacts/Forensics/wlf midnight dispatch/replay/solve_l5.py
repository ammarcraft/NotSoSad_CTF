import sys, json, hashlib, collections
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

def get_offset(media):
    # find sync key name
    for k in ("sync", "calibration", "sync_records"):
        if k in media:
            recs = media[k]
            break
    else:
        raise ValueError(f"Unknown keys in media: {list(media.keys())}")
    diffs = collections.Counter()
    for r in recs:
        if isinstance(r, dict):
            raw = r.get("raw_time", r.get("raw"))
            ref = r.get("reference", r.get("true_time", r.get("time")))
        else:
            raw, ref = r[0], r[1]
        diffs[raw - ref] += 1
    off, cnt = diffs.most_common(1)[0]
    print(f"  offset={off} (count={cnt}/{len(recs)})")
    return off

def solve_logbook(obs_list):
    by_name = {o["name"]: o["json"] for o in obs_list}
    amber = by_name["amber.json"]
    obsidian = by_name["obsidian.json"]
    headers_obj = by_name["headers.json"]
    print("  amber keys:", list(amber.keys()), "headers keys:", list(headers_obj.keys()))
    cal = headers_obj["clock_calibration"]
    if isinstance(cal, dict):
        a_off = collections.Counter(r["raw_time"] - r.get("reference", r.get("time")) for r in cal["amber"]).most_common(1)[0][0]
        o_off = collections.Counter(r["raw_time"] - r.get("reference", r.get("time")) for r in cal["obsidian"]).most_common(1)[0][0]
    else:
        a_recs = [r for r in cal if r.get("medium") == "amber"]
        o_recs = [r for r in cal if r.get("medium") == "obsidian"]
        a_off = collections.Counter(r["raw"] - r["trusted"] for r in a_recs).most_common(1)[0][0]
        o_off = collections.Counter(r["raw"] - r["trusted"] for r in o_recs).most_common(1)[0][0]
    print(f"  a_off={a_off}, o_off={o_off}")

    # Index fragments by corrected time
    a_by_t = collections.defaultdict(list)
    for f in amber["fragments"]:
        a_by_t[f["raw_time"] - a_off].append(f["fragment"])
    o_by_t = collections.defaultdict(list)
    for f in obsidian["fragments"]:
        o_by_t[f["raw_time"] - o_off].append(f["fragment"])

    headers = headers_obj["headers"]
    by_dig = collections.defaultdict(list)
    for h in headers:
        by_dig[h["digest"]].append(h)
    term = headers_obj.get("terminal_digest") or headers_obj.get("terminal")
    genesis = headers_obj.get("genesis_parent") or headers_obj.get("genesis")
    print(f"  headers={len(headers)}, term={term}, genesis={genesis}")

    # DFS backwards from terminal digest using exact sequence
    def dfs(dig, exp_seq):
        if dig == genesis and exp_seq == -1:
            return []
        for h in by_dig.get(dig, []):
            if h["sequence"] == exp_seq:
                res = dfs(h["parent"], exp_seq - 1)
                if res is not None:
                    return res + [dig]
        return None
    dig_chain = dfs(term, headers_obj["records"] - 1)
    assert dig_chain is not None
    print(f"  dig_chain len={len(dig_chain)}")

    ids = []
    payloads = []
    for seq_i, target in enumerate(dig_chain):
        found = None
        found_id = None
        for h in by_dig[target]:
            if h["sequence"] != seq_i:
                continue
            t = h["time"]
            acands = [x for dt in range(-2, 3) for x in a_by_t.get(t + dt, [])]
            ocands = [x for dt in range(-2, 3) for x in o_by_t.get(t + dt, [])]
            prefix = f"{h['id']}|{h['sequence']}|{h['time']}|"
            suffix = f"|{h['parent']}"
            for a in acands:
                for o in ocands:
                    pl = a + o
                    if hashlib.sha256((prefix + pl + suffix).encode("utf-8")).hexdigest() == target:
                        found = pl
                        found_id = h["id"]
                        break
                if found:
                    break
            if found:
                break
        assert found is not None, f"Failed header seq={seq_i} target={target}"
        ids.append(found_id)
        payloads.append(found)
    phash = hashlib.sha256("".join(payloads).encode("utf-8")).hexdigest()
    return ",".join(ids) + "|" + phash

def solve_erasure_rows(j):
    p = j["p"]
    lane_x = {lane: x for lane, x in j["lane_calibration"]}
    by_stripe = collections.defaultdict(list)
    for stripe, lane, y in j["packets"]:
        by_stripe[stripe].append((lane_x[lane], y))
    out = bytearray()
    for stripe in sorted(by_stripe.keys()):
        pts = by_stripe[stripe]
        A = []
        b = []
        for x, y in pts[:6]:
            row = [1]
            for _ in range(5):
                row.append((row[-1] * x) % p)
            A.append(row)
            b.append(y % p)
        coeffs = solve_linear_mod(A, b, p)
        # verify remaining points
        for x, y in pts[6:]:
            val = 0
            for c in reversed(coeffs):
                val = (val * x + c) % p
            assert val == y % p
        out.extend(coeffs)
    return out.decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw5 = lib.decode_layer_raw(ctrl, archives, 5, state["4"])
recs5 = lib.parse_lnp3(raw5)

a0 = solve_logbook(recs5[0]["observations"])
a1 = solve_erasure_rows(recs5[1]["observations"][0]["json"])
ans5 = a0 + "\n" + a1
print("L5 a0:", a0[:120], "...")
print("L5 a1:", a1)

raw6 = lib.decode_layer_raw(ctrl, archives, 6, ans5)
state["5"] = ans5
lib.save_state(state)
recs6 = lib.parse_lnp3(raw6)
print(f"\nLayer 6 decoded! len={len(raw6)}, records={len(recs6)}")
for i, r in enumerate(recs6):
    print(f"--- L6 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
