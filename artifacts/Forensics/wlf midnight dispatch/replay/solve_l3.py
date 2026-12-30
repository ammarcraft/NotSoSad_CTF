import sys, json, zlib, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_latent_channel(j):
    states = j["states"]
    n = len(states)
    tc = j["transition_cost"]
    ec = j["emission_cost"]
    obs = j["observations"]
    start = j["start"]
    term = j["terminal"]
    if isinstance(start, str):
        start = states.index(start)
    if isinstance(term, str):
        term = states.index(term)
    # dp[s] = (cost, path_string)
    dp = [None] * n
    o0 = obs[0]
    for s in range(n):
        dp[s] = (tc[start][s] + ec[s][o0], states[s])
    for o in obs[1:]:
        ndp = [None] * n
        for ns in range(n):
            best = None
            for s in range(n):
                cand = (dp[s][0] + tc[s][ns] + ec[ns][o], dp[s][1] + states[ns])
                if best is None or cand < best:
                    best = cand
            ndp[ns] = best
        dp = ndp
    cost, path = dp[term]
    return f"{cost}|{path}"

def solve_redundant_delta(j):
    by_seq = collections.defaultdict(list)
    for row in j["rows"]:
        seq, key, prev0, stored, crc = row
        by_seq[seq].append((key, prev0, stored, crc))
    out = bytearray()
    for seq in sorted(by_seq.keys()):
        reps = by_seq[seq]
        key, prev0, _, crc = reps[0]
        # majority vote per byte
        voted = []
        for i in range(len(reps[0][2])):
            b = collections.Counter(r[2][i] for r in reps).most_common(1)[0][0]
            voted.append(b)
        prev = prev0
        plain = bytearray()
        for b in voted:
            p = b ^ prev ^ key
            plain.append(p)
            prev = p
        assert (zlib.crc32(plain) & 0xffffffff) == crc, f"seq {seq} CRC mismatch"
        out.extend(plain)
    return out.decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw3 = lib.decode_layer_raw(ctrl, archives, 3, state["2"])
recs3 = lib.parse_lnp3(raw3)

print("L3 R0 keys:", list(recs3[0]["observations"][0]["json"].keys()))
a0 = solve_latent_channel(recs3[0]["observations"][0]["json"])
a1 = solve_redundant_delta(recs3[1]["observations"][0]["json"])
ans3 = a0 + "\n" + a1
print("L3 a0:", a0)
print("L3 a1:", a1)

raw4 = lib.decode_layer_raw(ctrl, archives, 4, ans3)
state["3"] = ans3
lib.save_state(state)
recs4 = lib.parse_lnp3(raw4)
print(f"\nLayer 4 decoded! len={len(raw4)}, records={len(recs4)}")
for i, r in enumerate(recs4):
    print(f"--- L4 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
