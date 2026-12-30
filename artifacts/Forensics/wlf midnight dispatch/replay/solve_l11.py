import sys, json, itertools
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

OPS = {
    "ADD": lambda a, b: (a + b) & 255,
    "SUB": lambda a, b: (a - b) & 255,
    "MUL": lambda a, b: (a * b) & 255,
    "XOR": lambda a, b: (a ^ b) & 255,
    "ROL": lambda a, b: ((a << (b & 7)) | (a >> ((8 - (b & 7)) & 7))) & 255,
    "MIX": lambda a, b: (3 * a + 5 * b) & 255,
}
OP_NAMES = list(OPS.keys())

def eval_rpn(expr, mapping):
    st = []
    for tok in expr:
        if isinstance(tok, int):
            st.append(tok)
        else:
            b = st.pop()
            a = st.pop()
            st.append(mapping[tok](a, b))
    return st[0]

def solve_postfix(j):
    print("  postfix keys:", list(j.keys()))
    tags = j["operators"]
    cal = j["calibration"]
    faults = j["faults"]
    expected = len(cal) - faults
    found = []
    for perm in itertools.permutations(OP_NAMES):
        mapping = {t: OPS[name] for t, name in zip(tags, perm)}
        good = sum(1 for c in cal if eval_rpn(c["expression"], mapping) == c["result"])
        if good == expected:
            found.append((perm, mapping))
    assert len(found) == 1, f"found {len(found)}"
    perm, mapping = found[0]
    tag_op = {t: name for t, name in zip(tags, perm)}
    main_exprs = j["program"]
    msg = bytes(eval_rpn(e, mapping) for e in main_exprs).decode("ascii")
    t_str = ",".join(f"{t}:{tag_op[t]}" for t in sorted(tags))
    return f"{msg}|{t_str}"

def solve_adj_powers(j):
    print("  adj keys:", list(j.keys()))
    p_map = {}
    for _, u, v in j["probes"]:
        p_map[u] = v
    inv = {v: u for u, v in p_map.items()}
    targets = j.get("targets") or j.get("target") or j.get("query")
    return ",".join(str(inv[t]) for t in targets)

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw11 = lib.decode_layer_raw(ctrl, archives, 11, state["10"])
recs11 = lib.parse_lnp3(raw11)

a0 = solve_postfix(recs11[0]["observations"][0]["json"])
print("L11 a0:", a0)
a1 = solve_adj_powers(recs11[1]["observations"][0]["json"])
print("L11 a1:", a1)

ans11 = a0 + "\n" + a1
raw12 = lib.decode_layer_raw(ctrl, archives, 12, ans11)
state["11"] = ans11
lib.save_state(state)
recs12 = lib.parse_lnp3(raw12)
print(f"\nLayer 12 decoded! len={len(raw12)}, records={len(recs12)}")
for i, r in enumerate(recs12):
    print(f"--- L12 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
