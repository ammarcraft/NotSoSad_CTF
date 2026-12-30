import sys, json, zlib, base64, struct, hashlib, collections, random, math
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def inv_mtf(indices, table):
    tbl = list(table)
    out = bytearray()
    for idx in indices:
        if idx >= len(tbl):
            return None
        val = tbl.pop(idx)
        tbl.insert(0, val)
        out.append(val)
    return bytes(out)

def inv_bwt(L, primary):
    n = len(L)
    # Stable sort of (L[i], i) gives F and T (LF mapping)
    order = sorted(range(n), key=lambda i: L[i])
    # Next row from F->L is order
    # Starting at primary, follow order
    out = bytearray(n)
    idx = primary
    for i in range(n):
        idx = order[idx]
        out[i] = L[idx]
    return bytes(out)

def solve_textile_codec(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["archive-card.json"]["json"]
    cal = by_name["codec-calibration.json"]["json"]
    print("  cal keys:", list(cal.keys()))
    # Recover initial MTF table
    w_key = "witnesses" if "witnesses" in cal else [k for k in cal if k != "possible_characters"][0]
    by_idx = {}
    for w in cal[w_key]:
        by_idx[w["index"]] = collections.Counter(w["observations"]).most_common(1)[0][0]
    table = [by_idx[i] for i in sorted(by_idx.keys())]
    print(f"  MTF table len={len(table)} (unique={len(set(table))})")

    valid_blocks = {} # (crc, ptag) -> (idx_int, msg_str)
    for name, o in by_name.items():
        if not name.startswith("weaves/"):
            continue
        raw = base64.b64decode(o["base64"])
        if len(raw) < 7:
            continue
        crc, usize, ptag = struct.unpack(">IHB", raw[:7])
        body = raw[7:]
        if len(body) % 2 != 0:
            continue
        indices = []
        ok = True
        for i in range(0, len(body), 2):
            cnt, idx = body[i], body[i+1]
            if cnt == 0 or idx >= len(table):
                ok = False
                break
            indices.extend([idx] * cnt)
        if not ok or len(indices) != usize:
            continue
        L = inv_mtf(indices, table)
        if L is None:
            continue
        # Try all primary rows
        for prim in range(usize):
            pt = inv_bwt(L, prim)
            if (zlib.crc32(pt) & 0xffffffff) == crc:
                s = pt.decode("ascii")
                if len(s) >= 3 and s[2] == "|" and s[:2].isdigit():
                    valid_blocks[(crc, ptag, s)] = (int(s[:2]), s[3:])
                    break

    print(f"  valid decoded textile blocks: {len(valid_blocks)}")
    by_chunk = collections.defaultdict(list)
    for (crc, ptag, s), (cidx, msg) in valid_blocks.items():
        by_chunk[cidx].append((ptag, crc, msg, s))

    parts = card["parts"]
    term = card["terminal_crc32"]
    target_sha = card["archive_sha256"]

    found = []
    def dfs(pos, ptag, path):
        if pos == parts:
            if path[-1][1] == term:
                full = "".join(x[2] for x in path)
                if hashlib.sha256(full.encode("ascii")).hexdigest() == target_sha:
                    found.append(full)
                    return True
            return False
        for item in by_chunk.get(pos, []):
            if item[0] != ptag:
                continue
            if pos == parts - 1 and item[1] != term:
                continue
            path.append(item)
            if dfs(pos + 1, item[1] & 255, path):
                return True
            path.pop()
        return False

    ok = dfs(0, 0, [])
    assert ok and found, "DFS failed for textile codec"
    return found[0]

def solve_residue_chronicle(obs_list):
    by_name = {o["name"]: o["json"] for o in obs_list}
    cap = by_name["captures.json"]
    ccal = by_name["channel-calibration.json"]
    print("  cap keys:", list(cap.keys()), "ccal keys:", list(ccal.keys()))
    cap_map = {r["channel"]: r["captured"] for r in cap["records"]}
    target_sha = cap.get("sha256") or cap.get("digest_sha256") or cap.get("answer_sha256") or ccal.get("sha256")
    bit_bound = cap.get("bit_bound", 150)
    max_val = 1 << bit_bound

    residues = [] # (channel, p, r)
    for ch in ccal["channels"]:
        name = ch["channel"]
        p = ch["modulus"]
        vecs = ch["test_vectors"]
        best = None
        for i in range(len(vecs)):
            x1, y1 = vecs[i]
            for j in range(i + 1, len(vecs)):
                x2, y2 = vecs[j]
                dx = (x1 - x2) % p
                if dx == 0:
                    continue
                g = ((y1 - y2) * pow(dx, p - 2, p)) % p
                if g == 0:
                    continue
                b = (y1 - g * x1) % p
                matches = sum(1 for x, y in vecs if (g * x + b) % p == y % p)
                if best is None or matches > best[0]:
                    best = (matches, g, b)
        assert best[0] == len(vecs) - 2, f"{name}: best={best} of {len(vecs)}"
        _, g, b = best
        y = cap_map[name]
        r = ((y - b) * pow(g, p - 2, p)) % p
        residues.append((name, p, r))

    print(f"  total channels: {len(residues)}, target_sha={target_sha}")
    # CRT helper
    def crt(items):
        x = 0
        M = 1
        for _, p, r in items:
            # x + M*t = r mod p
            t = ((r - x) * pow(M % p, p - 2, p)) % p
            x += M * t
            M *= p
        return x, M

    # Find how many channels are needed for > 2^150
    prods = 1
    k_need = 0
    for _, p, _ in residues:
        prods *= p
        k_need += 1
        if prods >= max_val:
            break
    print(f"  channels needed for 2^{bit_bound}: {k_need}/{len(residues)}")
    rng = random.Random(123)
    for trial in range(50000):
        sample = rng.sample(residues, k_need)
        x, M = crt(sample)
        if x < max_val:
            if target_sha is None:
                # check consistency
                good = [ch for ch, p, r in residues if x % p == r]
                if len(good) >= len(residues) - 5:
                    bad = sorted(ch for ch, p, r in residues if x % p != r)
                    print(f"  FOUND (consensus, trial {trial}): bad={bad}")
                    return f"{x}|{','.join(bad)}"
            else:
                if hashlib.sha256(x.to_bytes(19, "big")).hexdigest() == target_sha:
                    bad = sorted(ch for ch, p, r in residues if x % p != r)
                    print(f"  FOUND (sha, trial {trial}): bad={bad}")
                    return f"{x}|{','.join(bad)}"
    raise RuntimeError("Failed Residue Chronicle")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw9 = lib.decode_layer_raw(ctrl, archives, 9, state["8"])
recs9 = lib.parse_lnp3(raw9)

a0 = solve_textile_codec(recs9[0]["observations"])
print("L9 a0:", a0[:120], "...")
a1 = solve_residue_chronicle(recs9[1]["observations"])
print("L9 a1:", a1)

ans9 = a0 + "\n" + a1
raw10 = lib.decode_layer_raw(ctrl, archives, 10, ans9)
state["9"] = ans9
lib.save_state(state)
recs10 = lib.parse_lnp3(raw10)
print(f"\nLayer 10 decoded! len={len(raw10)}, records={len(recs10)}")
for i, r in enumerate(recs10):
    print(f"--- L10 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
