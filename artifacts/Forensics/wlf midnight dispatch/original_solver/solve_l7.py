import sys, json, zlib, base64, struct, hashlib, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_erased_stripes(obs_list):
    by_name = {o["name"]: o for o in obs_list}
    card = by_name["card.json"]["json"]
    dl = card["data_lanes"]
    bsize = card["block_bytes"]
    stripes = card["stripes"]
    lanes = collections.defaultdict(dict)
    for name, o in by_name.items():
        if name == "card.json":
            continue
        raw = base64.b64decode(o["base64"])
        stripe, lane = struct.unpack(">HB", raw[:3])
        block = raw[3:3+bsize]
        crc_recv = struct.unpack(">I", raw[3+bsize:3+bsize+4])[0]
        if (zlib.crc32(raw[:3+bsize]) & 0xffffffff) != crc_recv:
            continue
        lanes[stripe][lane] = block
    out = bytearray()
    for s in range(stripes):
        present = lanes[s]
        missing = [i for i in range(dl + 1) if i not in present]
        assert len(missing) == 1
        m = missing[0]
        rec = bytearray(bsize)
        for k, blk in present.items():
            for i in range(bsize):
                rec[i] ^= blk[i]
        present[m] = bytes(rec)
        for i in range(dl):
            out.extend(present[i])
    data = bytes(out[:card["size"]])
    assert hashlib.sha256(data).hexdigest() == card["archive_sha256"]
    return data[256:256+48].decode("ascii")

def try_decode_frag(raw, rev):
    if len(raw) < 8:
        return None
    if rev == "A":
        ptag, ord_, plen, crc = struct.unpack("<BBHI", raw[:8])
    else:
        crc, ord_, ptag, plen = struct.unpack(">IBBH", raw[:8])
    body = raw[8:]
    if len(body) != plen or plen % 2 != 0:
        return None
    k = (ptag ^ (ord_ * 29)) & 255
    unw = bytes(b ^ k for b in body)
    deltas = bytearray()
    for i in range(0, len(unw), 2):
        if rev == "A":
            cnt, val = unw[i], unw[i+1]
        else:
            val, cnt = unw[i], unw[i+1]
        if cnt == 0:
            return None
        deltas.extend([val] * cnt)
    prev = 0
    plain = bytearray()
    for d in deltas:
        p = d ^ prev
        plain.append(p)
        prev = p
    if (zlib.crc32(plain) & 0xffffffff) != crc:
        return None
    return (ptag, ord_, crc, bytes(plain))

def solve_archive_echoes(obs_list):
    card = None
    valid = []
    seen = set()
    for o in obs_list:
        if o["name"] == "directory-card.json":
            card = o["json"]
        else:
            raw = base64.b64decode(o["base64"])
            for rev in ("A", "B"):
                res = try_decode_frag(raw, rev)
                if res is not None:
                    key = (res[0], res[1], res[2], res[3])
                    if key not in seen:
                        seen.add(key)
                        valid.append(res)
    print(f"  valid unique blocks: {len(valid)}")
    by_crc_ord = collections.defaultdict(list)
    by_crc = collections.defaultdict(list)
    for b in valid:
        by_crc_ord[(b[2], b[1])].append(b)
        by_crc[b[2]].append(b)
    # Build index by (ptag, ord) for forward DFS too
    by_ptag_ord = collections.defaultdict(list)
    for b in valid:
        by_ptag_ord[(b[0], b[1])].append(b)

    n = card["blocks"]
    term = card["terminal_crc32"]
    target_sha = card["archive_sha256"]

    found = []
    def dfs(pos, ptag, path):
        if pos == n:
            if path[-1][2] == term:
                blob = b"".join(x[3] for x in path)
                if hashlib.sha256(blob).hexdigest() == target_sha:
                    found.append(blob)
                    return True
            return False
        ord_ = pos % 8
        for b in by_ptag_ord.get((ptag, ord_), []):
            if pos == n - 1 and b[2] != term:
                continue
            path.append(b)
            if dfs(pos + 1, b[2] & 255, path):
                return True
            path.pop()
        return False

    ok = dfs(0, 0, [])
    assert ok and found
    return found[0].decode("ascii")

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw7 = lib.decode_layer_raw(ctrl, archives, 7, state["6"])
recs7 = lib.parse_lnp3(raw7)

a0 = solve_erased_stripes(recs7[0]["observations"])
print("L7 a0:", a0)
a1 = solve_archive_echoes(recs7[1]["observations"])
print("L7 a1:", a1[:120], "...")

ans7 = a0 + "\n" + a1
raw8 = lib.decode_layer_raw(ctrl, archives, 8, ans7)
state["7"] = ans7
lib.save_state(state)
recs8 = lib.parse_lnp3(raw8)
print(f"\nLayer 8 decoded! len={len(raw8)}, records={len(recs8)}")
for i, r in enumerate(recs8):
    print(f"--- L8 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
