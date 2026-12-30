import hashlib, zlib, base64, re
from collections import Counter, deque

def solve_reordered_alphabet(js, desc=""):
    by_name = {x["name"]: x["json"] for x in js}
    card = by_name["card.json"]
    records = by_name["records.json"]
    
    # Build mapping: custom_char -> canonical_b32_char
    votes = {}
    for ex in card["examples"]:
        std = base64.b32encode(bytes.fromhex(ex["raw"])).decode("ascii").rstrip("=")
        enc = ex["encoded"]
        for c_std, c_enc in zip(std, enc):
            votes.setdefault(c_enc, Counter())[c_std] += 1
    cmap = {k: v.most_common(1)[0][0] for k, v in votes.items()}
    
    good = {}
    for r in records:
        crc_exp = r.get("crc32", r.get("checksum"))
        if (zlib.crc32(r["content"].encode("ascii")) & 0xFFFFFFFF) == crc_exp:
            good[r["order"]] = r["content"]
    full_enc = "".join(good[k] for k in sorted(good.keys()))
    std_str = "".join(cmap[c] for c in full_enc)
    std_str += "=" * ((-len(std_str)) % 8)
    data = base64.b32decode(std_str)[:card["size"]]
    assert hashlib.sha256(data).hexdigest() == card["archive_sha256"], "Reordered Alphabet sha mismatch"
    m = re.search(r'(\d+) ASCII bytes at zero-based offset (\d+)', desc)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return data[offset:offset + length].decode("ascii")

def solve_reservoir_relay(j):
    N = j["nodes"]
    demand = j["demand"]
    edges_raw = j["edges"]
    
    # Build residual graph: [to, rev_idx, cap, cost, eid_or_None]
    adj = [[] for _ in range(N)]
    orig_refs = [] # (eid, u, idx_in_adj_u, orig_cap)
    for eid, u, v, cap, cost in edges_raw:
        fu = len(adj[u])
        fv = len(adj[v])
        adj[u].append([v, fv, cap, cost])
        adj[v].append([u, fu, 0, -cost])
        orig_refs.append((eid, u, fu, cap))
    
    src, sink = 0, N - 1
    INF = 10**18
    total_cost = 0
    rem = demand
    while rem > 0:
        dist = [INF] * N
        in_q = [False] * N
        prev_u = [-1] * N
        prev_e = [-1] * N
        dist[src] = 0
        q = deque([src])
        in_q[src] = True
        while q:
            u = q.popleft()
            in_q[u] = False
            du = dist[u]
            for ei, (v, rev, cap, cost) in enumerate(adj[u]):
                if cap > 0 and du + cost < dist[v]:
                    dist[v] = du + cost
                    prev_u[v] = u
                    prev_e[v] = ei
                    if not in_q[v]:
                        q.append(v)
                        in_q[v] = True
        assert dist[sink] < INF, f"cannot satisfy remaining demand {rem}"
        # bottleneck
        push = rem
        v = sink
        while v != src:
            u = prev_u[v]
            ei = prev_e[v]
            if adj[u][ei][2] < push:
                push = adj[u][ei][2]
            v = u
        v = sink
        while v != src:
            u = prev_u[v]
            ei = prev_e[v]
            rev = adj[u][ei][1]
            adj[u][ei][2] -= push
            adj[v][rev][2] += push
            v = u
        total_cost += push * dist[sink]
        rem -= push
    
    pos_flows = []
    for eid, u, fu, ocap in orig_refs:
        used = ocap - adj[u][fu][2]
        if used > 0:
            pos_flows.append((eid, used))
    pos_flows.sort()
    return f"{total_cost}|" + ",".join(f"{eid}:{amt}" for eid, amt in pos_flows)
