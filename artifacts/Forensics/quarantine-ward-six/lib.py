import sqlite3, json, zlib, hashlib, hmac, struct, base64

ZERO = "0" * 64

def sha256_compact(obj):
    s = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(s).hexdigest()

def get_notes(db="chal"):
    conn = sqlite3.connect(db)
    return json.loads(conn.execute("SELECT body FROM sealed_notes").fetchone()[0])

def get_token(db="chal"):
    conn = sqlite3.connect(db)
    cur = conn.cursor()
    commits = cur.execute("SELECT id, terminal FROM commits").fetchall()
    rows = cur.execute("SELECT id, generation, before, after, patch, crc FROM patient").fetchall()
    by_id_after = {}
    for pid, gen, before, after, patch, crc in rows:
        if (zlib.crc32(patch.encode("utf-8")) & 0xFFFFFFFF) != (crc & 0xFFFFFFFF):
            continue
        by_id_after.setdefault(pid, {}).setdefault(after, set()).add((before, after, patch))

    results = []
    for pid, terminal in commits:
        after_map = by_id_after.get(pid, {})
        found = None
        def dfs(curr, rev, vis):
            nonlocal found
            if found is not None: return
            if curr == ZERO:
                chain = list(reversed(rev))
                op0 = json.loads(chain[0][2])
                if op0[0] != "base": return
                cells = list(op0[1])
                if sha256_compact(cells) != chain[0][1]: return
                for _, after, patch in chain[1:]:
                    op = json.loads(patch)
                    if op[0] != "add": return
                    cells[op[1]] += op[2]
                    if sha256_compact(cells) != after: return
                found = cells
                return
            for before, after, patch in after_map.get(curr, ()):
                if before in vis: continue
                vis.add(before); rev.append((before, after, patch))
                dfs(before, rev, vis)
                rev.pop(); vis.remove(before)
        dfs(terminal, [], {terminal})
        results.append([pid, found])
    results.sort(key=lambda x: x[0])
    return sha256_compact(results)

def decrypt_page(n, prev_ans, db="chal"):
    notes = get_notes(db)
    page = next(p for p in notes["pages"] if p["number"] == n)
    ct = base64.b64decode(page["body"])
    salt = bytes.fromhex(notes["salt"])
    key = hashlib.sha256(prev_ans.encode("utf-8") + salt).digest()
    ks = bytearray()
    c = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack(">HI", n, c), hashlib.sha256).digest())
        c += 1
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    assert hashlib.sha256(pt).hexdigest() == page["sha256"], f"Bad SHA256 on page {n}"
    return pt.decode("utf-8")

def preview(obj):
    if isinstance(obj, dict):
        ks = list(obj.keys())
        if len(ks) > 6:
            return {k: preview(obj[k]) for k in ks[:3]} | {"_total_keys": len(ks)}
        return {k: preview(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [preview(x) for x in obj[:2]] + ([f"...len={len(obj)}"] if len(obj) > 2 else [])
    if isinstance(obj, str) and len(obj) > 200:
        return obj[:200] + f"...len={len(obj)}"
    return obj

def unlock_and_show(n, prev_ans):
    txt = decrypt_page(n, prev_ans)
    open(f"page{n}.json", "w").write(txt)
    print(f"\n===== PAGE {n} =====")
    try:
        d = json.loads(txt)
        print("DESC:", d.get("description"))
        for e in d.get("evidence", []):
            print(f"--- {e.get('name')} ---")
            for k, v in e.items():
                if k != "name":
                    print(k, ":", json.dumps(preview(v), indent=2))
    except Exception:
        print(txt)
