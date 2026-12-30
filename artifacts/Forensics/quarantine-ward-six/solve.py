import sqlite3, json, zlib, hashlib, hmac, struct, base64, sys

DB_FILE = sys.argv[1]
ZERO = "0" * 64

def sha256_compact(obj):
    s = json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(s).hexdigest()

def verify_chain(chain):
    if not chain or chain[0][1] != ZERO:
        return None
    op0 = json.loads(chain[0][3])
    if op0[0] != "base":
        return None
    cells = list(op0[1])
    if sha256_compact(cells) != chain[0][2]:
        return None
    for _, before, after, patch in chain[1:]:
        op = json.loads(patch)
        if op[0] != "add":
            return None
        cells[op[1]] += op[2]
        if sha256_compact(cells) != after:
            return None
    return cells

def reconstruct_token(conn):
    cur = conn.cursor()
    commits = cur.execute("SELECT id, terminal FROM commits").fetchall()
    rows = cur.execute("SELECT id, generation, before, after, patch, crc FROM patient").fetchall()

    by_id_after = {}
    for pid, gen, before, after, patch, crc in rows:
        calc_crc = zlib.crc32(patch.encode("utf-8")) & 0xFFFFFFFF
        if calc_crc != (crc & 0xFFFFFFFF):
            continue
        by_id_after.setdefault(pid, {}).setdefault(after, set()).add((before, after, patch))

    results = []
    for pid, terminal in commits:
        after_map = by_id_after.get(pid, {})
        found_cells = None

        def dfs(curr_hash, rev_path, visited):
            nonlocal found_cells
            if found_cells is not None:
                return
            if curr_hash == ZERO:
                chain = list(reversed(rev_path))
                cells = verify_chain(chain)
                if cells is not None:
                    found_cells = cells
                return
            for before, after, patch in after_map.get(curr_hash, ()):
                if before in visited:
                    continue
                visited.add(before)
                rev_path.append((pid, before, after, patch))
                dfs(before, rev_path, visited)
                rev_path.pop()
                visited.remove(before)

        dfs(terminal, [], {terminal})
        if found_cells is None:
            raise RuntimeError(f"Chain failed for {pid}")
        results.append([pid, found_cells])

    results.sort(key=lambda x: x[0])
    return sha256_compact(results), results

def decrypt_page(notes, n, prev_answer):
    page = next(p for p in notes["pages"] if p["number"] == n)
    ct = base64.b64decode(page["body"])
    for salt in (bytes.fromhex(notes["salt"]), notes["salt"].encode("utf-8")):
        key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
        ks = bytearray()
        counter = 0
        while len(ks) < len(ct):
            ks.extend(hmac.new(key, struct.pack(">HI", n, counter), hashlib.sha256).digest())
            counter += 1
        raw = bytes(a ^ b for a, b in zip(ct, ks))
        try:
            pt = zlib.decompress(raw)
            if hashlib.sha256(pt).hexdigest() == page["sha256"]:
                return pt.decode("utf-8")
        except Exception:
            continue
    raise RuntimeError(f"Decryption failed on page {n}")

conn = sqlite3.connect(DB_FILE)
notes = json.loads(conn.execute("SELECT body FROM sealed_notes").fetchone()[0])

if len(sys.argv) == 2:
    token, _ = reconstruct_token(conn)
    print("RECOVERED TOKEN:", token)
    print("\n===== PAGE 1 =====")
    print(decrypt_page(notes, 1, token))
else:
    print(f"===== PAGE {sys.argv[2]} =====")
    print(decrypt_page(notes, int(sys.argv[2]), sys.argv[3]))
