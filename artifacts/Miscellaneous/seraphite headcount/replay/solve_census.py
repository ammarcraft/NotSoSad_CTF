import base64
import csv
import hashlib
import hmac
import itertools
import json
import struct
import zlib
from pathlib import Path

CSV_PATH = Path("/run/media/gulshan/Data/GY/Study/MISC/Hackathon/Bypass CTF/Round 1/Writeup/CTF Solutions/Misscellaneous/seraphite headcount/replay/Seraphite_Headcount.csv")

def load_artifact(path):
    controls = {}
    census = {}
    notebook = None
    pages = {}
    bodies = {}
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            kind = row["kind"]
            idx = row["index"]
            data = row["data"]
            if kind == "control":
                controls[int(idx)] = data
            elif kind == "census":
                census[int(idx)] = json.loads(data)
            elif kind == "notebook":
                notebook = json.loads(data)
            elif kind == "page":
                p = json.loads(data)
                pages[p["number"]] = p
            elif kind == "body":
                pnum, chunk = idx.split(":")
                bodies.setdefault(int(pnum), {})[int(chunk)] = data
    return controls, census, notebook, pages, bodies

def solve_latin_square(rec):
    n = rec["size"]
    sums = rec["sums"]
    givens = rec["givens"]
    adj = {}
    for r1, c1, r2, c2, s in sums:
        adj.setdefault((r1, c1), []).append(((r2, c2), s))
        adj.setdefault((r2, c2), []).append(((r1, c1), s))

    grid = [[0] * n for _ in range(n)]
    row_used = [set() for _ in range(n)]
    col_used = [set() for _ in range(n)]
    for r, c, v in givens:
        grid[r][c] = v
        row_used[r].add(v)
        col_used[c].add(v)

    solutions = []

    def bt(pos):
        if pos == n * n:
            # verify all sums
            for r1, c1, r2, c2, s in sums:
                if grid[r1][c1] + grid[r2][c2] != s:
                    return
            solutions.append([row[:] for row in grid])
            return
        r, c = divmod(pos, n)
        if grid[r][c] != 0:
            bt(pos + 1)
            return
        for v in range(1, n + 1):
            if v in row_used[r] or v in col_used[c]:
                continue
            ok = True
            for (nr, nc), s in adj.get((r, c), []):
                if grid[nr][nc] != 0 and grid[nr][nc] + v != s:
                    ok = False
                    break
            if not ok:
                continue
            grid[r][c] = v
            row_used[r].add(v)
            col_used[c].add(v)
            bt(pos + 1)
            row_used[r].remove(v)
            col_used[c].remove(v)
            grid[r][c] = 0

    bt(0)
    return solutions

def solve_procession(rec):
    n = rec["residents"]
    offsets = rec["offsets"]
    # pos[a] + d == pos[b]
    solutions = []
    # Build adjacency
    adj = {}
    for a, b, d in offsets:
        adj.setdefault(a, []).append((b, d))
        adj.setdefault(b, []).append((a, -d))

    # Since it's small (n=8), exact permutation/backtracking
    pos = [-1] * n
    used = [False] * n

    def bt(a):
        if a == n:
            order = [0] * n
            for resident, p in enumerate(pos):
                order[p] = resident
            for x, y, d in offsets:
                if pos[y] - pos[x] != d:
                    return
            solutions.append(order)
            return
        if pos[a] != -1:
            bt(a + 1)
            return
        for p in range(n):
            if used[p]:
                continue
            # propagate from a=p
            assigned = {}
            stack = [(a, p)]
            ok = True
            while stack and ok:
                u, pu = stack.pop()
                if not (0 <= pu < n):
                    ok = False
                    break
                if pos[u] != -1:
                    if pos[u] != pu:
                        ok = False
                    continue
                if u in assigned:
                    if assigned[u] != pu:
                        ok = False
                    continue
                if used[pu] or pu in assigned.values():
                    ok = False
                    break
                assigned[u] = pu
                for v, d in adj.get(u, []):
                    stack.append((v, pu + d))
            if ok:
                for u, pu in assigned.items():
                    pos[u] = pu
                    used[pu] = True
                bt(a + 1)
                for u, pu in assigned.items():
                    pos[u] = -1
                    used[pu] = False

    bt(0)
    return solutions

def solve_witness(rec):
    n = rec["witnesses"]
    counts = rec["counts"]
    anchors = rec["anchors"]
    assign = [None] * n
    for idx, val in anchors:
        assign[idx] = val

    solutions = []

    def check_partial():
        for grp, target in counts:
            ones = 0
            unknown = 0
            for v in grp:
                if assign[v] is None:
                    unknown += 1
                else:
                    ones += assign[v]
            if ones > target or ones + unknown < target:
                return False
        return True

    def bt():
        # Unit propagation loop
        changed_vars = []
        ok = True
        while True:
            progressed = False
            for grp, target in counts:
                ones = 0
                unk = []
                for v in grp:
                    if assign[v] is None:
                        unk.append(v)
                    else:
                        ones += assign[v]
                if ones > target or ones + len(unk) < target:
                    ok = False
                    break
                if unk:
                    if ones == target:
                        for v in unk:
                            assign[v] = 0
                            changed_vars.append(v)
                        progressed = True
                    elif ones + len(unk) == target:
                        for v in unk:
                            assign[v] = 1
                            changed_vars.append(v)
                        progressed = True
            if not ok or not progressed:
                break

        if ok:
            try:
                nxt = assign.index(None)
            except ValueError:
                solutions.append(assign[:])
                nxt = None
            if nxt is not None:
                for val in (0, 1):
                    assign[nxt] = val
                    bt()
                    assign[nxt] = None

        for v in changed_vars:
            assign[v] = None

    bt()
    return solutions

def keystream(key: bytes, page_num: int, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        msg = struct.pack(">HI", page_num, counter)
        out.extend(hmac.new(key, msg, hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])

def decrypt_page(prev_answer: str, salt: bytes, page_num: int, b64_body: str, expected_sha256: str):
    key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
    ct = base64.b64decode(b64_body)
    ks = keystream(key, page_num, len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(comp)
    got_sha = hashlib.sha256(pt).hexdigest()
    return pt, got_sha, got_sha == expected_sha256

def main():
    controls, census, notebook, pages, bodies = load_artifact(CSV_PATH)
    print(f"Controls: {controls}")
    print(f"Census count: {len(census)}")
    print(f"Notebook: {json.dumps(notebook)}")
    print(f"Pages: {sorted(pages.keys())} (total {len(pages)})")
    print(f"Bodies: {sorted(bodies.keys())} (total {len(bodies)})")
    for pnum in sorted(bodies.keys()):
        chunks = bodies[pnum]
        if len(chunks) != 1:
            print(f"  Page {pnum} has {len(chunks)} chunks: {sorted(chunks.keys())}")

    sol0 = solve_latin_square(census[0])
    print(f"\nCensus 0 (Bunkroom table) solutions: {len(sol0)}")
    for s in sol0:
        print(" ", s)

    sol1 = solve_procession(census[1])
    print(f"\nCensus 1 (Procession line) solutions: {len(sol1)}")
    for s in sol1:
        print(" ", s)

    sol2 = solve_witness(census[2])
    print(f"\nCensus 2 (Witness groups) solutions: {len(sol2)}")
    for s in sol2:
        print(" ", s)

    if len(sol0) == 1 and len(sol1) == 1 and len(sol2) == 1:
        answers = [sol0[0], sol1[0], sol2[0]]
        canon = json.dumps(answers, separators=(",", ":"), ensure_ascii=True)
        token = hashlib.sha256(canon.encode("ascii")).hexdigest()
        print("\nCanonical JSON:", canon)
        print("Native token (SHA-256):", token)

        salt = bytes.fromhex(notebook["salt"])
        p1_b64 = "".join(bodies[1][k] for k in sorted(bodies[1]))
        try:
            pt, sha, ok = decrypt_page(token, salt, 1, p1_b64, pages[1]["sha256"])
            print(f"\nPage 1 decrypt OK={ok}, sha={sha}")
            if ok:
                print("--- PAGE 1 PLAINTEXT ---")
                print(pt.decode("utf-8"))
        except Exception as e:
            print(f"\nPage 1 decrypt FAILED: {e}")

if __name__ == "__main__":
    main()
