import sys, zlib, itertools
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 4, state["prev"]["4"])

# --- Item 0: Cipher Cages ---
c0 = items[0]["observations"][0]["json"]
N = c0["size"]
cages = c0["cages"]
givens = {int(k): int(v) for k, v in c0["givens"]}

grid = [0] * (N * N)
row_used = [0] * N
col_used = [0] * N
cell_cage = [[] for _ in range(N * N)]
for ci, cg in enumerate(cages):
    for cell in cg["cells"]:
        cell_cage[cell].append(ci)

def set_cell(cell, v):
    r, c = divmod(cell, N)
    grid[cell] = v
    row_used[r] |= (1 << v)
    col_used[c] |= (1 << v)

def unset_cell(cell, v):
    r, c = divmod(cell, N)
    grid[cell] = 0
    row_used[r] ^= (1 << v)
    col_used[c] ^= (1 << v)

for cell, v in givens.items():
    set_cell(cell, v)

def cage_ok(ci):
    cg = cages[ci]
    s = 0
    empty = 0
    for cell in cg["cells"]:
        v = grid[cell]
        if v == 0:
            empty += 1
        else:
            s += v
    if s > cg["sum"]:
        return False
    if empty == 0:
        return s == cg["sum"]
    if s + empty * 1 > cg["sum"] or s + empty * N < cg["sum"]:
        return False
    return True

def solve_cages():
    # Pick empty cell with fewest valid digits (MRV), tie-break by cage emptiness
    best_cell = -1
    best_opts = None
    for cell in range(N * N):
        if grid[cell] != 0:
            continue
        r, c = divmod(cell, N)
        used = row_used[r] | col_used[c]
        opts = []
        for v in range(1, N + 1):
            if used & (1 << v):
                continue
            grid[cell] = v
            ok = True
            for ci in cell_cage[cell]:
                if not cage_ok(ci):
                    ok = False
                    break
            grid[cell] = 0
            if ok:
                opts.append(v)
        if not opts:
            return False
        if best_opts is None or len(opts) < len(best_opts):
            best_opts = opts
            best_cell = cell
            if len(best_opts) == 1:
                break
    if best_cell == -1:
        return True
    for v in best_opts:
        set_cell(best_cell, v)
        if solve_cages():
            return True
        unset_cell(best_cell, v)
    return False

assert solve_cages()
ans0 = "".join(str(x) for x in grid)
print("Item 0:", ans0)

# --- Item 1: Broken Telegraph ---
t = items[1]["observations"][0]["json"]
partial = t["partial_lengths"]
erased_mult = t["erased_length_multiset"]
lanes = t["lanes"]
tbits = [int(c) for c in t["transmitted_bits"]]
bw = t["burst_windows"]
blens = t["burst_lengths"]
plen = t["plaintext_length"]
target_crc = t["crc32"]

missing_chars = sorted([ch for ch, l in partial.items() if l is None])
print("Missing chars:", missing_chars, "multiset:", erased_mult, "tbits len:", len(tbits))
known_lens = {ch: l for ch, l in partial.items() if l is not None}

def build_huff_tree(lengths):
    order = sorted(lengths.items(), key=lambda kv: (kv[1], ord(kv[0])))
    code = 0
    prev_len = 0
    tree = {}
    for ch, ln in order:
        if ln > prev_len:
            code <<= (ln - prev_len)
            prev_len = ln
        node = tree
        for b in range(ln - 1, -1, -1):
            bit = (code >> b) & 1
            if b == 0:
                node[bit] = ch
            else:
                if bit not in node or isinstance(node[bit], str):
                    node[bit] = {}
                node = node[bit]
        code += 1
    return tree

def decode_huff(bits, tree, plen):
    out = []
    node = tree
    for b in bits:
        node = node.get(b)
        if node is None:
            return None
        if isinstance(node, str):
            out.append(node)
            if len(out) == plen:
                return "".join(out)
            node = tree
    return None

def deinterleave(bits, lanes):
    n = len(bits)
    # split into lanes by position modulo lanes, concatenated in lane order
    # lane j has positions j, j+lanes, j+2*lanes, ...
    out = [0] * n
    off = 0
    for j in range(lanes):
        cnt = (n - 1 - j) // lanes + 1 if j < n else 0
        for k in range(cnt):
            out[j + k * lanes] = bits[off + k]
        off += cnt
    return out

# Unique permutations of erased_mult
perms = sorted(set(itertools.permutations(erased_mult)))
print(f"Unique perms: {len(perms)}")

# Precompute lane inverse map for speed
n_bits = len(tbits)
lane_pos = []
off = 0
for j in range(lanes):
    cnt = (n_bits - 1 - j) // lanes + 1 if j < n_bits else 0
    for k in range(cnt):
        lane_pos.append(j + k * lanes)
    off += cnt

# Actually simpler: build burst list
b0_list = [(s, L) for L in blens for s in range(bw[0][0], bw[0][1] - L + 1)]
b1_list = [(s, L) for L in blens for s in range(bw[1][0], bw[1][1] - L + 1)]
print(f"Bursts: {len(b0_list)} x {len(b1_list)}, perms={len(perms)}")

# Precompute base deinterleaved bits
base = [0] * n_bits
for i, v in enumerate(tbits):
    base[lane_pos[i]] = v

ans1 = None
# First optimize: check CRC only when decode succeeds and consumes exact bits (no padding)
for perm in perms:
    lens = dict(known_lens)
    for ch, ln in zip(missing_chars, perm):
        lens[ch] = ln
    tree = build_huff_tree(lens)
    # Map transmitted index -> deinterleaved index
    for s0, l0 in b0_list:
        for i in range(s0, s0 + l0):
            base[lane_pos[i]] ^= 1
        for s1, l1 in b1_list:
            for i in range(s1, s1 + l1):
                base[lane_pos[i]] ^= 1
            # fast decode
            out = []
            node = tree
            ok = True
            idx = 0
            while idx < n_bits and len(out) < plen:
                node = node.get(base[idx])
                idx += 1
                if node is None:
                    ok = False
                    break
                if type(node) is str:
                    out.append(node)
                    node = tree
            if ok and len(out) == plen and idx == n_bits:
                msg = "".join(out)
                if (zlib.crc32(msg.encode("utf-8")) & 0xFFFFFFFF) == target_crc:
                    miss_str = ",".join(f"{ch}:{lens[ch]}" for ch in missing_chars)
                    ans1 = f"{msg}|{s0}:{l0},{s1}:{l1}|{miss_str}"
                    print("FOUND Item 1:", ans1)
                    break
            for i in range(s1, s1 + l1):
                base[lane_pos[i]] ^= 1
        for i in range(s0, s0 + l0):
            base[lane_pos[i]] ^= 1
        if ans1:
            break
    if ans1:
        break

assert ans1 is not None
nxt = arc.record_answer(recs, 4, [ans0, ans1])
print("SUCCESS! Record 5 decrypted!")
for k, it in enumerate(nxt if isinstance(nxt, list) else [nxt]):
    print(f"  Item {k}: {it.get('record')}")
