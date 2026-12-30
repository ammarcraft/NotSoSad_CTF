import json
import random

TAG_FIELD = 2147483647
SCRATCH = "."

with open(f"{SCRATCH}/quarantine_receipts.json") as f:
    data = json.load(f)

disp = data["dispatchers"]
t0, t1, t2 = disp[0]["tickets"], disp[1]["tickets"], disp[2]["tickets"]

def modinv(x, p=TAG_FIELD):
    return pow(x % p, p - 2, p)

def cross_ratio(x1, x2, x3, x4, p=TAG_FIELD):
    num = ((x1 - x3) * (x2 - x4)) % p
    den = ((x1 - x4) * (x2 - x3)) % p
    return (num * modinv(den, p)) % p

def mobius_from_3(xs, ys, p=TAG_FIELD):
    def to_01inf(p1, p2, p3):
        a = (p2 - p3) % p
        b = (-p1 * a) % p
        c = (p2 - p1) % p
        d = (-p3 * c) % p
        return (a, b, c, d)
    def inv_m(m):
        a, b, c, d = m
        return (d, (-b) % p, (-c) % p, a)
    def mul_m(m1, m2):
        a1, b1, c1, d1 = m1
        a2, b2, c2, d2 = m2
        return (
            (a1*a2 + b1*c2) % p,
            (a1*b2 + b1*d2) % p,
            (c1*a2 + d1*c2) % p,
            (c1*b2 + d1*d2) % p,
        )
    return mul_m(inv_m(to_01inf(*ys)), to_01inf(*xs))

def apply_mobius(m, x, p=TAG_FIELD):
    a, b, c, d = m
    den = (c * x + d) % p
    if den == 0:
        return None
    return ((a * x + b) * modinv(den, p)) % p

def find_mobius(src, dst, min_matches=60):
    p = TAG_FIELD
    dst_set = set(dst)
    rng = random.Random(42)
    for attempt in range(30):
        x1, x2, x3, x4 = rng.sample(src, 4)
        r = cross_ratio(x1, x2, x3, x4, p)
        for i, q1 in enumerate(dst):
            for j, q2 in enumerate(dst):
                if i == j:
                    continue
                for k, q3 in enumerate(dst):
                    if k == i or k == j:
                        continue
                    A = (q1 - q3) % p
                    B = (r * (q2 - q3)) % p
                    den = (B - A) % p
                    if den == 0:
                        continue
                    num = (B * q1 - A * q2) % p
                    q4 = (num * pow(den, -1, p)) % p
                    if q4 in dst_set and q4 != q1 and q4 != q2 and q4 != q3:
                        m = mobius_from_3((x1, x2, x3), (q1, q2, q3), p)
                        matches = sum(1 for x in src if apply_mobius(m, x, p) in dst_set)
                        if matches >= min_matches:
                            return m
    raise RuntimeError("Failed to find Mobius transform")

m01 = find_mobius(t0, t1)
m02 = find_mobius(t0, t2)

idx1 = {v: i for i, v in enumerate(t1)}
idx2 = {v: i for i, v in enumerate(t2)}

core_entries = []
local_indices = [[], [], []]
core_set_1 = set()
core_set_2 = set()
for i0, x0 in enumerate(t0):
    x1 = apply_mobius(m01, x0)
    x2 = apply_mobius(m02, x0)
    if x1 in idx1 and x2 in idx2:
        core_entries.append((x0, i0, idx1[x1], idx2[x2]))
        core_set_1.add(idx1[x1])
        core_set_2.add(idx2[x2])
    else:
        local_indices[0].append(i0)

local_indices[1] = [i for i in range(len(t1)) if i not in core_set_1]
local_indices[2] = [i for i in range(len(t2)) if i not in core_set_2]

core_entries.sort(key=lambda item: item[0])
assert len(core_entries) == 64
assert all(len(li) == 8 for li in local_indices)

N_CORE_BYTES = 128
N_LOCALS = 24
N_VARS = N_CORE_BYTES + N_LOCALS  # 152
N_EQS = 78
DIM = N_VARS + N_EQS + 1  # 231

def center_mod(v, q):
    v %= q
    if v > q // 2:
        v -= q
    return v

A = [[0] * N_VARS for _ in range(N_EQS)]
B = [0] * N_EQS
Q = [0] * N_EQS
cuts = [0] * N_EQS

m = 0
for i in range(3):
    q = disp[i]["field"]
    if i == 0:
        cx, cy, c0 = 1, 256, 128 + 256 * 128
    elif i == 1:
        cx, cy, c0 = 256, 1, 256 * 128 + 128
    else:
        cx, cy, c0 = 1, -256, 65280 + 128 - 256 * 128

    for cut, salt, coeffs, upper in disp[i]["receipts"]:
        Q[m] = q
        cuts[m] = cut
        const_sum = salt
        for k, (_, i0, i1, i2) in enumerate(core_entries):
            idx = (i0, i1, i2)[i]
            c = coeffs[idx]
            A[m][k] = (c * cx) % q
            A[m][64 + k] = (c * cy) % q
            const_sum = (const_sum + c * c0) % q
        for j, idx in enumerate(local_indices[i]):
            c = coeffs[idx]
            A[m][128 + 8 * i + j] = c
            const_sum = (const_sum + c * 32768) % q
        rhs = (upper << cut) + (1 << (cut - 1)) - const_sum
        B[m] = center_mod(rhs, q)
        m += 1

w_err = [1 << (20 - c) for c in cuts]
w_byte = 4096
w_local = 16
w_t = 302694

basis = [[0] * DIM for _ in range(DIM)]
for j in range(N_VARS):
    basis[j][j] = w_byte if j < N_CORE_BYTES else w_local
    for mm in range(N_EQS):
        basis[j][N_VARS + mm] = center_mod(A[mm][j], Q[mm]) * w_err[mm]

for mm in range(N_EQS):
    basis[N_VARS + mm][N_VARS + mm] = Q[mm] * w_err[mm]

for mm in range(N_EQS):
    basis[N_VARS + N_EQS][N_VARS + mm] = -B[mm] * w_err[mm]
basis[N_VARS + N_EQS][DIM - 1] = w_t

with open(f"{SCRATCH}/lattice.txt", "w") as f:
    f.write(f"{DIM}\n")
    for row in basis:
        f.write(" ".join(str(x) for x in row) + "\n")

with open(f"{SCRATCH}/meta.json", "w") as f:
    json.dump({
        "w_byte": w_byte,
        "w_local": w_local,
        "w_err": w_err,
        "w_t": w_t,
        "cuts": cuts,
        "Q": Q,
        "transmission": data["transmission"],
    }, f)
