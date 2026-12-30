import json
import random

TAG_FIELD = 2147483647  # 2^31 - 1

with open('quarantine_receipts.json') as f:
    data = json.load(f)

t0 = data['dispatchers'][0]['tickets']
t1 = data['dispatchers'][1]['tickets']
t2 = data['dispatchers'][2]['tickets']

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
                            print(f"Found on attempt {attempt}: matches={matches}, m={m}")
                            return m
    return None

m01 = find_mobius(t0, t1)
m02 = find_mobius(t0, t2)
