import json, hashlib, hmac, zlib, struct, random, math

ones = 25
residue = 7
upper_bound = 131
obs = [[0,1,1,12],[0,6,1,5],[0,7,1,3],[1,2,0,7],[1,8,0,7],[2,3,1,3],[2,9,0,14],[2,10,1,11],[3,4,1,4],[3,10,0,10],[3,11,1,14],[4,5,1,10],[4,11,0,2],[4,14,0,7],[5,14,0,2],[6,7,0,4],[6,15,1,1],[7,8,0,2],[7,12,1,4],[7,16,1,4],[8,9,0,7],[8,12,1,10],[9,10,1,13],[9,12,0,12],[9,13,0,2],[9,18,1,6],[10,11,0,10],[10,13,0,5],[11,13,0,1],[11,14,1,7],[11,19,0,6],[12,16,0,5],[12,17,1,14],[13,18,1,10],[13,19,0,8],[14,20,1,14],[15,16,1,2],[15,21,0,13],[15,26,0,8],[16,17,1,1],[16,21,0,13],[17,18,1,3],[17,21,1,13],[17,22,1,8],[17,28,0,4],[18,19,1,9],[18,22,0,3],[18,23,1,9],[19,20,0,13],[19,23,0,4],[19,24,0,1],[20,25,0,7],[21,27,0,11],[21,28,0,11],[22,23,1,10],[22,28,0,7],[22,29,0,11],[22,33,1,5],[23,24,1,9],[23,29,1,14],[23,30,0,8],[24,25,0,1],[24,30,0,2],[24,31,1,13],[24,34,1,7],[25,31,1,7],[26,27,0,7],[26,36,0,7],[27,28,0,2],[27,32,1,8],[27,36,0,10],[28,32,1,14],[28,33,1,14],[29,30,1,10],[29,33,1,12],[29,38,1,6],[30,34,1,14],[30,39,1,2],[31,34,0,8],[31,35,0,9],[32,33,0,9],[32,36,1,3],[32,37,1,10],[32,43,1,4],[33,37,1,13],[34,35,0,8],[34,40,1,14],[35,40,0,5],[35,47,0,3],[36,41,1,14],[36,42,0,8],[37,38,1,8],[37,44,1,14],[37,45,1,12],[38,39,1,2],[38,45,0,9],[38,48,0,5],[39,40,1,10],[39,46,1,5],[39,48,0,10],[40,46,0,6],[40,47,1,10],[41,42,1,8],[42,43,0,3],[43,44,0,10],[44,45,0,10],[45,48,1,6],[46,47,1,12],[46,48,0,13],[46,49,1,5],[47,49,0,10],[18,37,0,3],[19,26,0,3],[5,13,1,4],[32,47,1,11],[25,42,1,6],[3,19,1,13],[6,21,0,8],[8,13,0,9],[11,26,0,8],[43,47,0,9],[33,34,1,2],[3,40,1,3],[0,16,1,6],[20,28,1,9],[9,26,1,10],[38,49,1,10],[15,32,1,13],[3,15,0,3],[2,20,0,1],[3,24,1,13],[3,14,0,3],[16,19,1,10],[1,49,0,12],[7,34,1,2],[3,20,0,2]]
ct = bytes.fromhex("68e7aae03c3fe82df2f4eb6a1263ee63d43bb3b5b696acab1fa1a6b853a81b9ca343061247b8b556f4a686")
expected_sha = "060df01bbf22d85b2c6b1a75d218962f3044f70533dee06d4bc7200ec3cae27c"

# Build adjacency list
adj = [[] for _ in range(50)]
for i, j, p, w in obs:
    adj[i].append((j, p, w))
    adj[j].append((i, p, w))

def energy(bits):
    return sum(w for i, j, p, w in obs if (bits[i] ^ bits[j]) != p)

def check_bits(bits):
    mat = json.dumps(bits, separators=(",", ":")).encode()
    key = hashlib.sha256(mat).digest()
    stream = bytearray()
    ctr = 0
    while len(stream) < len(ct):
        stream.extend(hmac.new(key, struct.pack(">I", ctr), hashlib.sha256).digest())
        ctr += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    if hashlib.sha256(pt).hexdigest() == expected_sha:
        print("\n" + "="*60)
        print("SHA-256 VERIFIED!! FLAG DECRYPTED:")
        print(pt.decode("utf-8", errors="replace"))
        print("="*60)
        return True
    return False

# Notice the graph is almost bipartite/connected; SA with random restarts will hit the exact optimum in milliseconds!
random.seed(42)
seen = set()
best_e = 10**9

for restart in range(200):
    bits = [random.randint(0, 1) for _ in range(50)]
    e = energy(bits)
    s1 = sum(bits)
    sr = sum((i + 1) * bits[i] for i in range(50)) % 17
    for step in range(4000):
        T = max(0.2, 25.0 * (1.0 - step / 4000.0))
        i = random.randrange(50)
        # energy delta of flipping bits[i]
        bi = bits[i]
        de = 0
        for j, p, w in adj[i]:
            if (bi ^ bits[j]) == p:
                de += w
            else:
                de -= w
        # soft penalty for ones and residue constraints
        ns1 = s1 + (1 if bi == 0 else -1)
        nsr = (sr + (i + 1 if bi == 0 else -(i + 1))) % 17
        pen_old = 20 * abs(s1 - ones) + (0 if sr == residue else 15)
        pen_new = 20 * abs(ns1 - ones) + (0 if nsr == residue else 15)
        tot_d = de + (pen_new - pen_old)
        if tot_d <= 0 or random.random() < math.exp(-tot_d / T):
            bits[i] = 1 - bi
            e += de
            s1 = ns1
            sr = nsr
            if s1 == ones and sr == residue and e <= upper_bound:
                t = tuple(bits)
                if t not in seen:
                    seen.add(t)
                    if e < best_e:
                        best_e = e
                        print(f"New best valid energy: {e} (restart={restart})")
                    if check_bits(bits):
                        raise SystemExit(0)
                    # Also check bitwise complement (if valid)!
                    inv = [1 - x for x in bits]
                    if sum(inv) == ones and sum((k+1)*inv[k] for k in range(50)) % 17 == residue:
                        if check_bits(inv):
                            raise SystemExit(0)
print(f"Done. best_e={best_e}, unique valid<=ub seen={len(seen)}")
