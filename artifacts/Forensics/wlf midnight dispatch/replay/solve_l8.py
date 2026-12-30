import sys, json, collections
sys.path.insert(0, "/home/gulshan-yadav/.gemini/antigravity/brain/38aeb97b-6d84-4c66-b27b-3b29627e7d76/scratch")
import solver_lib as lib

def solve_stegogram(j):
    probes = j["probes"]
    perm = [None] * 8
    mask = [None] * 8
    for o_bit in range(8):
        best = None
        for i_bit in range(8):
            for p in (0, 1):
                matches = sum(1 for x, y in probes if (((x >> i_bit) & 1) ^ p) == ((y >> o_bit) & 1))
                if best is None or matches > best[0]:
                    best = (matches, i_bit, p)
        perm[o_bit], mask[o_bit] = best[1], best[2]
    print(f"  perm={perm}, mask={mask}")
    assert len(set(perm)) == 8

    def unmap(y):
        x = 0
        for o_bit in range(8):
            b = ((y >> o_bit) & 1) ^ mask[o_bit]
            x |= (b << perm[o_bit])
        return x

    def hamming74_decode(val):
        # positions 1..7 are bits 0..6
        # p1 = 1^3^5^7, p2 = 2^3^6^7, p4 = 4^5^6^7
        b = [0] + [(val >> (i - 1)) & 1 for i in range(1, 8)] # b[1]..b[7]
        s1 = b[1] ^ b[3] ^ b[5] ^ b[7]
        s2 = b[2] ^ b[3] ^ b[6] ^ b[7]
        s4 = b[4] ^ b[5] ^ b[6] ^ b[7]
        syn = s1 | (s2 << 1) | (s4 << 2)
        if syn != 0:
            b[syn] ^= 1
        # data at 3,5,6,7 MSB first
        return (b[3] << 3) | (b[5] << 2) | (b[6] << 1) | b[7]

    words = j["channel"]
    nibbles = [hamming74_decode(unmap(w)) for w in words]
    out = bytes((nibbles[i] << 4) | nibbles[i+1] for i in range(0, len(nibbles), 2))
    return out.decode("ascii")

def solve_alignment(j):
    A = j["first"]
    B = j["second"]
    sub = j["substitution"]
    dele = j["deletion"]
    ins = j["insertion"]
    n, m = len(A), len(B)
    # dp[i][j] = (cost, op_string)
    # Small enough (~95x95) that storing strings is instantaneous, or store cost + reconstruct
    dp = [[None] * (m + 1) for _ in range(n + 1)]
    dp[n][m] = (0, "")
    for i in range(n, -1, -1):
        for k in range(m, -1, -1):
            if i == n and k == m:
                continue
            best = None
            if i < n:
                c, s = dp[i + 1][k]
                cand = (c + dele[A[i]], "D" + s)
                if best is None or cand < best:
                    best = cand
            if k < m:
                c, s = dp[i][k + 1]
                cand = (c + ins[B[k]], "I" + s)
                if best is None or cand < best:
                    best = cand
            if i < n and k < m:
                c, s = dp[i + 1][k + 1]
                cand = (c + sub[A[i]][B[k]], "M" + s)
                if best is None or cand < best:
                    best = cand
            dp[i][k] = best
    cost, ops = dp[0][0]
    return f"{cost}|{ops}"

ctrl, archives = lib.load_archives()
state = lib.load_state()
raw8 = lib.decode_layer_raw(ctrl, archives, 8, state["7"])
recs8 = lib.parse_lnp3(raw8)

print("L8 R0 keys:", list(recs8[0]["observations"][0]["json"].keys()))
a0 = solve_stegogram(recs8[0]["observations"][0]["json"])
print("L8 a0:", a0)
a1 = solve_alignment(recs8[1]["observations"][0]["json"])
print("L8 a1:", a1)

ans8 = a0 + "\n" + a1
raw9 = lib.decode_layer_raw(ctrl, archives, 9, ans8)
state["8"] = ans8
lib.save_state(state)
recs9 = lib.parse_lnp3(raw9)
print(f"\nLayer 9 decoded! len={len(raw9)}, records={len(recs9)}")
for i, r in enumerate(recs9):
    print(f"--- L9 REC {i}: {r['record']} ---")
    print(r["specification"])
    for obs in r["observations"]:
        s = json.dumps(obs.get("json", obs))
        print(f"  obs {obs['name']} ({len(s)} chars): {s[:400]}")
