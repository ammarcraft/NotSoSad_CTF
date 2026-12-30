import hashlib
import json
import struct
import sys

def canonical_json(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

def decrypt_page(prev_result, sealed_rec):
    key = hashlib.sha256(canonical_json(prev_result)).digest()
    nonce = bytes.fromhex(sealed_rec['nonce'])
    ct = bytes.fromhex(sealed_rec['ciphertext'])
    stream = bytearray()
    counter = 0
    while len(stream) < len(ct):
        h = hashlib.blake2b(nonce + struct.pack('>I', counter), key=key, digest_size=32).digest()
        stream.extend(h)
        counter += 1
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    digest = hashlib.sha256(pt).hexdigest()
    assert digest == sealed_rec['digest'], f"Digest mismatch! got {digest}, expected {sealed_rec['digest']}"
    return json.loads(pt.decode('utf-8'))

def visible_count(line):
    m = 0
    c = 0
    for x in line:
        if x > m:
            m = x
            c += 1
    return c

def solve_skyscrapers(data):
    left = data['left']
    right = data['right']
    top = data['top']
    bottom = data['bottom']
    n = len(left)
    givens = {}
    for r, c, v in data.get('givens', []):
        givens[(r, c)] = v

    # Generate all permutations satisfying row clues and givens
    from itertools import permutations
    row_perms = []
    for r in range(n):
        perms = []
        for p in permutations(range(1, n + 1)):
            if any((r, c) in givens and givens[(r, c)] != p[c] for c in range(n)):
                continue
            if left[r] != 0 and visible_count(p) != left[r]:
                continue
            if right[r] != 0 and visible_count(p[::-1]) != right[r]:
                continue
            perms.append(p)
        row_perms.append(perms)

    col_used = [0] * n
    grid = [None] * n
    sols = []

    def bt(r):
        if r == n:
            for c in range(n):
                col = [grid[i][c] for i in range(n)]
                if top[c] != 0 and visible_count(col) != top[c]:
                    return
                if bottom[c] != 0 and visible_count(col[::-1]) != bottom[c]:
                    return
            sols.append([list(row) for row in grid])
            return
        for p in row_perms[r]:
            ok = True
            for c in range(n):
                if col_used[c] & (1 << p[c]):
                    ok = False
                    break
            if not ok:
                continue
            for c in range(n):
                col_used[c] |= (1 << p[c])
            grid[r] = p
            bt(r + 1)
            for c in range(n):
                col_used[c] ^= (1 << p[c])

    bt(0)
    assert len(sols) == 1, f"Expected 1 solution, got {len(sols)}"
    return sols[0]

if __name__ == '__main__':
    c01_data = {
        "left": [2, 3, 2, 1, 4, 2],
        "right": [4, 2, 2, 4, 1, 4],
        "top": [2, 3, 1, 2, 3, 4],
        "bottom": [3, 1, 4, 2, 3, 2],
        "givens": [[0,2,6],[1,0,2],[2,0,4],[2,2,3],[3,0,6],[3,1,4],[3,2,5],[3,5,2],[4,1,2],[4,5,6],[5,3,5]]
    }
    res1 = solve_skyscrapers(c01_data)
    print("C01:", json.dumps(res1, separators=(',', ':')))

    s2 = {"number":2,"nonce":"78af36f2771cdc70beb64cf8","ciphertext":"f546308e5064f6976614d862ab53f52c90d4f1368f4715a1736e21dff30c0c5ef0e106aeb8c28fa68c2d2d02b9d2f1000fede254f0df3bde9085b903c661312400ad46fb4df0d4a061cb94116ffc51038553a210d30ec9799435c1b6716cbffc0ffaaa4f441d0aed5e67ada67dd4547143e50c7b0ff063597b14a02481cc79a3ccd4bbff4ffad015d3def567e56b435e47d96d601e34f42eee15a6c2a90de88d59a0658483f24403485220e1c89840432de86238a42c051666a87459fa5e9a7ffdc83ce6b8951ebb92599252cfc12b8423495b5957b3f0095ca76bb6c1dfc7d6025b1c79c85e25706c80da7881af1d5ab988157d8d38f2b85f14fb08ca5cf3fc9e1dfd7a407041b409c7a48e202577f8f7e6a740e7c5673bacd3ed107c19aa0b9f2b7225739d5560ef2acac78647c26607019a998da1f45305d4b0945459926e17ebbbbc6ac6dc4029fd82ac9767d3e0fe50163e56cdaef56b0da9b3c4565186a9c6c7e1c207d8b56f6df237cf2a7b02504fb0343e03cf4a6821adb4397fd1a39bc1e7903ea6850f41aa7cd26ae3d56ca911e5b84781cf184d3c11ad0fdaf21f5385a702edeffbe9816d6e999249b49b17b7586f6fb7726d6009ea8aa9285f7a8f3a735518d69fe459e8294b7de388e7306f44e58a1a133e0c49196d9284712a1f0f67ef09ead9bfc2856b9e53c85462e200842d407959f2f81dc1027d424bc5e4f323b2f0b873689b5c82e7d59ef08f020fb26c29b054538d98143ac2a0ac64e0c0ef0d432961183977e7585f9578be787d039f1d409ffc8768b3b0c06c1c6c730fdb613650eab5695c8d72587ede914f2e73a474f37c2cddf99e7b685526316825abd1b549a35f0c5a6b89b983cb79fbba1dbc8f95214a9884f3f26a6942e57be8c64709792a6473538b1bc9451affe56df07f9a0d761e3b2e54300a191ad94264cd5ceb0b606db064ea403e909198997076b8dfa85f67203ba971787ea5d85759876ae8406025eca04d7a05d7161f01987bb98090f29766f30d8dc5341031f22a4a74722a1836918e85ecc8abae2ce5284e1959aaf2388b7942f250a30c7e975a9e2bffe5dd4a4982b4396dbe4f12d5393b5f8c207aaffb1193aaee37248769e708b6d55069b462176c0f","digest":"4aabd85eecdc323083ca979455515ce7e227d80a206e28b3b17698a2bcdc0f65"}
    p2 = decrypt_page(res1, s2)
    print("Page 2:", json.dumps(p2, indent=2))
