import numpy as np
from PIL import Image

arr = np.array(Image.open(r"D:\CTF\BypassCTF\brick_tax\SOLVED_xor.png")) // 85
grid = arr[72:312, 56:296]

# All 8 D4 transforms as functions on a 24x24 array
D4 = []
for flip in (False, True):
    for k in range(4):
        D4.append((flip, k))

def apply_d4(a, flip, k):
    b = np.fliplr(a) if flip else a
    return np.rot90(b, k)

stones = {}
edge_lens = set()

for sr in range(10):
    for sc in range(10):
        t = grid[sr*24:(sr+1)*24, sc*24:(sc+1)*24]
        bg = int(t[2, 2])
        # find edge_ink
        edge_pixels = np.concatenate([t[0, 4:20], t[4:20, 0], t[23, 4:20], t[4:20, 23]])
        nb = [int(x) for x in edge_pixels if x != bg]
        assert len(set(nb)) == 1, f"({sr},{sc}) nb={set(nb)}"
        edge_ink = nb[0]
        # find the unique D4 transform placing bg at (22,1) and edge_ink at (1,1)
        matches = []
        for flip, k in D4:
            u = apply_d4(t, flip, k)
            if int(u[22, 1]) == bg and int(u[1, 1]) == edge_ink:
                matches.append((flip, k, u))
        assert len(matches) == 1, f"({sr},{sc}) matches={len(matches)}"
        flip, k, u = matches[0]
        # corner values in canonical orientation: TL=3, TR=2, BR=1, BL=0
        p_inv = {
            int(u[22, 1]): 0,
            int(u[22, 22]): 1,
            int(u[1, 22]): 2,
            int(u[1, 1]): 3,
        }
        assert set(p_inv.keys()) == {0,1,2,3}
        canon = np.vectorize(p_inv.get)(u)
        # Verify canonical corners
        assert (canon[1,1], canon[1,22], canon[22,22], canon[22,1]) == (3,2,1,0)
        stones[(sr, sc)] = canon

# Check edges of canonical stones
def edge_bits(u, side):
    if side == "N":
        v = u[0, 4:20]
    elif side == "W":
        v = u[4:20, 0]
    elif side == "S":
        v = u[23, 4:20]
    elif side == "E":
        v = u[4:20, 23]
    return [1 if x != 0 else 0 for x in v]

print("Sample canonical edge bits (len 16, indices 4..19):")
for sr, sc in [(0,0), (0,1), (0,2), (1,0), (1,1)]:
    u = stones[(sr, sc)]
    print(f"({sr},{sc}):")
    for s in ["N", "W", "S", "E"]:
        b = edge_bits(u, s)
        print(f"  {s}: {''.join(str(x) for x in b)}")

# Check Hamming(15,11) syndrome on bits 0..14 (indices 4..18) vs bits 1..15 (indices 5..19)
def hamming_syndrome(bits15):
    syn = 0
    for i in range(15):
        if bits15[i]:
            syn ^= (i + 1)
    return syn

for offset, name in [(0, "4:19"), (1, "5:20")]:
    syn0 = 0
    syn_counts = {}
    par_counts = {0: 0, 1: 0}
    for sr in range(10):
        for sc in range(10):
            u = stones[(sr, sc)]
            for s in ["N", "W", "S", "E"]:
                b = edge_bits(u, s)
                sub = b[offset:offset+15]
                syn = hamming_syndrome(sub)
                if syn == 0:
                    syn0 += 1
                syn_counts[syn] = syn_counts.get(syn, 0) + 1
                par_counts[sum(b) % 2] += 1
    print(f"Offset {name}: syn==0 count = {syn0}/400, par={par_counts}")

# Check bit 15 (index 19) for overall parity on 4:19
p_ok = 0
p_ok_even = 0
for sr in range(10):
    for sc in range(10):
        u = stones[(sr, sc)]
        for s in ["N", "W", "S", "E"]:
            b = edge_bits(u, s)
            if sum(b) % 2 == 0:
                p_ok_even += 1
            if b[15] == (sum(b[:15]) % 2):
                p_ok += 1
print(f"Even total parity (all 16 bits): {p_ok_even}/400")

# Check reversed 15-bit order for offset 0 and 1
for rev_label, rev in [("fwd", False), ("rev", True)]:
    for offset in [0, 1]:
        syn0 = 0
        for sr in range(10):
            for sc in range(10):
                u = stones[(sr, sc)]
                for s in ["N", "W", "S", "E"]:
                    b = edge_bits(u, s)
                    sub = b[offset:offset+15]
                    if rev:
                        sub = sub[::-1]
                    if hamming_syndrome(sub) == 0:
                        syn0 += 1
        print(f"  {rev_label} offset={offset}: syn==0 = {syn0}/400")
