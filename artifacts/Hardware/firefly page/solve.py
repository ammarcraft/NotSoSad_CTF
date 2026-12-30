from pathlib import Path

data = Path("replay/handout/firefly_pager.bin").read_bytes()

M = 0xffffffff

def rotl(x, n):
    x &= M
    return ((x << n) | (x >> (32-n))) & M

def quarter_round(s):
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 16)
    s[2] = (s[2] + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 12)
    s[0] = (s[0] + s[1]) & M
    s[3] = rotl(s[0] ^ s[3], 8)
    s[2] = (s[2] + s[1] * 0 + s[3]) & M
    s[1] = rotl(s[2] ^ s[1], 7)

b0 = 0xde
b1 = (b0 - 0x1e) & 255
b2 = (b1 - 0x13) & 255
b3 = (b2 - 0x6b) & 255

seed = int.from_bytes(bytes([b0,b1,b2,b3]), "big")

print("=== SEED RECONSTRUCTION ===")
print("Seed bytes:", bytes([b0,b1,b2,b3]).hex(" "))
print(f"Seed: 0x{seed:08x}")

decoy_key = (seed ^ 0x5a5a5a5a) & 255
decoy = bytes(b ^ decoy_key for b in data[0x164:0x180])

print("\n=== DECOY ROUTINE: 0x0078 ===")
print(f"XOR key: 0x{decoy_key:02x}")
print("Decoded:", decoy.decode())
print("Destination: unused stack buffer")

s = [seed, 0x6f707265, 0x9e3779b9 ^ seed, 0x61746f72]

print("\n=== REAL ARX ROUTINE: 0x0098 ===")
print("Initial state:", " ".join(f"{x:08x}" for x in s))
print("Rotation constants: 16, 12, 8, 7")
print("Initial quarter-rounds: 4")

for _ in range(4):
    quarter_round(s)

ks = bytearray()

for i in range(0x21):
    idx = i & 3
    shift = ((i >> 2) & 3) * 8
    ks.append((s[idx] >> shift) & 255)

    if idx == 3:
        quarter_round(s)

ct = data[0x180:0x1a1]
pt = bytes(c ^ k for c,k in zip(ct,ks))

assert pt.startswith(b"BYPASS_CTF{")
assert pt.endswith(b"}")

print("Keystream bytes:", len(ks))
print("Decrypted bytes:", len(pt))
print("Firmware MMIO destination: 0x40000000")

print("\n=== FINAL FLAG ===")
print(pt.decode())
