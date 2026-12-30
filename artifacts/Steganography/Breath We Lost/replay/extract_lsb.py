from PIL import Image
import numpy as np

arrs = []

print("=== RADIOGRAPH ANALYSIS ===")
for i in range(1, 5):
    a = np.array(Image.open(f"extracted/Patient_0{i}.png"))
    arrs.append(a)
    gray = np.array_equal(a[:,:,0], a[:,:,1]) and np.array_equal(a[:,:,0], a[:,:,2])
    print(f"Patient_0{i}: {a.shape}, grayscale={gray}")

xor_all = arrs[0] ^ arrs[1] ^ arrs[2] ^ arrs[3]

print("\n=== FOUR-WAY XOR BIT PLANES ===")
for bit in range(8):
    plane = (xor_all >> bit) & 1
    print(f"Bit {bit}: mean={plane.mean():.6f}")

lsb = xor_all[:,:,0] & 1
Image.fromarray((lsb * 255).astype(np.uint8)).save("replay/xor_lsb_r.png")

print("\nLSB white pixels:", int(lsb.sum()))
print("LSB black pixels:", int(lsb.size - lsb.sum()))
print("Recovered image: replay/xor_lsb_r.png")
