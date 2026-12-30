import json
import hashlib
from cryptography.hazmat.primitives.ciphers import (
    Cipher, algorithms, modes
)

data = json.load(open("leak.json"))
rsa = json.load(open("rsa_recovered.json"))

p = rsa["p"]
q = rsa["q"]
d = rsa["d"]
N = data["N"]
ct = bytes.fromhex(data["flag_ciphertext"])

prefix = b"BYPASS_CTF{"

print("[+] Ciphertext length:", len(ct))
print("[+] Known-prefix XOR:",
      bytes(a^b for a,b in zip(ct,prefix)).hex())

values = {
    "p":p,
    "q":q,
    "d":d,
    "N":N,
    "phi":rsa["phi"],
    "x":rsa["x"],
    "p+q":p+q,
    "p^q":p^q,
    "q-p":q-p,
    "dp":d%(p-1),
    "dq":d%(q-1)
}

def enc(v):
    size = (v.bit_length()+7)//8
    return [
        str(v).encode(),
        hex(v).encode(),
        hex(v)[2:].encode(),
        v.to_bytes(size,"big"),
        v.to_bytes(size,"little")
    ]

inputs = [
    (name+str(i),b)
    for name,v in values.items()
    for i,b in enumerate(enc(v))
]

for v,w in [(p,q),(q,p),(p,d),(d,p),(q,d),(d,q)]:
    for a,b in zip(enc(v),enc(w)):
        for sep in [b"",b":",b",",b"|",b" ",b"\n"]:
            inputs.append(("combined",a+sep+b))

keys = {}

hashes = [
    "raw","md5","sha1","sha224",
    "sha256","sha384","sha512",
    "sha3_256","sha3_512",
    "blake2b","blake2s"
]

for name,b in inputs:
    for algo in hashes:
        if algo == "raw":
            opts = [b]
        else:
            h = hashlib.new(algo,b)
            opts = [h.digest(),h.hexdigest().encode()]

        for v in opts:
            for size in [16,24,32]:
                if len(v) >= size:
                    for key in [v[:size],v[-size:]]:
                        keys[key] = (name,algo,size)

print("[+] Unique candidate AES keys:",len(keys))
print("[+] Testing AES-CTR, CFB and OFB")
print("[+] Testing initial counters 0 and 1\n")

matches = []

for key,desc in keys.items():
    for counter in [0,1]:
        iv = counter.to_bytes(16,"big")

        for mode in [modes.CTR,modes.CFB,modes.OFB]:
            dec = Cipher(
                algorithms.AES(key),mode(iv)
            ).decryptor()

            pt = dec.update(ct)+dec.finalize()

            if pt.startswith(prefix):
                print("[+] Prefix match:",mode.__name__)

                if pt.endswith(b"}") and all(
                    32 <= c < 127 for c in pt
                ):
                    print("[+] Complete plaintext recovered")
                    print("[+] Mode:",mode.__name__)
                    print("[+] Counter:",counter)
                    print("[+] Key:",key.hex())
                    print("[+] Plaintext:",pt.decode())
                    matches.append((key,mode.__name__,counter,pt))

assert matches, "No complete flag recovered"

key,mode,counter,pt = matches[0]

assert key == p.to_bytes(64,"big")[:16]
assert mode == "CTR"
assert counter == 0

print("\n[+] Key source: first 16 big-endian bytes of p")

with open("cipher_recovered.json","w") as f:
    json.dump({
        "algorithm":"AES",
        "mode":mode,
        "key":key.hex(),
        "counter":counter
    },f,indent=2)

print("[+] Saved cipher_recovered.json")
