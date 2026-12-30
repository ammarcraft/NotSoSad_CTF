# Half a Key

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, Lattice / LLL, Coppersmith, RSA

## Challenge Description
> A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, and a damaged copy of the private prime p -- the top bits survived, the bottom bits did not. You do not have the whole prime. You do not need the whole prime.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/Half%20a%20key)

## Triage & Core Vulnerability Summary
The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = p*q`, the objective is to determine the remaining 200 bits using Coppersmith's small-root technique. After the modulus was factored, the flag ciphertext was decrypted by identifying the symmetric key derivation. The successful construction was AES-128-CTR using the first 16 bytes of the recovered prime's big-endian representation and an initial counter of zero.

The initial inspection produced the following terminal output: The modulus has a bit length of 1023 (consistent with a modulus generated from two 512-bit primes), and `p_high_bits_known` has 512 bits. The known value is already shifted into its original position: its lowest 200 bits are zero. Consequently, no additional shifting of the provided value is needed. Let `a = p_high_bits_known` and `X = 2^200`. The unknown prime is therefore The supplied `flag_ciphertext` is 45 bytes. The JSON does not contain a separately identified RSA-wrapped key, cipher mode, or key-derivation specification.

**Core Mechanism:** The linear polynomial has a small root modulo the unknown factor `p` of `N`, because `f(x₀) = p` for the correct missing bits `x₀`. For RSA primes of approximately equal size, the standard univariate partial-prime Coppersmith bound is roughly `N^(1/4)` (about 256 bits in this instance). The 200 unknown bits are sufficiently small for the lattice attack. The successful implementation used parameters `m = 4` and `t = 4`, resulting in an eight-dimensional lattice. Its rows represented the coefficients of - `N^(m-i) * f(x)^i`, for `i = 0, ..., m-1`; - `x^k * f(x)^m`, for `k = 0, ..., t-1`.

## Chronological Investigation & Execution
### Step 1: 1. Half a key
**Points:** 150 **Author:** Jack Sparrow

*Script (`recover_rsa.py`):*
```python
import json
from math import comb
from sympy import Matrix, Poly, symbols, isprime
import sympy.polys.matrices.lll as lllmod

data = json.load(open("leak.json"))

N = data["N"]
e = data["e"]
a = data["p_high_bits_known"]
X = 2**data["unknown_bits"]

assert a % X == 0

m = 4
t = 4
n = m+t
rows = []

for i in range(m):
    rows.append([
        N**(m-i)*comb(i,j)*a**(i-j)*X**j
        if j <= i else 0
        for j in range(n)
    ])

for k in range(t):
    rows.append([
        comb(m,j-k)*a**(m-(j-k))*X**j
        if k <= j <= k+m else 0
        for j in range(n)
    ])

print("[+] Coppersmith small-root attack", flush=True)
print("[+] Lattice parameters: m=4, t=4")
print("[+] Lattice dimensions:", n, "x", n)
print("[+] Running LLL reduction...", flush=True)

# Avoid floating-point overflow in SymPy LLL.
lllmod.mfloor = lambda v: v.numerator//v.denominator

B = Matrix(rows).lll()

print("[+] LLL reduction completed", flush=True)
print("[+] Searching polynomial roots...", flush=True)

x = symbols("x")

for row in B.tolist():
    poly = Poly(sum(
        int(c//X**i)*x**i
        for i,c in enumerate(row)
    ), x)

    for r in poly.ground_roots():
        if not r.is_Integer:
            continue

        root = int(r)

        if not 0 <= root < X:
            continue

        p = a+root

        if 1 < p < N and N % p == 0:
            q = N//p
            phi = (p-1)*(q-1)
            d = pow(e,-1,phi)

            assert p*q == N
            assert isprime(p) and isprime(q)
            assert (e*d)%phi == 1

            print("\n[+] Small root recovered!")
            print("[+] Missing bits x =", root)
            print("[+] p =", p)
            print("[+] q =", q)
            print("[+] p * q == N:", p*q == N)
            print("[+] Both factors prime: True")
            print("[+] RSA private exponent recovered")

            result = {
                "p":p, "q":q, "d":d,
                "x":root, "phi":phi
            }

            with open("rsa_recovered.json","w") as f:
                json.dump(result,f,indent=2)

            print("[+] Saved rsa_recovered.json")
            raise SystemExit(0)

raise SystemExit("[-] No valid root recovered")
```

- Screenshot: Challenge Inspection (`./evidence/half-a-key/01-challenge-inspection.png`)

### Step 2: Challenge Overview
The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = p*q`, the objective is to determine the remaining 200 bits using Coppersmith's small-root technique.

*Script (`verify_rsa.py`):*
```python
import json
from sympy import isprime

data = json.load(open("leak.json"))
rsa = json.load(open("rsa_recovered.json"))

N = data["N"]
e = data["e"]
a = data["p_high_bits_known"]
X = 2**data["unknown_bits"]

p = rsa["p"]
q = rsa["q"]
d = rsa["d"]
x = rsa["x"]
phi = (p-1)*(q-1)

checks = {
    "p is prime": bool(isprime(p)),
    "q is prime": bool(isprime(q)),
    "p * q == N": p*q == N,
    "Known upper bits match": p//X*X == a,
    "Missing bits match": p-a == x,
    "Missing bits within range": 0 <= x < X,
    "Private exponent valid": (e*d)%phi == 1
}

print("=== RSA PRIVATE KEY VERIFICATION ===\n")
print("[+] p bit length:", p.bit_length())
print("[+] q bit length:", q.bit_length())
print("[+] d bit length:", d.bit_length())
print("[+] Missing root bits:", x.bit_length())
print()

for name,result in checks.items():
    print(f"[+] {name}: {result}")

assert all(checks.values())

message = 123456789
encrypted = pow(message,e,N)
decrypted = pow(encrypted,d,N)

assert decrypted == message

print("\n[+] RSA encryption/decryption test: PASS")
print("[+] All private parameters verified")
```

*Output (cipher_search.log):*
```text
[+] Ciphertext length: 45
[+] Known-prefix XOR: 966604e37a43c1f9478929
[+] Unique candidate AES keys: 24946
[+] Testing AES-CTR, CFB and OFB
[+] Testing initial counters 0 and 1

[+] Prefix match: CTR
[+] Complete plaintext recovered
[+] Mode: CTR
[+] Counter: 0
[+] Key: 89b6cd5edabddfc89a675210862ad7dd
[+] Plaintext: BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}
[+] Prefix match: CFB
[+] Prefix match: OFB

[+] Key source: first 16 big-endian bytes of p
[+] Saved cipher_recovered.json
```

- Screenshot: Partial Prime Analysis (`./evidence/half-a-key/02-partial-prime-analysis.png`)

### Step 3: Initial Observations
The initial inspection produced the following terminal output: The modulus has a bit length of 1023 (consistent with a modulus generated from two 512-bit primes), and `p_high_bits_known` has 512 bits.

*Script (`identify_cipher.py`):*
```python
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
```

*Output (rsa_recovery.log):*
```text
[+] Coppersmith small-root attack
[+] Lattice parameters: m=4, t=4
[+] Lattice dimensions: 8 x 8
[+] Running LLL reduction...
[+] LLL reduction completed
[+] Searching polynomial roots...

[+] Small root recovered!
[+] Missing bits x = 614536646317710055448007604011020257642502632855452107806323
[+] p = 7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974795104993055376879863324909536799760528032372841936910161523
[+] q = 9597310277644294605369627293700357909280038800007026412245713021451478126083150297220683490628224582372949131288515376852952526656255410359977719912587069
[+] p * q == N: True
[+] Both factors prime: True
[+] RSA private exponent recovered
[+] Saved rsa_recovered.json
```

- Screenshot: Coppersmith Factorization (`./evidence/half-a-key/03-coppersmith-factorization.png`)

### Step 4: Technical Analysis
The linear polynomial has a small root modulo the unknown factor `p` of `N`, because `f(x₀) = p` for the correct missing bits `x₀`. For RSA primes of approximately equal size, the standard univariate partial-prime Coppersmith bound is roughly `N^(1/4)` (about...

- Screenshot: Rsa Verification (`./evidence/half-a-key/04-rsa-verification.png`)

### Step 5: Solution Walkthrough
Step 1 — Construct and reduce the Coppersmith lattice The original implementation was written to `/tmp/half.py` and executed as: The first invocation encountered a limitation in the installed SymPy LLL implementation: its nearest-integer calculation converted...

- Screenshot: Cipher Identification (`./evidence/half-a-key/05-cipher-identification.png`)

### Step 6: Solution Script / Proof of Concept
**RSA factorization — `/tmp/half.py`** The following is the actual factorization script as recorded in the solving conversation, including the exact-integer floor patch that was inserted after the first run failed.

## Verified Flag
```text
BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Half a Key.
