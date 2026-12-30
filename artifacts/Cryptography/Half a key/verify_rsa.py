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
