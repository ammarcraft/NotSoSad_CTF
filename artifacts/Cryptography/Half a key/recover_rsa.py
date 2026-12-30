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
