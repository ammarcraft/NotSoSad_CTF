import json
from math import gcd
from functools import reduce
from itertools import combinations
from collections import Counter

data = json.load(open("Ferrite_Cathedral.json"))
bench = data["bench"]

values = [a*b+c-r for a,b,c,r in bench]

print("[+] Bench records:", len(bench))
print("[+] Global GCD:", reduce(gcd, values))

counts = Counter(
    gcd(a, b) for a, b in combinations(values, 2)
)

print("\n[+] Most frequent pairwise GCDs:")
for value, count in counts.most_common(5):
    print(f"    {value}: {count} pairs")

p = counts.most_common(1)[0][0]

bad = [
    i for i, (a,b,c,r) in enumerate(bench)
    if (a*b+c) % p != r
]

print("\n[+] Recovered modulus:", p)
print("[+] Corrupted rows:", bad)
print("[+] Valid rows:", len(bench)-len(bad))

with open("modulus.txt", "w") as f:
    f.write(str(p))
