#!/usr/bin/env python3

"""
number station — BYPASS CTF 2026

Independent solver reconstruction.
Not the original competition solver.
"""

import json
import math
import hashlib
import subprocess
import re
import time
from pathlib import Path

start = time.monotonic()

# Original challenge parameters
data = json.loads(
    Path(__file__).with_name("beacon.json").read_text()
)

p = int(data["p"])
g = int(data["g"])
A = int(data["A"])
ciphertext = bytes.fromhex(data["flag_ciphertext"])

N = p - 1

# Previously verified factorization from Screenshot 02.
factors = [
    2,
    904898101,
    2455863073,
    3786465197,
    3914599631,
    4609161301,
    5689296659,
    7174665863,
    8354868023,
    8579525827,
    8712499427,
    10288003463,
    12819100267,
    14484115433,
    15109127641,
    15815676271,
    17070904247,
]

print("=" * 64)
print("BYPASS CTF 2026 | number station | 200 points")
print("Independent solver reconstruction")
print("=" * 64)

# Validate the existing factorization without refactoring.
assert math.prod(factors) == N, "Factor product mismatch"
assert len(set(factors)) == len(factors)
assert pow(g, N, p) == 1
assert all(pow(g, N // q, p) != 1 for q in factors)

print("[+] Verified factor product: p - 1")
print("[+] Generator order: p - 1")
print("[*] Recovering subgroup logarithms...", flush=True)

# Pohlig-Hellman decomposition.
# Each subgroup has prime order q.
gp_code = f"""
p = {p};
g = Mod({g}, p);
A = Mod({A}, p);
Q = {factors};
for(i=1,#Q,q=Q[i];h=g^((p-1)/q);t=A^((p-1)/q);r=znlog(t,h,q);print(q," ",r));
quit;
"""

result = subprocess.run(
    ["gp", "-q", "-s", "256M"],
    input=gp_code,
    text=True,
    capture_output=True,
    check=True,
)

if result.stderr.strip():
    raise RuntimeError(result.stderr)

residues = {}

for line in result.stdout.splitlines():
    match = re.fullmatch(r"\s*(\d+)\s+(\d+)\s*", line)

    if match:
        q, r = map(int, match.groups())
        residues[q] = r

assert set(residues) == set(factors), (
    "Incomplete subgroup logarithms"
)

# Independently verify every subgroup residue.
for q in factors:
    r = residues[q]

    h = pow(g, N // q, p)
    t = pow(A, N // q, p)

    assert 0 <= r < q
    assert pow(h, r, p) == t, (
        f"Invalid subgroup logarithm for {q}"
    )

print(f"[+] Verified subgroup logarithms: {len(residues)}/17")

# Chinese Remainder Theorem.
a = 0

for q in factors:
    M = N // q
    a += residues[q] * M * pow(M, -1, q)

a %= N

assert all(a % q == residues[q] for q in factors)
assert pow(g, a, p) == A, "Public value mismatch"

print("[+] CRT reconstruction successful")
print(f"[+] Private exponent:\n{a}")
print(f"[+] Exponent size: {a.bit_length()} bits")
print("[+] Verification g^a mod p == A: True")

# Preserve independently recovered numerical evidence.
evidence = {
    "factorization": factors,
    "subgroup_residues": {
        str(q): residues[q] for q in factors
    },
    "private_exponent": str(a),
    "generator_order": str(N),
    "public_value_verified": pow(g, a, p) == A,
}

# Exponent serialization candidates.
# Prefer minimal unsigned big-endian representation.
minimal_length = max(1, (a.bit_length() + 7) // 8)
modulus_length = (p.bit_length() + 7) // 8

serializations = [
    ("minimal big-endian", a.to_bytes(minimal_length, "big")),
    ("modulus-width big-endian", a.to_bytes(modulus_length, "big")),
]

# Deduplicate equivalent byte representations.
seen = set()
unique_serializations = []

for name, raw in serializations:
    if raw not in seen:
        seen.add(raw)
        unique_serializations.append((name, raw))

# AES-CTR decryption using OpenSSL.
def decrypt_ctr(key, counter):
    iv = counter.to_bytes(16, "big")

    return subprocess.run(
        [
            "openssl", "enc", "-d", "-aes-128-ctr",
            "-K", key.hex(),
            "-iv", iv.hex(),
            "-nosalt",
        ],
        input=ciphertext,
        capture_output=True,
        check=True,
    ).stdout

# Check only the publicly specified flag format.
# The historical flag is deliberately NOT embedded.
flag_pattern = re.compile(
    rb"BYPASS_CTF\{[ -~]+\}"
)

matches = []

for name, raw in unique_serializations:
    key = hashlib.sha256(raw).digest()[:16]

    # Common zero-nonce counter conventions.
    for counter in (0, 1):
        plaintext = decrypt_ctr(key, counter)

        if flag_pattern.fullmatch(plaintext):
            matches.append({
                "serialization": name,
                "serialized_length": len(raw),
                "aes_key": key.hex(),
                "initial_counter": counter,
                "initial_counter_block": (
                    counter.to_bytes(16, "big").hex()
                ),
                "plaintext": plaintext.decode("ascii"),
            })

evidence["decryption_matches"] = matches

Path(__file__).with_name(
    "reconstruction-results.json"
).write_text(json.dumps(evidence, indent=2) + "\n")

if not matches:
    print("[-] No valid flag under tested AES-CTR conventions.")
    print("[!] Mathematical recovery remains verified.")
    print("[!] See reconstruction-results.json")
    raise SystemExit(1)

if len(matches) != 1:
    print("[!] Multiple format-valid decryption candidates.")
    for match in matches:
        print(match)
    raise SystemExit(2)

match = matches[0]

print(f"[+] Serialization: {match['serialization']}")
print(f"[+] Serialized length: {match['serialized_length']} bytes")
print(f"[+] AES-128 key: {match['aes_key']}")
print(f"[+] Initial CTR counter: {match['initial_counter']}")
print(f"[+] Ciphertext length: {len(ciphertext)} bytes")
print("[+] Decryption successful")
print("=" * 64)
print("FLAG:", match["plaintext"])
print("=" * 64)
print(f"Elapsed: {time.monotonic() - start:.2f} seconds")
print("Numerical evidence: reconstruction-results.json")
