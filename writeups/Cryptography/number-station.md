# Number Station

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RSA, Heap / ROP Pwn

## Objective
> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of. > > Find the private value behind the public one. The static decodes with it. > > Flag format: BYPASS_CTF{...} Provided Resources: Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.

## Triage & Recon
> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of. > > Find the private value behind the public one. The static decodes with it. > > Flag format: BYPASS_CTF{...} Provided Resources: Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.

## Core Approach
#### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption. #### Tools Used The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames a

## Key Steps
1. number station: Points: 200 Author: Jack Sparrow Category: Cryptography — Discrete Logarithm / Diffie–Hellman
2. Challenge Description: > An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value
3. Solution: #### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recov

## Solve Script / Commands
```python
{
  "p": 60318045121614546593021883313670108271157273163644184521633933675026858969899505377780765944262144602742253929362598566489320461597691684005270862278069288699,
  "g": 2,
  "A": 49789990698175047260201700301668023410387965614621160643426675111883325144751157675358586591427310260710809775781824459573802839794132244606992685191479866225,
  "flag_ciphertext": "277587599634f885b30e094967d0cf4595dc4161b0f2a7ee52583857e2722e03c6ad883f9a39bc5636bc20b25490ab90"
}
```

## Verified Flag
```text
BYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}
```

## Takeaway
#### Challenge Overview This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag. The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption. #### Tools Used The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames a
