# number station

**Points:** 200  
**Author:** Jack Sparrow  
**Category:** Cryptography — Discrete Logarithm / Diffie–Hellman

### Challenge Description

> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of.
>
> Find the private value behind the public one. The static decodes with it.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:** Original challenge parameters supplied inline as JSON. No original filename or challenge URL was recorded.

```json
{
  "p": 60318045121614546593021883313670108271157273163644184521633933675026858969899505377780765944262144602742253929362598566489320461597691684005270862278069288699,
  "g": 2,
  "A": 49789990698175047260201700301668023410387965614621160643426675111883325144751157675358586591427310260710809775781824459573802839794132244606992685191479866225,
  "flag_ciphertext": "277587599634f885b30e094967d0cf4595dc4161b0f2a7ee52583857e2722e03c6ad883f9a39bc5636bc20b25490ab90"
}
```

### Solution

#### Challenge Overview

This challenge uses a weak Diffie–Hellman configuration. Given a prime modulus `p`, generator `g`, and public value `A`, the objective is to recover the private exponent `a` satisfying `g^a ≡ A (mod p)`, then use it to decrypt the flag.

The original solution reports successful recovery using the Pohlig–Hellman discrete logarithm algorithm, followed by SHA-256-based key derivation and AES-128-CTR decryption.

#### Tools Used

The recorded methodology establishes use of integer factorization, the Pohlig–Hellman algorithm, baby-step giant-step (BSGS), the Chinese Remainder Theorem (CRT), SHA-256 and AES-CTR. Exact programming language, libraries, tool versions, filenames and terminal commands were not retained, so none are attributed to the original solver.

#### Initial Observations

The challenge explicitly hints that the modulus was reused and insufficiently checked. The supplied modulus has 525 bits, the generator is 2, and the ciphertext contains 48 bytes. These size measurements were independently checked during documentation recovery.

The original solution reports that `p-1` factors completely into 2 and sixteen relatively small primes (described as about 34 bits each), with largest reported factor `17070904247`. It also mentions `8712499427`, a factor accidentally omitted from the initial solver list and added before a rerun.

During documentation recovery, straightforward offline arithmetic confirmed that both explicitly named factors divide `p-1` exactly. This is a limited input check, not independent verification of the complete factorization or the discrete logarithm.

#### Technical Analysis

The nonzero elements modulo a prime form a multiplicative group of order `p-1`. When this order is smooth, Pohlig–Hellman decomposes a discrete logarithm into smaller discrete logarithms. The historical solving report describes projecting the public parameters into subgroups of prime orders and solving those subproblems using baby-step giant-step, then combining the modular results via CRT.

For each prime factor `q` in the reported construction:

```text
g_q = g^((p-1)/q) mod p
A_q = A^((p-1)/q) mod p

A_q = g_q^a mod p
```

The subgroup logarithm recovers the residue of the private exponent modulo `q` when the projected generator has order `q`. CRT combines the compatible residues. The original solver's order checks, full factor list, subgroup residues and recovered exponent are unavailable.

Unlike a group whose order has a sufficiently large prime factor and whose generator is chosen appropriately, this reported smooth-order configuration makes the discrete logarithm feasible through decomposition.

#### Solution Walkthrough

**Step 1 — Factor the group order**

The solver factored `p-1` to determine whether it was smooth. The original report states that it factors into 2 and sixteen primes and identifies the largest reported factor as `17070904247`.

The following significant correction was recorded in the original conversation:

> I left one prime (8712499427) out of the list. I'll add it and rerun.

This correction ensured the omitted factor was included in the subgroup calculation. The original factorization command, complete prime list and terminal output are unavailable.

**Step 2 — Recover private-exponent residues with Pohlig–Hellman**

For each prime factor `q`, the solver raised both `g` and `A` to `(p-1)/q` modulo `p`, then ran baby-step giant-step to recover the exponent residue in that subgroup.

This reduces the larger discrete logarithm to computationally manageable problems. The original subgroup calculations, BSGS implementation and numerical residues are unavailable.

**Step 3 — Reconstruct and verify the exponent**

The solver combined the seventeen reported results via the Chinese Remainder Theorem to recover the private exponent `a`.

The original report explicitly records verification:

```text
g^a ≡ A (mod p)
```

This is a reported equality, not a recovered raw terminal output. The numerical exponent, verification command and stdout are unavailable.

**Step 4 — Derive the symmetric key**

The recovered exponent was serialized to big-endian bytes and hashed with SHA-256. The first sixteen bytes of the digest formed the AES-128 key.

```text
Key = SHA-256(big-endian bytes of a)[0:16]
```

This expression describes the recorded derivation; it is not a recovered executable script. The actual exponent bytes, key and library invocation are unavailable.

**Step 5 — Decrypt the flag**

The original solution reports AES-CTR decryption using an all-zero nonce. That recovered the complete flag below. Exact nonce length, initial counter value, encryption-library conventions and raw plaintext output were not retained. The recovered plaintext has 48 ASCII bytes, consistent with the ciphertext length; length alone does not verify decryption.

#### Solution Script / Proof of Concept

The original successful script and command history are unavailable. The formulas above document the actual reported operations; no substitute solver, fabricated terminal output or numerical private value has been introduced.

#### Result

The original report records successful private-exponent recovery, verification of the public-value relationship and AES-CTR decryption.

**Flag:**

`BYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}`

**Evidence:** Supplied original JSON parameters and pasted solution transcript documenting the recovered flag, intended factorization, missing-factor correction, subgroup discrete logarithms, CRT, exponent verification and symmetric decryption. This is narrative evidence of the historical solve, not an independent re-execution. No original solver logs, screenshot or platform acceptance evidence were located.

**Recovery status:** Solved — Partial Documentation.

---
