# BYPASS CTF 2026 — Recovered Technical Writeups

**Online Round | Cryptography | Recovery scope: this conversation and its accompanying transcript**

## A. Challenge Recovery Summary

| Challenge Name | Category | Recovery Status | Flag Available | Evidence Available |
| --- | --- | --- | --- | --- |
| Half a key | Cryptography | Solved — Complete Documentation | Yes | Factorization output, AES-CTR plaintext output, exact ciphertext re-encryption verification |

One challenge is fully documented from the available solving conversation. The category is inferred from the RSA and AES cryptographic mechanisms; an explicit platform category label is not present in the supplied challenge text. The recovered flag is locally verified, but competition-platform acceptance is not documented.

Other CTF conversations are not included in this recovery batch: their full solving records are not present in this thread. Their solutions should be consolidated separately, not inferred from challenge names or incomplete conversation summaries.

---

## B. Category-wise Technical Writeups

# Cryptography

## 1. Half a key

**Points:** 150  
**Author:** Jack Sparrow

### Challenge Description

> A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped (encrypted) key material, and a damaged copy of the private prime p -- the top bits survived, the bottom bits did not.
>
> You do not have the whole prime. You do not need the whole prime.
>
> Factor the modulus, recover the key, and read what it protects.
>
> Flag format: BYPASS_CTF{...}

**Provided Resources:**

- Challenge parameters supplied inline as JSON. No original JSON filename or challenge URL was recorded.
- Accompanying recovery transcript: `Pasted markdown(20261228-212154).md`. This records a separate preliminary factorization and unsuccessful symmetric-decryption investigation.
- Last year's `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf` was consulted only for presentation structure, not for challenge data or solving.

Original challenge data:

```json
{
  "N": 69222243016175957101543187920208475243958492932826462965740547978978324690143676716545102387905289145046843242080269259776070129671004195508303497828854944413324704343284232305479702860805172836950510856780871699912799637500765037572742788928344957978688906024347940808717853263258394520221376233257591146087,
  "e": 65537,
  "p_high_bits_known": 7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974180568346737666824415317305525779502885529739986484802355200,
  "unknown_bits": 200,
  "flag_ciphertext": "d43f54a229109eba13cf5298069df68fb4ddd9bb4cefe4030c74068f87f98c74f28ef4c527e8ede572b276310a"
}
```

### Solution

#### Challenge Overview

The challenge combines partial disclosure of an RSA prime with symmetric encryption. Given the upper bits of prime `p` and the RSA modulus `N = p*q`, the objective is to determine the remaining 200 bits using Coppersmith's small-root technique.

After the modulus was factored, the flag ciphertext was decrypted by identifying the symmetric key derivation. The successful construction was AES-128-CTR using the first 16 bytes of the recovered prime's big-endian representation and an initial counter of zero.

#### Tools Used

- Python 3 — numerical calculations, candidate testing and decryption.
- SymPy — lattice construction, LLL reduction and polynomial root recovery.
- Python standard library `math`, `hashlib`, and `itertools` — basis construction and candidate key generation.
- Python `cryptography` — AES encryption/decryption and symmetric-cipher testing.
- Bash and `sed` — executing and adjusting the Python scripts.

SageMath, fplll, fpylll, python-flint, PyCryptodome (the `Crypto` module) and gmpy2 were checked but were not available or used in the successful solution.

#### Initial Observations

The initial inspection produced the following terminal output:

```text
bits 1023 512 alignment 0
lll
```

The modulus has a bit length of 1023 (consistent with a modulus generated from two 512-bit primes), and `p_high_bits_known` has 512 bits. The known value is already shifted into its original position: its lowest 200 bits are zero. Consequently, no additional shifting of the provided value is needed.

Let `a = p_high_bits_known` and `X = 2^200`. The unknown prime is therefore

```text
p = a + x
0 <= x < X
```

The supplied `flag_ciphertext` is 45 bytes. The JSON does not contain a separately identified RSA-wrapped key, cipher mode, or key-derivation specification. This prompted investigation of both direct RSA decryption and symmetric constructions; ciphertext length alone was not treated as conclusive proof of the encryption method.

#### Technical Analysis

The linear polynomial

```text
f(x) = a + x
```

has a small root modulo the unknown factor `p` of `N`, because `f(x₀) = p` for the correct missing bits `x₀`.

For RSA primes of approximately equal size, the standard univariate partial-prime Coppersmith bound is roughly `N^(1/4)` (about 256 bits in this instance). The 200 unknown bits are sufficiently small for the lattice attack.

The successful implementation used parameters `m = 4` and `t = 4`, resulting in an eight-dimensional lattice. Its rows represented the coefficients of

- `N^(m-i) * f(x)^i`, for `i = 0, ..., m-1`;
- `x^k * f(x)^m`, for `k = 0, ..., t-1`.

The coefficient of each degree `j` was scaled by `X^j`. For the unknown root, each polynomial evaluates to a multiple of `p^m`. LLL reduction finds short combinations of the scaled rows; after removing the scaling, the resulting polynomials can reveal the small integer root. Candidate roots are verified by checking whether `a + x` divides `N` exactly.

The second weakness was that the symmetric AES key was directly recoverable from the exposed RSA prime rather than independently generated and protected. Once the prime was known, the first 16 bytes of its big-endian representation gave the AES-128 key.

#### Solution Walkthrough

##### Step 1 — Construct and reduce the Coppersmith lattice

The original implementation was written to `/tmp/half.py` and executed as:

```bash
python /tmp/half.py
```

The first invocation encountered a limitation in the installed SymPy LLL implementation: its nearest-integer calculation converted a very large rational value into a floating-point number.

Relevant terminal output:

```text
bits 1023 512 alignment 0
lll
OverflowError: integer division result too large for a float
```

The following actual command patched the script to use exact integer floor division for rational values instead:

```bash
sed -i '/B=Matrix/i import sympy.polys.matrices.lll as lllmod\nlllmod.mfloor=lambda x: x.numerator//x.denominator' /tmp/half.py
python /tmp/half.py
```

The LLL computation then completed, and the resulting polynomial yielded the correct missing bits.

##### Step 2 — Recover and verify the RSA factors

The successful factorization output was:

```text
lll done
roots
p=
7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974795104993055376879863324909536799760528032372841936910161523
q=
9597310277644294605369627293700357909280038800007026412245713021451478126083150297220683490628224582372949131288515376852952526656255410359977719912587069
d=
38807001093387259713868475325028298349608297432671270821433289184668853127860122163702696291164200809896181814200698427963327473552990908146094249259654224256136764015480090875832269634639590277959590707101081198792615056175199017954794845337117529587083259561300228555643700369639055709400554460214929455001
x=
614536646317710055448007604011020257642502632855452107806323
```

The solver verified `N % p == 0`, computed `q = N // p`, and derived the RSA private exponent using

```python
d = pow(65537, -1, (p - 1) * (q - 1))
```

This confirmed the factorization. The accompanying transcript independently records the same `p`, `q`, `d`, and missing bits using a separate Decimal-based lattice implementation; that preliminary transcript did not recover the flag and its original scripts are unavailable. The successful SymPy implementation in this conversation is the one documented here.

##### Step 3 — Investigate how the flag was encrypted

The factorization script initially attempted direct textbook RSA decryption:

```python
c = int('d43f54a229109eba13cf5298069df68fb4ddd9bb4cefe4030c74068f87f98c74f28ef4c527e8ede572b276310a', 16)
v = pow(c, d, N)
print(v.to_bytes((v.bit_length()+7)//8, 'big'))
```

The output was a non-readable byte sequence, not a flag. The investigation therefore shifted to a symmetric-encryption hypothesis.

The script `/tmp/dec.py` tested raw key material and common hash-derived XOR streams using values including `p`, `q`, `d`, and their combinations, represented as decimal strings, hexadecimal strings, and big- or little-endian bytes. No matching flag was produced by this XOR search.

The observed known-prefix XOR was:

```text
45 prefix xor 966604e37a43c1f9478929
cryptography yes
```

This is the expected first 11 keystream bytes if the ciphertext is XORed with the known plaintext prefix `BYPASS_CTF{`.

##### Step 4 — Identify the AES construction

The next script, `/tmp/aes.py`, reused the candidate input-generation code from `/tmp/dec.py`:

```bash
sed '/for name,b in inputs:/,$d' /tmp/dec.py > /tmp/aes.py
python /tmp/aes.py
```

Candidate keys were constructed using raw values and digest variants; the search tested both the first and last 16, 24 and 32 bytes where available. The original script evaluated AES-CTR, AES-CFB, AES-OFB, AES-GCM and ChaCha20-Poly1305 configurations with zero or ciphertext-derived nonces/counters, looking for the expected flag prefix.

Relevant output from the actual search:

```text
45 prefix xor 966604e37a43c1f9478929
keys 24946
(('combined', 'raw', 16), <class 'cryptography.hazmat.primitives.ciphers.modes.CTR'>, 'zero') b'BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}'
```

The candidate label `combined` resulted from deduplicating candidate keys in a dictionary: the same 16-byte key appeared in multiple input encodings. Consequently, the visible label did not uniquely identify its original source.

The search also showed partial prefix matches under CFB and OFB. These modes share the initial AES output block when configured with the same starting block, so a prefix match alone was insufficient. CTR produced a complete readable flag.

##### Step 5 — Confirm the exact key derivation and verify the flag

The final script `/tmp/verify.py` tested the candidate raw representations again and re-encrypted the recovered flag, comparing the resulting bytes to the exact supplied ciphertext.

```bash
sed '/for name,b in inputs:/,$d' /tmp/dec.py > /tmp/verify.py
python /tmp/verify.py
```

The following was the actual verification output:

```text
45 prefix xor 966604e37a43c1f9478929
verified p3 b'\x89\xb6\xcd^\xda\xbd\xdf\xc8\x9agR\x10\x86*\xd7\xdd' 89b6cd5edabddfc89a675210862ad7dd 0
```

The label `p3` refers to the fourth encoding in the original candidate generator: the raw big-endian bytes of `p`.

The matching key was the first 16 bytes of this 64-byte prime representation:

```text
89b6cd5edabddfc89a675210862ad7dd
```

The symmetric encryption was AES-128 in CTR mode with an all-zero 16-byte initial counter block. Re-encrypting the complete recovered plaintext yielded the original ciphertext byte for byte.

#### Solution Script / Proof of Concept

**RSA factorization — `/tmp/half.py`**

The following is the actual factorization script as recorded in the solving conversation, including the exact-integer floor patch that was inserted after the first run failed.

```python
from sympy import Matrix, Poly, symbols, gcd
N=69222243016175957101543187920208475243958492932826462965740547978978324690143676716545102387905289145046843242080269259776070129671004195508303497828854944413324704343284232305479702860805172836950510856780871699912799637500765037572742788928344957978688906024347940808717853263258394520221376233257591146087
a=7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974180568346737666824415317305525779502885529739986484802355200
X=2**200
print('bits',N.bit_length(),a.bit_length(), 'alignment',a%X, flush=True)
from math import comb
m=4;t=4;n=m+t
rows=[]
for i in range(m):
 rows.append([N**(m-i)*comb(i,j)*a**(i-j)*X**j if j<=i else 0 for j in range(n)])
for k in range(t):
 rows.append([comb(m,j-k)*a**(m-(j-k))*X**j if k<=j<=k+m else 0 for j in range(n)])
print('lll',flush=True)
import sympy.polys.matrices.lll as lllmod
lllmod.mfloor=lambda x: x.numerator//x.denominator
B=Matrix(rows).lll()
print('lll done',flush=True)
x=symbols('x')
for row in B.tolist():
 poly=Poly(sum(int(c//X**i)*x**i for i,c in enumerate(row)),x)
 print('roots',flush=True)
 for r in poly.ground_roots():
  p=a+int(r)
  if 1<p<N and N%p==0:
   q=N//p
   d=pow(65537,-1,(p-1)*(q-1))
   print('p=',p,'q=',q,'d=',d,'x=',r,sep='\n')
   c=int('d43f54a229109eba13cf5298069df68fb4ddd9bb4cefe4030c74068f87f98c74f28ef4c527e8ede572b276310a',16)
   v=pow(c,d,N); print(v.to_bytes((v.bit_length()+7)//8,'big'))
   quit()
```

**Candidate generation — shared excerpt from `/tmp/dec.py`, `/tmp/aes.py`, and `/tmp/verify.py`**

This original code generates the candidate byte sequences used by the subsequent AES search and final verification.

```python
import hashlib, itertools
p=7212671156148854390667666473692023028287141217499783485378228203843011996401424340187910658974795104993055376879863324909536799760528032372841936910161523
q=9597310277644294605369627293700357909280038800007026412245713021451478126083150297220683490628224582372949131288515376852952526656255410359977719912587069
N=p*q
d=pow(65537,-1,(p-1)*(q-1))
c=bytes.fromhex('d43f54a229109eba13cf5298069df68fb4ddd9bb4cefe4030c74068f87f98c74f28ef4c527e8ede572b276310a')
print(len(c), 'prefix xor',bytes(a^b for a,b in zip(c,b'BYPASS_CTF{')).hex())
def enc(v):
 return [str(v).encode(), hex(v).encode(), hex(v)[2:].encode(), v.to_bytes((v.bit_length()+7)//8,'big'),v.to_bytes((v.bit_length()+7)//8,'little')]
vals={'p':p,'q':q,'d':d,'N':N,'phi':(p-1)*(q-1),'x':p%(2**200),'p+q':p+q,'p^q':p^q,'p-q':q-p,'dp':d%(p-1),'dq':d%(q-1)}
inputs=[(name+str(i),b) for name,v in vals.items() for i,b in enumerate(enc(v))]
for v,w in [(p,q),(q,p),(p,d),(d,p),(q,d),(d,q)]:
 for a,b in zip(enc(v),enc(w)):
  for sep in [b'',b':',b',',b'|',b' ',b'\n']:
   inputs.append(('combined',a+sep+b))
```

**Successful AES search — relevant excerpts from `/tmp/aes.py`**

Append the code below to the shared candidate generator. The excerpts preserve the original candidate-key generation and zero-counter CTR branch responsible for the full flag; other unsuccessful cipher-mode and nonce branches are omitted.

```python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM,ChaCha20Poly1305
def check(out,desc):
 if b'BYPASS' in out or b'CTF{' in out: print(desc,out,flush=True)
keys={}
for name,b in inputs:
 for algo in ['raw','md5','sha1','sha224','sha256','sha384','sha512','sha3_256','sha3_512','blake2b','blake2s']:
  if algo=='raw': opts=[b]
  else:
   h=hashlib.new(algo,b); opts=[h.digest(),h.hexdigest().encode()]
  for v in opts:
   for l in [16,24,32]:
    if len(v)>=l:
     for k in [v[:l],v[-l:]]: keys[k]=(name,algo,l)
print('keys',len(keys),flush=True)
for key,desc in keys.items():
 for iv in [bytes(16),b'\0'*15+b'\1']:
  for mode in [modes.CTR(iv),modes.CFB(iv),modes.OFB(iv)]:
   check(Cipher(algorithms.AES(key),mode).decryptor().update(c),(desc,type(mode),'zero'))
```

**Final verification — actual appended code from `/tmp/verify.py`**

This code followed the shared candidate generator, independently identifying the raw AES key and checking the complete ciphertext match. It uses the already recovered flag as known plaintext for verification, not as a substitute for the original decryption.

```python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
flag=b'BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}'
for name,b in inputs[:55]:
 for k in [b[:16],b[-16:]]:
  if len(k)!=16: continue
  for ctr in [0,1]:
   out=Cipher(algorithms.AES(k),modes.CTR(ctr.to_bytes(16,'big'))).encryptor().update(flag)
   if out==c: print('verified',name,k,k.hex(),ctr)
```

#### Result

The RSA modulus was successfully factored using the disclosed upper bits of `p`. The recovered prime provided the AES-128 key, and AES-CTR decryption with an initial counter of zero produced the complete flag.

**Evidence:** The actual LLL factorization output, complete AES-CTR plaintext output and byte-for-byte ciphertext verification are reproduced in Steps 2, 4 and 5. No screenshot of the solve or competition acceptance was present in the conversation. Local verification establishes the plaintext match; platform acceptance remains undocumented.

**Flag:**

`BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}`

---

## C. Missing Information

- Original filename of the challenge handout (the JSON was provided inline).
- Explicit competition-platform category label; Cryptography is inferred from the challenge.
- Challenge platform URL or identifier.
- Original challenge generator or encryption specification; the working AES construction was identified experimentally.
- Original files and terminal logs from the separate preliminary Decimal LLL attempt in the attached transcript; that transcript reports its parameters and results, but not its code.
- Competition submission or acceptance screenshot/log. If available, add the existing evidence after the Result section. Do not claim acceptance until it is verified.
- Full solving histories of other CTF challenges conducted in separate conversations or tools; these need their own recovery batches.

## D. Recovery Provenance

The description, exact input parameters, commands, code excerpts, terminal outputs and flag above were recovered from the available solving conversation. The attachment corroborates the factorization but does not provide the successful flag decryption. No live challenge infrastructure was accessed or modified for this documentation task, and no screenshots were manufactured. Last year's writeup was used exclusively as a formatting reference.

