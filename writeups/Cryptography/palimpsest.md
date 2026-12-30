# Palimpsest

- **Team:** NotSoSad
- **Category:** Cryptography
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, RSA, ELF / Binary RE, Heap / ROP Pwn

## Challenge Description
> An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that described how the wheels advance between keypresses is gone. Reconstruct the missing mechanism from the surviving traffic, decrypt the final message, and recover the key.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/Cryptography/palimpsest)

## Triage & Core Vulnerability Summary
PALIMPSEST is a stateful wheel-cipher reconstruction challenge. The machine's public wiring was supplied, but its wheel-stepping algorithm was missing. The objective was to recover the stepping mechanism from known traffic, decrypt the target message, and recover the AES-256 key needed to decrypt the flag. The recovered mechanism uses ten wheels, persistent movement directions, a selector that carries state between keypresses, and conditional propagation between related wheels.

- The public machine and wiring were supplied; the missing component was the rule for advancing wheels. - Calibration records and sample traffic provided constraints for reconstructing and checking the missing state transitions. - The recovered rule depended not only on wheel positions but also on persistent movement directions and the last wheel moved. - Successful decryption of the target alone was not the final validation: the encrypted flag also required AES-GCM authentication.

**Core Mechanism:** The challenge exposes a partially specified deterministic cipher. Known traffic constrains the missing state-update rule. In the recovered implementation, movement is stateful: each wheel retains a direction, and the previous keypress influences the starting wheel of the next press. The initial direction of every wheel is `+1`, and the initial selector is wheel `7`. For a plaintext character represented by `plaintext_value`, the recorded starting-wheel expression is: Each visited wheel advances in its stored direction.

## Chronological Investigation & Execution
### Step 1: Initialize all wheel directions to `+1`.
- Screenshot: Challenge Inspection (`./evidence/palimpsest/01-challenge-inspection.png`)

### Step 2: Initialize the selector to wheel `7`.
*Output (solver-output.txt):*
```text
R1 ciphertext and per-press windows OK
R2 ciphertext and per-press windows OK
R3 ciphertext and per-press windows OK
R4 ciphertext and per-press windows OK
R5 ciphertext and per-press windows OK
R6 ciphertext and per-press windows OK
R7 ciphertext and per-press windows OK
R8 ciphertext and per-press windows OK
R9 ciphertext and per-press windows OK
R10 ciphertext and per-press windows OK
R11 ciphertext and per-press windows OK
R12 ciphertext and per-press windows OK
R13 ciphertext and per-press windows OK
R14 ciphertext and per-press windows OK
S1 ciphertext and word-end windows OK
S2 ciphertext and word-end windows OK
S3 ciphertext and word-end windows OK
S4 ciphertext and word-end windows OK
S5 ciphertext and word-end windows OK
S6 ciphertext and word-end windows OK
S7 ciphertext and word-end windows OK
All 14 calibration records and 7 samples verified
Target plaintext: WBRBCZARZGIIEJVULRSXDDFPSNKEJYGXLKRGODGNBVJFIZPH
Final windows: 10,14,17,14,6,25,9,15,4,17
AES key: cf5a01829d3798f5aa400ffe779433dd11a128ddff99298025cd948fa9ddac7d
GCM authentication: verified
BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}
```

- Screenshot: Stepping Validation (`./evidence/palimpsest/02-stepping-validation.png`)

### Step 3: Choose the starting wheel using `(plaintext_value + windows[selector]) % 10`.
- Screenshot: Flag Recovery (`./evidence/palimpsest/03-flag-recovery.png`)

### Step 4: Advance each visited wheel in its stored direction.
### Step 5: Reverse the current wheel's direction if the previous wheel's updated position exceeds the current wheel's updated position.
### Step 6: If engaged, propagate to the parent; otherwise choose the first or last child according to the current direction.
### Step 7: Stop on an already visited wheel or when no next wheel exists.
*Script (`palimpsest_replay.py`):*
```python
import json,itertools
m=json.load(open('machine.json')); records=json.load(open('short_records.json'))['records']; samples=json.load(open('samples.json'))['messages']
def crypt(x,w,inv=False):
 for i in (m['letter_path'][::-1] if inv else m['letter_path']): x=(m['wiring_inverse' if inv else 'wiring'][i][(x+w[i])%26]-w[i])%26
 return x
def run(r,opts,inv=False):
 before,engold,flipfirst,posfirst=opts; w=r['start_windows'][:]; d=[1]*10;s=7; out=''; states=[]
 for c in r['ciphertext' if inv else 'plaintext']:
  x=ord(c)-65
  if inv or before: y=crypt(x,w,inv)
  p=y if inv else x; i=(p+w[s])%10; seen=set(); prev=None
  while i!=-1 and i not in seen:
   seen.add(i); old=w[i]; w[i]=(old+d[i])%26
   if flipfirst and prev is not None and w[prev]>w[i]: d[i]*=-1
   ch=m['linkage']['children'][str(i)]; nxt=m['linkage']['parent'][i] if (old if engold else w[i]) in m['engage'][i] else (ch[0 if (d[i]>0)==posfirst else -1] if ch else -1)
   if not flipfirst and prev is not None and w[prev]>w[i]: d[i]*=-1
   prev=i;i=nxt
  s=prev
  if not inv and not before:y=crypt(x,w)
  out+=chr(y+65);states.append(w[:])
 return out,states
o=(True, False, True, True)
import sys, hashlib, base64
for r in records:
 assert run(r,o)==(r['ciphertext'],r['windows_after_each_press']),r['id']
 print(r['id'], 'ciphertext and per-press windows OK')
for r in samples:
 a=run(r,o)
 assert a[0]==r['ciphertext'] and [a[1][i-1] for i in itertools.accumulate(r['word_lengths'])]==r['word_end_windows'],r['id']
 print(r['id'], 'ciphertext and word-end windows OK')
print('All 14 calibration records and 7 samples verified')
if '--validate' in sys.argv: sys.exit(0)
from Cryptodome.Cipher import AES
pt,states=run(json.load(open('final.json')),o,True)
w=','.join(map(str,states[-1]))
key=hashlib.sha256(f'PALIMPSEST-v1|{pt}|{w}'.encode()).digest()
f=json.load(open('flag.enc'))
nonce,ct,tag=[base64.b64decode(f[k]) for k in ('nonce_b64','ciphertext_b64','tag_b64')]
flag=AES.new(key,AES.MODE_GCM,nonce=nonce).decrypt_and_verify(ct,tag)
print('Target plaintext:',pt)
print('Final windows:',w)
print('AES key:',key.hex())
print('GCM authentication: verified')
print(flag.decode())
```

## Verified Flag
```text
BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}
```

## Takeaway
Deterministic verification across all Cryptography stages recovered Palimpsest.
