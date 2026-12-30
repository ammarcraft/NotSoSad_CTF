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
