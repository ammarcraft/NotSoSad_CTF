import json, re, struct, base64, hashlib, zlib, hmac
from pathlib import Path
from collections import defaultdict

def recover15(page):
    ev=json.loads(page)['evidence']; card=ev[0]['json']; groups=defaultdict(set); valid=0
    for item in ev[1:]:
        b=base64.b64decode(item['base64'])
        for rev in ('A','B'):
            if rev=='A': parent,ord_,n,crc=struct.unpack('<BBHI',b[:8])
            else: crc,ord_,parent,n=struct.unpack('>IBBH',b[:8])
            if n!=len(b)-8 or n%2 or ord_>=8: continue
            p=bytes(x^((parent^(ord_*29))&255) for x in b[8:]); out=bytearray(); last=0
            for i in range(0,n,2):
                count,v=p[i:i+2] if rev=='A' else p[i:i+2][::-1]
                if not count: break
                for _ in range(count):
                    last^=v; out.append(last)
            else:
                if zlib.crc32(out)==crc:
                    valid+=1; groups[parent,ord_].add((crc,bytes(out)))
    def walk(i,crc,buf):
        if i==card['blocks']:
            if crc==card['terminal_crc32'] and hashlib.sha256(buf).hexdigest()==card['archive_sha256']: return buf
            return None
        for nxt,part in groups[crc&255,i%8]:
            ans=walk(i+1,nxt,buf+part)
            if ans is not None: return ans
    ans=walk(0,0,b''); assert ans is not None
    print(f'Page 15: {valid} CRC-valid decodings; {card["blocks"]} blocks; archive SHA256 MATCHED')
    Path('replay/page15-answer.txt').write_bytes(ans)
    return ans.decode()

def decrypt(cfg,n,prev):
    page=cfg['notebook']['pages'][n-1]; assert page['number']==n
    ct=base64.b64decode(page['body']); key=hashlib.sha256(prev.encode()+bytes.fromhex(cfg['notebook']['salt'])).digest()
    ks=b''.join(hmac.new(key,struct.pack('>HI',n,i),hashlib.sha256).digest() for i in range((len(ct)+31)//32))
    pt=zlib.decompress(bytes(x^y for x,y in zip(ct,ks))); assert hashlib.sha256(pt).hexdigest()==page['sha256']; return pt.decode()

if __name__=='__main__':
    cfg=json.loads(Path('replay/qCFG.json').read_text()); prev=Path('replay/native_token.txt').read_text().strip()
    answers=json.loads(Path('replay/recorded_answers.json').read_text()); print('=== NOTEBOOK REPLAY ===')
    for n in range(1,20):
        pt=decrypt(cfg,n,prev); Path(f'replay/page{n:02d}.txt').write_text(pt)
        if n==19: print('Page 19: SHA256 VERIFIED\n\n=== FINAL FLAG ===\n'+pt); break
        prev=recover15(pt) if n==15 else answers[str(n)]
        if n in (1,14,16,18): print(f'Page {n:02d}: SHA256 VERIFIED')
    print('All 19 page digests verified.')
