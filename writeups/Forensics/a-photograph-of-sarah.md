# A Photograph of Sarah

- **Team:** NotSoSad
- **Category:** Forensics
- **Points:** 150
- **Difficulty:** Hard
- **Techniques:** AES-GCM, Lattice / LLL, RSA, GF(2) / Linear Algebra

## Objective
> A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper. > > Flag format: `BYPASS_CTF{...}` Provided Resources:

## Triage & Recon
Analyzed provided Forensics artifacts.

## Core Approach
#### Challenge Overview The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`PHOT4`) holding calibration metadata for 8 paired `19×19` grayscale image panels and a 21-page encrypted notebook (`sealed field notes`). Solving the BMP panels produces the initial 40-byte hex token, which decrypts page 1. Each subsequent page `1..20` is a self-contained algorithmic/forensic puzzle whose exact canonical answer decrypts the next page, culminating in page 21 containing the literal flag. #### Tools Used - Shell utilities: `ls`, `file` - Python 3 standard library: `struct`, `json`, `hashlib`, `hmac`, `base64`, `

## Key Steps
1. Challenge Description: > A Photograph for Sarah > Points: 100 > Author: `jasuskixd` > > Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photograph
2. Solution: #### Challenge Overview The objective is to recover a hidden flag from a multi-stage forensic/steganographic BMP file. The image contains an embedded trailing payload (`P
3. C. Missing Information: 1. Official Challenge Category: The original challenge prompt did not specify a category label (e.g., Forensics, Steganography, Misc, or Crypto). Confirm the official cat

## Solve Script / Commands
```python
import json, hashlib, hmac, base64, struct, zlib

with open("phot4.json") as f:
    NB = json.load(f)["notebook"]
SALT = bytes.fromhex(NB["salt"])

def decrypt_and_save(n, prev_answer):
    page = NB["pages"][n-1]
    assert page["number"] == n
    key = hashlib.sha256(prev_answer.encode("utf-8") + SALT).digest()
    ct = base64.b64decode(page["body"])
    ks = bytearray()
    counter = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack(">HI", n, counter), hashlib.sha256).digest())
        counter += 1
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
    assert hashlib.sha256(pt).hexdigest() == page["sha256"], f"SHA mismatch on page {n}"
    text = pt.decode("utf-8")
    with open(f"page_{n:02d}.txt", "w") as f:
        f.write(text)
    print(f"=== PAGE {n} (len={len(text)}) ===")
    try:
        obj = json.loads(text)
        print("Description:\n", obj.get("description", ""))
        for k, v in obj.items():
            if k in ("description", "evidence"):
                continue
            print(f"  {k}: {v}")
        if "evidence" in obj:
            print("Evidence:")
            for e in obj["evidence"]:
                extra = ""
                if "base64" in e: extra += f" b64={len(e['base64'])}"
                if "json" in e: extra += f" json_keys={list(e['json'].keys()) if isinstance(e['json'], dict) else type(e['json']).__name__}"
                if "text" in e: extra += f" text_len={len(e['text'])}"
# ... (truncated for brevity; see full script in repo)
```

## Verified Flag
```text
BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}
```

## Takeaway
1. Official Challenge Category: The original challenge prompt did not specify a category label (e.g., Forensics, Steganography, Misc, or Crypto). Confirm the official category from the competition scoreboard. 2. Reference PDF Formatting Check: The message referenced `BYPASS CTF (Online) - OFFICIAL WRITEUP.pdf`, but that PDF was not attached to this conversation, so exact visual layout/styling could not be compared directly against last year's PDF. 4. Full Stage 19 Canonical Answer: Saved intact on disk at `scratch/ans_19.txt` (1,748 bytes); intentionally referenced rather than pasted inline to keep the writeup readable.
