import sys
import csv
import io
import json
import hashlib
import hmac
import base64
import zlib
from pathlib import Path

from solve_all import solve_skyscrapers
from stage2_init import solve_sudoku, decrypt_stage

csv.field_size_limit(10000000)

base = Path(__file__).resolve().parent
root = base.parent

def sha(data):
    return hashlib.sha256(data).hexdigest()

def xor(a,b):
    return bytes(x^y for x,y in zip(a,b))

def read_csv(path):
    with path.open(newline="",encoding="utf-8") as f:
        return list(csv.DictReader(f))

mode = sys.argv[1]

if mode == "outer":
    rows = read_csv(root/"WLF_Roll_Call.csv")

    cache = json.loads((base/"solved.json").read_text())

    sealed = {
        int(r["number"]):json.loads(r["data"])
        for r in rows if r["type"]=="sealed"
    }

    first = next(
        json.loads(r["data"])
        for r in rows if r["type"]=="district"
    )

    desc = next(
        json.loads(r["data"])
        for r in rows if r["type"]=="archive"
    )

    assert sorted(sealed)==list(range(2,37))
    assert len(cache)==35

    result = solve_skyscrapers(first["data"])
    assert result==cache["1"]["result"]

    print("=== C01: WATCHTOWER CENSUS ===")
    print("Algorithm: permutation filtering + backtracking")
    print("Independent solution:")

    for row in result:
        print(" ".join(map(str,row)))

    print("Cached solution comparison: PASSED")

    print("\n=== BLAKE2b CHAIN REPLAY ===")

    for n in range(2,37):
        rec = sealed[n]

        canon = json.dumps(
            result,separators=(",",":"),ensure_ascii=True
        ).encode("utf-8")

        key = hashlib.sha256(canon).digest()
        nonce = bytes.fromhex(rec["nonce"])
        ct = bytes.fromhex(rec["ciphertext"])

        stream = b"".join(
            hashlib.blake2b(
                nonce+i.to_bytes(4,"big"),
                key=key,digest_size=32
            ).digest()
            for i in range((len(ct)+31)//32)
        )

        pt = xor(ct,stream)
        assert sha(pt)==rec["digest"]

        if n<36:
            page = json.loads(pt)
            assert page==cache[str(n)]["page"]
            result = cache[str(n)]["result"]
            print(f"Page {n:02d}: SHA256 VERIFIED")
        else:
            token = pt
            print("Page 36: SHA256 VERIFIED")

    print("Sealed pages verified: 35/35")
    print("Archive token:",token.decode("ascii"))

    (base/"archive_token.txt").write_bytes(token)

    fragments = sorted(
        (int(r["number"]),r["data"])
        for r in rows if r["type"]=="archive_data"
    )

    ct = base64.b64decode(
        "".join(v for _,v in fragments)
    )

    key = hashlib.sha256(token).digest()
    nonce = bytes.fromhex(desc["nonce"])

    stream = b"".join(
        hmac.digest(
            key,nonce+i.to_bytes(4,"big"),"sha256"
        )
        for i in range((len(ct)+31)//32)
    )

    pt = zlib.decompress(xor(ct,stream))

    assert len(pt)==desc["bytes"]
    assert sha(pt)==desc["sha256"]

    (base/desc["filename"]).write_bytes(pt)

    original = root/"original_solver"/desc["filename"]
    assert pt==original.read_bytes()

    print("\n=== EMBEDDED ARCHIVE ===")
    print("Base64 fragments:",len(fragments))
    print("HMAC-SHA256 XOR + zlib: SUCCESS")
    print("Recovered bytes:",len(pt))
    print("SHA256:",sha(pt))
    print("Original archive comparison: PASSED")

elif mode in ("sudoku","inner"):
    path = base/"WLF Roll Call.csv"

    grids = {}
    glyphs = {}
    archives = {}
    totals = {}

    with path.open(newline="",encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)

        for t,idx,val in reader:
            if t=="grid":
                grids[int(idx)] = val
            elif t=="glyph":
                glyphs[int(idx)] = json.loads(val)
            elif t=="archive":
                seq,part,total = map(int,idx.split(":"))
                parts = archives.setdefault(seq,{})
                assert part not in parts
                parts[part] = val
                assert totals.setdefault(seq,total)==total

    assert len(grids)==9
    assert len(glyphs)==57
    assert sorted(archives)==list(range(1,20))

    for seq,parts in archives.items():
        assert len(parts)==totals[seq]

    archives = {
        seq:"".join(parts[p] for p in sorted(parts))
        for seq,parts in archives.items()
    }

    if mode=="sudoku":
        sol = solve_sudoku([grids[i] for i in range(9)])

        digits = set(range(1,10))

        assert all(set(row)==digits for row in sol)
        assert all(set(col)==digits for col in zip(*sol))

        for r in range(0,9,3):
            for c in range(0,9,3):
                assert {
                    sol[i][j]
                    for i in range(r,r+3)
                    for j in range(c,c+3)
                }==digits

        dispatch = "".join(
            glyphs[i][2][
                sol[glyphs[i][0]][glyphs[i][1]]-1
            ]
            for i in sorted(glyphs)
        )

        print("=== SUDOKU DISPATCH RECOVERY ===")
        print("Algorithm: bitmask MRV backtracking")
        print("Unique solution:\n")

        for row in sol:
            print(" ".join(map(str,row)))

        print("\nSudoku constraints: VERIFIED")
        print("Glyph lookups:",len(glyphs))
        print("Dispatch:",dispatch)

        txt = decrypt_stage("WC",1,dispatch,archives[1])
        recs = list(csv.DictReader(io.StringIO(txt)))
        assert len(recs)==2

        print("\n=== FIRST INNER SEQUENCE ===")
        print("SHAKE256 + zlib: SUCCESS")

        for rec in recs:
            print("Record:",list(rec.values())[1])

        (base/"dispatch.txt").write_text(dispatch)
        (base/"sequence_01.csv").write_text(txt)

    else:
        cache = json.loads(
            (base/"stage2_cache.json").read_text()
        )

        prev = (base/"dispatch.txt").read_text().strip()
        count = 0

        print("=== INNER ARCHIVE REPLAY ===")
        print("Mode: recorded-answer cryptographic replay")
        print("Domain: WC")
        print("Keystream: SHAKE256")
        print("Compression: zlib\n")

        for seq in range(1,19):
            txt = decrypt_stage(
                "WC",seq,prev,archives[seq]
            )

            recs = list(csv.reader(io.StringIO(txt)))
            assert recs[0][0]=="record"
            assert len(recs)==3

            for rec in recs[1:]:
                json.loads(rec[3])

            entry = cache[str(seq)]
            answers = entry["answers"]

            assert len(answers)==2

            prev = "\n".join(answers)
            assert prev==entry["joined"]

            count += 2

            print(f"Sequence {seq:02d}: DECRYPTED | 2 records")

        flag = decrypt_stage("WC",19,prev,archives[19])

        assert flag==cache["19"]["raw"]
        assert flag.startswith("BYPASS_CTF{")
        assert flag.endswith("}")
        assert count==36

        (base/"final_flag.txt").write_text(flag)

        print("\n=== VERIFICATION SUMMARY ===")
        print("Puzzle sequences decrypted: 18/18")
        print("Computational records:",count)
        print("Terminal sequence: VERIFIED")
        print("Total sequences decrypted: 19/19")

        print("\n=== FINAL FLAG ===")
        print(flag)

else:
    raise ValueError("Unknown mode")
