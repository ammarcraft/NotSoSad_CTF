import sys
from pathlib import Path
from am_lib import ASTR, decrypt, parse_articles, load_state

base = Path(__file__).resolve().parent
answers = load_state()["answers"]
dispatch = (base/"dispatch.txt").read_text().strip()

assert dispatch==answers["0"]
assert sorted(ASTR)==list(range(1,62))
assert all(str(i) in answers for i in range(61))

mode = sys.argv[1]

if mode=="first":
    text = decrypt(1,dispatch)
    articles = parse_articles(text)

    assert len(articles)==2

    print("\n=== FIRST ARCHIVE CHUNK ===")
    print("SHAKE256 XOR: SUCCESS")
    print("Zlib inflation: SUCCESS")
    print("Dispatch validation: PASSED")

    for title,desc,data in articles:
        print("Puzzle:",title)

    (base/"chunk_01.html").write_text(text)

elif mode=="all":
    print("=== ASTER MERIDIAN ARCHIVE REPLAY ===")
    print("Mode: recorded-answer cryptographic replay")
    print("Domain: AM")
    print("Encrypted chunks:",len(ASTR))
    print("Canonical answer batches: 60")
    print("Dispatch validation: PASSED\n")

    prev = dispatch
    types = set()
    count = 0

    for seq in range(1,61):
        text = decrypt(seq,prev)
        articles = parse_articles(text)

        assert len(articles)==2

        types.update(a[0] for a in articles)
        count += len(articles)

        prev = answers[str(seq)]

        print(f"Chunk {seq:02d}: DECRYPTED | 2 puzzles")

    flag = decrypt(61,prev)

    assert count==120
    assert len(types)==72
    assert flag.startswith("BYPASS_CTF{")
    assert flag.endswith("}")

    (base/"final_flag.txt").write_text(flag)

    print("\n=== VERIFICATION SUMMARY ===")
    print("Intermediate chunks: 60/60")
    print("Computational puzzles:",count)
    print("Unique puzzle archetypes:",len(types))
    print("Terminal chunk: VERIFIED")
    print("Total chunks decrypted: 61/61")

    print("\n=== FINAL FLAG ===")
    print(flag)

else:
    raise ValueError("Unknown mode")
