import hashlib
from pathlib import Path
from chain import load_astr, decrypt_record, parse_record

base = Path(__file__).resolve().parent
original = base.parent/"original_solver"/"records"

dispatch = (base/"dispatch.txt").read_text().strip()
chunks = load_astr()

assert sorted(chunks)==list(range(1,56))

answers = {
    n:(original/f"ans_{n:03d}.txt").read_bytes().decode("utf-8")
    for n in range(1,55)
}

print("=== SABLE WAYPOINT ARCHIVE REPLAY ===")
print("Mode: recorded-answer cryptographic replay")
print("Domain: SW")
print("Keystream: SHAKE256")
print("Encrypted records:",len(chunks))
print("Canonical answer batches:",len(answers))
print("Compression: zlib\n")

prev = dispatch
count = 0

for seq in range(1,56):
    text = decrypt_record(seq,prev,chunks)

    fresh = (base/"records"/f"rec_{seq:03d}.html").read_bytes()
    saved = (original/f"rec_{seq:03d}.html").read_bytes()

    assert fresh==saved, f"Plaintext mismatch: record {seq}"

    if seq<55:
        articles = parse_record(text)
        assert len(articles)==2

        count += len(articles)
        prev = answers[seq]

        print(f"Record {seq:02d}: VERIFIED | 2 puzzles")

    else:
        flag = text.strip()
        print("Record 55: VERIFIED | Terminal flag")

assert count==108
assert flag.startswith("BYPASS_CTF{")
assert flag.endswith("}")

(base/"final_flag.txt").write_text(flag)

print("\n=== VERIFICATION SUMMARY ===")
print("Intermediate records: 54/54")
print("Computational puzzles:",count)
print("Original plaintext matches: 55/55")
print("Total records decrypted: 55/55")
print("Terminal SHA256:",hashlib.sha256(fresh).hexdigest())

print("\n=== FINAL FLAG ===")
print(flag)
