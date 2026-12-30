import sys
import json
import hashlib
import struct
import zlib

from ff_lib import (
    BASE, JSON_PATH, PT_DIR, ANS_DIR,
    load_data, decrypt_record, decrypt_archive
)

from s2_lib import S2_PT, S2_ANS, get_arch_data

mode = sys.argv[1]
data = load_data()

assert hashlib.sha256(JSON_PATH.read_bytes()).hexdigest() == \
    "9e28aead594649b53c15b2068a3a499be12a65c5a0d64f4f00cda2de629e3ffa"

if mode == "outer":
    print("=== L01 LOGIC GATE RECONSTRUCTION ===")

    gates = json.loads((ANS_DIR / "L01.json").read_text())
    print("Recorded gate solution:")
    print(" ".join(gates))
    print("Recovered gates:", len(gates))

    print("\n=== OUTER CHAIN VERIFICATION ===")
    print("Mode: original recorded answers")
    print("Key: SHA256(canonical JSON)")
    print("Stream: SHA3-256")

    count = 0

    for r in data["sealed_experiments"]:
        num = r["number"]

        prev = (ANS_DIR / f"L{num-1:02d}.json").read_text(
            encoding="utf-8"
        )

        pt, sha = decrypt_record(num, prev)
        assert sha == r["digest"]

        count += 1

        if num in (2, 10, 20, 30, 34):
            print(f"L02-L{num:02d}: SHA256 VERIFIED")

        if num == 34:
            token = pt.strip()

    assert count == 33
    assert len(token) == 64
    bytes.fromhex(token)

    (BASE / "recovered_token.txt").write_text(token)

    print("Verified encrypted records:", count, "/ 33")
    print("\n=== RECOVERED ARCHIVE TOKEN ===")
    print(token)

elif mode == "archive":
    token = (BASE / "recovered_token.txt").read_text().strip()

    print("=== SEALED ARCHIVE DECRYPTION ===")
    print("Key: SHA256(archive token)")
    print("Stream: HMAC-SHA256")
    print("Compression: zlib")

    raw_text, arch_sha = decrypt_archive(token)
    desc = data["sealed_archive"]["descriptor"]

    archive = (BASE / "archive_decrypted.json").read_bytes()

    assert len(archive) == desc["bytes"]
    assert arch_sha == desc["sha256"]
    assert hashlib.sha256(archive).hexdigest() == arch_sha

    print("Recovered bytes:", len(archive))
    print("SHA256:", arch_sha)
    print("Archive integrity: VERIFIED")

    s2 = get_arch_data()

    dispatch = (S2_ANS / "R00_dispatch.txt").read_text(
        encoding="utf-8"
    )

    crc = zlib.crc32(dispatch.encode("utf-8")) & 0xffffffff

    assert crc == s2["configuration"]["dispatch_crc"]

    print("\n=== GF(2) DISPATCH VERIFICATION ===")
    print("Source: original recovered dispatch")
    print("Dispatch:", dispatch)
    print("CRC32:", crc)
    print("CRC32 verification: PASSED")
    print("Inner encrypted records:", len(s2["archive"]))
    print("SHAKE256 domain:", s2["configuration"]["domain"])

elif mode == "inner":
    s2 = get_arch_data()

    dispatch = (S2_ANS / "R00_dispatch.txt").read_text(
        encoding="utf-8"
    )

    assert zlib.crc32(dispatch.encode()) & 0xffffffff == \
        s2["configuration"]["dispatch_crc"]

    domain = s2["configuration"]["domain"].encode("ascii")

    print("=== INNER ARCHIVE REPLAY ===")
    print("Mode: original recorded answers")
    print("Stream cipher: SHAKE256")
    print("Domain:", domain.decode())
    print("Compression: zlib")
    print()

    for seq in range(1, 21):
        prev = dispatch if seq == 1 else (
            S2_ANS / f"R{seq-1:02d}.txt"
        ).read_text(encoding="utf-8")

        ct = bytes.fromhex(s2["archive"][seq-1])

        ks = hashlib.shake_256(
            domain + struct.pack(">I", seq) + prev.encode()
        ).digest(len(ct))

        raw = zlib.decompress(
            bytes(a ^ b for a, b in zip(ct, ks))
        )

        saved = (S2_PT / f"R{seq:02d}.txt").read_text(
            encoding="utf-8"
        )

        assert raw.decode("utf-8") == saved

        if seq in (1, 5, 10, 15, 19, 20):
            print(f"R01-R{seq:02d}: DECRYPTION VERIFIED")

    flag = raw.decode("utf-8").strip()

    assert flag.startswith("BYPASS_CTF{")
    assert flag.endswith("}")

    print("\nPuzzle batches verified: 19/19")
    print("Encrypted records verified: 20/20")

    print("\n=== FINAL FLAG ===")
    print(flag)

else:
    raise ValueError("Unknown execution mode")
