import zlib, bz2, lzma
d = open("receipt_row.bin", "rb").read()
cands = [("fwd", d), ("rev", d[::-1]), ("ev+od", d[::2] + d[1::2]), ("od+ev", d[1::2] + d[::2])]
for nm, b in cands:
    for fn, tag in [(lambda x: zlib.decompress(x, -15), "raw_deflate"),
                    (lambda x: zlib.decompress(x, 15), "zlib"),
                    (lambda x: zlib.decompress(x, 31), "gzip"),
                    (bz2.decompress, "bz2"),
                    (lzma.decompress, "lzma")]:
        try:
            out = fn(b)
            print(f"HIT {nm} {tag}:", out[:200])
        except Exception:
            pass
print("done")
