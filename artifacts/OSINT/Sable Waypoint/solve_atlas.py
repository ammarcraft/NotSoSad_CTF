import sys
import json
import struct
import hashlib
import zlib
import base64
import itertools
import numpy as np
from pathlib import Path
from PIL import Image
from collections import Counter
from numpy.lib.stride_tricks import sliding_window_view

p = Path("Sable_Waypoint.png")
raw = p.read_bytes()
out = Path("replay")
out.mkdir(exist_ok=True)

assert raw[:8]==b"\x89PNG\r\n\x1a\n"

counts = Counter()
metadata = {}
archives = {}
pos = 8

while pos < len(raw):
    n = struct.unpack(">I",raw[pos:pos+4])[0]
    kind = raw[pos+4:pos+8]
    data = raw[pos+8:pos+8+n]
    crc = struct.unpack(">I",raw[pos+8+n:pos+12+n])[0]

    assert zlib.crc32(kind+data)&0xffffffff==crc

    counts[kind.decode()] += 1

    if kind==b"tEXt":
        k,v = data.split(b"\x00",1)
        metadata[k.decode()] = json.loads(v)

    elif kind==b"aSTr":
        seq = struct.unpack(">I",data[:4])[0]
        assert seq not in archives
        archives[seq] = data[4:]

    pos += n+12

    if kind==b"IEND":
        break

assert sorted(archives)==list(range(1,56))

field = metadata["field-record"]
archive = metadata["archive-record"]
mode = sys.argv[1]

if mode=="inspect":
    im = Image.open(p)

    print("=== SABLE WAYPOINT ===")
    print("File:",p.name)
    print("Size:",len(raw),"bytes")
    print("SHA256:",hashlib.sha256(raw).hexdigest())
    print("Dimensions:",im.width,"x",im.height)
    print("Color mode:",im.mode)

    print("\n=== PNG CHUNK DISTRIBUTION ===")

    for k,v in counts.items():
        print(f"{k:8s}: {v}")

    print("Chunk CRC32 validation: PASSED")
    print("Trailing bytes:",len(raw)-pos)

    print("\n=== HIDDEN ARCHIVE ===")
    print("Encrypted chunks:",len(archives))
    print("Ciphertext bytes:",sum(map(len,archives.values())))
    print("Domain:",archive["domain"])
    print("Keystream: SHAKE256")
    print("Compression: zlib")
    print("Terminal:",archive["terminal"])

elif mode=="match":
    im = np.asarray(Image.open(p).convert("RGB"),
                    dtype=np.float32)

    def extract(geometry):
        x,y,size,n = geometry
        grid = np.zeros((n,n,3),dtype=np.float32)

        border = max(1,size//10)
        mask = np.ones((size,size),dtype=bool)
        mask[border:-border,border:-border] = False

        for r in range(n):
            for c in range(n):
                cell = im[
                    y+r*size:y+(r+1)*size,
                    x+c*size:x+(c+1)*size
                ]

                grid[r,c] = np.median(cell[mask],axis=0)

        return grid

    atlas = extract(field["atlas"])
    windows = sliding_window_view(
        atlas,(11,11),axis=(0,1)
    ).transpose(0,1,3,4,2)

    candidates = []

    print("=== DIHEDRAL PLATE MATCHING ===")
    print("Atlas: 96 x 96 cells")
    print("Plates: 6 x (11 x 11)")
    print("Orientations: 8 per plate")
    print("Metric: mean absolute RGB error\n")

    for i,geometry in enumerate(field["plates"]):
        plate = extract(geometry)
        best = {}

        for flip in (0,1):
            for rot in range(4):
                transformed = np.rot90(plate,rot)

                if flip:
                    transformed = np.fliplr(transformed)

                scores = np.mean(
                    np.abs(windows-transformed),
                    axis=(2,3,4)
                )

                for r in range(scores.shape[0]):
                    for c in range(scores.shape[1]):
                        score = float(scores[r,c])
                        key = (r,c)

                        if key not in best or score<best[key][0]:
                            best[key] = (score,rot*90,flip)

        ranked = sorted(best.items(),key=lambda v:v[1][0])[:3]

        matches = [
            {
                "r":r,"c":c,
                "mae":score,
                "rotation":rot,
                "flip":flip
            }
            for (r,c),(score,rot,flip) in ranked
        ]

        candidates.append(matches)

        positions = [(m["r"],m["c"]) for m in matches]

        print(f"Plate {chr(65+i)}: {positions}")

    def distance(a,b):
        return (
            (a["r"]-b["r"])**2+
            (a["c"]-b["c"])**2
        )

    solutions = []

    for combo in itertools.product(*candidates):
        bad = [
            (a,b,d,distance(combo[a],combo[b]))
            for a,b,d in field["range2"]
            if distance(combo[a],combo[b])!=d
        ]

        if len(bad)==field["faults"]:
            solutions.append((combo,bad))

    assert len(solutions)==1, (
        f"Expected unique layout, got {len(solutions)}"
    )

    combo,bad = solutions[0]

    print("\n=== DISTANCE CONSTRAINTS ===")
    print("Candidate combinations:",3**6)
    print("Valid constraints:",len(field["range2"])-len(bad),"/15")
    print("Unique layout:",len(solutions))

    for a,b,reported,actual in bad:
        print(f"Corrupted pair: {chr(65+a)}{chr(65+b)}")
        print("Reported squared distance:",reported)
        print("Corrected squared distance:",actual)

    print("\n=== RECOVERED POSITIONS ===")

    for i,m in enumerate(combo):
        print(
            f'{chr(65+i)}: ({m["r"]},{m["c"]}) '
            f'rot={m["rotation"]} flip={m["flip"]}'
        )

    (out/"placements.json").write_text(
        json.dumps(combo,indent=2)
    )

elif mode=="dispatch":
    assert (out/"placements.json").exists()

    # Recorded glyph readings from original visual solve.
    fragments = [
        "IREVGUCBKRBUQLJV",
        "IYZTCMBQGY4TCQKE",
        "GIYUENRZIQ4UGOJ",
        "QGM2UMOCCIIYDKQ",
        "JSHE2TGOBUHBBTE",
        "MZQHA4ECOKDGQZQ"
    ]

    print("=== BASE32 DISPATCH RECOVERY ===")
    print("Source: recorded plate glyph readings\n")

    for i,v in enumerate(fragments):
        print(f"Plate {chr(65+i)} ({len(v)}): {v}")

    encoded = "".join(fragments)
    assert len(encoded)==92

    dispatch = base64.b32decode(
        encoded+"="*((-len(encoded))%8)
    ).decode("ascii")

    assert dispatch.startswith("DISPATCH-")
    assert len(dispatch)==57

    print("\nBase32 characters:",len(encoded))
    print("Decoded bytes:",len(dispatch))
    print("Dispatch:")
    print(dispatch)

    ct = archives[1]
    key = hashlib.shake_256(
        b"SW"+struct.pack(">I",1)+dispatch.encode()
    ).digest(len(ct))

    pt = zlib.decompress(
        bytes(a^b for a,b in zip(ct,key))
    )

    original = Path("original_solver/records/rec_001.html")
    assert pt==original.read_bytes()

    print("\n=== FIRST ARCHIVE RECORD ===")
    print("SHAKE256 XOR + zlib: SUCCESS")
    print("Original plaintext comparison: PASSED")

    (out/"dispatch.txt").write_text(dispatch)
    (out/"rec_001.html").write_bytes(pt)

else:
    raise ValueError("Unknown mode")
