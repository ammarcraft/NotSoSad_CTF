import sys
import base64
import itertools
import json
import numpy as np
from pathlib import Path
from PIL import Image
from collections import Counter
from numpy.lib.stride_tricks import sliding_window_view

mode = sys.argv[1]
out = Path("replay")
out.mkdir(exist_ok=True)

if mode == "match":
    im = np.array(Image.open("Aster_Meridian.png").convert("RGB"))

    palette = [
        (189,199,220),
        (218,201,160),
        (180,202,172),
        (158,190,200),
        (218,175,155),
        (155,188,167),
        (171,165,190)
    ]

    def extract(x,y,n,size):
        grid = np.empty((n,n),dtype=np.uint8)

        for r in range(n):
            for c in range(n):
                cell = im[
                    y+r*size:y+(r+1)*size,
                    x+c*size:x+(c+1)*size
                ]

                counts = Counter(
                    map(tuple,cell.reshape(-1,3))
                )

                grid[r,c] = max(
                    range(len(palette)),
                    key=lambda k:counts[palette[k]]
                )

        return grid

    atlas = extract(35,90,96,10)
    windows = sliding_window_view(atlas,(11,11))

    candidates = {}

    print("=== FUZZY ATLAS MATCHING ===")
    print("Atlas: 96 x 96 cells")
    print("Plate size: 11 x 11 cells")
    print("Palette colors:",len(np.unique(atlas)))
    print("Orientations tested: 8 per plate\n")

    for i,name in enumerate("ABCDEF"):
        x = 1020+(i%3)*288
        y = 112+(i//3)*326
        plate = extract(x,y,11,25)

        best = -1
        matches = []

        for flip in (0,1):
            p = np.fliplr(plate) if flip else plate

            for rot in range(4):
                transformed = np.rot90(p,rot)

                scores = np.sum(
                    windows==transformed,
                    axis=(-2,-1)
                )

                score = int(scores.max())

                if score > best:
                    best = score
                    matches = []

                if score == best:
                    for r,c in np.argwhere(scores==best):
                        matches.append({
                            "r":int(r),
                            "c":int(c),
                            "flip":flip,
                            "rotation":rot*90
                        })

        assert best==118
        assert len(matches)==3

        candidates[name] = matches

        print(f"Plate {name}: {best}/121 | {len(matches)} candidates")

    distances = {
        "AB":3528,"AC":4900,"AD":3136,
        "AE":3332,"AF":6664,"BC":196,
        "BD":1960,"BE":980,"BF":784,
        "CD":1901,"CE":1960,"CF":980,
        "DE":4900,"DF":5096,"EF":980
    }

    bad = [
        k for k,v in distances.items()
        if v%196
    ]

    assert bad==["CD"]

    def d2(a,b):
        return (
            (a["r"]-b["r"])**2+
            (a["c"]-b["c"])**2
        )

    solutions = []

    for combo in itertools.product(
        *(candidates[k] for k in "ABCDEF")
    ):
        p = dict(zip("ABCDEF",combo))

        if all(
            d2(p[k[0]],p[k[1]])==v
            for k,v in distances.items()
            if k not in bad
        ):
            solutions.append(p)

    assert len(solutions)==1
    p = solutions[0]

    print("\n=== DISTANCE CONSTRAINTS ===")
    print("Candidate combinations:",3**6)
    print("Valid constraints: 14/14")
    print("Unique layout:",len(solutions))
    print("Corrupted CD squared distance:",distances["CD"])
    print("Corrected CD squared distance:",d2(p["C"],p["D"]))

    print("\n=== RECOVERED PLATE POSITIONS ===")

    for k,v in p.items():
        print(
            f'{k}: ({v["r"]},{v["c"]}) '
            f'flip={v["flip"]} rot={v["rotation"]}'
        )

    (out/"placements.json").write_text(
        json.dumps(p,indent=2)
    )

elif mode == "dispatch":
    assert (out/"placements.json").exists()

    # Original glyph readings preserved in the writeup.
    fragments = {
        "A":"IREVGUCBKRBUQLJQ",
        "B":"GE3DEOKDIMYEGRJQ",
        "C":"GAYUCNJXHFCDKNJ",
        "D":"UII4EIRRQGE4EMN",
        "E":"KCGVCEIMCGGVDEI",
        "F":"OJZG4YDKQKDIFCA"
    }

    print("=== BASE32 DISPATCH RECOVERY ===")
    print("Source: recorded plate glyph readings\n")

    for k,v in fragments.items():
        print(f"Plate {k} ({len(v)}): {v}")

    encoded = "".join(fragments.values())
    assert len(encoded)==92

    padded = encoded+"="*((-len(encoded))%8)
    dispatch = base64.b32decode(padded).decode("ascii")

    assert dispatch.startswith("DISPATCH-")
    assert len(dispatch)==57

    print("\nBase32 characters:",len(encoded))
    print("Decoded bytes:",len(dispatch))
    print("Dispatch:")
    print(dispatch)

    (out/"dispatch.txt").write_text(dispatch)

else:
    raise ValueError("Unknown mode")
