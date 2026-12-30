import json
import hashlib
import itertools
from pathlib import Path
from PIL import Image

out = Path("replay")
s = json.loads((out/"survey.json").read_text())
im = Image.open("Overlook_Milepost.png").convert("RGB")

N = s["chart_width"]
palette = list(map(tuple,s["landmark_palette"]))
legend = list(map(tuple,s["legend"]))

def recover_affine(logical,physical):
    for ids in itertools.combinations(range(6),3):
        i,j,k = ids

        x0,y0 = logical[i]
        x1,y1 = logical[j]
        x2,y2 = logical[k]

        dx1,dy1 = x1-x0,y1-y0
        dx2,dy2 = x2-x0,y2-y0

        det = (dx1*dy2-dx2*dy1)%N

        if det == 0:
            continue

        inv = pow(det,-1,N)
        coefficients = []

        for axis in range(2):
            z0 = physical[i][axis]
            dz1 = physical[j][axis]-z0
            dz2 = physical[k][axis]-z0

            a = ((dz1*dy2-dz2*dy1)*inv)%N
            b = ((dx1*dz2-dx2*dz1)*inv)%N
            c = (z0-a*x0-b*y0)%N

            coefficients.append((a,b,c))

        def transform(x,y):
            return tuple(
                (a*x+b*y+c)%N
                for a,b,c in coefficients
            )

        if all(
            transform(*p)==q
            for p,q in zip(logical,physical)
        ):
            return coefficients,transform

    raise ValueError("Affine calibration failed")

rows = []
landmarks_verified = 0

print("=== MODULAR AFFINE CALIBRATION ===")
print("Field: F37")
print("Charts:",len(s["charts"]))

for chart in sorted(s["charts"],key=lambda c:c["chart"]):
    idx = chart["chart"]
    logical = list(map(tuple,chart["landmark_coordinates"]))
    physical = []

    for color in palette:
        matches = [
            (X,Y)
            for Y in range(N)
            for X in range(N)
            if im.getpixel((idx*N+X,Y))==color
        ]

        assert len(matches)==1
        physical.append(matches[0])

    coeff,transform = recover_affine(logical,physical)

    (a,b,c),(d,e,f) = coeff
    assert (a*e-b*d)%N != 0

    landmarks_verified += len(logical)

    print(f"\nChart {idx}:")
    print(f" X = {a}x + {b}y + {c} (mod 37)")
    print(f" Y = {d}x + {e}y + {f} (mod 37)")
    print(" Landmarks verified: 6/6")

    recovered = 0

    for obs in chart["range_observations"]:
        candidates = []

        for y in range(N):
            for x in range(N):
                if (x,y) in logical:
                    continue

                score = sum(
                    (x-lx)**2+(y-ly)**2==distance
                    for (lx,ly),distance in zip(logical,obs)
                )

                if score==5:
                    candidates.append((x,y))

        assert len(candidates)==1

        x,y = candidates[0]
        X,Y = transform(x,y)

        rgb = im.getpixel((idx*N+X,Y))
        terrain = legend.index(rgb)

        rows.append([idx,x,y,terrain])
        recovered += 1

    print(f" Targets recovered: {recovered}/7")

assert len(rows)==28
assert landmarks_verified==24

canonical = json.dumps(
    rows,separators=(",",":"),ensure_ascii=True
)

token = hashlib.sha256(canonical.encode("ascii")).hexdigest()

print("\n=== TRILATERATION SUMMARY ===")
print("Landmarks verified:",landmarks_verified)
print("Targets recovered:",len(rows))
print("Distance consensus: 5/6 per target")
print("Terrain lookup: SUCCESS")
print("Canonical rows:",len(rows))

print("\n=== NATIVE TOKEN ===")
print(token)

(out/"canonical_rows.json").write_text(canonical)
(out/"native_token.txt").write_text(token)
