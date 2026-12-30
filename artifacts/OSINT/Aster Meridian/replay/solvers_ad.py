import hashlib, base64, random, re
from collections import Counter
import numpy as np

def solve_ghost_instrument(js):
    by_name = {x["name"]: x["json"] for x in js}
    cal = by_name["calibration.json"]
    inst_a = by_name["instrument-a.json"]
    inst_b = by_name["instrument-b.json"]
    
    # 1. Recover B permutation
    d = len(cal["feature_pairs"][0]["canonical"])
    perm = []
    for slot in range(d):
        votes = Counter()
        for pair in cal["feature_pairs"]:
            v = pair["sensor_b"][slot]
            for ci, x in enumerate(pair["canonical"]):
                if x == v:
                    votes[ci] += 1
        perm.append(votes.most_common(1)[0][0])
    assert len(set(perm)) == d, f"non-bijective perm: {perm}"
    inv_perm = [0] * d
    for slot, ci in enumerate(perm):
        inv_perm[ci] = slot
    
    # 2. Recover (gain, bias)
    q = cal["quantum"]
    b_lo, b_hi = cal["bias_bounds"]
    gcal = cal["gain_calibration"]
    req_g = len(gcal) - cal["gain_faults"]
    gb = None
    for g in cal["gain_options"]:
        for b in range(b_lo, b_hi + 1):
            ok = sum(1 for r in gcal if ((g * r["level"] + b) // q) * q == r["reading"])
            if ok == req_g:
                gb = (g, b)
                break
        if gb is not None:
            break
    assert gb is not None, "gain/bias not found"
    gain, bias = gb
    
    # 3. Prepare A and B arrays in canonical feature order
    rows_a = inst_a["rows"]
    rows_b = inst_b["rows"]
    req_a = len(rows_a) - inst_a["bad_count"]
    req_b = len(rows_b) - inst_b["bad_count"]
    
    XA = np.ones((len(rows_a), d + 1), dtype=np.float64)
    XA[:, 1:] = [r["features"] for r in rows_a]
    XAi = np.round(XA).astype(np.int64)
    yA = np.array([r["reading"] for r in rows_a], dtype=np.float64)
    yAi = np.array([r["reading"] for r in rows_a], dtype=np.int64)
    
    XB = np.ones((len(rows_b), d + 1), dtype=np.int64)
    for k, r in enumerate(rows_b):
        for ci in range(d):
            XB[k, 1 + ci] = r["features"][inv_perm[ci]]
    yB = np.array([r["reading"] for r in rows_b], dtype=np.int64)
    
    rng = random.Random(42)
    tested = set()
    for _ in range(8000):
        idx = rng.sample(range(len(rows_a)), d + 1)
        Xs = XA[idx]
        if abs(np.linalg.det(Xs)) < 1e-6:
            continue
        w = np.linalg.solve(Xs, yA[idx])
        wi = np.rint(w).astype(np.int64)
        if np.any(np.abs(wi) > 27):
            continue
        wt = tuple(wi.tolist())
        if wt in tested:
            continue
        tested.add(wt)
        pa = XAi @ wi
        in_a = int(np.sum(pa == yAi))
        if in_a != req_a:
            continue
        pb = ((gain * (XB @ wi) + bias) // q) * q
        in_b = int(np.sum(pb == yB))
        if in_b == req_b:
            bad = [rows_a[k]["id"] for k in range(len(rows_a)) if pa[k] != yAi[k]]
            bad += [rows_b[k]["id"] for k in range(len(rows_b)) if pb[k] != yB[k]]
            bad.sort()
            return ",".join(map(str, wt)) + "|" + ",".join(map(str, perm)) + f"|{gain},{bias}|" + ",".join(bad)
    raise ValueError("Ghost Instrument not solved")

def solve_affine_transport(js, desc=""):
    by_name = {x["name"]: x for x in js}
    card = by_name["card.json"]["json"]
    raw = base64.b64decode(by_name["capture.bin"]["base64"])
    cal = card["calibration"]
    req = len(cal) - card["faults"]
    
    ab = None
    for a in range(1, 256, 2):
        for b in range(256):
            ok = sum(1 for x, y in cal if (a * x + b) & 0xFF == y)
            if ok == req:
                ab = (a, b)
                break
        if ab is not None:
            break
    assert ab is not None, "affine params not found"
    a, b = ab
    inva = pow(a, -1, 256)
    prev = card["initial_feedback"]
    out = bytearray()
    for c in raw:
        x = ((c - b) * inva) & 0xFF
        out.append(x ^ prev)
        prev = c
    data = bytes(out[:card["size"]])
    assert hashlib.sha256(data).hexdigest() == card["archive_sha256"], "Affine Transport sha mismatch"
    m = re.search(r'(\d+) ASCII bytes at zero-based offset (\d+)', desc)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return data[offset:offset + length].decode("ascii")
