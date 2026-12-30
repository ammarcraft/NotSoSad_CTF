import hashlib, random, base64, re
import numpy as np

def solve_interaction_ghost(j):
    d = j["features"]
    bound = j["bound"]
    corrupt = j["corrupt_rows"]
    rows = j["rows"]
    n = len(rows)
    target_inliers = n - corrupt
    y = np.array([r["output"] for r in rows], dtype=np.float64)
    F = np.array([r["features"] for r in rows], dtype=np.float64)
    ids = [r["id"] for r in rows]
    rng = random.Random(42)
    
    # Build design matrices for all pairs (p, q)
    pairs = [(p, q) for p in range(d) for q in range(p+1, d)]
    p_cols = {}
    for p, q in pairs:
        X = np.ones((n, d + 2), dtype=np.float64)
        X[:, 1:d+1] = F
        X[:, d+1] = F[:, p] * F[:, q]
        p_cols[(p, q)] = X
    
    for attempt in range(4000):
        idx = rng.sample(range(n), d + 2)
        for p, q in pairs:
            X = p_cols[(p, q)]
            Xs = X[idx]
            if abs(np.linalg.det(Xs)) < 1e-6:
                continue
            w = np.linalg.solve(Xs, y[idx])
            wi = np.rint(w).astype(np.int64)
            if np.any(np.abs(wi) > bound) or wi[-1] == 0:
                continue
            # Check exact integer predictions
            Xi = np.round(X).astype(np.int64)
            yi = np.round(y).astype(np.int64)
            preds = Xi @ wi
            inliers = int(np.sum(preds == yi))
            if inliers == target_inliers:
                bad = sorted(ids[k] for k in range(n) if preds[k] != yi[k])
                return f"{p},{q}|" + ",".join(map(str, wi)) + "|" + ",".join(bad)
    raise ValueError("Interaction Ghost not solved")

def solve_calibration_film(js, desc=""):
    card = js[0]["json"]
    # parse PPM
    raw = base64.b64decode(js[1]["base64"])
    parts = raw.split(b"\n", 3)
    w, h = map(int, parts[1].split())
    img = np.frombuffer(parts[3], dtype=np.uint8).reshape((h, w, 3))
    
    # prototypes
    proto = {}
    for item in card["calibration"]:
        proto[item["nibble"]] = sum(item["samples"]) / len(item["samples"])
    nib_keys = sorted(proto.keys())
    nib_vals = np.array([proto[k] for k in nib_keys], dtype=np.float64)
    
    shifts = card["row_left_shifts"]
    nibs = []
    for r in range(h):
        row = img[r, :, 0].astype(np.float64)
        # undo cyclic left shift by sh: orig[(i + sh) % w] = row[i]
        sh = shifts[r]
        orig = np.roll(row, sh)
        for v in orig:
            bi = int(np.argmin(np.abs(nib_vals - v)))
            nibs.append(nib_keys[bi])
    
    # pack high nibble first
    out = bytearray()
    for i in range(0, len(nibs), 2):
        out.append((nibs[i] << 4) | nibs[i+1])
    data = bytes(out[:card["size"]])
    if "archive_sha256" in card:
        assert hashlib.sha256(data).hexdigest() == card["archive_sha256"], "archive sha mismatch"
    # Extract offset and length from desc
    m = re.search(r'(\d+) ASCII bytes at zero-based offset (\d+)', desc)
    length, offset = (int(m.group(1)), int(m.group(2))) if m else (48, 256)
    return data[offset:offset+length].decode("ascii")
