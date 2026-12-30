import struct, hashlib
from collections import Counter, defaultdict

def solve_rotated_bit_bus(j):
    probes = j["probes"]
    target = j["target"]
    n = len(probes)
    # Output bit j = input bit i ^ m
    perm = [0] * 32
    mask = 0
    for ob in range(32):
        best = (n + 1, -1, 0)
        for ib in range(32):
            same = 0
            for x, y in probes:
                if ((x >> ib) & 1) == ((y >> ob) & 1):
                    same += 1
            diff = n - same
            if diff < best[0]:
                best = (diff, ib, 0)
            if same < best[0]:
                best = (same, ib, 1)
        perm[ob] = best[1]
        if best[2]:
            mask |= (1 << ob)
    # Invert on target
    out = b""
    for y in target:
        ym = y ^ mask
        x = 0
        for ob in range(32):
            if (ym >> ob) & 1:
                x |= (1 << perm[ob])
        out += struct.pack("<I", x)
    ans = out.rstrip(b"\x00").decode("ascii")
    if "answer_sha256" in j:
        assert hashlib.sha256(ans.encode()).hexdigest() == j["answer_sha256"], f"sha mismatch: {ans}"
    return ans

def solve_drift_register(j):
    cal = defaultdict(list)
    for row in j["calibration"]:
        cal[row["device"]].append((row["reference"], row["raw"]))
    gains = j["gain_options"]
    b_lo, b_hi = j["bias_bounds"]
    p_lo, p_hi = j["step_period_bounds"]
    bad = j["bad_per_device"]
    
    params = {}
    for dev in sorted(cal.keys()):
        pts = cal[dev]
        expected_good = len(pts) - bad
        best = None
        for g in gains:
            for p in range(p_lo, p_hi + 1):
                biases = Counter(raw - g * t - (t // p) for t, raw in pts)
                b, cnt = biases.most_common(1)[0]
                if b_lo <= b <= b_hi:
                    if best is None or cnt > best[0]:
                        best = (cnt, g, b, p)
        assert best is not None and best[0] == expected_good, f"{dev}: best={best}, expected={expected_good}"
        _, g, b, p = best
        params[dev] = (g, b, p)
    
    def invert(raw, g, b, p):
        # Monotonic increasing f(t) = g*t + b + t//p
        lo, hi = -10**7, 10**7
        while lo <= hi:
            mid = (lo + hi) // 2
            val = g * mid + b + (mid // p)
            if val == raw:
                return mid
            elif val < raw:
                lo = mid + 1
            else:
                hi = mid - 1
        raise ValueError(f"cannot invert {raw} with {(g,b,p)}")
    
    ev_times = []
    for ev in j["events"]:
        g, b, p = params[ev["device"]]
        t = invert(ev["raw"], g, b, p)
        ev_times.append((t, ev["id"]))
    ev_times.sort()
    ids_str = ",".join(eid for _, eid in ev_times)
    cal_str = ";".join(f"{d}:{params[d][0]},{params[d][1]},{params[d][2]}" for d in sorted(params.keys()))
    return ids_str + "|" + cal_str
