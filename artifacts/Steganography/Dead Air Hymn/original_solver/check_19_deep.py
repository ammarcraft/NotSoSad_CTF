import sys, io, wave, base64, zlib, hashlib, struct, json
import numpy as np
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 19, state["prev"]["19"])

# Check raw Record 19 item 0 and 1 keys & specs for any subtle wording
for i, it in enumerate(items):
    print(f"=== Item {i}: {it['record']} ===")
    for ob in it["observations"]:
        if "json" in ob:
            print(f"  obs {ob['name']}: keys={list(ob['json'].keys())}")

# Verify nIDX domain & sequence & initial
with open(arc.WAV_PATH, "rb") as f:
    f.seek(1685712)
    nidx = json.loads(f.read(497).decode())
print("nIDX:", nidx["domain"], nidx["sequence"], nidx["previous"])

# Extract codebook from training.wav
obs_map = {ob["name"]: ob for ob in items[1]["observations"]}
card = obs_map["terminal-card.json"]["json"]
raw_t = base64.b64decode(obs_map["training.wav"]["base64"])
with wave.open(io.BytesIO(raw_t), "rb") as w:
    tr = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2").astype(np.float64)

cands_hz = sorted(card["nominal_frequency_candidates"])
actual_hz = [f / 0.975 for f in cands_hz]
tsym = card["training_symbols"]
alpha = card["alphabet"]

def goertzel(seg, freqs, sr=8000):
    t = np.arange(len(seg))
    return np.array([np.dot(seg, np.cos(2*np.pi*f*t/sr))**2 + np.dot(seg, np.sin(2*np.pi*f*t/sr))**2 for f in freqs])

cb = {}
for i, ch in enumerate(tsym):
    sc = goertzel(tr[i*624:(i+1)*624], actual_hz)
    top2 = sorted(np.argsort(sc)[-2:])
    cb[ch] = (cands_hz[top2[0]], cands_hz[top2[1]])

ct = recs[19]
payload = "SGGYQZEP856HNJ2VUCAYC5SEPFPKCNZ4SRVGSDQ4GL7JSGHBRL5H38Y7BAGM2369"
bt = "01T02,01T07,01T11,03T02,03T07,03T11,12T02,12T07,12T11,14T02,14T07,14T11,23T02,23T07,23T11,34T02,34T07,34T11"
br = "S01,S12,S19"

# Valid zlib CMF=0x78 FLG values where (0x78*256 + flg) % 31 == 0
VALID_FLG = {flg for flg in range(256) if (0x7800 + flg) % 31 == 0}

def test(prev, tag):
    ks = hashlib.shake_256(b"DH" + struct.pack(">I", 20) + prev.encode("utf-8")).digest(2)
    b0, b1 = ct[0] ^ ks[0], ct[1] ^ ks[1]
    if b0 == 0x78 and b1 in VALID_FLG:
        ks_full = hashlib.shake_256(b"DH" + struct.pack(">I", 20) + prev.encode("utf-8")).digest(len(ct))
        try:
            d = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks_full)))
            print(f"!!! DECOMPRESSED !!! {tag} len={len(d)}")
            print("PREV:", prev)
            return True
        except Exception:
            pass
    return False

# Wait: what about Record 19 Item 0 `bt` and `br` formatted in a DIFFERENT way?
# And what about Record 19 Item 1 `cb` formatted in a DIFFERENT way?
# Let's check:
#  - `low/high` where `low` and `high` are exact `nominal` Hz, vs `actual` Hz
#  - `alphabet` order vs `sorted(alphabet)` order vs `tsym` order vs `sorted(pairs)`
#  - `a0` with `bt` in `sorted` order, `reversed` order, `json` order, numeric-sorted
#  - `a1` with `|` vs `\n` vs `;` vs ` ` between payload and cb
#  - `a0` and `a1` with `"` or `'` stripped?
#  - ALSO: check if `a0` + `\n` + `a1` works with **seq = 1..55**? (just sanity check it's definitely seq=20)
a0_base = f"505,-335,-299|{bt}|{br}"
cb_base = ",".join(f"{cb[c][0]}/{cb[c][1]}" for c in alpha)

# 1. Check exact seq 20 with trailing/leading chars, BOM, CRLF, LF
for lead in ["", "\n", " "]:
    for trail in ["", "\n", "\r\n", " "]:
        for mid in ["\n", "\r\n", "\n\n", "|", "||"]:
            if test(f"{lead}{a0_base}{mid}{payload}|{cb_base}{trail}", f"ws_{repr(lead)}_{repr(mid)}_{repr(trail)}"):
                sys.exit(0)

# 2. Check EVERY possible encoding of `low/high` with `alpha` order
# What if `cb` is `450/1425,600/1725,...` in `str(int(lo)) + "/" + str(int(hi))` vs `lo/hi` with `0.0`?
# What if `cb` is `round` of `measured` using `int(round(...))`, `int(...)` (trunc), `ceil(...)`?
import math
fns = [
    ("nom", lambda x: f"{x}"),
    ("nom_f1", lambda x: f"{float(x):.1f}"),
    ("div_r", lambda x: f"{round(x/0.975)}"),
    ("div_t", lambda x: f"{int(x/0.975)}"),
    ("div_c", lambda x: f"{math.ceil(x/0.975)}"),
    ("div_1", lambda x: f"{x/0.975:.1f}"),
    ("div_2", lambda x: f"{x/0.975:.2f}"),
    ("div_3", lambda x: f"{x/0.975:.3f}"),
    ("div_4", lambda x: f"{x/0.975:.4f}"),
    ("div_6", lambda x: f"{x/0.975:.6f}"),
    ("mul_r", lambda x: f"{round(x*0.975)}"),
    ("mul_t", lambda x: f"{int(x*0.975)}"),
    ("mul_c", lambda x: f"{math.ceil(x*0.975)}"),
    ("mul_1", lambda x: f"{x*0.975:.1f}"),
    ("mul_2", lambda x: f"{x*0.975:.2f}"),
    ("mul_3", lambda x: f"{x*0.975:.3f}"),
    ("mul_4", lambda x: f"{x*0.975:.4f}"),
]
# Also what if `a0` used `bad_ties` sorted by `int(t.split('T')[0])` vs `str` (same)
# What if `a1` had `cb` in `alpha` order with `lo/hi` AND a **prefix** like `A=450/1425` or `A:450/1425`?
# What if `cb` used `hi/lo`?
cnt = 0
for fname, fn in fns:
    for oname, order in [("alpha", alpha), ("ascii", sorted(alpha)), ("tsym", tsym)]:
        for swap_lh in (False, True):
            for sep_pair in [",", ";", " ", "|", "\n", ", "]:
                for sep_lh in ["/", ":", "-", ",", " "]:
                    for kv in ["", ":", "=", "-", " "]:
                        parts = []
                        for c in order:
                            lo, hi = cb[c]
                            if swap_lh:
                                lo, hi = hi, lo
                            s = f"{fn(lo)}{sep_lh}{fn(hi)}"
                            if kv:
                                s = f"{c}{kv}{s}"
                            parts.append(s)
                        cbs = sep_pair.join(parts)
                        if test(f"{a0_base}\n{payload}|{cbs}", f"{fname}_{oname}_{swap_lh}_{repr(sep_pair)}_{repr(sep_lh)}_{repr(kv)}"):
                            sys.exit(0)
                        cnt += 1
print(f"Checked {cnt} a1 variants, no hit.")
