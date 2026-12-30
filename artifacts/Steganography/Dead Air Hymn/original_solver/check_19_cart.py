import sys, io, wave, base64, zlib, hashlib, struct
import numpy as np
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

recs = arc.extract_records()
state = arc.load_state()
items = arc.decrypt_record(recs, 19, state["prev"]["19"])
rc_json = items[0]["observations"][1]["json"]
br_json = items[0]["observations"][0]["json"]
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
bt_list = "01T02,01T07,01T11,03T02,03T07,03T11,12T02,12T07,12T11,14T02,14T07,14T11,23T02,23T07,23T11,34T02,34T07,34T11".split(",")
bt_set = set(bt_list)
bt_json = ",".join(t["id"] for t in rc_json["ties"] if t["id"] in bt_set)
bt_sorted = ",".join(bt_list)
br_list = ["S01", "S12", "S19"]
br_set = set(br_list)
br_json = ",".join(s["id"] for s in br_json["stations"] if s["id"] in br_set)
br_sorted = ",".join(br_list)

a0s = [
    f"505,-335,-299|{bt_sorted}|{br_sorted}",
    f"505,-335,-299|{bt_json}|{br_json}",
    f"505,-335,-299|{br_sorted}|{bt_sorted}",
    f"505,-335,-299|{bt_sorted}|{br_json}",
    f"505,-335,-299|{bt_json}|{br_sorted}",
    f"505,-335,-299|{bt_sorted},{br_sorted}",
    f"505,-335,-299|" + ",".join(sorted(bt_list + br_list)),
    f"505,-335,-299|{bt_sorted}",
    f"505,-335,-299|{br_sorted}",
    "505,-335,-299",
]

def fmt(order, sep="/", jsep=",", kv=""):
    out = []
    for c in order:
        lo, hi = cb[c]
        if kv:
            out.append(f"{c}{kv}{lo}{sep}{hi}")
        else:
            out.append(f"{lo}{sep}{hi}")
    return jsep.join(out)

a1s = []
for oname, order in [("alpha", alpha), ("ascii", sorted(alpha)), ("tsym", tsym), ("lh", sorted(alpha, key=lambda c: cb[c]))]:
    for sep in ["/", ":", "-", ","]:
        for kv in ["", ":", "="]:
            a1s.append((f"{oname}_{sep}_{kv}", f"{payload}|{fmt(order, sep, ',', kv)}"))

a1s.append(("alpha_slash_space", f"{payload}|{fmt(alpha, '/', ' ')}"))
a1s.append(("alpha_slash_semi", f"{payload}|{fmt(alpha, '/', ';')}"))
a1s.append(("alpha_slash_pipe", f"{payload}|{fmt(alpha, '/', '|')}"))
a1s.append(("alpha_slash_nl", f"{payload}\n{fmt(alpha, '/', ',')}"))
a1s.append(("only_payload", payload))

hits = 0
for i, a0 in enumerate(a0s):
    for name, a1 in a1s:
        prev = f"{a0}\n{a1}"
        ks = hashlib.shake_256(b"DH" + struct.pack(">I", 20) + prev.encode("utf-8")).digest(2)
        if (ct[0] ^ ks[0]) == 0x78 and (ct[1] ^ ks[1]) in (0xda, 0x9c, 0x01, 0x5e):
            ks_full = hashlib.shake_256(b"DH" + struct.pack(">I", 20) + prev.encode("utf-8")).digest(len(ct))
            try:
                d = zlib.decompress(bytes(a^b for a,b in zip(ct, ks_full)))
                print("!!! BOOM !!!", i, name, "len=", len(d))
                print("PREV:", prev)
                sys.exit(0)
            except Exception:
                pass
        hits += 1
print(f"Checked {hits} Cartesian combos, no hit.")
