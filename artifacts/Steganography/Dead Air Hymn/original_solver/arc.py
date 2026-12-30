import struct, zlib, hashlib, json, os, numpy as np

WAV_PATH = "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/.user_uploaded/uploaded_media_1798289236337.wav"
SCRATCH = "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch"
DISPATCH = "DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762"
STATE_FILE = os.path.join(SCRATCH, "chain_state.json")

def extract_records():
    with open(WAV_PATH, "rb") as f:
        f.seek(1686218)
        raw = f.read(4704852)
    arr = np.frombuffer(raw, dtype="<u2")
    nibbles = (arr & 0xF).astype(np.uint8)
    data = ((nibbles[0::2] << 4) | nibbles[1::2]).tobytes()
    recs = []
    off = 0
    while off < len(data) and len(recs) < 55:
        (ln,) = struct.unpack_from("<I", data, off)
        off += 4
        recs.append(data[off:off+ln])
        off += ln
    assert len(recs) == 55, f"got {len(recs)}"
    return recs

def decrypt_record(recs, seq, prev_str):
    ct = recs[seq - 1]
    seed = b"DH" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt_z = bytes(a ^ b for a, b in zip(ct, ks))
    pt = zlib.decompress(pt_z)
    if pt[:4] == b"NRC4":
        off = 4
        items = []
        while off < len(pt):
            (ln,) = struct.unpack_from("<I", pt, off)
            off += 4
            raw_item = pt[off:off+ln]
            off += ln
            try:
                items.append(json.loads(raw_item.decode("utf-8")))
            except Exception:
                items.append(raw_item)
        return items if len(items) > 1 else items[0]
    return pt.decode("utf-8")

def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"prev": {"1": DISPATCH}, "answers": {}}

def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)

def record_answer(recs, seq, answers_list):
    state = load_state()
    prev_str = "\n".join(str(x) for x in answers_list)
    state["answers"][str(seq)] = answers_list
    if seq < len(recs):
        # verify decryption of seq+1
        next_obj = decrypt_record(recs, seq + 1, prev_str)
        state["prev"][str(seq + 1)] = prev_str
        save_state(state)
        return next_obj
    save_state(state)
    return None

if __name__ == "__main__":
    recs = extract_records()
    print(f"Extracted {len(recs)} records. Sizes: {[len(r) for r in recs[:10]]} ...")
    obj1 = decrypt_record(recs, 1, DISPATCH)
    print("Record 1 keys:", list(obj1.keys()))
    print(json.dumps(obj1, indent=2)[:1500])
