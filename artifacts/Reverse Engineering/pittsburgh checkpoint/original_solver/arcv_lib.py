import hashlib
import json
import os
import struct
import zlib

CVM3_PATH = "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/scratch/extracted_Pittsburgh_Checkpoint.cvm"
DISPATCH = "DISPATCH-83A816B536DFDD9B5F1E01B16335DFB5E8C015769C961B9D"


def load_arcv_entries():
    data = open(CVM3_PATH, "rb").read()
    pos = 8 + 4 + struct.unpack(">I", data[8:12])[0]
    while pos < len(data):
        tag = data[pos : pos + 4]
        length = struct.unpack(">I", data[pos + 4 : pos + 8])[0]
        if tag == b"ARCV":
            arcv = data[pos + 8 : pos + 8 + length]
            break
        pos += 8 + length
    p = 0
    entries = []
    while p < len(arcv):
        l = struct.unpack(">I", arcv[p : p + 4])[0]
        p += 4
        entries.append(arcv[p : p + l])
        p += l
    return entries


def decrypt_entry(seq, prev_str, ct):
    seed = b"SE" + struct.pack(">I", seq) + prev_str.encode("utf-8")
    ks = hashlib.shake_256(seed).digest(len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    return zlib.decompress(pt)


def parse_cvm4(raw):
    assert raw[:4] == b"CVM4", f"Unexpected magic: {raw[:8]!r}"
    p = 4
    tlvs = []
    while p < len(raw):
        tag = raw[p : p + 4]
        length = struct.unpack(">I", raw[p + 4 : p + 8])[0]
        val = raw[p + 8 : p + 8 + length]
        tlvs.append((tag, val))
        p += 8 + length
    records = []
    i = 0
    while i < len(tlvs):
        assert tlvs[i][0] == b"SPEC"
        assert tlvs[i + 1][0] == b"DATA"
        spec = tlvs[i][1].decode("utf-8")
        data = json.loads(tlvs[i + 1][1].decode("utf-8"))
        records.append((spec, data))
        i += 2
    return records


def save_entry_records(seq, prev_str, out_dir):
    entries = load_arcv_entries()
    raw = decrypt_entry(seq, prev_str, entries[seq - 1])
    if raw[:4] != b"CVM4":
        print(f"=== ENTRY {seq} (TERMINAL) ===")
        print(raw.decode("utf-8", errors="replace"))
        return None
    recs = parse_cvm4(raw)
    os.makedirs(out_dir, exist_ok=True)
    print(f"=== ENTRY {seq}: {len(recs)} records ===")
    for idx, (spec, data) in enumerate(recs):
        fname = os.path.join(out_dir, f"e{seq:02d}_r{idx}.json")
        with open(fname, "w") as f:
            json.dump({"spec": spec, "data": data}, f, indent=2)
        print(f"\n--- Record {idx} ({fname}) ---")
        print(spec)
        for item in data:
            j = item.get("json", item)
            if isinstance(j, dict):
                summary = {k: (f"list[{len(v)}]" if isinstance(v, list) else f"dict[{len(v)}]" if isinstance(v, dict) else v) for k, v in j.items()}
                print(f"  File {item.get('name')}: {summary}")
            else:
                print(f"  File {item.get('name')}: {type(j).__name__} len={len(str(j))}")
    return recs
