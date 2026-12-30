import hashlib
import json
import struct
import zlib
from pathlib import Path

BASE = Path("/home/gulshan/.gemini/antigravity/brain/66f41621-3e87-4776-b701-43fc4e10ac70/scratch/firefly")
ARCH2 = BASE / "archive_decrypted.json"
S2_DIR = BASE / "set2"
S2_PT = S2_DIR / "plaintexts"
S2_ANS = S2_DIR / "answers"
S2_PT.mkdir(parents=True, exist_ok=True)
S2_ANS.mkdir(parents=True, exist_ok=True)

_ARCH_DATA = None
def get_arch_data():
    global _ARCH_DATA
    if _ARCH_DATA is None:
        _ARCH_DATA = json.loads(ARCH2.read_text(encoding="utf-8"))
    return _ARCH_DATA

def decrypt_s2(seq: int, prev_str: str) -> str:
    data = get_arch_data()
    cfg = data["configuration"]
    domain = cfg["domain"].encode("ascii")
    ct = bytes.fromhex(data["archive"][seq - 1])
    ks = hashlib.shake_256(domain + struct.pack(">I", seq) + prev_str.encode("utf-8")).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(comp)
    text = raw.decode("utf-8")
    (S2_PT / f"R{seq:02d}.txt").write_text(text, encoding="utf-8")
    (S2_ANS / f"R{seq-1:02d}.txt").write_text(prev_str, encoding="utf-8")
    return text

def inspect_record(seq: int):
    text = (S2_PT / f"R{seq:02d}.txt").read_text(encoding="utf-8")
    if not text.startswith("{"):
        print(f"R{seq:02d} RAW TEXT:", repr(text))
        return
    r = json.loads(text)
    print(f"\nBatch {r['batch']}, {len(r['cases'])} cases:")
    for i, c in enumerate(r["cases"]):
        print(f"\n=== Case {i}: {c['record']} ===")
        print(c["specification"])
        for obs in c["observations"]:
            print(f"  obs {obs['name']}: keys={list(obs.keys())}")
            if "json" in obs:
                j = obs["json"]
                print("   json keys:", list(j.keys()) if isinstance(j, dict) else type(j))
                print("   preview:", json.dumps(j)[:500])
            elif "text" in obs:
                print("   text preview:", obs["text"][:500])
