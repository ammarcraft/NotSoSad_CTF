import sys, json
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/c4d5538d-1fac-4e3e-b5b9-ec9cb59da355/scratch")
import arc

def dump_rec(seq, full=False):
    recs = arc.extract_records()
    state = arc.load_state()
    prev = state["prev"][str(seq)]
    items = arc.decrypt_record(recs, seq, prev)
    if not isinstance(items, list):
        items = [items]
    for i, it in enumerate(items):
        if isinstance(it, dict):
            print(f"\n=== REC {seq} ITEM {i}: {it.get('record')} ===")
            print(it.get("specification", ""))
            for obs in it.get("observations", []):
                name = obs.get("name", "?")
                if "json" in obs:
                    j = obs["json"]
                    if isinstance(j, dict):
                        print(f"  [obs {name}] keys={list(j.keys())}")
                        if full:
                            print(json.dumps(j, indent=2))
                        else:
                            for k, v in j.items():
                                if isinstance(v, list):
                                    print(f"    {k}: list len={len(v)} sample={str(v[:2])[:120]}")
                                elif isinstance(v, dict):
                                    ks = list(v.keys())[:3]
                                    print(f"    {k}: dict len={len(v)} sample_keys={ks}")
                                else:
                                    print(f"    {k}: {str(v)[:120]}")
                    else:
                        print(f"  [obs {name}] {type(j).__name__} len={len(j)} sample={str(j[:2])[:120]}")
                else:
                    print(f"  [obs {name}] keys={list(obs.keys())}")
                    for k, v in obs.items():
                        if k != "name":
                            print(f"    {k}: len={len(str(v))} sample={str(v)[:120]}")
        else:
            print(f"\n=== REC {seq} ITEM {i} (non-dict): {type(it)} len={len(it)} ===")
            print(repr(it)[:300])

if __name__ == "__main__":
    seq = int(sys.argv[1])
    full = "--full" in sys.argv
    dump_rec(seq, full=full)
