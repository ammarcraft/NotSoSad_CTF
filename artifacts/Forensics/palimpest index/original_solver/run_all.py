import sys, json
sys.path.insert(0, '/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch')
import palimpsest as P
import solvers

def main():
    start = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    prev = P.INITIAL
    state_path = '/home/gulshan-yadav/.gemini/antigravity/brain/08fa0be3-6313-402e-baff-b7a457917385/scratch/state.json'
    try:
        with open(state_path) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}

    if start > 1 and str(start - 1) in state:
        prev = state[str(start - 1)]

    for seq in range(1, 62):
        if seq < start and str(seq) in state:
            prev = state[str(seq)]
            continue
        raw = P.decrypt_stage(seq, prev)
        if seq == 61:
            print(f'\n*** STAGE 61 (TERMINAL) ***')
            try:
                print(raw.decode('utf-8'))
            except Exception:
                print(raw[:500])
            return
        recs = P.parse_plr4(raw)
        answers = []
        unknown = []
        for idx, (hdr, files) in enumerate(recs):
            rname = hdr.get('record')
            if rname not in solvers.SOLVERS:
                unknown.append((idx, hdr, files))
            else:
                ans = solvers.SOLVERS[rname](hdr, files)
                answers.append(ans)
        if unknown:
            print(f'\n[STAGE {seq}] {len(recs)} records ({len(unknown)} unknown):')
            for idx, hdr, files in unknown:
                print(f'  --- Record {idx}: {hdr.get("record")} ---')
                print('  SPEC:', hdr.get('specification', ''))
                for fn, body in files:
                    print(f'  FILE {fn} ({len(body)} bytes):')
                    try:
                        txt = body.decode('utf-8')
                        print('   ', txt[:600].replace('\n', '\n    '))
                    except Exception:
                        print('   ', body[:96].hex())
            return
        prev = '\n'.join(answers)
        state[str(seq)] = prev
        with open(state_path, 'w') as f:
            json.dump(state, f)
        rnames = [h.get('record') for h, _ in recs]
        print(f'[STAGE {seq:2d}] OK: {rnames} (ans_len={len(prev)})')

if __name__ == '__main__':
    main()
