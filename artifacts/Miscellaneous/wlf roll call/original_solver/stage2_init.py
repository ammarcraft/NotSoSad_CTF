import base64
import csv
import hashlib
import json
import struct
import zlib

csv.field_size_limit(10**7)

STAGE2_CSV = '/mnt/data/GY/Study/MISC/Hackathon/Bypass CTF/wlf_roll_call/WLF Roll Call.csv'

def solve_sudoku(grid_rows):
    grid = [[int(ch) for ch in row] for row in grid_rows]
    rm = [0] * 9
    cm = [0] * 9
    bm = [0] * 9
    for r in range(9):
        for c in range(9):
            v = grid[r][c]
            if v:
                bit = 1 << v
                rm[r] |= bit
                cm[c] |= bit
                bm[(r // 3) * 3 + (c // 3)] |= bit
    full = 0x3FE
    sols = []
    def bt():
        best = None
        best_m = 0
        best_c = 10
        for r in range(9):
            for c in range(9):
                if grid[r][c] == 0:
                    m = full & ~(rm[r] | cm[c] | bm[(r // 3) * 3 + (c // 3)])
                    if m == 0:
                        return
                    cnt = m.bit_count()
                    if cnt < best_c:
                        best_c = cnt
                        best = (r, c)
                        best_m = m
                        if cnt == 1:
                            break
            if best_c == 1:
                break
        if best is None:
            sols.append([row[:] for row in grid])
            return
        r, c = best
        bi = (r // 3) * 3 + (c // 3)
        for v in range(1, 10):
            bit = 1 << v
            if best_m & bit:
                grid[r][c] = v
                rm[r] |= bit
                cm[c] |= bit
                bm[bi] |= bit
                bt()
                bm[bi] ^= bit
                cm[c] ^= bit
                rm[r] ^= bit
                grid[r][c] = 0
    bt()
    assert len(sols) == 1, f"Sudoku: {len(sols)} sols"
    return sols[0]

def decrypt_stage(domain, seq, prev_text, b64_data):
    ct = base64.b64decode(b64_data)
    inp = domain.encode('ascii') + struct.pack('>I', seq) + prev_text.encode('utf-8')
    stream = hashlib.shake_256(inp).digest(len(ct))
    comp = bytes(a ^ b for a, b in zip(ct, stream))
    return zlib.decompress(comp).decode('utf-8')

def main():
    grids = {}
    glyphs = {}
    archives = {}
    with open(STAGE2_CSV, 'r', encoding='utf-8') as f:
        r = csv.reader(f)
        next(r)
        for row in r:
            t, idx, val = row
            if t == 'grid':
                grids[int(idx)] = val
            elif t == 'glyph':
                glyphs[int(idx)] = json.loads(val)
            elif t == 'archive':
                seq, part, total = map(int, idx.split(':'))
                archives.setdefault(seq, {})[part] = val

    sol = solve_sudoku([grids[i] for i in range(9)])
    dispatch = ''.join(glyphs[i][2][sol[glyphs[i][0]][glyphs[i][1]] - 1] for i in sorted(glyphs))
    print("DISPATCH:", dispatch)

    for seq in sorted(archives):
        b64 = ''.join(archives[seq][p] for p in sorted(archives[seq]))
        archives[seq] = b64

    p1 = decrypt_stage("WC", 1, dispatch, archives[1])
    print("\n=== STAGE 2 RECORD 1 ===")
    print(p1[:2000])
    if len(p1) > 2000:
        print(f"... ({len(p1)} chars total)")

if __name__ == '__main__':
    main()
