import hashlib
import json
import struct
import zlib
from pathlib import Path

CVM_PATH = Path("/home/gulshan/.gemini/antigravity/brain/02280178-10d5-4ed1-8192-7c09ccd5297a/.user_uploaded/media_1798289200302_4a8292ef.cvm")
OUT_DIR = Path(__file__).parent
ANS_DIR = OUT_DIR / "answers"
REC_DIR = OUT_DIR / "records"
ANS_DIR.mkdir(exist_ok=True)
REC_DIR.mkdir(exist_ok=True)


def parse_sections(path=CVM_PATH):
    b = path.read_bytes()
    assert b[:8] == b"CVM3HEAD"
    pos = 8
    dlen = struct.unpack_from(">I", b, pos)[0]
    pos += 4 + dlen
    sections = {}
    while pos < len(b):
        tag = b[pos : pos + 4].decode("ascii")
        ln = struct.unpack_from(">I", b, pos + 4)[0]
        sections[tag] = b[pos + 8 : pos + 8 + ln]
        pos += 8 + ln
    assert pos == len(b)
    return sections


def parse_arcv(arcv_bytes):
    pos = 0
    recs = []
    while pos < len(arcv_bytes):
        ln = struct.unpack_from(">I", arcv_bytes, pos)[0]
        pos += 4
        recs.append(arcv_bytes[pos : pos + ln])
        pos += ln
    assert pos == len(arcv_bytes)
    return recs


def verify_vm(sections):
    asmb = sections["ASMB"]
    # ASMB rows: logical[3], physical[3]
    rows = [asmb[i : i + 6] for i in range(0, len(asmb), 6)]
    # Infer opcode mapping and XOR/perm
    def dec(phys):
        return (phys[2] ^ 0x5C, phys[1] ^ 0xA3, phys[0] ^ 0x9F)

    mismatches = sum(1 for r in rows if dec(r[3:6]) != (r[0], r[1], r[2]))
    assert mismatches == 5, f"Unexpected ASMB mismatches: {mismatches}"

    # Parse TRCE
    trce = sections["TRCE"]
    pos = 0
    traces = []
    while pos < len(trce):
        cnt = trce[pos]
        pos += 1
        before = list(trce[pos : pos + 80])
        pos += 80
        prog = trce[pos : pos + 3 * cnt]
        pos += 3 * cnt
        after = list(trce[pos : pos + 80])
        pos += 80
        traces.append((before, prog, after))

    def step_fwd(cells, op, a, b):
        if op == 0:  # ROL
            s = b & 7
            v = cells[a]
            cells[a] = ((v << s) | (v >> (8 - s))) & 0xFF
        elif op == 1:  # ADD
            cells[a] = (cells[a] + b) & 0xFF
        elif op == 2:  # MUL
            cells[a] = (cells[a] * (2 * b + 1)) & 0xFF
        elif op == 3:  # MIX
            cells[a] = (cells[a] + cells[b]) & 0xFF
        elif op == 4:  # XOR
            cells[a] ^= b
        elif op == 5:  # XORMIX
            cells[a] ^= cells[b]
        elif op == 6:  # SWAP
            cells[a], cells[b] = cells[b], cells[a]
        else:
            raise ValueError(f"Unknown op {op}")

    def step_rev(cells, op, a, b):
        if op == 0:  # ROR
            s = b & 7
            v = cells[a]
            cells[a] = ((v >> s) | (v << (8 - s))) & 0xFF
        elif op == 1:  # SUB
            cells[a] = (cells[a] - b) & 0xFF
        elif op == 2:  # MUL inv
            inv = pow(2 * b + 1, -1, 256)
            cells[a] = (cells[a] * inv) & 0xFF
        elif op == 3:  # UNMIX
            if a != b:
                cells[a] = (cells[a] - cells[b]) & 0xFF
            else:
                cells[a] = (cells[a] * pow(2, -1, 256)) & 0xFF
        elif op == 4:  # XOR
            cells[a] ^= b
        elif op == 5:  # XORMIX
            if a != b:
                cells[a] ^= cells[b]
            else:
                raise ValueError("Self-XORMIX not invertible")
        elif op == 6:  # SWAP
            cells[a], cells[b] = cells[b], cells[a]
        else:
            raise ValueError(f"Unknown op {op}")

    # Recover export mapping: after[j] = cells[src[j]] ^ mask[j]
    src = [None] * 80
    mask = [None] * 80
    for j in range(80):
        for i in range(80):
            xors = set()
            for before, prog, after in traces:
                ops = [dec(prog[k : k + 3]) for k in range(0, len(prog), 3)]
                touched = set()
                for op, a, b in ops:
                    touched.add(a)
                    if op == 6:
                        touched.add(b)
                if i not in touched:
                    xors.add(after[j] ^ before[i])
                    if len(xors) > 1:
                        break
            if len(xors) == 1:
                src[j] = i
                mask[j] = next(iter(xors))
                break
        assert src[j] is not None, f"Failed to map export cell {j}"
    assert len(set(src)) == 80

    def unexport(exported):
        cells = [0] * 80
        for j in range(80):
            cells[src[j]] = exported[j] ^ mask[j]
        return cells

    def do_export(cells):
        return [cells[src[j]] ^ mask[j] for j in range(80)]

    # Verify all 100 traces
    for idx, (before, prog, after) in enumerate(traces):
        cells = before[:]
        for i in range(0, len(prog), 3):
            op, a, b = dec(prog[i : i + 3])
            step_fwd(cells, op, a, b)
        assert do_export(cells) == after, f"Trace {idx} mismatch"

    prog = sections["PROG"]
    term_exp = list(sections["TERM"])
    cells = unexport(term_exp)
    n_ins = len(prog) // 3
    for i in range(len(prog) - 3, -1, -3):
        op, a, b = dec(prog[i : i + 3])
        step_rev(cells, op, a, b)

    frame = bytes(cells)
    assert frame[:2] == b"CV", f"Bad magic: {frame[:8]}"
    flen = frame[2]
    data = frame[3 : 3 + flen]
    stored_crc = struct.unpack_from(">I", frame, 3 + flen)[0]
    calc_crc = zlib.crc32(data) & 0xFFFFFFFF
    assert stored_crc == calc_crc, f"CRC mismatch: {stored_crc:08x} != {calc_crc:08x}"
    # Verify forward
    c = list(frame)
    for i in range(0, len(prog), 3):
        op, a, b = dec(prog[i : i + 3])
        step_fwd(c, op, a, b)
    assert do_export(c) == term_exp
    dispatch = data.decode("ascii")
    (ANS_DIR / "dispatch.txt").write_text(dispatch)
    return len(traces), n_ins, dispatch, calc_crc


def parse_cvm4(raw):
    assert raw[:4] == b"CVM4", f"Bad CVM4 magic: {raw[:8]!r}"
    pos = 4
    items = []
    cur_spec = None
    while pos < len(raw):
        tag = raw[pos : pos + 4].decode("ascii")
        ln = struct.unpack_from(">I", raw, pos + 4)[0]
        val = raw[pos + 8 : pos + 8 + ln]
        pos += 8 + ln
        if tag == "SPEC":
            cur_spec = val.decode("utf-8")
        elif tag == "DATA":
            items.append((cur_spec, val))
            cur_spec = None
        else:
            raise ValueError(f"Unknown CVM4 TLV tag: {tag}")
    assert pos == len(raw) and cur_spec is None
    return items


def unwrap_record(seq, previous, arcv_list=None):
    if arcv_list is None:
        arcv_list = parse_arcv(parse_sections()["ARCV"])
    ct = arcv_list[seq - 1]
    h_in = b"HA" + struct.pack(">I", seq) + previous.encode("utf-8")
    ks = hashlib.shake_256(h_in).digest(len(ct))
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks))
    raw = zlib.decompress(pt_comp)
    items = parse_cvm4(raw)
    for i, (spec_text, data) in enumerate(items):
        (REC_DIR / f"{seq:02d}_{i}_spec.txt").write_text(spec_text)
        (REC_DIR / f"{seq:02d}_{i}_data.bin").write_bytes(data)
    return items


def get_previous_for(seq):
    if seq == 1:
        return (ANS_DIR / "dispatch.txt").read_text()
    return (ANS_DIR / f"{seq - 1:02d}.txt").read_text()


def save_answer(seq, answer_str):
    (ANS_DIR / f"{seq:02d}.txt").write_text(answer_str)


def test_next(seq):
    prev = get_previous_for(seq + 1)
    return unwrap_record(seq + 1, prev)


if __name__ == "__main__":
    sections = parse_sections()
    n_tr, n_ins, dispatch, crc = verify_vm(sections)
    arcv = parse_arcv(sections["ARCV"])
    print(f"VM OK: {n_tr} traces, {n_ins} insns, CRC={crc:08X}")
    print(f"Dispatch: {dispatch}")
    print(f"ARCV count: {len(arcv)}")
    spec1, data1 = unwrap_record(1, dispatch, arcv)
    print(f"Record 1 unwrapped! SPEC len={len(spec1)}, DATA len={len(data1)}")
    print(spec1[:800])
