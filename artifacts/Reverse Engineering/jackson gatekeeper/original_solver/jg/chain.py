import base64
import hashlib
import hmac
import json
import struct
import zlib
from pathlib import Path

BIN_PATH = Path("/home/gulshan/.gemini/antigravity/brain/02280178-10d5-4ed1-8192-7c09ccd5297a/.user_uploaded/media_1798292167469_2eea87b1.bin")
OUT_DIR = Path(__file__).parent
ANS_DIR = OUT_DIR / "answers"
REC_DIR = OUT_DIR / "records"
ANS_DIR.mkdir(exist_ok=True)
REC_DIR.mkdir(exist_ok=True)


def load_doc():
    b = BIN_PATH.read_bytes()
    assert b[:7] == b"JGATE4\x00"
    jlen = struct.unpack_from("<I", b, 7)[0]
    doc = json.loads(b[11 : 11 + jlen].decode("utf-8"))
    prog = b[11 + jlen :]
    assert len(prog) == doc["program_bytes"]
    return doc, prog


def exec_op(opname, arg, stack, regs, pc):
    s = list(stack)
    r = list(regs)
    npc = pc + 1
    if opname == "PUSH":
        s.append(arg & 0xFFFF)
    elif opname == "LOAD":
        s.append(r[arg % 8])
    elif opname == "SAVE":
        if len(s) < 1: return None
        r[arg % 8] = s.pop()
    elif opname == "ADD":
        if len(s) < 2: return None
        b = s.pop(); a = s.pop()
        s.append((a + b) & 0xFFFF)
    elif opname == "SUB":
        if len(s) < 2: return None
        b = s.pop(); a = s.pop()
        s.append((a - b) & 0xFFFF)
    elif opname == "XOR":
        if len(s) < 2: return None
        b = s.pop(); a = s.pop()
        s.append(a ^ b)
    elif opname == "AND":
        if len(s) < 2: return None
        b = s.pop(); a = s.pop()
        s.append(a & b)
    elif opname == "OR":
        if len(s) < 2: return None
        b = s.pop(); a = s.pop()
        s.append(a | b)
    elif opname == "ROT":
        if len(s) < 1: return None
        v = s.pop(); k = arg % 16
        s.append(((v << k) | (v >> (16 - k))) & 0xFFFF if k else v)
    elif opname == "DUP":
        if len(s) < 1: return None
        s.append(s[-1])
    elif opname == "SWAP":
        if len(s) < 2: return None
        s[-1], s[-2] = s[-2], s[-1]
    elif opname == "DROP":
        if len(s) < 1: return None
        s.pop()
    elif opname == "MUL":
        if len(s) < 2: return None
        b = s.pop(); a = s.pop()
        s.append((a * b) & 0xFFFF)
    elif opname == "NEG":
        if len(s) < 1: return None
        s.append((-s.pop()) & 0xFFFF)
    elif opname == "SELECT":
        if len(s) < 3: return None
        cond = s.pop(); b = s.pop(); a = s.pop()
        s.append(a if cond else b)
    elif opname == "JNZ":
        if len(s) < 1: return None
        cond = s.pop()
        if cond:
            npc = arg
    else:
        raise ValueError(opname)
    return s, r, npc


def solve_vm(doc, prog):
    ops = list(doc["possible_operations"].keys())
    triples = []
    for mod in doc["modules"]:
        cal = mod["calibration"]
        by_op = {}
        for c in cal:
            op = c["word"][0]
            by_op.setdefault(op, []).append(c)
        opmap = {}
        for op, recs in by_op.items():
            cands = []
            for nm in ops:
                ok = True
                for rc in recs:
                    res = exec_op(nm, rc["word"][1], rc["before"][0], rc["before"][1], rc["before"][2])
                    if res is None or list(res) != rc["after"]:
                        ok = False; break
                if ok:
                    cands.append(nm)
            assert len(cands) == 1, f"mod {mod['module']} op {op}: {cands}"
            opmap[op] = cands[0]
        assert len(set(opmap.values())) == len(ops)
        for pr in mod["programs"]:
            off = pr["offset"]
            wc = pr["words"]
            s = list(pr["initial_stack"])
            r = list(pr["initial_registers"])
            pc = 0
            while 0 <= pc < wc:
                w_off = off + pc * 3
                op = prog[w_off]
                arg = struct.unpack_from("<H", prog, w_off + 1)[0]
                res = exec_op(opmap[op], arg, s, r, pc)
                assert res is not None, f"underflow mod {mod['module']} pc {pc} op {opmap[op]}"
                s, r, pc = res
            triples.append([s, r, pc])
    ser = json.dumps(triples, separators=(",", ":"), ensure_ascii=True)
    tok = hashlib.sha256(ser.encode("ascii")).hexdigest()
    return tok, triples


def unwrap_page(doc, num, prev_answer):
    salt = bytes.fromhex(doc["notebook"]["salt"])
    page = doc["notebook"]["pages"][num - 1]
    assert page["number"] == num
    ct = base64.b64decode(page["body"])
    key = hashlib.sha256(prev_answer.encode("utf-8") + salt).digest()
    ks = bytearray()
    ctr = 0
    while len(ks) < len(ct):
        ks.extend(hmac.new(key, struct.pack(">HI", num, ctr), hashlib.sha256).digest())
        ctr += 1
    pt_comp = bytes(a ^ b for a, b in zip(ct, ks[: len(ct)]))
    pt = zlib.decompress(pt_comp)
    h = hashlib.sha256(pt).hexdigest()
    assert h == page["sha256"], f"Page {num} SHA256 mismatch!"
    txt = pt.decode("utf-8")
    (REC_DIR / f"{num:02d}.txt").write_text(txt)
    return txt


def save_answer(num, ans):
    (ANS_DIR / f"{num:02d}.txt").write_text(ans)


def test_next(num, doc=None):
    if doc is None:
        doc, _ = load_doc()
    prev = (ANS_DIR / f"{num:02d}.txt").read_text()
    return unwrap_page(doc, num + 1, prev)


if __name__ == "__main__":
    doc, prog = load_doc()
    tok, triples = solve_vm(doc, prog)
    print(f"VM SOLVED! {len(triples)} programs, token={tok}")
    save_answer(0, tok)
    p1 = unwrap_page(doc, 1, tok)
    print("=== PAGE 1 ===")
    print(p1)
