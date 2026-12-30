import hashlib
import hmac
import json
import os
import struct
import zlib

MASK = 0xFFFF

OPS = [
    "MOV",
    "ADD",
    "SUB",
    "XOR",
    "AND",
    "OR",
    "ROL",
    "MUL",
    "LOADI",
    "LOAD",
    "STORE",
    "SWAP",
    "JNZ",
    "CMPLT",
    "ADC",
    "NOT",
]


def rol16(val, shift):
    s = shift % 16
    return ((val << s) | (val >> (16 - s))) & MASK


def exec_op(op, regs, mem, pc, a, b, c, imm):
    regs = list(regs)
    mem = list(mem)
    next_pc = pc + 1
    if op == "MOV":
        regs[a] = regs[b]
    elif op == "ADD":
        regs[a] = (regs[b] + regs[c]) & MASK
    elif op == "SUB":
        regs[a] = (regs[b] - regs[c]) & MASK
    elif op == "XOR":
        regs[a] = regs[b] ^ regs[c]
    elif op == "AND":
        regs[a] = regs[b] & regs[c]
    elif op == "OR":
        regs[a] = regs[b] | regs[c]
    elif op == "ROL":
        regs[a] = rol16(regs[b], regs[c] + imm)
    elif op == "MUL":
        regs[a] = (regs[b] * regs[c]) & MASK
    elif op == "LOADI":
        regs[a] = imm & MASK
    elif op == "LOAD":
        regs[a] = mem[(regs[b] + imm) % 16]
    elif op == "STORE":
        mem[(regs[b] + imm) % 16] = regs[a]
    elif op == "SWAP":
        regs[a], regs[b] = regs[b], regs[a]
    elif op == "JNZ":
        if regs[a] != 0:
            next_pc = imm
    elif op == "CMPLT":
        regs[a] = 1 if regs[b] < regs[c] else 0
    elif op == "ADC":
        regs[a] = (regs[b] + regs[c] + (imm & 1)) & MASK
    elif op == "NOT":
        regs[a] = (~regs[b]) & MASK
    else:
        raise ValueError(f"Unknown op: {op}")
    return regs, mem, next_pc


def solve_module(m):
    fps = m["logical_register_fingerprints"]
    fp_to_logical = {}
    for idx, fp in enumerate(fps):
        assert fp not in fp_to_logical, f"Duplicate fingerprint {fp}"
        fp_to_logical[fp] = idx

    phys_to_logical = {}
    for phys, fp in m["physical_probe"]:
        phys_to_logical[phys] = fp_to_logical[fp]
    assert len(phys_to_logical) == 8

    # Group calibrations by opcode byte
    by_opcode = {}
    for cal in m["calibrations"]:
        opcode, pa, pb, pc_r, imm = cal["word"]
        by_opcode.setdefault(opcode, []).append(cal)

    opcode_candidates = {}
    for opcode, cals in by_opcode.items():
        cands = []
        for op in OPS:
            ok = True
            for cal in cals:
                _, pa, pb, pc_r, imm = cal["word"]
                a = phys_to_logical[pa]
                b = phys_to_logical[pb]
                c = phys_to_logical[pc_r]
                before_r, before_m, before_pc = cal["before"]
                after_r, after_m, after_pc = cal["after"]
                nr, nm, npc = exec_op(op, before_r, before_m, before_pc, a, b, c, imm)
                if nr != after_r or nm != after_m or npc != after_pc:
                    ok = False
                    break
            if ok:
                cands.append(op)
        opcode_candidates[opcode] = cands

    # Backtracking / constraint propagation for unique bijection
    op_map = {}
    used_ops = set()

    # Check if every opcode has >= 1 candidate
    for opc, cands in opcode_candidates.items():
        assert len(cands) >= 1, f"Module {m['module']} opcode {opc} has no matching op!"

    def assign():
        # Propagate singletons
        unassigned = [opc for opc in opcode_candidates if opc not in op_map]
        if not unassigned:
            return True
        # Pick MRV
        best = min(
            unassigned,
            key=lambda opc: len([o for o in opcode_candidates[opc] if o not in used_ops]),
        )
        choices = [o for o in opcode_candidates[best] if o not in used_ops]
        for o in choices:
            op_map[best] = o
            used_ops.add(o)
            if assign():
                return True
            del op_map[best]
            used_ops.remove(o)
        return False

    assert assign(), f"Module {m['module']} failed to assign unique opcodes: {opcode_candidates}"
    return phys_to_logical, op_map


def stream_xor(ciphertext, key_bytes, nonce_bytes):
    out = bytearray(len(ciphertext))
    counter = 0
    pos = 0
    n = len(ciphertext)
    while pos < n:
        block = hmac.new(
            key_bytes, nonce_bytes + struct.pack(">I", counter), hashlib.sha256
        ).digest()
        counter += 1
        take = min(32, n - pos)
        for i in range(take):
            out[pos + i] = ciphertext[pos + i] ^ block[i]
        pos += take
    return bytes(out)


def solve_layer(data, out_dir):
    magic = data[:4]
    print(f"Magic: {magic!r}, size: {len(data)}")
    hdr_len = struct.unpack("<I", data[4:8])[0]
    hdr = json.loads(data[8 : 8 + hdr_len].decode("utf-8"))
    print(f"Title: {hdr.get('title')!r}, format: {hdr.get('format')!r}")

    bc_len = hdr["bytecode_length"]
    bc_start = 8 + hdr_len
    bytecode = data[bc_start : bc_start + bc_len]
    ciphertext = data[bc_start + bc_len :]
    print(f"Bytecode len: {len(bytecode)}, ciphertext len: {len(ciphertext)}")

    terminal_states = []
    for m in hdr["modules"]:
        phys_to_logical, op_map = solve_module(m)
        for prog in m["programs"]:
            offset = prog["offset"]
            words_count = prog["words"]
            regs = list(prog["initial_registers"])
            mem = list(prog["initial_memory"])
            # Decode words (each word is 6 bytes: B B B B H)
            prog_bytes = bytecode[offset : offset + words_count * 6]
            decoded = []
            for i in range(words_count):
                opc, pa, pb, pc_r, imm = struct.unpack_from("<BBBBH", prog_bytes, i * 6)
                op = op_map[opc]
                decoded.append(
                    (op, phys_to_logical[pa], phys_to_logical[pb], phys_to_logical[pc_r], imm)
                )
            pc = 0
            steps = 0
            while pc < words_count:
                op, a, b, c, imm = decoded[pc]
                regs, mem, pc = exec_op(op, regs, mem, pc, a, b, c, imm)
                steps += 1
                if steps > 10_000_000:
                    raise RuntimeError(f"Possible infinite loop in module {m['module']}")
            terminal_states.append([regs, mem, pc])

    compact_json = json.dumps(terminal_states, separators=(",", ":")).encode("ascii")
    token = hashlib.sha256(compact_json).hexdigest()
    print(f"Programs executed: {len(terminal_states)}")
    print(f"Computed token: {token}")

    arch = hdr["archive"]
    key = hashlib.sha256(token.encode("ascii")).digest()
    nonce = bytes.fromhex(arch["nonce"])
    compressed = stream_xor(ciphertext, key, nonce)
    plain = zlib.decompress(compressed)
    got_sha = hashlib.sha256(plain).hexdigest()
    print(f"Decrypted size: {len(plain)} (expected {arch['bytes']})")
    print(f"SHA256 match: {got_sha == arch['sha256']} ({got_sha})")
    if got_sha != arch["sha256"]:
        raise RuntimeError("SHA256 mismatch!")

    out_path = os.path.join(out_dir, f"extracted_{arch['filename'].replace(' ', '_')}")
    with open(out_path, "wb") as f:
        f.write(plain)
    print(f"Saved to {out_path}")
    print(f"First 64 bytes: {plain[:64]!r}")
    return plain, arch


if __name__ == "__main__":
    in_path = "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/.user_uploaded/media_1798380722508_f25e2b7b.cvm"
    out_dir = "/home/gulshan-yadav/.gemini/antigravity/brain/28339693-1113-4d02-bd64-b1015c9fe219/scratch"
    os.makedirs(out_dir, exist_ok=True)
    data = open(in_path, "rb").read()
    plain, arch = solve_layer(data, out_dir)
