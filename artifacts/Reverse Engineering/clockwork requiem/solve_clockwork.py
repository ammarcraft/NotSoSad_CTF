import struct
import hashlib
import zlib
import json
import sys
from pathlib import Path
from collections import Counter

raw = Path("Clockwork_Requiem.cvm").read_bytes()
assert raw[:4] == b"CVM3"

chunks = {}
pos = 4

while pos < len(raw):
    tag, size = struct.unpack_from(">4sI", raw, pos)
    pos += 8
    chunks[tag.decode()] = raw[pos:pos+size]
    pos += size

assert pos == len(raw)

mode = sys.argv[1]
out = Path("replay")
out.mkdir(exist_ok=True)

def records():
    data = chunks["ARCV"]
    result = []
    p = 0
    while p < len(data):
        n = struct.unpack_from(">I", data, p)[0]
        p += 4
        result.append(data[p:p+n])
        p += n
    assert p == len(data)
    assert len(result) == 61
    return result

def decrypt(seq, previous):
    ct = records()[seq-1]
    seed = b"CR" + struct.pack(">I", seq)
    seed += previous.encode("utf-8")
    key = hashlib.shake_256(seed).digest(len(ct))
    return zlib.decompress(bytes(a^b for a,b in zip(ct,key)))

if mode == "inspect":
    print("=== CLOCKWORK REQUIEM ===")
    print("Magic:", raw[:4].decode())
    print("Size:", len(raw), "bytes")
    print("SHA256:", hashlib.sha256(raw).hexdigest())

    print("\n=== CVM3 CHUNK TABLE ===")
    for tag, data in chunks.items():
        print(f"{tag:5s} {len(data):8d} bytes")

    print("Trailing bytes:", len(raw)-pos)

    print("\n=== VIRTUAL MACHINE ===")
    print("Registers: 80 byte cells")
    print("Instructions:", len(chunks["PROG"])//3)
    print("Arithmetic: modulo 256")

    print("\n=== CHAINED ARCHIVE ===")
    meta = json.loads(chunks["ARCI"])
    print("Encrypted records:", len(records()))
    print("Domain:", meta["domain"])
    print("Keystream: SHAKE256")
    print("Compression: zlib")

    sys.exit()

def decode(p):
    return (p[1]^0x9e, p[0]^0x75, p[2]^0x03)

if mode in ("vm", "dispatch"):
    asm = chunks["ASMB"]
    bad = []

    for i in range(0,len(asm),6):
        logical = tuple(asm[i:i+3])
        physical = asm[i+3:i+6]
        if decode(physical) != logical:
            bad.append(i//6)

    prog = [
        decode(chunks["PROG"][i:i+3])
        for i in range(0,len(chunks["PROG"]),3)
    ]

    assert all(o<7 and a<80 and b<80 for o,a,b in prog)

    traces = []
    data = chunks["TRCE"]
    p = 0

    while p < len(data):
        n = data[p]
        p += 1
        before = data[p:p+80]
        p += 80

        ins = [
            decode(data[p+i:p+i+3])
            for i in range(0,3*n,3)
        ]
        p += 3*n

        exported = data[p:p+80]
        p += 80
        traces.append((before,ins,exported))

    assert len(traces) == 100

    perm, masks, scores = [], [], []

    for k in range(80):
        candidates = []

        for j in range(80):
            mask,count = Counter(
                before[j]^exported[k]
                for before,_,exported in traces
            ).most_common(1)[0]

            candidates.append((count,j,mask))

        count,j,mask = max(candidates)
        perm.append(j)
        masks.append(mask)
        scores.append(count)

    assert len(set(perm)) == 80

    def unexport(exported):
        s = [0]*80
        for k,j in enumerate(perm):
            s[j] = exported[k]^masks[k]
        return s

    def rol(x,b):
        b %= 8
        return ((x<<b)|(x>>(8-b)))&255

    names = ["SWAP","ROL","ADD","MIX",
             "XORMIX","MUL","XOR"]

    def apply(s,name,a,b,inverse=False):
        if name == "SWAP":
            s[a],s[b] = s[b],s[a]
        elif name == "ROL":
            s[a] = rol(s[a],-b if inverse else b)
        elif name == "ADD":
            s[a] = (s[a]+(-b if inverse else b))&255
        elif name == "MIX":
            s[a] = (s[a]+(-s[b] if inverse else s[b]))&255
        elif name == "XORMIX":
            s[a] ^= s[b]
        elif name == "MUL":
            m = 2*b+1
            s[a] = (s[a]*(pow(m,-1,256) if inverse else m))&255
        elif name == "XOR":
            s[a] ^= b

    votes = {o:Counter() for o in range(7)}
    totals = Counter()

    for before,ins,exported in traces:
        after = unexport(exported)
        touched = Counter(x for _,a,b in ins for x in (a,b))

        for o,a,b in ins:
            if a==b or touched[a]!=1 or touched[b]!=1:
                continue

            totals[o] += 1

            for name in names:
                test = list(before)
                apply(test,name,a,b)
                if test[a]==after[a] and test[b]==after[b]:
                    votes[o][name] += 1

    mapping = {
        o:votes[o].most_common(1)[0][0]
        for o in range(7)
    }

    assert len(set(mapping.values())) == 7

    passed = 0

    for before,ins,exported in traces:
        s = list(before)
        for o,a,b in ins:
            apply(s,mapping[o],a,b)

        passed += s == unexport(exported)

    assert passed == 100

    noninvertible = [
        (o,a,b) for o,a,b in prog
        if mapping[o] in ("MIX","XORMIX") and a==b
    ]

    assert not noninvertible

    if mode == "vm":
        print("=== INSTRUCTION PACKING ===")
        print("ASMB pairs:", len(asm)//6)
        print("Clean pairs:", len(asm)//6-len(bad))
        print("Corrupted pairs:", bad)
        print("Invalid PROG instructions: 0")

        print("\n=== EXPORT BUS RECOVERY ===")
        print("Recovered cells:", len(perm))
        print("Unique permutation: YES")
        print("Consensus range:", min(scores), "-", max(scores))

        print("\n=== OPCODE BIJECTION ===")
        for o in range(7):
            name = mapping[o]
            print(f"{o}: {name:8s} {votes[o][name]}/{totals[o]}")

        print("\nTRCE exact match:", f"{passed}/100")
        print("Noninvertible instructions:", len(noninvertible))

    else:
        s = unexport(chunks["TERM"])

        for o,a,b in reversed(prog):
            apply(s,mapping[o],a,b,True)

        frame = bytes(s)
        assert frame[:2] == b"CV"

        n = frame[2]
        payload = frame[3:3+n]

        expected = struct.unpack(">I",frame[3+n:7+n])[0]
        actual = zlib.crc32(payload)&0xffffffff

        assert expected == actual

        dispatch = payload.decode("ascii")
        assert dispatch.startswith("DISPATCH-")

        print("=== REVERSE VM EXECUTION ===")
        print("Inverted instructions:", len(prog))
        print("Frame magic:", frame[:2].decode())
        print("Payload length:", n)
        print(f"Stored CRC32:     {expected:08x}")
        print(f"Calculated CRC32: {actual:08x}")
        print("CRC32 verification: PASSED")

        print("\n=== RECOVERED DISPATCH ===")
        print(dispatch)

        first = decrypt(1,dispatch)
        assert first[:4] == b"CVM4"

        print("\n=== FIRST ARCHIVE RECORD ===")
        print("SHAKE256 XOR: SUCCESS")
        print("zlib decompression: SUCCESS")
        print("Record magic:", first[:4].decode())

        (out/"dispatch.txt").write_text(dispatch)
        (out/"record_001.cvm").write_bytes(first)

elif mode == "final":
    checkpoint = (
        "593|0,1,5,9,7,3,12,6,11,10,8,13,2,4,14\n"
        "10459"
    )

    print("=== TERMINAL ARCHIVE DECRYPTION ===")
    print("Mode: recorded-checkpoint-assisted")
    print("Source: recovered Record 60 answers")
    print("Encrypted records:", len(records()))
    print("Target record: 61")
    print("Domain: CR")
    print("Keystream: SHAKE256")

    print("\n=== RECORD 60 CHECKPOINT ===")
    print(checkpoint)

    terminal = decrypt(61,checkpoint)
    flag = terminal.decode("utf-8")

    assert flag.startswith("BYPASS_CTF{")
    assert flag.endswith("}")

    print("\nDecompression: SUCCESS")
    print("Payload length:", len(terminal))
    print("SHA256:", hashlib.sha256(terminal).hexdigest())

    (out/"final_flag.txt").write_text(flag)

    print("\n=== FINAL FLAG ===")
    print(flag)
