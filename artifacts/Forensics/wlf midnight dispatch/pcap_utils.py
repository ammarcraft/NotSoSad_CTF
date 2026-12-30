import struct
import socket
from collections import defaultdict
from pathlib import Path

def reassemble(path):
    raw = Path(path).read_bytes()

    assert raw[:4] == bytes.fromhex("d4c3b2a1")
    assert struct.unpack_from("<I",raw,20)[0] == 1

    groups = defaultdict(list)
    pos = 24
    count = 0

    while pos < len(raw):
        _,_,n,_ = struct.unpack_from("<IIII",raw,pos)
        frame = raw[pos+16:pos+16+n]
        pos += 16+n
        count += 1

        assert frame[12:14] == b"\x08\x00"

        ip = frame[14:]
        h = (ip[0]&15)*4
        length = struct.unpack_from(">H",ip,2)[0]
        ident,flags = struct.unpack_from(">HH",ip,4)

        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])

        key = (src,dst,ident,ip[9])
        offset = (flags&8191)*8
        more = bool(flags&8192)

        groups[key].append((offset,more,ip[h:length]))

    datagrams = []

    for (src,dst,ident,proto),parts in groups.items():
        assert proto == 17

        parts.sort(key=lambda p:p[0])
        body = bytearray()

        for offset,more,data in parts:
            assert offset == len(body), "Gap or overlap"
            body.extend(data)

        assert not parts[-1][1]

        sport,dport,length,_ = struct.unpack_from(">HHHH",body)
        assert length == len(body)

        datagrams.append((src,dst,sport,dport,bytes(body[8:])))

    return count,datagrams
