import struct
import socket
import hashlib
from pathlib import Path
from collections import Counter

p = Path("Last_Light_Dispatch.pcap")
raw = p.read_bytes()

magic, major, minor, _, _, snap, link = \
    struct.unpack_from("<IHHIIII", raw)

print("=== ORIGINAL PACKET CAPTURE ===")
print("Filename:", p.name)
print("Size:", len(raw), "bytes")
print("SHA256:", hashlib.sha256(raw).hexdigest())
print("Magic:", hex(magic))
print("PCAP version:", f"{major}.{minor}")
print("Snapshot length:", snap)
print("Link type:", link, "(Ethernet)")

pos = 24
frames = 0
eth = Counter()
protocols = Counter()
flows = Counter()
frags = Counter()

while pos < len(raw):
    _, _, size, _ = struct.unpack_from("<IIII", raw, pos)
    pos += 16
    frame = raw[pos:pos+size]
    pos += size
    frames += 1

    eth[hex(struct.unpack_from("!H",frame,12)[0])] += 1

    ip = frame[14:]
    flags = struct.unpack_from("!H",ip,6)[0]

    protocols[ip[9]] += 1
    flows[(socket.inet_ntoa(ip[12:16]),
           socket.inet_ntoa(ip[16:20]))] += 1

    frags[(bool(flags & 0x2000),
           bool(flags & 0x1fff))] += 1

print("\n=== NETWORK ANALYSIS ===")
print("Total Ethernet frames:", frames)
print("EtherTypes:", dict(eth))
print("IP protocols:", dict(protocols))

for (src,dst), count in flows.items():
    print(f"Flow: {src} -> {dst} ({count} frames)")

print("\n=== IPv4 FRAGMENTATION ===")
print("Unfragmented:", frags[False,False])
print("First fragments:", frags[True,False])
print("Final fragments:", frags[False,True])
print("Expected UDP datagrams:",
      frags[False,False]+frags[True,False])

assert pos == len(raw)
print("Capture parsing: PASSED")
