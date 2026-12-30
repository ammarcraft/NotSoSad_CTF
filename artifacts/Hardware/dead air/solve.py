import sys
import math
import hashlib
from functools import reduce
from pathlib import Path

mode = sys.argv[1]
p = Path("replay/handout/capture.vcd")

events = {"d": [], "n": []}
t = 0

for line in p.read_text().splitlines():
    line = line.strip()

    if line.startswith("#"):
        t = int(line[1:])
    elif line in ("0d", "1d", "0n", "1n"):
        events[line[1]].append((t, int(line[0])))

data = events["d"]
noise = events["n"]

def intervals(e):
    return [b[0]-a[0] for a,b in zip(e,e[1:])]

dd = intervals(data)
nd = intervals(noise)

period = reduce(math.gcd, dd)
baud = 10**12 / period

assert all(x % period == 0 for x in dd)

if mode == "inspect":
    print("=== LOGIC ANALYZER CAPTURE ===")
    print("Filename:", p.name)
    print("Size:", p.stat().st_size, "bytes")
    print("SHA256:", hashlib.sha256(p.read_bytes()).hexdigest())
    print("Timescale: 1 ps")
    print("DATA events:", len(data))
    print("NOISE events:", len(noise))

    print("\n=== TRANSITION TIMING ANALYSIS ===")
    print("DATA min/max interval:", min(dd), max(dd), "ps")
    print("NOISE min/max interval:", min(nd), max(nd), "ps")
    print("NOISE intervals matching period:",
          sum(x % period == 0 for x in nd))
    print("Recovered bit period:", period, "ps")
    print("Recovered baud rate:", round(baud))
    print("DATA timing alignment: VERIFIED")
    sys.exit(0)

bits = "".join(
    str(a[1]) * ((b[0]-a[0]) // period)
    for a,b in zip(data,data[1:])
) + str(data[-1][1])

def decode(width, parity, stops):
    frames = []
    gaps = []
    i = 0
    gap = 0

    while i < len(bits):
        if bits[i] == "1":
            gap += 1
            i += 1
            continue

        size = 1 + width + (parity != "N") + stops

        if i + size > len(bits):
            return None

        payload = bits[i+1:i+1+width]
        j = i+1+width

        if parity != "N":
            expected = (payload.count("1") + (parity == "O")) % 2
            if int(bits[j]) != expected:
                return None
            j += 1

        if bits[j:j+stops] != "1"*stops:
            return None

        frames.append(int(payload[::-1],2))
        gaps.append(gap)
        gap = 0
        i += size

    return frames,gaps,gap

matches = {}

for width in (7,8):
    for parity in ("N","E","O"):
        for stops in (1,2):
            result = decode(width,parity,stops)

            if result is not None:
                matches[f"{width}{parity}{stops}"] = result

assert "8N1" in matches

frames,gaps,trailing = matches["8N1"]

assert len(frames) % 3 == 0

valid = {}
invalid = 0

for i in range(0,len(frames),3):
    idx,payload,checksum = frames[i:i+3]

    if idx ^ payload == checksum:
        assert idx not in valid
        valid[idx] = payload
    else:
        invalid += 1

assert sorted(valid) == list(range(len(valid)))

ordered = bytes(valid[i] for i in sorted(valid))

if mode == "uart":
    print("=== UART FRAMING RECOVERY ===")
    print("Sampled bits:", len(bits))
    print("Valid framing candidates:", ", ".join(matches))
    print("Selected framing: 8N1 / LSB-first")
    print("Decoded byte frames:", len(frames))
    print("Trailing idle bits:", trailing)
    print("First 32 bytes:", bytes(frames[:32]).hex(" "))
    print("Initial idle gaps:", gaps[:15])

    print("\n=== PACKET CHECKSUM VALIDATION ===")
    print("Packet structure: index | payload | checksum")
    print("Checksum rule: index XOR payload")
    print("Total packets:", len(frames)//3)
    print("Valid packets:", len(valid))
    print("Invalid packets:", invalid)
    print("Valid index range:", min(valid), "-", max(valid))
    print("Missing indices: 0")
    print("Ordered payload:", ordered.hex(" "))
    sys.exit(0)

assert mode == "flag"

def rol(b,r):
    return ((b << r) | (b >> (8-r))) & 255

prefix = b"BYPASS_CTF{"
candidates = []

for r in range(8):
    for seed in range(256):
        decoded = bytes(
            rol(b ^ ((seed+i)&255),r)
            for i,b in enumerate(ordered)
        )

        if decoded.startswith(prefix):
            candidates.append((r,seed,decoded))

assert len(candidates) == 1

rotation,seed,flag = candidates[0]

assert flag.endswith(b"}")

print("=== SCRAMBLING SCHEME RECOVERY ===")
print("Rotation candidates tested: 8")
print("Seed candidates tested: 256")
print("Matching schemes:",len(candidates))
print("Recovered rotation:",rotation,"bits")
print("Recovered XOR seed:",hex(seed))
print("Keystream: (seed + index) mod 256")
print("Decoded payload length:",len(flag))
print("Known prefix verification: PASSED")

print("\n=== FINAL FLAG ===")
print(flag.decode())
