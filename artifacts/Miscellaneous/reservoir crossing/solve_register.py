import sys
import json
import hashlib
import heapq
import itertools
from pathlib import Path

raw = Path("The_Reservoir_Crossing.txt").read_bytes()
data = json.loads(raw)
route, jobs, relief = data["register"]

if sys.argv[1] == "inspect":
    print("=== CHALLENGE ARTIFACT ===")
    print("Title:", data["title"])
    print("Size:", len(raw), "bytes")
    print("SHA256:", hashlib.sha256(raw).hexdigest())

    print("\n=== REGISTER STRUCTURE ===")
    print("Optimization tasks:", len(data["register"]))
    print("Fuel route:", route["nodes"], "nodes,",
          len(route["edges"]), "directed edges")
    print("Fuel budget:", route["budget"])
    print("Portal nodes:", route["portals"])
    print("Dispatch jobs:", len(jobs["durations"]))
    print("Relief assignment:", len(relief["costs"]), "x",
          len(relief["costs"]))
    print("Assignment quota:", relief["quota"])

    print("\n=== ENCRYPTED NOTEBOOK ===")
    print("Pages:", len(data["notebook"]["pages"]))
    print("Salt:", data["notebook"]["salt"])
    print("Key derivation: SHA256")
    print("Keystream: HMAC-SHA256")
    print("Compression: zlib")
    sys.exit(0)

# Task 1: Dijkstra over node, fuel and portal usage.

adj = [[] for _ in range(route["nodes"])]

for u,v,t,f in route["edges"]:
    adj[u].append((v,t,f))

heap = [(0,0,0,0)]
seen = set()

while heap:
    t,f,used,u = heapq.heappop(heap)

    state = (u,f,used)

    if state in seen:
        continue

    seen.add(state)

    if u == route["nodes"]-1:
        r1 = [t,f,used]
        break

    for v,dt,df in adj[u]:
        if f+df <= route["budget"]:
            heapq.heappush(heap,(t+dt,f+df,used,v))

    if not used and u in route["portals"]:
        for v in route["portals"]:
            if v != u:
                heapq.heappush(heap,(t+4,f,1,v))

# Task 2: Enumerate subsets in earliest-deadline order.

n = len(jobs["durations"])
order = sorted(range(n),key=lambda i:jobs["deadlines"][i])
best = None

for mask in range(1 << n):
    t = profit = 0
    valid = True

    for i in order:
        if mask & (1 << i):
            t += jobs["durations"][i]
            profit += jobs["profits"][i]

            if t > jobs["deadlines"][i]:
                valid = False
                break

    if valid:
        candidate = (-profit,t,mask)

        if best is None or candidate < best:
            best = candidate

r2 = [-best[0],best[1],best[2]]

# Task 3: Exhaustive constrained assignment.

costs = relief["costs"]
groups = relief["groups"]
best = None

for p in itertools.permutations(range(len(costs))):
    quota = sum(
        groups[i] == groups[j] == 0
        for i,j in enumerate(p)
    )

    if quota != relief["quota"]:
        continue

    cost = sum(costs[i][j] for i,j in enumerate(p))
    candidate = (cost,p)

    if best is None or candidate < best:
        best = candidate

r3 = [best[0],list(best[1])]

results = [r1,r2,r3]
canonical = json.dumps(results,separators=(",",":"))
token = hashlib.sha256(canonical.encode("ascii")).hexdigest()

print("=== TASK 1: FUEL ROUTE ===")
print("Algorithm: constrained Dijkstra")
print("Result [time,fuel,portal]:",r1)

print("\n=== TASK 2: DISPATCH JOBS ===")
print("Subsets evaluated:",1 << n)
print("Algorithm: EDF exhaustive search")
print("Result [profit,finish,mask]:",r2)

print("\n=== TASK 3: RELIEF ASSIGNMENT ===")
print("Algorithm: constrained permutation search")
print("Result [cost,assignment]:",r3)

print("\n=== NATIVE TOKEN RECOVERY ===")
print("Canonical JSON:",canonical)
print("SHA256:",token)

Path("replay/native_token.txt").write_text(token)
