# Reliquary

- **Team:** NotSoSad
- **Category:** PWN
- **Points:** 200
- **Difficulty:** Hard
- **Techniques:** RSA, ELF / Binary RE, Heap / ROP Pwn, SAT / Z3 Solver

## Challenge Description
> The target was a menu-driven x86-64 ELF using a custom slab allocator. A stale metadata pointer and double-free behavior allowed overlapping allocations. The overlap was developed into an arbitrary read/write primitive.

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/tree/main/artifacts/PWN/reliquary)

## Challenge Overview & Triage
The target was a menu-driven x86-64 ELF using a custom slab allocator. A stale metadata pointer and double-free behavior allowed overlapping allocations. The overlap was developed into an arbitrary read/write primitive. The exploit then leaked PIE and libc addresses, located the active `main` stack frame using `environ`, and overwrote the saved return address with a ROP chain. The chain used `openat`, `read`, and `write` to retrieve `/flag.txt` without requiring `execve`.

The service exposed the following menu: The binary was a stripped x86-64 PIE executable. Its custom allocator used 48-byte (`0x30`) chunks and maintained a free-list head and allocation counter in global memory. Recovered PIE-relative global layout: The arena contained 256 chunks of 48 bytes (`256 × 48 = 0x3000`). The `discard` operation pushed both metadata and data chunks onto the free list but did not clear the relic table entry. This left stale pointers accessible and made repeated use of discarded entries possible.

## Core Mechanism / Vulnerability / Math
Allocator flaw and overlap construction The allocator returned the free-list head and advanced the head using the first qword of the returned chunk. `discard` pushed the metadata chunk and its data chunk onto the free list but did not clear the corresponding table entry. The following sequence was used to create the overlapping state: After the first allocation, metadata occupied chunk C0 and data occupied C1. Discard placed C1 then C0 on the free list. The next forge reused C1 for new metadata and C0 for new data. The stale table entry still referred to C0.

## Step-by-Step Execution
1. Inspect the binary and allocator implementation.: The allocator, forge, inspect, reforge and discard routines were disassembled with commands including: This revealed the 48-byte chunk size, the free-list logic and the stale table pointer left behind by discard.
2. Create the free-list overlap.: The new metadata and old data chunks overlapped. Inspecting the stale entry disclosed a pointer into the PIE image.
3. Calculate the PIE base.: Example runtime output from a successful run:
4. Leak libc through the GOT.: Example output:
5. Verify arbitrary write.: The exploit temporarily changed `optind` to `0x13371337`, read it back, and restored the original value:
6. Find and validate the main stack frame.: The script used `environ`, scanned for the saved `main` return context, and validated the canary and libc return address. Example output:
7. Use ROP to read the flag file.: An earlier attempt to read `/flag` returned `-2` (`ENOENT`). Further reads of process metadata confirmed the process command line and filesystem context but did not expose the flag path.

## Scripts & Terminal Output Proof
### Command
```python
forge(1, b"A")
discard(0)
forge(16, p64(0) + p64(48))
```

### Command
```python
def readmem(addr, size=48):
    assert 1 <= size <= 48
    payload = p64(0) + p64(size) + p64(addr) + p64(0) + b"\x00" * 16
    reforge(0, payload)
    return inspect(1, size)

def writemem(addr, data):
    assert 1 <= len(data) <= 48
    payload = p64(0) + p64(len(data)) + p64(addr) + p64(0) + b"\x00" * 16
    reforge(0, payload)
    reforge(1, data)
```

### Terminal Output 1
```text
[1]forge [2]inspect [3]reforge [4]discard [5]leave
```

### Terminal Output 2
```text
[+] PIE base: 0x55ad43884000
```

## Evidence & Screenshots
- Handout Binary Info (`./evidence/reliquary/01-handout-binary-info.png`)
- Slab Allocator Disasm (`./evidence/reliquary/02-slab-allocator-disasm.png`)
- Libc Gadgets Verified (`./evidence/reliquary/03-libc-gadgets-verified.png`)
- Exploit Primitives Orw (`./evidence/reliquary/04-exploit-primitives-orw.png`)
- Live Output Final Flag (`./evidence/reliquary/05-live-output-final-flag.png`)

## Verified Flag
```text
BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a}
```

## Takeaway
Deterministic verification across all PWN layers recovered Reliquary.
