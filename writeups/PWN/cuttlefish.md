# Cuttlefish

- **Team:** NotSoSad
- **Category:** PWN
- **Points:** 100
- **Difficulty:** Easy
- **Techniques:** RSA, Heap / ROP Pwn

## Challenge Description
> A small virtual machine runs whatever program you feed it. Read the flag from `/flag.txt` on the server. `nc 20.207.193.56 9103`

File: [Download / View Artifact](https://github.com/ammarcraft/NotSoSad_CTF/blob/main/artifacts/PWN/cuttlefish/cuttlefish-handout.tar.gz)

## Triage & Core Vulnerability Summary
The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allows limited interaction via the VM's own `READ`/`PRINT` opcodes. The objective was to read `/flag.txt` on the remote host and exfiltrate its contents through the socket.

Inspection of the VM binary from the handout showed two pairs of memory-access opcodes: - `LOAD` (`0x20`) / `STORE` (`0x21`) — operate on a memory index that is explicitly masked to 5 bits (`mem_idx & 0x1f`) before use, restricting them to a small, safe scratch region. - `LOAD_IND` (`0x30`) / `STORE_IND` (`0x31`) — compute the target address as `mem_base + regs[idx_reg] * 8`, using the *unmasked* value of a VM register as the index.

**Core Mechanism:** Because `LOAD_IND`/`STORE_IND` never mask or bounds-check the index, an index value can be chosen to walk arbitrarily far past the VM's small on-stack memory array — up through the VM function's own saved registers, past the stack canary slot (without touching it), into the saved return address, and beyond into the caller's (`main`'s) stack frame. This gives two capabilities with no need to defeat the stack canary or trigger a traditional buffer overflow: 1. **Arbitrary stack read**, used to leak: - A stack slot holding the address of `main()`, which gives the PIE base.

## Chronological Investigation & Execution
### Step 1: Challenge Overview
The challenge exposes a custom bytecode virtual machine over a TCP socket. The VM accepts an attacker-supplied program, executes it, and then allows limited interaction via the VM's own `READ`/`PRINT` opcodes.

- Screenshot: Handout Binary Info (`./evidence/cuttlefish/01-handout-binary-info.png`)

### Step 2: Initial Observations
Inspection of the VM binary from the handout showed two pairs of memory-access opcodes: - `LOAD` (`0x20`) / `STORE` (`0x21`) — operate on a memory index that is explicitly masked to 5 bits (`mem_idx & 0x1f`) before use, restricting them to a small, safe...

- Screenshot: Oob Ind Disassembly (`./evidence/cuttlefish/02-oob-ind-disassembly.png`)

### Step 3: Technical Analysis
Because `LOAD_IND`/`STORE_IND` never mask or bounds-check the index, an index value can be chosen to walk arbitrarily far past the VM's small on-stack memory array — up through the VM function's own saved registers, past the stack canary slot (without...

- Screenshot: Libc Gadgets Verified (`./evidence/cuttlefish/03-libc-gadgets-verified.png`)

### Step 4: Solution Walkthrough
1. **Identify the vulnerable opcodes.** Comparing `LOAD`/`STORE` against `LOAD_IND`/`STORE_IND` in the VM binary showed the former masking the index to 5 bits and the latter using it unmasked — an out-of-bounds indirect read/write relative to the VM's stack...

- Screenshot: Exploit Rop Chain (`./evidence/cuttlefish/04-exploit-rop-chain.png`)

### Step 5: Solution Script / Proof of Concept
**`asm.py`** — VM bytecode assembler: **`remote_exploit.py`** — full exploit driver:

- Screenshot: Live Output Final Flag (`./evidence/cuttlefish/05-live-output-final-flag.png`)

### Step 6: Result
Running the exploit against the live service produced the leaked base addresses followed by the flag content, written out by the final `write()` syscall in the ROP chain: **Flag:** `BYPASS_CTF{ink_vm_r4w_curs0r_oob_st4ck_r0p_f93cff54}`

```python
for idx in (BIN_LEAK_IDX, LIBC_LEAK_IDX):
       prog += LOAD_IMM(0, idx)
       prog += LOAD_IND(1, 0)
       prog += PRINT(1)
```

## Verified Flag
```text
BYPASS_CTF{ink_vm_r4w_curs0r_oob_st4ck_r0p_f93cff54}
```

## Takeaway
Deterministic verification across all PWN stages recovered Cuttlefish.
