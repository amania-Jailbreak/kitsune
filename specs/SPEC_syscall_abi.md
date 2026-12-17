# BSD Syscall ABI (arm64e) — observed spec

Provenance: disassembly of the generic BSD syscall wrappers and the error
conversion routines in the libsystem_kernel image inside
`dyld_shared_cache_arm64e`.

## Calling convention
- The syscall number goes in **x16**. The low 32 bits of x16, read as a signed 32-bit integer, select the path: negative selects a Mach trap with index `-x16`; zero or positive selects a BSD/Unix syscall. The `svc` immediate is a fixed constant and takes no part in the decision.
- When the whole 64-bit x16 is zero, the BSD syscall number is read from **x0** instead and the arguments start at **x1**. The ordered rule and its boundary cases are in `mach_traps.jsonl`, record `svc_dispatch_order`.
- One reserved negative value, the 32-bit pattern **`0x80000000`**, is not a trap: it selects the platform entry. There the operation code travels in the low 32 bits of **x3** (2 = install the calling thread's own pointer from x0, 3 = read it into x0), the call returns to the next instruction, and it defines no error result. The record is `platform_entry`; `svc_dispatch_order` tests this value first.
- Arguments go in **x0–x7** (the generic wrapper loads x1–x7 from the caller's stack).
- The issuing instruction is **`svc #0x80`**.
- The return value is in **x0**.

## Error detection (AArch64 condition flags)
- On failure the kernel returns with the **carry (C) flag set**.
- The stub branches to the success exit when C==0 (`b.lo` +0x20):
  - success: return x0 unchanged.
  - failure: x0 holds the errno value; the stub moves to the internal error conversion routine, which **sets errno and returns -1 (`0xffffffffffffffff`)**.

## arm64e specifics
- The error-path frame is PAC-signed with **`pacibsp`** (pointer authentication).
- The error conversion routine is reached through an indirect hook table with **`blraa`** (branch with authentication) → a clean implementation must provide an equivalent indirect hook point.

## Information an implementation needs that this cache cannot supply
- The syscall number → handler table (kernel side).
- Argument types and struct layouts for each syscall (from the kernel headers).

These will be added as a separate spec once the kernel analysis is complete.
