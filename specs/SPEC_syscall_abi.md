# BSD Syscall ABI (arm64e) — observed spec

Provenance: disassembly of the generic BSD syscall wrappers and the error
conversion routines in the libsystem_kernel image inside
`dyld_shared_cache_arm64e`.

## Calling convention
- The syscall number goes in **x16**. `x16 == 0` selects the BSD/Unix syscall path (any other value means a different path, such as a Mach trap).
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
