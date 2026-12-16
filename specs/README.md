# Kitsune Specs (Wall A → Wall B)

Objective specification for a clean-room implementation. It contains no copyright notices, license text, original source fragments, comments, or kernel-internal function names.
Only numbers, struct layouts, constants, and return-value conventions are described.

## Provenance split

- **Measured**: binary analysis of `dyld_shared_cache_arm64e` (macOS 27.3 / 26C62 / Mac15,12 / arm64e)
- **Defined**: extracted from the headers and kernel sources under `xnu-src/` (no code transcription, values and rules only)

## Target artifact

- Cache UUID: E5C038AD-820A-3CD0-B4AC-962803B1EDB0
- Arch: AARCH64 arm64e (cputype 0x0100000c, cpusubtype 0x80000002)
- Images: 4141 / SubCaches: 81
- Shared region: 0x180000000 .. 0x34C604000 (7GB)

## Files

| file | contents |
|---|---|
| 00_artifact_metadata.jsonl | cache provenance and basic parameters |
| 10_syscall_abi.jsonl | BSD syscall ABI (registers, svc, return value, error detection) |
| 11_errno_convention.jsonl | errno conversion rules (-1 return, C flag) |
| 20_macho_segments.jsonl | LC_SEGMENT_64 layout of the principal images |
| 21_image_headers.jsonl | image headers (command count, flags) |
| abi_structs.jsonl | offsets of basic ABI structs (stat64 / iovec / timespec etc.) |
| arm64_mmu_exceptions.jsonl | page table descriptors, TCR/MAIR/TTBR, exception vectors, ESR, saved-state frame |
| bsd_syscalls.jsonl | number, arguments and return value of the principal BSD syscalls (excerpt) |
| bsd_syscalls_extended.jsonl | all syscalls 0–557 / full errno table / open and mmap flags / ioctl encoding / syscall ABI details / sysctl MIB, name walking and error rules / kdebug stub tolerance / csops and csr |
| dyld_runtime_abi.jsonl | dyld launch ABI (stack build order, apple[] keys and string encoding, entry registers, LC_UNIXTHREAD/LC_MAIN contract, commpage, shared region) |
| mach_ipc_vm.jsonl | Mach port rights, msgh_bits, descriptor layouts, VM operations |
| mach_traps.jsonl | Mach traps (negative svc): svc routing, table descriptor semantics, numbers and argument register assignment (including kernelrpc) |
| macho_loader.jsonl | Mach-O 64-bit headers, load commands, chained fixups, thread state |
| SPEC_syscall_abi.md | prose specification of the ABI |

## Constraints

- Syscall numbers and struct offsets that cannot be settled from the dyld cache are taken from the definitions under `xnu-src/`. Where measurement and definition disagree, measurement wins and the difference is recorded in the affected record.
- Values that were not measured are marked "unobserved". No guessed values are recorded.
- The stack layout, apple[] keys and sysctl MIBs in `dyld_runtime_abi.jsonl` come from the definitions (`xnu-src/`); they have not been cross-checked against a real process stack dump.
