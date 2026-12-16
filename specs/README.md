# Kitsune Specs (Wall A → Wall B)

Objective specification for a clean-room implementation. It contains no copyright notices, license text, original source fragments, comments, or kernel-internal function names.
Only numbers, struct layouts, constants, and return-value conventions are described.

## Provenance split

- **Measured**: binary analysis of `dyld_shared_cache_arm64e` (macOS 27.3 / 26C62 / Mac15,12 / arm64e)
- **Defined**: extracted from the headers and kernel sources under `xnu-src/` (no code transcription, values and rules only)
- **Architecture**: taken from the Arm architecture reference documentation (DDI0487 / DDI0602) and its release pseudocode; instruction encodings re-checked with an independent assembler and disassembler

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
| arm64_cpa_emulation.jsonl | FEAT_CPA instruction group (ADDPT / SUBPT / MADDPT / MSUBPT): encodings and masks, operand and stack-pointer rules, the pointer check and the policy bit that enables it, undefined-instruction condition when the feature is absent, required behaviour of a system without the feature, deterministic test vectors |
| arm64_mmu_exceptions.jsonl | page table descriptors, TCR/MAIR/TTBR, exception vectors, ESR, saved-state frame |
| arm64_pauth_lr_emulation.jsonl | FEAT_PAuth_LR instruction group: encodings and masks, operand and immediate rules, architectural effects, undefined-instruction condition when the feature is absent, required behaviour of a system without the feature |
| arm64_undefined_insn_emulation.jsonl | EL0 undefined-instruction (EC 0) path: gate conditions, ordered dispatch table, three implementation-defined system register encodings with their zero/ignore policy, the tag change group that must stay fatal, recovery rules, test vectors |
| bsd_syscalls.jsonl | number, arguments and return value of the principal BSD syscalls (excerpt) |
| bsd_syscalls_extended.jsonl | all syscalls 0–557 / full errno table / open and mmap flags / ioctl encoding / syscall ABI details / sysctl MIB, name walking and error rules / kdebug stub tolerance / csops and csr |
| dyld_runtime_abi.jsonl | dyld launch ABI (stack build order, apple[] keys and string encoding, entry registers, LC_UNIXTHREAD/LC_MAIN contract, both fixed commpage pages, shared region) |
| mach_ipc_vm.jsonl | Mach port rights, msgh_bits, descriptor layouts, VM operations |
| mach_traps.jsonl | Mach traps (negative svc): svc routing and dispatch order taken from x16, return convention, table descriptor semantics, numbers and argument register assignment (including kernelrpc) |
| macho_loader.jsonl | Mach-O 64-bit headers, load commands, chained fixups, thread state |
| SPEC_syscall_abi.md | prose specification of the ABI |

## Constraints

- Syscall numbers and struct offsets that cannot be settled from the dyld cache are taken from the definitions under `xnu-src/`. Where measurement and definition disagree, measurement wins and the difference is recorded in the affected record.
- Values that were not measured are marked "unobserved". No guessed values are recorded.
- The stack layout, apple[] keys and sysctl MIBs in `dyld_runtime_abi.jsonl` come from the definitions (`xnu-src/`); they have not been cross-checked against a real process stack dump.
- `arm64_pauth_lr_emulation.jsonl` describes the instruction set only: no offsets, addresses or other properties of a shipped binary are used. Its degradation rules state what a system without the feature must do, not what the hardware does, because the hardware reports these words as an undefined instruction.
- `arm64_cpa_emulation.jsonl` and `arm64_undefined_insn_emulation.jsonl` follow the same rule: encodings, masks and semantics come from the architecture documentation and were re-checked with an independent assembler and disassembler. Neither file records counts, addresses or guard conditions taken from a program.
- The tag change group (TCHANGEF / TCHANGEB) is specified as **not emulated**. The undefined-instruction exception is kept, because no architectural effect for the group is transcribed here and a guessed effect on a live pointer is worse than stopping. If a system later needs it, it is a new finding, not a widening of an existing mask.
- The zero/ignore policy for the three listed system register encodings is a design choice, not an architecture requirement: the architecture leaves those encodings UNKNOWN. The choice exists so that feature detection observes the feature as absent.
- `mach_traps.jsonl` states the svc routing as an ordered decision on the trap number carried in **x16**. The svc immediate is a fixed constant (`0x80`) and is not part of the decision; an implementation that reads the number out of the immediate routes a negative Mach trap number into the BSD path, where the same value is a large unsigned syscall number.
- `dyld_runtime_abi.jsonl` names **two** fixed user pages, not one: `0x0000000FFFFFC000` (first, also named `commpage_base`) and `0x0000000FFFFF4000` (second, also named `commpage_ro_base`). The second page carries the user and kernel page shift fields. A system that provides a single physical page must map that page at both addresses, because a consumer reads those fields from the second address with no fallback.
