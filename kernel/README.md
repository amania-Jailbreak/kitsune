# Kitsune Kernel — clean-room aarch64 foundation

A freestanding `#![no_std]` Rust kernel foundation for `aarch64-unknown-none`,
implemented **only** from the objective specifications in `../specs/`.

## What is implemented

| Area | Files | Spec source |
|---|---|---|
| Bootstrap (`_start`, stack, BSS clear, VBAR_EL1) | `src/boot/start.S`, `src/boot/start.rs` | `arm64_mmu_exceptions.jsonl` |
| EL1 exception vector table (16 entries × 128 B) + frame save | `src/arch/vectors.S`, `src/arch/vectors.rs` | `exception_vector`, `arm_saved_state64` |
| PL011 UART (0x0900_0000) serial driver | `src/drivers/pl011.rs`, `src/drivers/uart.rs` | task brief |
| ESR_EL1 decoding / register-frame dump | `src/exception/{mod,esr}.rs` | `esr_ec_encodings` |
| ABI `#[repr(C)]` structs (with offset asserts) | `src/abi/structs.rs` | `abi_structs`, `macho_loader`, `mach_ipc_vm` |
| Constants (LC_*, MH_*, vm_prot, msgh_bits, errno…) | `src/abi/constants.rs`, `src/abi/errno.rs` | spec tables |
| BSD/Mach syscall & trap dispatch tables | `src/abi/dispatch.rs` | `bsd_syscalls_extended`, `mach_traps` |
| Syscall dispatcher (x16≥0 BSD / x16<0 Mach) | `src/syscall/{mod,bsd,mach}.rs` | `10_syscall_abi`, `11_errno_convention` |
| Mach-O 64-bit header/segment parser skeleton | `src/macho/mod.rs` | `macho_loader`, `21_image_headers` |

### Milestone 2A — MMU, EL0 and user-mode Mach-O execution

| Area | Files | Spec source |
|---|---|---|
| 4 KB-granule page tables (L0–L3), static page pool, MAIR/TCR/TTBR + MMU enable | `src/mm/{desc,paging}.rs` | `tt_geometry`, `page_descriptor_bits`, `table_descriptor_bits`, `mair_el1`, `tcr_el1` |
| User-pointer validation / safe copy (`EFAULT` on bad pointers) | `src/mm/uaccess.rs` | `10_syscall_abi` |
| EL0 ↔ EL1 transition (`enter_user`), SP_EL0/SP_EL1 handling, exit longjmp | `src/arch/{enter_user.S,vectors.S,vectors.rs}` | `exception_vector`, `arm_saved_state64` |
| Mach-O `MH_EXECUTE` loader (segments → user pages by `initprot`), `LC_MAIN` entry, initial stack | `src/exec/mod.rs` | `macho_loader` (`initial_process_stack`) |
| `write`/`exit`/`getpid`/`issetugid`+ inquiry syscalls, carry-flag ABI | `src/syscall/bsd.rs` | `10_syscall_abi`, `11_errno_convention` |
| Embedded minimal arm64 `MH_EXECUTE` test binary generator | `build.rs` | `macho_loader` |

## Layout guarantees

Every ABI struct carries `const _: () = assert!(...)` checks pinning its size,
alignment and documented field offsets, so a layout regression fails the build.

## Build

```sh
cargo build --release
```

Config lives in `.cargo/config.toml` (`target = "aarch64-unknown-none"`,
`linker = rust-lld`, `-T kernel.ld`). The image is linked at **0x4008_0000**
(QEMU `virt` RAM base + 0x80000) by `kernel.ld`.

## Run

```sh
qemu-system-aarch64 -machine virt -cpu cortex-a72 -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

## Milestone 2A result

Boot enables the MMU (4 KB granule, TTBR0/TTBR1, MAIR Attr0=Device-nGnRnE /
Attr1=Normal-WB, TCR T0SZ=T1SZ=16, TG0=4 KB, TG1=4 KB, IPS=40-bit), loads the
embedded arm64 Mach-O `MH_EXECUTE` image into the EL0 user window and jumps to
it with a spec-shaped initial stack (`argc`, `argv[]`+NULL, `envp[]`+NULL,
`apple[]`+NULL, string area, SP 16-byte aligned).

Expected serial output:

```text
> mm: MAIR_EL1=0x4400 (Attr0=Device-nGnRnE, Attr1=Normal-WB)
> mm: TCR_EL1=0x280103510 (T0SZ=16 T1SZ=16 TG0=0 TG1=2 IPS=2)
> mm: TTBR0_EL1=0x40095000 TTBR1_EL1=0x40096000 SCTLR_EL1.M=1
> exec: mapped 1 user pages, entry=0x10000080, sp=0x13ffff80
Hello from Kitsune EL0!
[syscall] exit(status=42) — returning to kernel.
[exec] EL0 program exited with status 42 (EXPECTED).
[exec] MILESTONE 2A: PASS
```

The user program issues `write(1, "Hello from Kitsune EL0!\n", 24)` and
`exit(42)` through `svc #0x80` with `x16` as the selector; the kernel validates
the user buffer, emits it on the PL011, returns 24 in `x0` with C clear, then
honours `exit(42)` by longjmp'ing back to the kernel launcher.

Expected (abridged) serial output:

```
==============================================
  Kitsune kernel v0.1.0
  clean-room aarch64 (no_std) foundation
==============================================
> Booted at EL1 (CurrentEL)
> VBAR_EL1   = 0x0000000040080800
> ABI: layout assertions passed.
> Mach-O: selftest parse OK, ncmds=2
> syscall: synthetic BSD getpid -> x0=1 carry=false
> syscall: synthetic BSD #999 -> x0=78 (ENOSYS=78) carry=true
> syscall: synthetic Mach task_self_trap -> x0=0x3001
> exception: triggering BRK_AARCH64 self-test ...
================ EXCEPTION ================
 kind      : Synchronous (0)
 EC        : 0x3c BRK_AARCH64
 ... full x0..x28 / pc / sp / esr / far dump ...
> exception: BRK self-test returned normally.
```

Quit QEMU with `Ctrl-A x`.

## Notes / scope

* The specs state syscall *handler bodies* and the number→handler mapping live in
  the kernel and are not derivable from the dyld cache. This build supplies the
  full number→name/arity/noreturn tables plus a handler-hook registry; only a
  small set of demo handlers (write/read/getpid/…) is registered.
* The Mach-O loader only parses and validates; it does not relocate or execute.
* Single-core, interrupts masked during bring-up; no MMU/allocator yet.

## Licence

MIT OR Apache-2.0 (original implementation).
