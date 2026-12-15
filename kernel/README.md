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

### Milestone 2C — multi-segment + chained fixups + VM syscalls

| Area | Files | Spec source |
|---|---|---|
| Bitmap frame allocator (contiguous alloc/free), TLB maintenance, permission rewrite | `src/mm/paging.rs` | `page_descriptor_bits`, `tt_geometry` |
| VMA table (placement, overlap, split/trim, max_prot) | `src/mm/vma.rs` | `mach_ipc_vm` (`vm_prot_t`, `vm_inherit_t`) |
| `map_anon` / `unmap` / `protect` core, user memory access | `src/mm/vm.rs` | `mach_ipc_vm` (`mach_vm_*` semantics) |
| `mmap` #197, `munmap` #73, `mprotect` #74 | `src/syscall/bsd.rs` | `bsd_syscalls`, `bsd_syscalls_extended` (`mmap_prot_and_flags`) |
| `mach_vm_allocate`/`_deallocate`/`_protect` + Mach trap reply framing | `src/syscall/mach_vm.rs`, `src/syscall/mach.rs` | `mach_ipc_vm`, `mach_traps` |
| `LC_DYLD_CHAINED_FIXUPS` resolver (all documented pointer formats) | `src/macho/fixups.rs` | `macho_loader` (`dyld_chained_*`) |
| Multi-segment loader, ASLR slide, `__DATA_CONST` RO, initial stack | `src/exec/mod.rs` | `macho_loader` (`segment_mapping`, `initial_process_stack`) |
| EL0 syscall stub page (`_write`, `_exit`, `_strlen`, `___stack_chk_fail`) | `src/exec/stubs.rs` | `10_syscall_abi` |
| Five-segment `MH_EXECUTE` with fixups, generated at build time | `build.rs` | `macho_loader` |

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

## Milestone 2C result

On top of 2A, the kernel now owns a real user address space:

* **Frame allocator** – a bitmap allocator over a 4 MiB pool supports contiguous
  multi-page reservations (`alloc_pages`) and release (`free_pages`), so
  `munmap`/`mach_vm_deallocate` really return frames to the pool.
* **VMA bookkeeping** – `src/mm/vma.rs` tracks every region (image segments,
  stub page, stack, anonymous mappings) with its protection and maximum
  protection, providing first-fit placement, overlap rejection and split/trim on
  teardown.
* **VM operations** – `src/mm/vm.rs` implements map/unmap/protect, including the
  `tlbi vaae1is` + `dsb ish` + `isb` sequence for every permission change.
* **BSD VM syscalls** – `mmap` #197 (`MAP_ANON`/`MAP_PRIVATE`/`MAP_FIXED`,
  `PROT_READ`/`PROT_WRITE`/`PROT_EXEC`), `munmap` #73, `mprotect` #74.
* **Mach VM** – `mach_vm_allocate`/`mach_vm_deallocate`/`mach_vm_protect`
  returning `kern_return_t`, plus a Mach-trap request/reply framing reached
  through `mach_msg_trap` (-31) and `mach_msg2_trap` (-47). The specs fix the
  call semantics and result codes but not MIG message IDs, so the routine table
  is kernel-private (documented in `src/syscall/mach_vm.rs`).
* **Multi-segment loader** – `__PAGEZERO` is reserved as a guard, `__TEXT` is
  r-x, `__DATA_CONST` is mapped rw and demoted to r-- after relocation,
  `__DATA` is rw with its `filesize..vmsize` tail zero-filled, `__LINKEDIT` is
  r--. Every segment lands at `vmaddr + slide` for any in-window load base.
* **Chained fixups** – `src/macho/fixups.rs` walks
  `dyld_chained_starts_in_image` → per-segment `dyld_chained_starts_in_segment`
  → page chains, decoding `DYLD_CHAINED_PTR_ARM64E` (plus `_USERLAND`,
  `_USERLAND24`, `_SHARED_CACHE`) and `DYLD_CHAINED_PTR_64`/`_64_OFFSET`,
  applying rebases (`slide` or image-base relative) and binds from the
  `DYLD_CHAINED_IMPORT` table.
* **Stub symbols** – `src/exec/stubs.rs` maps one r-x page of EL0 trampolines
  (`_write`, `_exit`, `_strlen`, `___stack_chk_fail`) at 0x1380_0000 and binds
  imports to them; unknown imports bind to an `unresolved` handler.

### Embedded test binary

`build.rs` synthesises a positional-independent `MH_EXECUTE` with five segments
and an `LC_DYLD_CHAINED_FIXUPS` blob (no external assembler needed; the
instruction words were produced with `llvm-mc` and are verified by re-parsing
the image at build time). At EL0 it:

1. reads the rebased message pointer from `__DATA_CONST` (arm64e format),
2. calls the bound `_strlen` stub to size the message,
3. `mmap`s 4 KiB of anonymous RW memory,
4. copies the message into the mapping and on into the `__DATA` bss buffer
   reached through the `DYLD_CHAINED_PTR_64_OFFSET` rebase, comparing both,
5. `write`s it with the bound `_write` stub,
6. `mprotect`s the mapping to read-only,
7. `exit(0)`.

The kernel runs it twice — once at an ASLR-chosen base, once at a forced base —
so the slide-application path is exercised both ways.

Expected (abridged) serial output:

```text
> mm: frame pool 1024 pages (4 MiB), 1024 free
---------------------------------------------
[mach] mach_vm_allocate(size=8192, anywhere) -> kr=0 addr=0x10000000
[mach] mach_vm_protect(RO) -> kr=0 leaf(ap=3, uxn=true)
[mach] mach_msg(allocate via trap) -> rc=0 kr=0 addr=0x10002000
[mach] error paths: allocate(anywhere) kr=0 @0x10000000, allocate(fixed, busy) kr=3 (NO_SPACE=3), ...
[syscall] BSD virtual-memory handlers (#197/#74/#73)
[syscall] mmap(hint=0x0, len=8192, prot=rw-, flags=0x1002) -> 0x10000000
[syscall] munmap(addr=0x10000000, len=8192) -> 0
[syscall] -> x0=0 frames 2 -> 0 carry=false
[syscall] double munmap -> x0=22 (EINVAL=22) carry=true
[syscall] VM handler self-test: PASS

[exec] loading embedded Mach-O test program (5 segments) ...
> exec: __PAGEZERO     vmaddr 0x0..0x100000000 guard (reserved, not mapped)
> exec: __TEXT         [0x11700000..0x11702000) r-x file=0x0+0x1838 (bss zero-filled)
> exec: __DATA_CONST   [0x11702000..0x11703000) rw- file=0x2000+0x18 (bss zero-filled)
> exec: __DATA         [0x11703000..0x11705000) rw- file=0x3000+0x10 (bss zero-filled)
> exec: __LINKEDIT     [0x11705000..0x11706000) r-- file=0x4000+0x7f (bss zero-filled)
> exec: stubs          [0x13800000..0x13801000) r-x (1 page, 4 symbol(s))
> exec: bind _write -> 0x13800000 (user stub)
> exec: bind _strlen -> 0x13800040 (user stub)
> exec: fixups applied: 2 page chain(s), 2 rebase(s), 2 bind(s), 0 unresolved
> exec: __DATA_CONST -> r-- after relocation [0x11702000..0x11703000)
[syscall] mmap(hint=0x0, len=4096, prot=rw-, flags=0x1002) -> 0x10000000
Hello from Kitsune EL0 (segments+chained fixups)!
[syscall] mprotect(addr=0x10000000, len=4096, prot=r--) -> 0
[syscall] exit(status=0) — returning to kernel.
...
[exec] aslr : exit=0 base=0x11700000 slide=-4002414592 segments=5 pages=7 rebase=2 bind=2 (OK )
[exec] fixed: exit=0 base=0x10000000 slide=-4026531840 segments=5 pages=7 rebase=2 bind=2 (OK )
[exec] MILESTONE 2C: PASS
```

`slide` is signed: the user window (0x1000_0000) sits below the image's preferred
`__TEXT` address (0x1_0000_0000), so the slide is a large negative offset and
`vmaddr + slide` wraps into the window.

## Notes / scope

* The specs state syscall *handler bodies* and the number→handler mapping live in
  the kernel and are not derivable from the dyld cache. This build supplies the
  full number→name/arity/noreturn tables plus a handler-hook registry.
* The chained-fixup resolver follows the arm64e bitfields from
  `macho_loader.jsonl` exactly. For the two plain 64-bit formats the spec fixes
  only the format ids, so the published non-PAC field layout is used (noted in
  `src/macho/fixups.rs`).
* PAC-authenticated pointers are decoded and materialised as plain addresses:
  QEMU `cortex-a72` has no pointer authentication, and the spec's bind targets
  are ordinary stub addresses.
* Pages whose `page_start` entry has the `START_MULTI` bit (shared-cache
  multi-start) are counted and skipped; no image this kernel loads produces
  them.
* Single core, no preemption, one user address space at a time. Frames of a
  previous user image are not reclaimed when a new image is loaded.

## Licence

MIT OR Apache-2.0 (original implementation).
