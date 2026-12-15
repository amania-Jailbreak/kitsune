# Kitsune Kernel

A freestanding `#![no_std]` Rust kernel for `aarch64-unknown-none`, built
against the specifications in `../specs/`.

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

### Milestone 2B — loadable AArch64 kernel modules (`.ko`) + Linux KPI bridge

| Area | Files | Spec source |
|---|---|---|
| Kernel-space module/heap windows (`module_alloc` equivalent), per-page permission rewrite, `ic iallu` maintenance | `src/mm/module.rs`, `src/arch/cpu.rs` | task brief (`vmalloc`/`module_alloc` semantics) |
| ELF64 `ET_REL` reader: identification check, section headers, sections, `SHT_SYMTAB`/`SHT_STRTAB`, `SHT_RELA` | `src/kmod/elf.rs` | ELF for the Arm 64-bit Architecture (AArch64) |
| Section layout, symbol resolution, relocation application, final protection | `src/kmod/loader.rs` | same |
| KPI symbol table, variadic `printk`/`_printk` formatter, `kmalloc`/`kfree`, `ioremap`, string helpers | `src/kmod/kpi.rs`, `src/kmod/kpi_printk.S` | Linux KPI names |
| Module table, `init_module`/`cleanup_module` lifecycle, rollback | `src/kmod/mod.rs` | task brief |
| Three `ET_REL` test objects generated at build time | `build.rs` | — |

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

## Milestone 2B result

The kernel can now load a relocatable AArch64 object and run its entry point in
EL1:

* **Kernel module memory** – `src/mm/module.rs` reserves two windows above the
  kernel image, `0x4100_0000..0x4200_0000` for module images and
  `0x4200_0000..0x4300_0000` for the heap. `module_alloc` takes a contiguous run
  of pool frames and maps it page-aligned; because the window sits within
  16 MiB of kernel text, a module's `R_AARCH64_CALL26` to a kernel function is
  always inside the ±128 MiB branch range. `module_protect` rewrites the leaf
  descriptors to `rw-`/`r--`/`r-x`, runs `tlbi vaae1is` per page and, for code,
  cleans the range (`dc civac`) and completes with `ic iallu` + `dsb ish` +
  `isb`.
* **ELF64 `ET_REL` loader** – `src/kmod/elf.rs` validates `ELFCLASS64`,
  `ELFDATA2LSB`, `EV_CURRENT`, `ET_REL` (1) and `EM_AARCH64` (183), then exposes
  bounds-checked access to section headers, symbols and relocation entries.
  Every malformed header shape has a dedicated error value, and the parser
  self-test corrupts one field at a time to prove it.
* **Sections and symbols** – `src/kmod/loader.rs` places every `SHF_ALLOC`
  section on its own page run (so permissions are exact, never W^X), copies
  `PROGBITS` contents, zero-fills `SHT_NOBITS` (`.bss`), and resolves symbols as
  `base + section_offset + st_value`. `SHN_UNDEF` symbols go to the KPI table;
  `SHN_ABS` values are taken verbatim.
* **Relocations** – `R_AARCH64_NONE`, `ABS64`, `ABS32`, `PREL64`, `PREL32`,
  `ADR_PREL_PG_HI21`, `ADD_ABS_LO12_NC`, `LDST8/16/32/64/128_ABS_LO12_NC`,
  `JUMP26`, `CALL26` and `MOVW_UABS_G0..G3` are applied with range, alignment
  and overflow checks; an unsupported type, an out-of-range branch or a
  mis-aligned `LDST` immediate aborts the load and releases the image.
* **Linux KPI bridge** – `src/kmod/kpi.rs` resolves `printk`/`_printk`,
  `kmalloc`/`__kmalloc`, `kzalloc`, `kcalloc`, `kfree`, `ioremap`, `iounmap`,
  `memset`, `memcpy`, `memmove`, `strlen`, `strcmp` and `__stack_chk_fail`.
  `printk` is variadic, which Rust cannot express for AAPCS64, so
  `kpi_printk.S` spills `x0..x7` and calls a Rust formatter that strips the
  `\x01` + `'0'..'7'` log-level prefix and understands `%s`, `%c`, `%d`, `%u`,
  `%x`, `%X`, `%p`, `%%` and the `l` modifier. A missing symbol aborts the load
  before any module code runs and the boot log names every missing symbol.
* **Lifecycle** – `src/kmod/mod.rs` keeps an eight-slot table
  (name, base, size, pages, entry points, state, init result). `load` calls
  `init_module` (or the `.init.text` head when the symbol is absent) and rolls
  the image back — frames released, slot cleared — for any non-zero result.
  `unload` calls `cleanup_module`, then releases the mapping.

### Embedded test objects

`build.rs` synthesises three objects; the instruction words were produced with
`llvm-mc -triple=aarch64-none-elf` and every relocation site is re-checked at
build time (offsets inside the target section, immediate fields still zeroed).

| Object | Purpose |
|---|---|
| `kmod_demo.ko` | `.init.text`/`.exit.text`/`.rodata`/`.data`/`.bss`/`.modinfo`; 34 + 5 + 3 relocations covering `ADRP` + `ADD_ABS_LO12_NC` string references, `LDST8/16/32/64` scalar loads, `MOVW_UABS_G0..G3` address synthesis, `ABS64` pointer in `.data`, `PREL32`/`PREL64` deltas, and `CALL26` into `_printk`, `strlen`, `kmalloc`, `kfree`, `memset` |
| `kmod_fail.ko` | No `init_module` symbol, so the loader uses the `.init.text` head, which returns `-EINVAL` — exercises rollback and frame release |
| `kmod_unsym.ko` | Imports `kpi_nonexistent_helper` — the load must be refused with the name reported |

`kmod_demo.ko` also verifies its own relocations at run time: it compares the
`ADRP`+`ADD` address of `.bss` against the same address rebuilt from
`MOVW_UABS_G0..G3`, checks `.bss` is zero-filled, checks the `ABS64` pointer in
`.data` against the `ADRP`+`ADD` address of the same string, compares the
`PREL32`/`PREL64` fields with live `S - P` subtractions, and returns the
accumulator — 0 only when every check passed.

Expected (abridged) serial output:

```text
[kmod] ELF64 ET_REL loadable-module loader + Linux KPI bridge
> kmod: windows module [0x41000000..0x42000000) heap [0x42000000..0x43000000) mapped 0p/0p
[kmod] kpi selftest: 15 symbol(s), heap 0p -> 0p (kmalloc/kfree balanced), formatter OK
[kmod] kpi ioremap selftest: PL011 UARTFR=0x90 via 0x42001000 (map OK, unmap OK)
[kmod] kpi printk selftest: ok=7 hex=1234 d=-42 p=0xdead0000
[kmod] unit checks: ELF header validation OK, KPI bridge OK

[kmod] loading "2b-demo" (3360 bytes)
> kmod: .init.text    [0x41000000..0x41000180) r-x   384 B
> kmod: .exit.text    [0x41001000..0x41001028) r-x    40 B
> kmod: .rodata       [0x41002000..0x4100207c) r--   124 B
> kmod: .data         [0x41003000..0x41003020) rw-    32 B
> kmod: .bss          [0x41004000..0x41004020) rw-    32 B (zfilled)
> kmod: .modinfo      [0x41005000..0x41005019) r--    25 B
> kmod: modinfo      license=MIT name=2b-demo
> kmod: bind _printk    -> 0x4008087c (kpi)
> kmod: bind kmalloc    -> 0x400895b4 (kpi)
> kmod: .rela.init.text    -> .init.text  34 relocation(s)
> kmod: .rela.exit.text    -> .exit.text  5 relocation(s)
> kmod: .rela.data         -> .data       3 relocation(s)
> kmod: image 0x41000000..0x41006000 6 section(s), 6 page(s), 42 reloc(s), 22 symbol(s), 5 import(s)
> kmod: init init_module 0x41000000 (symbol), cleanup cleanup_module 0x41001000 (symbol)
kmod: 2b-demo initialized (5 checks)
kmod: word=123456789abcdef magic=deadbeef bss=0x41004000
[kmod] "2b-demo" is live in slot 0 (1 module(s) loaded)
[kmod] unloading "2b-demo" (6 page(s))
kmod: 2b-demo unloaded
[kmod] frames 24 -> 24 (module window released OK), 0 live
[kmod] init_module("2b-fail") returned -22 (errno 22), rolling back
[kmod] negative-return test: init returned -22 (EINVAL), rollback clean, frames 24 -> 24
> kmod: missing symbol: kpi_nonexistent_helper
[kmod] unresolved-symbol test: load refused, frames released: OK
[kmod] MILESTONE 2B: PASS
```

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
* Module sections are page-aligned one per run, so permissions are exact at the
  cost of padding; the module and heap windows are bump-allocated and never
  reuse released virtual space. `SHN_COMMON`, compressed sections and
  relocation types outside the supported set are rejected rather than guessed.
* Variadic `printk` forwards the integer argument registers only: floating-point
  varargs are not passed through, and width/precision modifiers are accepted
  but ignored.

## Licence

MIT OR Apache-2.0 (original implementation).
