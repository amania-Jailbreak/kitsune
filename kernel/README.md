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
| EL0 architectural controls (`CPACR_EL1.FPEN`, `CNTKCTL_EL1.EL0PCTEN|EL0VCTEN`, `SCTLR_EL1.DZE|UCT`) | `src/arch/cpu.rs`, `src/boot/start.S` | ARMv8-A system-register definitions |
| `FEAT_PAuth` / `FEAT_BTI` detection and EL0 opt-in (five 128-bit keys, `SCTLR_EL1.EnIA|EnIB|EnDA|EnDB`, `SCTLR_EL1.BT0`) | `src/arch/cpu.rs` | ARMv8.3-A / ARMv8.5-A system-register definitions |
| `FEAT_PAuth_LR` degradation: the six link-register forms degrade to a no-op / return-to-`X30` instead of ending an EL0 context | `src/exception/pauth_lr.rs`, `src/exec/pauth_lr_run.rs` | `arm64_pauth_lr_emulation.jsonl` |
| `EC 0` dispatch: `FEAT_CPA` `ADDPT`/`SUBPT`/`MADDPT`/`MSUBPT` and three undecoded system-register encodings, emulated at EL0 | `src/exception/{undefined,cpa}.rs`, `src/exec/undefined_run.rs` | `arm64_undefined_insn_emulation.jsonl`, `arm64_cpa_emulation.jsonl` |
| ABI `#[repr(C)]` structs (with offset asserts) | `src/abi/structs.rs` | `abi_structs`, `macho_loader`, `mach_ipc_vm` |
| Constants (LC_*, MH_*, vm_prot, msgh_bits, errno…) | `src/abi/constants.rs`, `src/abi/errno.rs` | spec tables |
| BSD/Mach syscall & trap dispatch tables | `src/abi/dispatch.rs` | `bsd_syscalls_extended`, `mach_traps` |
| Syscall dispatcher: the trap number in **`x16`** selects BSD or Mach (the `svc` immediate is never read) | `src/syscall/{mod,bsd,mach}.rs` | `10_syscall_abi`, `11_errno_convention`, `mach_traps` (`svc_routing`, `svc_dispatch_order`) |
| Mach-O 64-bit header/segment parser skeleton | `src/macho/mod.rs` | `macho_loader`, `21_image_headers` |
| External payload VFS + auto-boot trace (`KITSUNE_PAYLOAD_DIR`) | `build.rs`, `src/exec/{payload,payload_run}.rs`, `src/syscall/{vfs,trace}.rs` | `dyld_runtime_abi`, `macho_loader`, `bsd_syscalls_extended`, `mach_traps` |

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

### Milestone 3A — universal Mach-O, dynamic-linker load and the `dyld` launch ABI

| Area | Files | Spec source |
|---|---|---|
| Universal container reader: big-endian magic, `fat_arch` / `fat_arch_64` tables, bounds-checked slices, arm64 selection that prefers a non-`arm64e` slice | `src/macho/fat.rs` | `macho_loader` (`cputype_constants`, `cpusubtype_constants`); container layout defined by `build.rs` |
| `LC_LOAD_DYLINKER` / `LC_ID_DYLINKER` names, `LC_UNIXTHREAD` thread-state entry, `LC_MAIN` entry | `src/macho/mod.rs`, `src/abi/structs.rs` | `dylinker_command`, `thread_command`, `thread_state_flavor`, `entry_point_command` |
| Image mapping at an explicit base (`vmaddr + slide`), shared by the 2C and linker paths | `src/exec/mod.rs` | `segment_command_64.segment_mapping`, `initial_process_stack` |
| Linker load, initial stack, traced bootstrap run | `src/exec/dyld.rs`, `src/exec/stack.rs` | `initial_stack_layout`, `apple_vector`, `apple_vector_rules`, `exec_stack_build`, `stack_alignment_rule`, `entry_transfer` |
| Chained-fixups *inspection* (never applied on the linker path) | `src/macho/fixups.rs` (`inspect`) | `dyld_runtime_abi.chained_fixups_apply` |
| `svc` selector decoding on the low 32 bits of `x16` (signed), `ENOSYS`/`KERN_INVALID_ARGUMENT` for empty slots | `src/syscall/mod.rs` | `mach_trap_dispatch`, `svc_dispatch_order`, `syscall_error_rules` |
| Trace of every BSD/Mach call (number, `x0..x5`, caller `image+offset`) | `src/syscall/trace.rs`, `src/exec/images.rs` | task brief |
| Bootstrap syscalls: `sysctl`/`sysctlbyname` over the spec MIB tree, `csops`, `open`/`pread`/`fstat64`/`close`/`fcntl` on an embedded file table, `kdebug_trace`, `getentropy` | `src/syscall/dyld_init.rs`, `src/syscall/vfs.rs` | `sysctl_mib`, `sysctl_resolution`, `csops_ops`, `cs_status_flags`, `kdebug_contract`, `bsd_syscalls_extended` |
| Mach traps: port traps 26/27/28/29/50, kernel RPC VM traps 10/12/14, port allocate/deallocate | `src/syscall/dyld_init.rs` | `mach_traps` descriptor table, `mach_ipc_vm` results |
| Port-name namespace: finite name table, bounded port-object supply, per-thread special reply port limit; a port-returning trap reports a failure as `0` in `x0` and a status trap as a non-zero `kern_return_t` | `src/syscall/ports.rs` | `mach_trap_return.trap_return_convention.failure_conditions`, `trap_table_entry_semantics.returns_port_failure`, `mach_ipc_vm.port_namespace` |
| Universal containers + `MH_EXECUTE` / `MH_DYLINKER` images generated at build time | `build.rs` | — |

### Milestone 3B — 48-bit user space, commpage and the `dyld` bootstrap surface

| Area | Files | Spec source |
|---|---|---|
| Full TTBR0 48-bit user window (`0x1_0000_0000..0x1_0000_0000_0000`) with L1/L2/L3 tables allocated and released on demand (bitmap table allocator) | `src/mm/paging.rs` | `tt_geometry`, `table_descriptor_bits` |
| Leak-free teardown: every EL0 leaf frame and every emptied page table returns to the pool | `src/mm/paging.rs` (`release_user_space`, `prune_tables`), `src/exec/mod.rs` (`release_address_space`) | `tt_geometry` |
| `__PAGEZERO` as a frame-less reserved range (`VMA` kind `guard`), access traps as `DABORT_EL0` | `src/exec/mod.rs`, `src/mm/vma.rs` | `segment_mapping`, `esr_ec_encodings` |
| Commpage at the fixed VA `0xf_ffff_c000`: dedicated frames, spec field layout, `r--` for EL0 (`AP=0b11`, `UXN` set) | `src/mm/commpage.rs`, `build.rs` (generated `commpage_spec.rs`) | `commpage_base`, all 23 `commpage_field` records |
| Second fixed page at `0xf_ffff_4000`: EL0 read-only and execute-never (`AP=0b11`, `UXN` set), so an EL0 write or fetch is a level-3 permission fault and not a translation fault | `src/mm/commpage.rs` | `commpage_ro_base`, `commpage_ro_field`, `commpage_ro_rules.second_page_contract` |
| Two-page content contract: one computation per field during boot, copied into the second frame before either page is mapped for EL0, then never written again; the kernel write path refuses the window, and `install` reads the four published ranges back through both mappings and fails if they differ | `src/mm/commpage.rs`, `src/mm/vm.rs` (`write_user`) | `second_page_contract.two_page_content_contract` (`equal_bytes`, `write_model`) |
| Reserved window `0xf_ffff_0000..0x1_0000_0000` (four 16 KiB pages): every release, remap, protection downgrade, maximum-protection widening and fixed-address allocation that names it is refused at the point of the request, with the status of its class (VM 1/2/3, BSD 22/13/12); a request for the protection a page already has succeeds and changes nothing | `src/mm/commpage.rs` (`Refusal`, `Window`), `src/mm/vm.rs`, `src/mm/vma.rs`, `src/syscall/{bsd,mach_vm}.rs` | `commpage_ro_rules.second_page_contract.guard_region` (`guard_region.window`, `automatic_allocation`), `fixed_address_request_rule` (`covered_requests`, `error_convention`) |
| `pfz=0x0` in `apple[]` indicates the optional executable commpage text is absent | `src/exec/stack.rs`, `src/exec/dyld.rs`, `src/exec/milestone3b.rs` | `apple_vector` (order 1) |
| Recoverable EL0 abort probe (records `ESR`/`FAR`/`ELR`, resumes at `PC+4`, bounded) | `src/exception/mod.rs`, `src/exception/esr.rs` | `esr_ec_encodings` (+ the architected lower-EL abort encodings) |
| `shared_region_check_np` 294 with `EINVAL`/`ENOMEM` fallback semantics and both sentinel arguments | `src/syscall/dyld_init.rs` | `syscall_abi` 294 |
| `csops` 169 / `csops_audittoken` 170 for every defined op, with the exact/minimum buffer rules | `src/syscall/dyld_init.rs` | `csops_ops`, `csops_buffer`, `cs_status_flags`, `csops_rules` |
| `csrctl` 483, `kdebug` family 177–180, `getpid`/`getuid`/`geteuid`/`getgid`/`getegid`/`issetugid`/`thread_selfid`/`bsdthread_register` | `src/syscall/dyld_init.rs` | `syscall_abi`, `kdebug_contract` |
| Path tracing on every file lookup (`open`/`stat`/`fstatat`/`getattrlist`), then `ENOENT` | `src/syscall/dyld_init.rs`, `src/syscall/vfs.rs` | `syscall_error_rules` |
| Mach traps 15/31/32/47 added; the full 15-entry descriptor table names every trap in the trace | `src/syscall/dyld_init.rs`, `src/abi/dispatch.rs` | `mach_trap_descriptor.trap_table_entry_semantics` |
| 3B run: layout, commpage read-back, permission faults on both data-page fetches (CPX-1/2), absent-text launch string (CPX-3), refusal of every window request class, `__PAGEZERO` fault, leak check | `src/exec/milestone3b.rs` | — |

The commpage base, its page size and all 23 field offsets are **generated** from
`specs/dyld_runtime_abi.jsonl` by `build.rs` into `$OUT_DIR/commpage_spec.rs`; the
kernel source contains no transcribed copy of them, and the build fails if a
record disappears.

### The two fixed pages and the reserved window

`specs/dyld_runtime_abi.jsonl` names **two** fixed user pages, not one:

| page | address | protection for EL0 | what it carries |
|---|---|---|---|
| `commpage_base` | `0xf_ffff_c000` (16 KiB) | `r--`, execute-never | the commpage field layout; no executable text installed |
| `commpage_ro_base` | `0xf_ffff_4000` (16 KiB) | `r--`, execute-never | the fields a consumer reads with no fallback: `+0x024`, `+0x025`, `+0x037`, `+0x084` |

Both pages are installed by `mm::commpage::install`, and the four 16 KiB pages
around and between them are the reserved window
`0xf_ffff_0000..0x1_0000_0000` of
`commpage_ro_rules.second_page_contract.guard_region`. The window is refused to
**every** user request, and the refusal is decided on the range *before* any
mapping work — a release, a remap, a protection downgrade or a fixed-address
allocation all reach the published pages with no fixed-address allocation
involved, and any of them removes a page or its read permission
(`fixed_address_request_rule.insufficient`). The status of a refusal is the one
its class carries:

| request class | VM layer | BSD layer |
|---|---|---|
| release / unmap / replacement of the mapping | `1` (`INVALID_ADDRESS`) | `22` and carry set |
| protection change that adds write or execute, removes read, or widens the maximum protection | `2` (`PROTECTION_FAILURE`) | `13` and carry set |
| allocation or mapping at a fixed address inside the window | `3` (`NO_SPACE`) | `12` and carry set |
| protection change that asks for the protection the page already has | `0` | `0` |

A partial overlap is refused in full. An allocation that lets the kernel choose
the address never returns one inside the window (`vma::find_free` skips it
explicitly, and `map_anon` re-checks the chosen base). A refused request leaves
both pages mapped, readable and equal — milestone 3B performs the whole set of
requests *before* its EL0 program reads either page, so the read that follows is
the evidence.

The two pages publish equal bytes because they are written once: `install` fills
the first frame with one computation per field, copies that 4 KiB frame into the
second page's frame before either page is mapped for EL0, then reads the four
published ranges back through both mappings and fails the install if they
differ. Nothing writes a published byte afterwards: `vm::write_user` and
`vm::write_user_u64` refuse the window, which is what turns "no kernel path
changes a published byte after boot"
(`two_page_content_contract.write_model`) into a property of the code rather
than a convention. The bytes outside the published ranges are left equal by that
copy but are not constrained by the record.

### SVC routing: the number is in `x16`

The path a call takes is decided by the low 32 bits of **`x16`**, read as a
signed integer (`mach_trap_dispatch/svc_dispatch_order`): platform entry first,
then `-3` and `-4` before the table, then any other negative value as a Mach trap
index, then the BSD path with the number in the low 16 bits of `x16` (or of `x0`
when the whole 64-bit `x16` is zero). The `svc` immediate is a fixed constant of
the calling convention and takes no part in the decision, which
`svc_run` forces at two levels: the router self-test evaluates the
specification's own vectors, and `immediate_invariance` runs the same `x16` under
the immediates `0x80` / `0x8F` / `0x1F3` / `0x7F` / `0xFFFF` / `0x0000` through
the entry the vector code uses and requires one observation (path, index, `x0`,
whether the context resumes) from each pair. The pairs are generated from the
record by `build.rs`.

### Ordinary process identity

The single ordinary task has PID 101, the deterministic identity specified by
`30_report_and_exit.jsonl/process_identity/ordinary_task_identity`. PID 0 is
reserved for kernel use or the selectors defined by individual calls. PID 1
is reserved for a system-initialization task, which this model has not created.
The generated identity is shared by both BSD selector forms, both M1 threads,
the self-signal and code-status target checks, and completion records.

The M1 EL0 program reports PID-1, PID-2 and PID-3 for direct and indirect
`getpid`, the child identity and positive-target signal-0 checks. The report
contract reports PID-4 and PID-5 for `csops` and `csops_audittoken`, and PID-6
for selective collection of the observed EL0 launch's exit word. A rejected
positive target leaves output cells untouched and the pending exit available.

### The platform entry: a served per-thread call

The value `0x80000000` in the low 32 bits of `x16` is ordered rule 1 of
`svc_dispatch_order` and is detailed by `mach_trap_dispatch/platform_entry`. It
is a per-thread control call, not a Mach trap and not a BSD syscall: the
operation code is in the **low 32 bits of `x3`** (`3` reads the calling thread's
own pointer into `x0`, `2` installs the 64 bits of `x0`, and `0`, `1` and every
other code are retired or unassigned no-ops), the entry writes `x0` for the read
only, writes no status anywhere, leaves `NZCV` alone, and **returns to the `svc`
word plus 4** on every path.

`src/syscall/platform.rs` implements it. Three decisions are worth stating:

* **The storage is `TPIDRRO_EL0` itself.** `per_thread_pointer.value` is defined
  as "the same value the thread reads through `TPIDRRO_EL0` at EL0", so the
  kernel keeps no second copy: `arch::cpu::read_tpidrro_el0` /
  `write_tpidrro_el0` are the read and the install, `arch::run_user` resets the
  register to `0` for a new thread (`initial` = 0), and a thread that installed
  nothing therefore reads `0` rather than an invented value. The register is one
  value per thread and is not part of the exception frame, which is exactly the
  scope the record asks for.
* **The install adjustment uses this kernel's own window.** A value above the
  highest address the task's address space can hold is stored as `0`, silently;
  that bound is `USER_END - 1` from `mm::paging` (the last address of the TTBR0
  48-bit range). No alignment is required and the value is never dereferenced.
* **There is no caller check.** `caller_eligibility` says the entry examines no
  credential and no attribute, and it has no channel to report a failure through,
  so an ordinary EL0 process is served exactly like any other caller. `x0` cannot
  carry a status either: it is the install operation's input.

The entry is checked twice. `syscall::platform::selftest` walks the record's own
sixteen `test_vectors` — generated by `build.rs`, so the marker, the two
operation codes and the retired set are the record's values and not constants
written next to the implementation — through `dispatch_svc` with synthetic
frames, and `exec::platform_run` drives `build.rs`'s `platform_test.bin` at EL0:
read / install / no-op, a code carried only in the upper half of `x3`, the three
marker shapes with a non-zero upper half (`0x0000000180000000`,
`0xFFFFFFFF80000000`, `0x7FFFFFFF80000000`), `NZCV = 0b1010` surviving a read and
an install, `x0` written by the read only, the value read back through
`MRS Xt, TPIDRRO_EL0` at EL0, the same page run twice with the same
observations, and the value next to the marker (`0x80000001`), which is *not*
this entry: it becomes trap index 2147483647, outside the 128-entry table, so it
takes the `EXC_SYSCALL` path and never resumes.

### What a port-returning trap reports when it fails

The five indices `26`, `27`, `28`, `29` and `50` have `returns_port = 1` in
`mach_trap_descriptor.trap_table_entry_semantics`. Success is a **non-zero name**
in `x0`; failure is **`0`** and nothing else — no status value, no condition flag
and no second output register (`mach_trap_return.trap_return_convention`). Every
other trap inverts that: success is `0`, failure is a non-zero `kern_return_t`,
which is why `mach_port_allocate` reports `NO_SPACE` instead of `0` when it
cannot install a name.

`src/syscall/ports.rs` owns a finite name table and the two small supplies the
record's `failure_conditions` bound. Three of the five conditions can hold in
this kernel and are produced by the boot self-test and again from EL0:

| condition | in this kernel |
|---|---|
| `namespace_full` | implemented: `MAX_NAMES` = 24 slots; the EL0 block fills them and then reads `0` from all five indices |
| `no_right` | implemented: `MAX_PORT_OBJECTS` = 8; an exhausted supply makes a port trap answer `0` |
| `special_reply_port_limit` | implemented: `MAX_SPECIAL_REPLY_PORTS` = 4 per thread; the fifth call answers `0` |
| `caller_gone` | cannot hold: the only caller is the running thread of the only task, and no state exists in which a name could be installed for a dead holder |
| `denied_before_the_trap` | cannot hold: there is no policy engine and no task-level denial |

The sizes are the kernel's own; the record marks the numeric limits as
`unobserved`.

Every constant on this path comes from a `specs/` record: the container magics are
the only exception (`specs/` has no universal-binary record), and `build.rs` both
writes and verifies the container layout the kernel parses.

## Layout guarantees

Every ABI struct carries `const _: () = assert!(...)` checks pinning its size,
alignment and documented field offsets, so a layout regression fails the build.

The user address space is the full TTBR0 window (`T0SZ = 16`, 48-bit VA). Regions
never overlap, and 3B verifies that at runtime:

| Region | Address | Size | Notes |
|---|---|---|---|
| `__PAGEZERO` | `0x0` | 4 GiB | reserved, no frame; EL0 access is a data abort |
| kernel RAM / UART / module+heap windows | `0x0900_0000`, `0x4000_0000`, `0x4100_0000`, `0x4200_0000` | — | EL1 only |
| main executable slot (`MAIN_BASE`) | `0x0000_0001_0000_0000` | image span | ASLR only for the 2C path |
| dynamic linker slot (`DYLD_BASE`) | `0x0000_0001_1000_0000` | image span | |
| syscall stub page (`STUB_BASE`) | `0x0000_0001_5000_0000` | 4 KiB | `r-x`, 2C path |
| initial stack | top `USRSTACK64 = 0x0000_0001_6fe0_0000` | 256 KiB default (64 pages) | grows down; the bottom is a translation fault |
| anonymous region (`USER_ANON_BASE`) | `0x0000_0001_8000_0000` | first fit upwards | `mmap`, `mach_vm_allocate` |
| commpage (`commpage_base`) | `0x0000_000f_ffff_c000` | 16 KiB (spec) | `r--`, no executable text installed |
| second fixed page (`commpage_ro_base`) | `0x0000_000f_ffff_4000` | 16 KiB (spec) | `r--`, no kernel write after boot |
| reserved window | `0x0000_000f_ffff_0000..0x0000_0010_0000_0000` | 64 KiB (four 16 KiB pages) | refused to every user request; guard pages unmapped |

## Build

```sh
cargo build --release
```

Config lives in `.cargo/config.toml` (`target = "aarch64-unknown-none"`,
`linker = rust-lld`, `-T kernel.ld`). The image is linked at **0x4008_0000**
(QEMU `virt` RAM base + 0x80000) by `kernel.ld`.

## Run

```sh
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

`-cpu max` is the recommended model because it is the one that implements
`FEAT_PAuth` and `FEAT_BTI`, which is what the `arch::cpu` opt-in below acts on;
`pauth-impdef=on` makes QEMU implement pointer authentication with the IMPDEF
algorithm instead of the architected QARMA one. The older `-cpu cortex-a72`
(Armv8.0-A) still runs every milestone and simply reports
`PAuth=unsupported BTI=unsupported`.

## `arch::cpu`: EL0 architectural controls, `FEAT_PAuth` and `FEAT_BTI`

`kernel_main` calls three `arch::cpu` steps before the MMU comes up, each a
read-modify-write so later bits are preserved:

1. `enable_el0_controls` — `CPACR_EL1.FPEN`, `CNTKCTL_EL1.EL0PCTEN|EL0VCTEN`,
   `SCTLR_EL1.DZE|UCT`.
2. `enable_pointer_auth` — only when the ID registers report `FEAT_PAuth`.
3. `enable_bti` — only when the ID registers report `FEAT_BTI`.

Detection reads `ID_AA64ISAR1_EL1` (`APA` [7:4], `API` [11:8], `GPA` [27:24],
`GPI` [31:28]), `ID_AA64ISAR2_EL1` (`GPA3` [11:8], `APA3` [15:12]) and
`ID_AA64PFR1_EL1` (`BT` [3:0]); `PAuth` is present when any of the six
authentication fields is non-zero, `BTI` when `BT` is non-zero. The same snapshot
carries `ID_AA64ISAR3_EL1` (`PACM` [15:12], which exists only when
`FEAT_PAuth_LR` is implemented, and `CPA` [3:0] for `FEAT_CPA`); both are used by
the emulation paths below, not by an enable step. Nothing is written on a CPU
that reports the features absent, so
an Armv8.0-A core keeps its old `SCTLR_EL1`. `ID_AA64ISAR2_EL1` is only defined
from Armv8.4-A onwards and is read through its `S3_0_C0_C6_2` encoding;
`ID_AA64ISAR3_EL1` likewise through `S3_0_C0_C6_3`, and both `cortex-a72` and
`-cpu max` report them as zero here.

When `FEAT_PAuth` is present the kernel writes all five 128-bit keys —
`APIAKey`, `APIBKey`, `APDAKey`, `APDBKey`, `APGAKey` — through the
`S3_0_C2_C1_0`…`S3_0_C2_C3_1` encodings (not the `APIAKeyLo_EL1`-style aliases,
so the build does not depend on how recent the assembler is), with distinct
non-zero constants: the architecture only requires a key that is not all zero,
and there is no entropy source in the kernel yet, so the material is fixed and
reported. Then `SCTLR_EL1.EnIA|EnIB|EnDA|EnDB` (bits 31, 30, 27, 13) is set and
`isb` executed. `FEAT_BTI` sets `SCTLR_EL1.BT0` (bit 35) only: no mapping in this
kernel sets the page-descriptor `GP` bit, so `BTI` stays a no-op at EL0 and no
indirect branch acquires a landing-pad requirement.

Boot output on `-cpu max,pauth-impdef=on`:

```text
> ID_AA64ISAR1_EL1=0x111211110211502 (APA=0 API=5 GPA=0 GPI=1)
> ID_AA64ISAR2_EL1=0x1120000000110012 (APA3=0 GPA3=0) ID_AA64PFR1_EL1=0x10101012000121 (BT=1)
> ID_AA64ISAR3_EL1=0x10000010 (PACM=0) -> FEAT_PAuth_LR absent (the six LR forms are emulated at EL0)
> PAuth=enabled (EnIA=1 EnIB=1 EnDA=1 EnDB=1) BTI=enabled (BT0=1)
```

and on `-cpu cortex-a72`:

```text
> ID_AA64ISAR1_EL1=0x00000000 (APA=0 API=0 GPA=0 GPI=0)
> ID_AA64ISAR2_EL1=0x00000000 (APA3=0 GPA3=0) ID_AA64PFR1_EL1=0x00000000 (BT=0)
> ID_AA64ISAR3_EL1=0x00000000 (PACM=0) -> FEAT_PAuth_LR absent (the six LR forms are emulated at EL0)
> PAuth=unsupported (EnIA=0 EnIB=0 EnDA=0 EnDB=0) BTI=unsupported (BT0=0)
```

The `En*`/`BT0` columns are read back out of `SCTLR_EL1`, not echoed from the
request. With the bits set, the whole run (2C/2B/3A/3B plus the payload) passes
unchanged. A temporary EL0 program dropped into the dylinker's place confirmed
that `pacibsp` (`0xd503237f`) and `autibsp` (`0xd50323ff`) execute at EL0 without
a trap, that the first tags `LR` in its high bytes and that the second restores
it exactly. `0xdac1a7fe` is *not* `pacibsp`: it is `PACIBSPPC`, one of the six
`FEAT_PAuth_LR` forms, which a core without that feature reports as an undefined
instruction (`EC=0x00`, `insn=0xdac1a7fe`) — see the next section.

## `FEAT_PAuth_LR`: the six link-register forms at EL0

`FEAT_PAuth_LR` (Armv9.5-A family, optional) adds six instructions that
authenticate `X30` against a combination of `SP` and a code address. All six are
**UNDEFINED** on a core without the feature, and they sit outside the hint space,
so a core cannot treat them as no-ops the way it treats `pacibsp`. Everything
below comes from `specs/arm64_pauth_lr_emulation.jsonl`.

| Mnemonic | Encoding (`value`, `mask`) | Effect here |
|---|---|---|
| `PACIBSPPC` | `0xdac1a7fe`, `0xffffffff` | no-op, resume at `ELR_EL1 + 4` |
| `PACIASPPC` | `0xdac1a3fe`, `0xffffffff` | no-op, resume at `ELR_EL1 + 4` |
| `AUTIBSPPC` | `0xf3a0001f`, `0xffe0001f` | no-op, resume at `ELR_EL1 + 4` |
| `AUTIASPPC` | `0xf380001f`, `0xffe0001f` | no-op, resume at `ELR_EL1 + 4` |
| `RETABSPPC` | `0x5520001f`, `0xffe0001f` | continue at `X30` |
| `RETAASPPC` | `0x5500001f`, `0xffe0001f` | continue at `X30` |

`exception::pauth_lr` holds the rule table and `rust_exception_handler` consults
it on a synchronous exception that is an unknown-reason undefined instruction
(`EC == 0`, `IL == 1`, `ISS == 0`) taken from **EL0**. The word is read back out
of the user page with `esr::instruction_word` and matched with the rule's own
full mask, so the key-select bit is part of the comparison and the two masks are
never exchanged between the classes. Both halves of the mechanism are skipped
together — no signature is created and none is verified — which is why `RET*`
needs no key and no knowledge of the signing site: the address in `X30` was never
tagged. `X30`, `SP` and `PSTATE` keep their values; the word in memory is never
rewritten.

Everything else keeps the fatal path, by construction:

* any other `EC` — including `EC` 9 (a trapped authentication instruction) and
  `EC` 0x1c (a verification failure), which are authentication events rather
  than undefined instructions;
* an `EC == 0` exception taken at EL1, where an undefined instruction stays
  fatal (the origin check is the only gate, and there is no self-test for it
  because it would halt the kernel by design);
* a word that matches no rule with its full mask: `udf #0` (`0x00000000`),
  `0xdac1a7ff` (`PACIBSPPC` with bit 0 set) and `0xdac1a3ee` (`PACIASPPC` with
  bit 4 cleared), all three of which the specification's `test_vector` list
  expects to remain undefined;
* the eight hint-space relatives (`PACIAZ` 24 … `AUTIBSP` 31) and `PACM`
  (`0xd50324ff`): they never raise an undefined instruction at all and need no
  handler.

The rules are applied only while `ID_AA64ISAR3_EL1.PACM` reads zero; a CPU that
implements the feature executes the words itself and the kernel stays out of the
way. `cargo build --release` needs no external assembler: `build.rs` emits the
EL0 test page (`pauth_lr_test.bin`) with its own emitter and verifies every word
against the spec masks before the kernel is compiled.

`exec::pauth_lr_run` maps one read+execute code page plus one writable
observation page, drops to EL0 four times and checks what each context did:

```text
[exec] FEAT_PAuth_LR: PACIBSPPC/PACIASPPC/AUTIBSPPC/AUTIASPPC/RETABSPPC/RETAASPPC at EL0
> pauth_lr: PACM=0 -> FEAT_PAuth_LR absent, the kernel degrades the six words
> pauth_lr: code 0x180000000 (4096 byte(s), uxn=false after the protect) + observation page 0x180001000, stack [0x16fdfc000..0x16fe00000) sp=0x16fdfffa8

[exec] case 1: PACIBSPPC -> AUTIBSPPC -> RETABSPPC
[trace] EL0 undefined instruction PACIBSPPC at 0x180000008 (insn=0xdac1a7fe, ELR_EL1=0x0000000180000008) -> resume 0x18000000c
[trace] EL0 undefined instruction AUTIBSPPC at 0x180000014 (insn=0xf3a0007f, ELR_EL1=0x0000000180000014) -> resume 0x180000018
[trace] EL0 undefined instruction RETABSPPC at 0x180000020 (insn=0x552000df, ELR_EL1=0x0000000180000020) -> branch to x30 0x180000038
[trace] bsd #1   exit(0x0, 0x0, 0x0, 0x0, 0x0, 0x0) <- 0x180000058 -> 0x0
> pauth_lr: exit=0 EL0 faults=0 obs(ret)=0x5150 obs(after PAC)=1 obs(after AUT)=2 ok
> pauth_lr: no fault, both no-op forms resumed at instruction+4, the RET form continued at X30

[trace] EL0 fault UNCATEGORIZED at 0x18000020c (FAR_EL1=0x0000000000001000, ELR_EL1=0x000000018000020c, ESR_EL1=0x0000000002000000, insn=0x00000000)
[exec] case: udf #0 (insn=0x00000000) -> exit=139 EL0 faults=1 obs=7 ok, stays undefined
[trace] EL0 fault UNCATEGORIZED at 0x18000030c (FAR_EL1=0x0000000000001000, ELR_EL1=0x000000018000030c, ESR_EL1=0x0000000002000000, insn=0xdac1a7ff)
[exec] case: PACIBSPPC with bit 0 set (insn=0xdac1a7ff) -> exit=139 EL0 faults=1 obs=7 ok, stays undefined
[trace] EL0 fault UNCATEGORIZED at 0x18000040c (FAR_EL1=0x0000000000001000, ELR_EL1=0x000000018000040c, ESR_EL1=0x0000000002000000, insn=0xdac1a3ee)
[exec] case: PACIASPPC with bit 4 cleared (insn=0xdac1a3ee) -> exit=139 EL0 faults=1 obs=7 ok, stays undefined

> pauth_lr: teardown released 6 frame(s), 4 page table(s) -> 0/1024 frames, 14/128 tables (baseline 0/14)
> pauth_lr: frame and page-table leak: none
[exec] PAUTH_LR: PASS
```

The positive block stores a marker **directly behind** each of the three words,
so the log cannot pass by skipping 8 bytes instead of 4: the two `PAC`/`AUT`
markers (`1` and `2`) only appear if the resume was exactly `+4`, and the block
compares `X30` with `after_ret`'s own address before it exits 0 — a no-op that
had tagged the register, or a `RET` that had copied the authenticated value back,
would fail the comparison. The `AUTIBSPPC` operand names the `PACIBSPPC` site
(`imm16 = 3`, i.e. `-0xc`) and `RETABSPPC` names it too (`imm16 = 6`, `-0x18`),
so the encoding is the pair the specification's `pairing_rule` describes even
though the degradation never looks at it. Each negative control stores `7`
before its word, which is what distinguishes "the context stopped at the word"
(`exit=139`, one EL0 fault, `obs=7`) from "the word was wrongly skipped".

`ESR_EL1=0x0000000002000000` in those three records is the undefined-instruction
event itself: `EC=0`, `IL=1`, `ISS=0`, with `ELR_EL1` on the word rather than on
the instruction after it. A traced payload that contains such words is affected
in the same way: the skip is logged as `[trace] EL0 undefined instruction …` and
the run continues, while every other undefined instruction still ends it.

## `EC 0` dispatch: `FEAT_CPA` and three system-register encodings

`arm64_undefined_insn_emulation.jsonl` is the entry point for an EL0 undefined
instruction. It fixes a gate, an ordered dispatch table, and the group that must
stay fatal; the two companion files carry the instruction semantics. Everything
below comes from those three records.

`exception::undefined::emulate` reads the word at `ELR_EL1` once, after the gate
has passed, and walks the rows in order, stopping at the first match:

| Order | Class | `mask` / `value` | Effect |
|---|---|---|---|
| 1 | `FEAT_PAuth_LR` (6 words) | `0xffffffff` / `0xffe0001f` pairs | see the previous section |
| 2 | `ADDPT` | `0xffe0e000` / `0x9a002000` | `X[d] = X[n] + (X[m] << imm3)` |
| 3 | `SUBPT` | `0xffe0e000` / `0xda002000` | `X[d] = X[n] - (X[m] << imm3)` |
| 2b | `MADDPT` | `0xffe08000` / `0x9b600000` | `X[d] = X[a] + (X[n] * X[m])[63:0]` |
| 3b | `MSUBPT` | `0xffe08000` / `0x9b608000` | `X[d] = X[a] - (X[n] * X[m])[63:0]` |
| 4 | `MRS` of three encodings | `0xffffffe0` / `0xd53b4060`, `0xd53ef1a0`, `0xd53cfac0` | write zero to `Xt`, resume at `+4` |
| 5 | `MSR` of the same three | `0xffffffe0` / `0xd51b4060`, `0xd51ef1a0`, `0xd51cfac0` | drop the source register, resume at `+4` |

The gate is `EC == 0`, `IL == 1`, `ISS == 0`, an AArch64 lower-EL origin, a
4-byte aligned `ELR_EL1`, a word that matches one row under that row's own full
mask, and a family the CPU reports as absent. Rows 2b/3b are the two
three-source forms of the same `FEAT_CPA` record (the entry file names only the
two-operand forms in its table; the companion's `emulation_requirement` covers
all four). The rows are pairwise disjoint, which `build.rs` proves at build time
(`mi & mj & (vi ^ vj) != 0` for every pair), so "first match" and "exactly one
match" are the same statement.

`exception::cpa` computes the four arithmetic words. `Rn = 0b11111` reads the
saved `SP`, `Rd = 0b11111` writes it, and `Rm = 0b11111` reads `XZR` — the
assembler refuses to name `SP` there and the word reads zero, which test vector 7
checks. The product is formed in 128 bits so the overflow flag and the low half
are both available, but `PointerCheckAtEL` runs with `cpta_policy` pinned at `0`,
the policy the specification requires: the check can never rewrite the result, so
what is written is the untagged arithmetic result — the same value a
`FEAT_CPA`-only core produces, and the value test vector 6 (a sum whose top byte
leaves the base tag) expects.

The three system-register encodings are the `sysreg_access` policy and nothing
more: an `MRS` returns zero (discarded when `Xt` is `0b11111`), an `MSR` ignores
its source, and both resume at `+4`. They arrive as `EC 0` rather than `EC 0x18`
because the implementation defines no encoding for them at all, so there is
nothing to trap (`exception_class_note`); a program that writes one and reads it
back cannot observe its own value, which is intended. The policy is an exception
for these three encodings, not a rule about unknown system registers: any other
`MRS`/`MSR` word matches no row.

Everything else keeps the fatal path:

* `udf #0` (`0x00000000`);
* `0x9a202000` — `ADDPT` with bit 21 set, outside the mask
  (`negative_vector` 11);
* `0x9a006000` — bits [15:13] are `0b011`, one step outside the group. The
  record's `reason` says that keeps it unallocated while its `expected` field
  says "consumed as ADDPT"; the architectural mask decides, so the word stays
  fatal and is exercised as a negative control here;
* `0xd5380660` (`mrs x0, ID_AA64ISAR3_EL1`): an architected identification
  register read from EL0 must not be turned into zero. On this core it arrives as
  `EC 0x18` (`MSR_TRAP`) rather than `EC 0`, so the table never sees it — fatal
  either way;
* `0xd5900040` (`tchangef x0, #2`): `not_emulated_group` is refused, because the
  group's architectural effect is not transcribed anywhere in `specs/` and it
  mutates an address that is used immediately afterwards;
* an `EC 0` exception taken at EL1: always fatal, with no self-test because it
  would halt the kernel by design (the origin check is the whole gate);
* hint-space words such as `PACIASP` (`0xd503233f`): the core executes them and
  they never reach the handler.

`build.rs` emits the EL0 test page (`undefined_test.bin`) with its own emitter,
re-checks every word against the masks, and asserts the baseline neighbours of
`encoding_disjointness` still match no row. `exec::undefined_run` maps one
read+execute code page plus one writable observation page, drops to EL0 seven
times, and snapshots the dispatch counter around each run so the log shows
exactly ten consumed words for the arithmetic block, five for the
system-register block and none anywhere else:

```text
[exec] EC 0 dispatch: FEAT_CPA (ADDPT/SUBPT/MADDPT/MSUBPT) and three system registers at EL0
> ec0: ID_AA64ISAR3_EL1.CPA=0 -> FEAT_CPA absent, the kernel computes the four words

[exec] case 1: the ten FEAT_CPA test vectors
[trace] EL0 undefined instruction ADDPT at 0x180000014 (insn=0x9a022020, ELR_EL1=0x0000000180000014) -> resume 0x180000018 x0=0x1200
[trace] EL0 undefined instruction SUBPT at 0x180000034 (insn=0xda0824e6, ELR_EL1=0x0000000180000034) -> resume 0x180000038 x6=0x1fe0
[trace] EL0 undefined instruction ADDPT at 0x180000044 (insn=0x9a0b215f, ELR_EL1=0x0000000180000044) -> resume 0x180000048 sp=0x1040
[trace] EL0 undefined instruction MADDPT at 0x1800000c8 (insn=0x9b620c20, ELR_EL1=0x00000001800000c8) -> resume 0x1800000cc x0=0x16
> ec0: exit=0 EL0 faults=0 words consumed=10 ok
[exec]   ok   6 addpt x14, x15, x16 (top byte leaves the tag) -> 0x100000000000010 (want 0x100000000000010)
[exec]   ok   7 addpt x0, x1, xzr (Rm=31 reads zero) -> 0xdeadbeefcafef00d (want 0xdeadbeefcafef00d)
[exec]   ok   10 msubpt x0, x1, x2, x3 -> 0xfffffffffffffff8 (want 0xfffffffffffffff8)

[exec] case 2: the three sysreg_access encodings, read and write forms
[trace] EL0 undefined instruction MRS TINDEX_EL0 at 0x180000214 (insn=0xd53b406b, ELR_EL1=0x0000000180000214) -> zero to x11, resume 0x180000218
[trace] EL0 undefined instruction MSR S3_6_C15_C1_5 at 0x180000238 (insn=0xd51ef1a9, ELR_EL1=0x0000000180000238) -> write of x9 discarded, resume 0x18000023c
> ec0: exit=0 EL0 faults=0 words consumed=5 ok

[exec] case: bits [15:13] = 0b011 (insn=0x9a006000) -> exit=139 EL0 faults=1 consumed=0 obs=7 ok, stays undefined
[exec] case: tchangef x0, #2 (insn=0xd5900040) -> exit=139 EL0 faults=1 consumed=0 obs=7 ok, stays undefined

> ec0: teardown released 6 frame(s), 4 page table(s) -> 0/1024 frames, 14/128 tables (baseline 0/14)
[exec] EC0: PASS
```

Each vector stores its destination register directly behind the word, so a
resume other than exactly `+4` leaves the slot holding the previous value; the
block also sets `PSTATE.NZCV` once before the first word and checks `Z`, `C`, `V`
and `N` after the last, which is what proves the group writes no flag. The
system-register block reads into registers that already hold a non-zero value
(`1`, `2`, all ones) so a skipped word cannot pass as a zero, and it runs
`PACIASP` between two stores to show a hint-space word consumes nothing.

Implementing this surfaced a pre-existing frame bug: `exc_common` used `x9` as
its stash pointer on entry and `x10` as its `SP_EL0` scratch on the way out, so
an EL0 context lost both registers across *any* exception, which silently
invalidated the "every other saved register is unchanged" promise of the
emulation rules. `src/arch/vectors.S` now uses immediate offsets for the stash
and restores `SP_EL0` through `x9` before the general registers are loaded, so no
guest register is used as scratch.

## External payload (`KITSUNE_PAYLOAD_DIR`)

The kernel normally serves only the images `build.rs` generates. Pointing the
build at an external tree swaps in real files without touching a single line of
kernel source:

```sh
KITSUNE_PAYLOAD_DIR=/path/to/rootfs-subset cargo build --release
```

At build time every regular file below that directory is staged under
`$OUT_DIR/payload_bundle/` and indexed by its virtual path
(`<root>/usr/lib/dyld` -> `/usr/lib/dyld`), and `$OUT_DIR/payload_bundle.rs` holds
the resulting `(path, bytes)` table. `src/exec/payload.rs` *is* that table, so no
external path appears anywhere in the sources, `cargo:rerun-if-env-changed`
rebuilds when the variable changes, and a build without it links no payload bytes
at all (the table is `&[]` and the image size is unchanged).

`syscall::vfs::lookup` searches the payload first and the built-in images second,
so `open`/`open_nocancel`/`fstatat64`, `csops`' size lookups and the loaders all
resolve against one table.

### What runs

After `MILESTONE 2C/2B/3A/3B` have reported `PASS`, `exec::payload_run::run`
runs the failed-launch teardown acceptance vector before checking for a staged
payload. LFT-1 observes a rejected launch following successful frame and table
allocation, with no EL0 entry. LFT-2 checks both counters return to baseline
after the same teardown used for a failed payload launch. The vector prints
`[payload] failed image launch teardown`. If a program is staged, it then
starts at EL0:

* the program is `/usr/bin/true` when the bundle has it, otherwise the first file
  that parses as an `MH_EXECUTE` arm64 Mach-O;
* its `LC_LOAD_DYLINKER` is read back through the same VFS (a linker the bundle
  does not carry falls back to the built-in one; a path missing from both stops
  the run with a message);
* an image with a linker is mapped like 3A (linker at `0x1_1000_0000`, the
  `dyld_runtime_abi` stack, `pfz=0x0`), one without goes
  through the 2C loader, which applies its chained fixups and installs the stub
  page;
* the transcript lists the slice selected in each universal container, every
  `LC_SEGMENT_64` (`segname`, `vmaddr`, `vmsize`, file range, `rwx`), every BSD
  syscall / Mach trap in order, and the teardown counters.

Without the variable the step prints one line
(`> payload: no tree staged by this build -> nothing to run`) and the rest of the
boot is unchanged.

### Trace format and ceilings

```text
[trace #7] bsd #5 (open) args=(0x110001840, 0x0, 0x0, 0x16fdffe70, 0x0, 0x0) at dyld+0x10e8 -> 0x3
[trace #19] mach -15 (_kernelrpc_mach_vm_map_trap) args=(...) at dyld+0x1260 -> 0x0
[trace] EL0 fault DABORT_EL0 at dyld+0x1310 (FAR_EL1=0x1000, ELR_EL1=0x110001310, ESR_EL1=0x92000006, insn=0xf940016c)
[trace] EL0 undefined instruction PACIBSPPC at dyld+0x2108 (insn=0xdac1a7fe, ELR_EL1=0x110002108) -> resume 0x11000210c
```

`#N` is the record's position, `at image+offset` is `ELR_EL1` resolved against the
loaded images, and the reply is a value or `errno N`. A call with no handler is
marked `UNIMPLEMENTED` and answered `ENOSYS` (BSD) or `KERN_INVALID_ARGUMENT`
(Mach) instead of faulting.

Two ceilings keep an unknown binary from spinning: `trace::DEFAULT_STEP_LIMIT`
(512 records) and `trace::DEFAULT_MISSING_LIMIT` (8 consecutive calls without a
handler). Reaching either ends the user context with `trace::LIMIT_STATUS` (200),
prints the reason and the totals, and tears the address space down:

```text
[trace] limit reached: 6 call(s) traced, 1 consecutive without a handler -> stopping the user context (status 200)
> payload: /usr/lib/dyld stopped with status 200: 6 call(s) traced, 2 without a handler, 0 EL0 fault(s)
> payload: teardown released 12 frame(s), 7 page table(s) -> 0/1024 frames, 14/128 tables
```

An EL0 abort dumps `FAR_EL1`/`ELR_EL1`/`ESR_EL1`, the faulting `image+offset`,
`pc`/`sp`/`cpsr` and `x0..x30` before stopping the same way (status 139). The
same line carries `insn=0x…`: the 32-bit word at `ELR_EL1`, read through the
TTBR0 walk only when that address is a mapped EL0-executable page (`insn=n/a`
otherwise). That distinguishes a fetch from a data page (`insn=0x00000000` or a
word that is no valid encoding) from an instruction the kernel does not let EL0
run — `insn=0xd53be009` is `mrs x9, CNTFRQ_EL0` with `CNTKCTL_EL1` left at zero,
which arrives as `EC=0x18 MSR_TRAP`.

A word belonging to the `FEAT_PAuth_LR` group is logged instead of dumped, because
the kernel executes it on EL0's behalf rather than stopping the context: the line
names the mnemonic, the address, the word that matched and where EL0 continues
(`resume <addr>` for the `PAC*`/`AUT*` forms, `branch to x30 <addr>` for the
`RET*` forms). It does not take a `#N` record number, so the syscall numbering is
unaffected.

### Self-test tree

`build.rs` also writes `target/dummy_payload/` from its own generators, so the
payload path can be exercised with no external binary at all:

```text
/usr/bin/true    main executable with LC_LOAD_DYLINKER /usr/lib/dyld
/usr/lib/dyld    linker image (MH_DYLINKER, LC_UNIXTHREAD EL0 program)
/usr/bin/hello   standalone MH_EXECUTE (chained fixups + stub calls)
```

```sh
KITSUNE_PAYLOAD_DIR=target/dummy_payload cargo build --release
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

That run traces the linker through 22 calls — the platform entry installed and
read back at `dyld+0x10f8` / `dyld+0x1120` among them, and both of them served —
and then faults on the write probe into the read-only commpage page
(`FAR_EL1=0xfffff4000`) that the 3B program performs deliberately, which is what
produces the fault dump. An implementation that ended the context at the
platform entry instead would stop at `dyld+0x10f8` with status 139 after six
calls. A bundle holding only `/usr/bin/hello` takes the static path and exits 0
after `mmap`/`write`/`mprotect`/`exit`.

### Limits

There is no shared cache and no real Apple dyld in this repository, so a genuine
rootfs subset is traced for as long as the implemented surface carries it: a
missing symbol service, `libSystem` or the shared cache ends in an
`UNIMPLEMENTED`/`ENOENT` trace line, exactly as the milestone runs document.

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
  (`_write`, `_exit`, `_strlen`, `___stack_chk_fail`) at 0x1_5000_0000 and binds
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
[mach] mach_vm_* helpers
[mach] mach_vm_allocate(size=8192, anywhere) -> kr=0 addr=0x180000000
[mach] mach_vm_protect(RO) -> kr=0 leaf(ap=3, uxn=true)
[mach] mach_vm_protect(RW) -> kr=0
[mach] mach_msg(allocate via trap) -> rc=0 kr=0 addr=0x180002000
[mach] mach_vm_deallocate -> kr=0 / kr=0 (frames in use: 0/1024)
[mach] error paths: allocate(anywhere) kr=0 @0x180000000, allocate(fixed, busy) kr=3 (NO_SPACE=3), deallocate(unmapped) kr=4 (INVALID_ARGUMENT=4), release kr=0
---------------------------------------------
[syscall] BSD virtual-memory handlers (#197/#74/#73)
[syscall] mmap(hint=0x0, len=8192, prot=rw-, flags=0x1002) -> 0x180000000
[syscall] -> x0=0x180000000 carry=false
[syscall] mprotect(addr=0x180000000, len=8192, prot=r--) -> 0
[syscall] -> x0=0 carry=false
[syscall] munmap(addr=0x180000000, len=8192) -> 0
[syscall] -> x0=0 frames 2 -> 0 carry=false
[syscall] munmap(addr=0x180000000, len=8192) failed: errno=22
[syscall] double munmap -> x0=22 (EINVAL=22) carry=true
[syscall] VM handler self-test: PASS

[exec] loading embedded Mach-O test program (5 segments) ...
> exec: __PAGEZERO     vmaddr 0x0..0x100000000 guard (reserved, no frame)
> exec: __TEXT         [0x101100000..0x101102000) r-x file=0x0+0x1838 (bss zero-filled)
> exec: __DATA_CONST   [0x101102000..0x101103000) rw- file=0x2000+0x18 (bss zero-filled)
> exec: __DATA         [0x101103000..0x101105000) rw- file=0x3000+0x10 (bss zero-filled)
> exec: __LINKEDIT     [0x101105000..0x101106000) r-- file=0x4000+0x7f (bss zero-filled)
> exec: stubs          [0x150000000..0x150001000) r-x (1 page, 4 symbol(s))
> exec: LC_DYLD_CHAINED_FIXUPS at file 0x4000 (127 bytes, relative to __LINKEDIT.fileoff=0x4000)
> exec: bind _write -> 0x150000000 (user stub)
> exec: bind _strlen -> 0x150000040 (user stub)
> exec: fixups applied: 2 page chain(s), 2 rebase(s), 2 bind(s), 0 unresolved
> exec: __DATA_CONST -> r-- after relocation [0x101102000..0x101103000)
> exec: slide=17825792 (0x1100000) image_base=0x101100000 segments=5 pages=7
> exec: launching EL0 program (entry=0x101101000, sp=0x16fdfff80, argc=1, argv=0x16fdfff88, envp=0x16fdfff98)
---------------------------------------------
[syscall] mmap(hint=0x0, len=4096, prot=rw-, flags=0x1002) -> 0x180000000
Hello from Kitsune EL0 (segments+chained fixups)!
[syscall] mprotect(addr=0x180000000, len=4096, prot=r--) -> 0
[syscall] exit(status=0) — returning to kernel.

[exec] re-loading the same image at a forced base 0x100000000 ...
> exec: __PAGEZERO     vmaddr 0x0..0x100000000 guard (reserved, no frame)
> exec: __TEXT         [0x100000000..0x100002000) r-x file=0x0+0x1838 (bss zero-filled)
> exec: __DATA_CONST   [0x100002000..0x100003000) rw- file=0x2000+0x18 (bss zero-filled)
> exec: __DATA         [0x100003000..0x100005000) rw- file=0x3000+0x10 (bss zero-filled)
> exec: __LINKEDIT     [0x100005000..0x100006000) r-- file=0x4000+0x7f (bss zero-filled)
> exec: stubs          [0x150000000..0x150001000) r-x (1 page, 4 symbol(s))
> exec: LC_DYLD_CHAINED_FIXUPS at file 0x4000 (127 bytes, relative to __LINKEDIT.fileoff=0x4000)
> exec: bind _write -> 0x150000000 (user stub)
> exec: bind _strlen -> 0x150000040 (user stub)
> exec: fixups applied: 2 page chain(s), 2 rebase(s), 2 bind(s), 0 unresolved
> exec: __DATA_CONST -> r-- after relocation [0x100002000..0x100003000)
> exec: slide=0 (0x0) image_base=0x100000000 segments=5 pages=7
> exec: launching EL0 program (entry=0x100001000, sp=0x16fdfff80, argc=1, argv=0x16fdfff88, envp=0x16fdfff98)
---------------------------------------------
[syscall] mmap(hint=0x0, len=4096, prot=rw-, flags=0x1002) -> 0x180000000
Hello from Kitsune EL0 (segments+chained fixups)!
[syscall] mprotect(addr=0x180000000, len=4096, prot=r--) -> 0
[syscall] exit(status=0) — returning to kernel.
> vma: 8 region(s) resident
> vma:   [0x000000000000..0x000100000000) guard    prot=--- (__PAGEZERO)
> vma:   [0x000100000000..0x000100002000) segment  prot=r-x (__TEXT)
> vma:   [0x000100002000..0x000100003000) segment  prot=r-- (__DATA_CONST)
> vma:   [0x000100003000..0x000100005000) segment  prot=rw- (__DATA)
> vma:   [0x000100005000..0x000100006000) segment  prot=r-- (__LINKEDIT)
> vma:   [0x000150000000..0x000150001000) stubs    prot=r-x (stubs)
> vma:   [0x00016fdfc000..0x00016fe00000) stack    prot=rw- (stack)
> vma:   [0x000180000000..0x000180001000) anon     prot=r-- (mmap)
> mm: frames in use after both EL0 runs: 12/1024

==============================================
[exec] aslr : exit=0 base=0x101100000 slide=17825792 segments=5 pages=7 rebase=2 bind=2 (OK )
[exec] fixed: exit=0 base=0x100000000 slide=0 segments=5 pages=7 rebase=2 bind=2 (OK )
[exec] MILESTONE 2C: PASS
```

`slide` is `base - __TEXT.vmaddr`, so the ASLR run lands somewhere above
`MAIN_BASE` inside the first 768 MiB of the user window, and the forced run at
`0x1_0000_0000` has a slide of 0. The 3B run then releases that address space in
full before building its own.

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

## Milestone 3A result

```
[exec] Milestone 3A: universal Mach-O + dynamic linker bootstrap
> fat: selftest PASS (3-slice container, indexes ok, arm64 preferred over arm64e)
> fat: main FAT_MAGIC container, 4 slice(s), table=fat_arch(20B) endian=big
> fat:   [0] arm      cputype=0xc cpusubtype=0x0 offset=0x60 size=0x2100 align=2^4
> fat:   [1] arm64_32 cputype=0x200000c cpusubtype=0x0 offset=0x2160 size=0x2100 align=2^4
> fat:   [2] arm64e   cputype=0x100000c cpusubtype=0xff000002 offset=0x4260 size=0x2100 align=2^4
> fat:   [3] arm64    cputype=0x100000c cpusubtype=0x0 offset=0x6360 size=0x2100 align=2^4
> 3a: main selected slice [3] arm64 cputype=0x100000c cpusubtype=0x0 (effective 0x0, arm64e=false) 8448 byte(s)
> 3a: main mach_header_64 magic=0xfeedfacf cputype=0x100000c filetype=2 ncmds=7 sizeofcmds=356 flags=0x200085
> 3a: main LC_LOAD_DYLINKER "/usr/lib/dyld"
> 3a: main LC_MAIN entryoff=0x800 stacksize=0x0 -> entry 0x100000800
> fat: dyld FAT_MAGIC_64 container, 4 slice(s), table=fat_arch_64(32B) endian=big
> fat:   [0] arm      cputype=0xc cpusubtype=0x0 offset=0x90 size=0x2100 align=2^4
> fat:   [1] arm64_32 cputype=0x200000c cpusubtype=0x0 offset=0x2190 size=0x2100 align=2^4
> fat:   [2] arm64e   cputype=0x100000c cpusubtype=0xff000002 offset=0x4290 size=0x2100 align=2^4
> fat:   [3] arm64    cputype=0x100000c cpusubtype=0x0 offset=0x6390 size=0x2100 align=2^4
> 3a: dyld selected slice [3] arm64 cputype=0x100000c cpusubtype=0x0 (effective 0x0, arm64e=false) 8448 byte(s)
> 3a: dyld mach_header_64 magic=0xfeedfacf cputype=0x100000c filetype=7 ncmds=6 sizeofcmds=548 flags=0x85
> 3a: dyld LC_ID_DYLINKER "/usr/lib/dyld"
> 3a: dyld LC_UNIXTHREAD flavor=ARM_THREAD_STATE64 pc=0x1000 sp=0x0 lr=0x0 cpsr=0x0
> 3a: checks so far: main filetype/LC_LOAD_DYLINKER/slice ok, linker MH_DYLINKER + LC_UNIXTHREAD pc=0x1000
> fixups: main v0 imports=0 (format 1, symbols_format 0) segs=4 chain_pages=1 multi=0 ptr_formats=[1] applicable
> fixups: dyld v0 imports=0 (format 1, symbols_format 0) segs=3 chain_pages=0 multi=0 ptr_formats=[] applicable
> 3a: released the previous address space: 12 frame(s), 9 page table(s)

[exec] mapping /usr/bin/true at 0x100000000
> exec: __PAGEZERO     vmaddr 0x0..0x100000000 guard (reserved, no frame)
> exec: __TEXT         [0x100000000..0x100001000) r-x file=0x0+0x1000
> exec: __DATA_CONST   [0x100002000..0x100003000) rw- file=0x1000+0x1000
> exec: __LINKEDIT     [0x100003000..0x100004000) r-- file=0x2000+0x100 (bss zero-filled)

[exec] mapping /usr/lib/dyld at 0x110000000
> exec: __TEXT         [0x110000000..0x110002000) r-x file=0x0+0x2000
> exec: __DATA         [0x110002000..0x110003000) rw- file=0x0+0x0 (bss zero-filled)
> exec: __LINKEDIT     [0x110003000..0x110004000) r-- file=0x2000+0x100 (bss zero-filled)
> 3a: commpage mapped at 0xfffffc000 (16384 byte(s), r-x for EL0)
> 3a: main base=0x100000000 slide=0x0 entry=0x100000800 segments=4 pages=3
> 3a: linker base=0x110000000 slide=0x110000000 entry=0x110001000 (linker+0x1000) segments=3 pages=4
> 3a: stack [0x16fdfc000..0x16fe00000) 4 page(s), arg_bytes=368
> 3a: sp=0x16fdffe78 argc_slot=0x16fdffe80 argv=0x16fdffe88 envp=0x16fdffe98 apple=0x16fdffea8 main_executable_mh=0x16fdffe78
> 3a: stack readback: [sp]=0x100000000 [sp+8]=1 argv[0]="/usr/bin/true" argv[1]=0x0 envp[1]=0x0 apple[0]="executable_path=/usr/bin/true" apple[8]=0x0
> 3a: stack layout matches initial_stack_layout (8-byte aligned, main_executable_mh lowest, argc at sp+8)
> 3a: apple[1] = "pfz=0xfffffc000"
> 3a: apple[2] = "stack_guard=0x580081"
> 3a: apple[3] = "malloc_entropy=0xb077020000,0xa5a55a5ac39b07bd"
> 3a: apple[4] = "ptr_munge=0x20000000000b077"
> 3a: apple[5] = "main_stack=0x16fdffff0,0x3ff0,0x16fdfc000,0x4000"
> 3a: apple[6] = "th_port=0x2001"
> 3a: apple[7] = "security_config=0x0"
> 3a: embedded file /usr/lib/dyld (33936 byte(s))
> 3a: embedded file /usr/bin/true (33888 byte(s))
> 3a: embedded file /dev/null (0 byte(s))
[exec] eret to linker entry 0x110001000 (x0=1 x1=0x16fdffe88 x2=0x16fdffe98 x3=0x16fdffea8)
---------------------------------------------
kitsune: dylinker started (embedded MH_DYLINKER)
[trace] bsd #4   write(0x1, 0x110001800, 0x31, 0x16fdffea8, 0x0, 0x0) <- dyld+0x1038 -> 0x31
[trace] bsd #999 ?(0x31, 0x110001800, 0x31, 0x16fdffea8, 0x0, 0x0) <- dyld+0x1048 UNIMPLEMENTED -> errno 78
[sysctl] undefined MIB [99,99] namelen=2 -> ENOENT
[trace] bsd #202 sysctl(0x16fdffe68, 0x2, 0x0, 0x0, 0x0, 0x0) <- dyld+0x107c -> errno 2
[sysctl] name="kern.ostype" -> served
[trace] bsd #274 sys_sysctlbyname(0x110001834, 0xb, 0x16fdffe38, 0x16fdffe70, 0x0, 0x0) <- dyld+0x10b0 -> 0x0
[trace] mach -28  task_self_trap(0x0, 0xb, 0x16fdffe38, 0x16fdffe70) <- dyld+0x10c0 -> 0x3001
[trace] mach -60  ?(0x3001, 0xb, 0x16fdffe38, 0x16fdffe70) <- dyld+0x10cc UNIMPLEMENTED -> 0x4
[vfs] open("/usr/lib/dyld", flags=0x0) -> fd 3
[trace] bsd #5   open(0x110001840, 0x0, 0x0, 0x16fdffe70, 0x0, 0x0) <- dyld+0x10e8 -> 0x3
[trace] bsd #339 sys_fstat64(0x3, 0x16fdffdd8, 0x0, 0x16fdffe70, 0x0, 0x0) <- dyld+0x1104 -> 0x0
[trace] bsd #153 pread(0x3, 0x16fdffe68, 0x10, 0x0, 0x0, 0x0) <- dyld+0x1120 -> 0x10
[trace] bsd #6   sys_close(0x3, 0x16fdffe68, 0x10, 0x0, 0x0, 0x0) <- dyld+0x113c -> 0x0
[trace] bsd #20  getpid(0x0, 0x16fdffe68, 0x10, 0x0, 0x0, 0x0) <- dyld+0x1148 -> 0x1
[csops] CS_OPS_STATUS -> 0x2 (ad-hoc)
[trace] bsd #169 csops(0x0, 0x0, 0x16fdffe68, 0x4, 0x0, 0x0) <- dyld+0x1170 -> 0x0
[csops] CS_OPS_CDHASH -> EINVAL (embedded image has no cdhash)
[trace] bsd #169 csops(0x0, 0x5, 0x16fdffe58, 0x14, 0x0, 0x0) <- dyld+0x11a0 -> errno 22
[trace] bsd #483 csrctl(0x1, 0x16fdffe68, 0x4, 0x14, 0x0, 0x0) <- dyld+0x11c8 -> 0x0
[kdebug] trace(code=0x7000000) -> EPERM (kernel-reserved class)
[trace] bsd #180 kdebug_trace(0x7000000, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x11f0 -> errno 1
[dyld] shared_region_check_np -> EINVAL (no shared cache configured)
[trace] bsd #294 shared_region_check_np(0x16fdffe68, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x120c -> errno 22
[trace] bsd #327 issetugid(0x16, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x1224 -> 0x0
[trace] bsd #372 thread_selfid(0x0, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x1230 -> 0x4b4954530001
[trace] mach -15  _kernelrpc_mach_vm_map_trap(0x0, 0x16fdffe68, 0x1000, 0x3) <- dyld+0x1260 -> 0x0
[trace] mach -12  _kernelrpc_mach_vm_deallocate_trap(0x0, 0x180000000, 0x1000, 0x3) <- dyld+0x1284 -> 0x0
[trace] mach -31  mach_msg_trap(0x0, 0x0, 0x0, 0x0) <- dyld+0x12a8 -> 0x4
[fault] EL0 DABORT_EL0 at 0x110001310 (FAR=0x1000) -> recorded, resuming at 0x110001314
[syscall] exit(status=0) — returning to kernel.
[trace] bsd #1   exit(0x0, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x1328 -> 0x0
[trace] totals: bsd 17 call(s) (1 unimplemented), mach 5 call(s) (1 unimplemented), faults 0
[exec] linker returned to the kernel: user status 0, faults 0, frames 12/1024
> 3a: __DATA_CONST chain left un-applied: file=0x1000 runtime=0x1000 (deferred to the linker)
[exec] 3a checks: slices/headers=true, stack=true, deferral=true, traced calls=true, exit=true
[exec] MILESTONE 3A: PASS
```

### Embedded 3A images

`build.rs` emits two universal containers (`kitsune_main.fat`, `kitsune_dyld.fat`)
with four slices each — `CPU_TYPE_ARM`, `CPU_TYPE_ARM64_32`, an `arm64e` slice and
a plain `arm64` slice, in that order — so a selector that takes the first arm64
slice, or ignores `cpusubtype`, fails.

* main executable (`MH_EXECUTE`): `__PAGEZERO` guard, `__TEXT` (entry code),
  `__DATA_CONST` holding one raw `dyld_chained_ptr_arm64e_rebase`, `__LINKEDIT`
  with a real fixups blob (`segs=4`, one chain page), `LC_LOAD_DYLINKER
  /usr/lib/dyld` and `LC_MAIN`.
* linker (`MH_DYLINKER`): `__TEXT` (code + strings), `__DATA` (zero-fill),
  `__LINKEDIT`, `LC_ID_DYLINKER`, `LC_DYLD_CHAINED_FIXUPS` and `LC_UNIXTHREAD`
  (`ARM_THREAD_STATE64`, `pc=0x1000`). Its EL0 program checks the stack contract
  it was handed and then exercises every path both milestones claim: a defined
  syscall, an undefined number, an undefined MIB, a served `sysctlbyname` key, a
  defined and an undefined Mach trap, the embedded-file
  `open`/`fstat64`/`pread`/`close` sequence, and (3B) `getpid`, `csops` status and
  cdhash, `csrctl`, `kdebug_trace`, `shared_region_check_np`, `issetugid`,
  `thread_selfid`, `_kernelrpc_mach_vm_map_trap` + deallocate, `mach_msg_trap`,
  the commpage reads, the `pfz=` pointer and the `__PAGEZERO` probe — each with
  the result the specification requires, or `exit(1)`.

## Milestone 3B result

The address space, the commpage and the bootstrap surface, all in one run:

```
[exec] Milestone 3B: 64-bit user space, commpage, dyld bootstrap surface
> 3b: released the previous address space: 12 frame(s), 9 page table(s)
> 3b: leak baseline 0/1024 frame(s), 14/128 page table(s) in use (kernel RAM, UART, module/heap windows, two page-table roots)
> 3b: previous user space fully released: true (0 region(s) recorded)

[exec] mapping /usr/bin/true at 0x100000000
> exec: __PAGEZERO     vmaddr 0x0..0x100000000 guard (reserved, no frame)
> exec: __TEXT         [0x100000000..0x100001000) r-x file=0x0+0x1000
> exec: __DATA_CONST   [0x100002000..0x100003000) rw- file=0x1000+0x1000
> exec: __LINKEDIT     [0x100003000..0x100004000) r-- file=0x2000+0x100 (bss zero-filled)
[exec] mapping /usr/lib/dyld at 0x110000000
> exec: __TEXT         [0x110000000..0x110002000) r-x file=0x0+0x2000
> exec: __DATA         [0x110002000..0x110003000) rw- file=0x0+0x0 (bss zero-filled)
> exec: __LINKEDIT     [0x110003000..0x110004000) r-- file=0x2000+0x100 (bss zero-filled)
> 3b: main   [0x000100000000..0x000100004000) 3 page(s) entry=0x100000800
> 3b: linker [0x000110000000..0x000110004000) 4 page(s) entry=0x110001000
> comm: base=0xfffffc000 size=0x4000 r-x (EL0 read/execute, write-protected)
> comm:   +0x000 16 byte(s) = "KITSUNE-COMMPAGE"
> comm:   +0x010 8 byte(s) = 0x0            (cpu capabilities, 64-bit)
> comm:   +0x01e 2 byte(s) = 0x1            (layout revision)
> comm:   +0x022 1 byte(s) = 0x1            (nCPUs)
> comm:   +0x025 1 byte(s) = 0xc            (user page shift, 4 KiB)
> comm:   +0x038 8 byte(s) = 0x4000000      (memory size)
> comm:   ... remaining fields published as zero / single-CPU values
> 3b: commpage [0xfffffc000..0x1000000000) present=true ap=3 uxn=false (EL0 read+execute, write-protected): true
> 3b: layout main<0x100004000 .. linker<0x110000000 .. stubs<0x150000000 .. stack<0x16fe00000 .. anon<0x180000000, commpage at 0xfffffc000
> 3b: regions disjoint and non-overlapping: true
> 3b: __PAGEZERO [0x0..0x100000000) reserved=true (kind=guard), translated=false (no frame)
> 3b: mach_vm_allocate(4 pages, anywhere) -> kr=0 at 0x180000000 (anon base 0x180000000), protect(RO) kr=0, deallocate kr=0 ok
> 3b: stack [0x16fdfc000..0x16fe00000) 4 page(s) top=0x16fe00000 (= USRSTACK64), sp=0x16fdffe78 argc=1
> 3b: observation area [0x16fdffa78..0x16fdffb78) inside the stack and below the scratch area: true
[exec] eret to linker entry 0x110001000 (sp=0x16fdffe78, x0=1 x1=0x16fdffe88 x2=0x16fdffe98 x3=0x16fdffea8)
> 3b: frames in use before the EL0 run: 12 (baseline 0 + mapped 12)
---------------------------------------------
kitsune: dylinker started (embedded MH_DYLINKER)
[trace] bsd #4   write(0x1, 0x110001800, 0x31, 0x16fdffea8, 0x0, 0x0) <- dyld+0x1038 -> 0x31
[trace] bsd #999 ?(0x31, 0x110001800, 0x31, 0x16fdffea8, 0x0, 0x0) <- dyld+0x1048 UNIMPLEMENTED -> errno 78
[sysctl] undefined MIB [99,99] namelen=2 -> ENOENT
[trace] bsd #202 sysctl(0x16fdffe68, 0x2, 0x0, 0x0, 0x0, 0x0) <- dyld+0x107c -> errno 2
[sysctl] name="kern.ostype" -> served
[trace] bsd #274 sys_sysctlbyname(0x110001834, 0xb, 0x16fdffe38, 0x16fdffe70, 0x0, 0x0) <- dyld+0x10b0 -> 0x0
[trace] mach -28  task_self_trap(0x0, 0xb, 0x16fdffe38, 0x16fdffe70) <- dyld+0x10c0 -> 0x3001
[trace] mach -60  ?(0x3001, 0xb, 0x16fdffe38, 0x16fdffe70) <- dyld+0x10cc UNIMPLEMENTED -> 0x4
[vfs] open("/usr/lib/dyld", flags=0x0) -> fd 3
[trace] bsd #5   open(0x110001840, 0x0, 0x0, 0x16fdffe70, 0x0, 0x0) <- dyld+0x10e8 -> 0x3
[trace] bsd #339 sys_fstat64(0x3, 0x16fdffdd8, 0x0, 0x16fdffe70, 0x0, 0x0) <- dyld+0x1104 -> 0x0
[trace] bsd #153 pread(0x3, 0x16fdffe68, 0x10, 0x0, 0x0, 0x0) <- dyld+0x1120 -> 0x10
[trace] bsd #6   sys_close(0x3, 0x16fdffe68, 0x10, 0x0, 0x0, 0x0) <- dyld+0x113c -> 0x0
[trace] bsd #20  getpid(0x0, 0x16fdffe68, 0x10, 0x0, 0x0, 0x0) <- dyld+0x1148 -> 0x1
[csops] CS_OPS_STATUS -> 0x2 (ad-hoc)
[trace] bsd #169 csops(0x0, 0x0, 0x16fdffe68, 0x4, 0x0, 0x0) <- dyld+0x1170 -> 0x0
[csops] CS_OPS_CDHASH -> EINVAL (embedded image has no cdhash)
[trace] bsd #169 csops(0x0, 0x5, 0x16fdffe58, 0x14, 0x0, 0x0) <- dyld+0x11a0 -> errno 22
[trace] bsd #483 csrctl(0x1, 0x16fdffe68, 0x4, 0x14, 0x0, 0x0) <- dyld+0x11c8 -> 0x0
[kdebug] trace(code=0x7000000) -> EPERM (kernel-reserved class)
[trace] bsd #180 kdebug_trace(0x7000000, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x11f0 -> errno 1
[dyld] shared_region_check_np -> EINVAL (no shared cache configured)
[trace] bsd #294 shared_region_check_np(0x16fdffe68, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x120c -> errno 22
[trace] bsd #327 issetugid(0x16, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x1224 -> 0x0
[trace] bsd #372 thread_selfid(0x0, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x1230 -> 0x4b4954530001
[trace] mach -15  _kernelrpc_mach_vm_map_trap(0x0, 0x16fdffe68, 0x1000, 0x3) <- dyld+0x1260 -> 0x0
[trace] mach -12  _kernelrpc_mach_vm_deallocate_trap(0x0, 0x180000000, 0x1000, 0x3) <- dyld+0x1284 -> 0x0
[trace] mach -31  mach_msg_trap(0x0, 0x0, 0x0, 0x0) <- dyld+0x12a8 -> 0x4
[fault] EL0 DABORT_EL0 at 0x110001310 (FAR=0x1000) -> recorded, resuming at 0x110001314
[syscall] exit(status=0) — returning to kernel.
[trace] bsd #1   exit(0x0, 0x0, 0x0, 0x0, 0x0, 0x0) <- dyld+0x1328 -> 0x0
[trace] totals: bsd 17 call(s) (1 unimplemented), mach 5 call(s) (1 unimplemented), faults 0
[exec] linker returned: user status 0, traced faults 0, frames 12/1024
> 3b: EL0 read commpage: signature="KITSUNE-COMMPAGE" caps64=0x0 version=1 ncpus=1 page_shift=12 memory_size=0x4000000
> 3b: commpage values match the specification layout: true
> 3b: EL0 read apple[1] -> 0x16fdfff28 = "pfz=0xfffffc000" (expects "pfz=0xfffffc000") ok
> 3b: __PAGEZERO access -> EL0 DABORT_EL0 (EC=36) FAR=0x1000 ELR=0x110001310 (linker+0x1310), resumed and continued
> 3b: probe markers pre=0x0 post=0x5150 (expect 0 and 0x5150) ok
> 3b: syscall surface: bsd 17 call(s) (1 unimplemented), mach 5 call(s) (1 unimplemented), EL0 faults 0
> 3b: teardown released 12 frame(s), 9 page table(s) -> 0/1024 frames, 14/128 tables (baseline 0/14)
> 3b: frame and page-table leak: none
[exec] 3b checks: layout=true, commpage=true, pagezero=true, leak-free=true, exit=true
[exec] MILESTONE 3B: PASS
```

The four 3B checks are the ones the milestone requires:

1. **Layout.** main `<0x1_0004_0000`, linker `<0x1_1000_0000`, stubs
   `<0x1_5000_0000`, stack `<0x1_6fe0_0000`, anon `0x1_8000_0000`, commpage at
   `0xf_ffff_c000` — mapped simultaneously, pairwise disjoint, and the linker runs
   at EL0 on that stack.
2. **Comm page.** EL0 read the signature, `_COMM_PAGE_VERSION`, `_COMM_PAGE_NCPUS`,
   `_COMM_PAGE_USER_PAGE_SHIFT_64` and `_COMM_PAGE_MEMORY_SIZE` at the
   specification's offsets, plus the `apple[1]` pointer, with no data abort; the
   kernel compared the values it read against the layout it published.
3. **`__PAGEZERO`.** The load from `0x1000` produced `DABORT_EL0` (`FAR=0x1000`),
   the kernel recorded it, resumed at the next instruction and checked the marker
   the program stored afterwards — with no frame spent on the guard range.
4. **No leak.** Teardown returned the 12 frames and 9 page tables the milestone
   allocated, restoring the baseline of kernel-owned mappings exactly.

`mach_vm_allocate`/`mach_vm_protect`/`mach_vm_deallocate` are exercised at
`0x1_8000_0000` (above 4 GiB) in both the kernel and the EL0 program, so the VM
layer really does operate on the extended space rather than on a window.

## D1–D3: the placement decision, the failure contract and the report path

Three specification sets were implemented on top of Milestone 3B. Every number they
use is generated by `build.rs`, and every rule that can be checked mechanically is
asserted at build time, so an edited record stops the build instead of changing a
behaviour quietly.

| set | records | generated module |
|---|---|---|
| placement | `mach_ipc_vm.jsonl`: `vm_flag_set/vm_flags`, `vm_address_selection/allocation_request_kind`, `vm_op_arguments/*`, `constant/kern_return_t`, `constant/vm_prot_t`, `constant/vm_inherit_t`, `vm_status_selection/allocation_status`, `vm_failure_contract/no_residue` | `src/abi/contract.rs` (`vm_report_spec.rs`) |
| report | `30_report_and_exit.jsonl`: `required_surface`, `descriptor_contract`, `syscall_contract/write`, `syscall_contract/exit`, `exit_status_encoding/wait_status_word`, `constant/signal_number`, `abnormal_termination/signal_path`, `degradation_rule/no_console` | same |
| BSD mapping | `bsd_syscalls_extended.jsonl`: `syscall_address_rule` (197), `flag_set/mmap_prot_and_flags` | same |

### D1 — one flag bit decides, the address value never does

`mach_vm_allocate` and `mach_vm_map` take the kind of request from `x3`/`x4`
bit `VM_FLAGS_ANYWHERE` (`0x00000001`) and from nothing else. `VM_FLAGS_FIXED`
is `0`, so a fixed request is the absence of that bit. The value in the address
cell is a **hint** for an anywhere request:

* the hint is truncated **down** to a page boundary and only starts the search;
* an occupied hint is not a failure — the search moves upward and the request
  succeeds while a suitable gap exists above it; when nothing above the hint
  fits, the search is repeated from the base of the anonymous window, which the
  record allows because the hint is not binding (`search_order.requirement`,
  the "safe choice" of the record);
* a hint of `0` means no preference; this kernel's no-preference start is
  `USER_ANON_BASE` (the record marks the bias of a zero hint as unobserved);
* the only failure an anywhere request has is an exhausted address space, and it
  reports `NO_SPACE` (3).

A fixed request is rounded **up** to a page boundary rather than refused for
being unaligned, and it reports `NO_SPACE` (3) for an occupied range or the
reserved window and `INVALID_ADDRESS` (1) for a range outside the usable space.
`status 3` therefore means two different things, and only the request kind tells
them apart — which is what the record asks an implementation to document.

### D2 — argument roles, and nothing left behind

The map entry reads six arguments by position and width
(`vm_op_arguments/mach_vm_map`): `x3` is the 64-bit **alignment mask**, `x4` the
32-bit flag word and `x5` the 32-bit `vm_prot_t`. `3`, `7` and `15` are legal in
either position, so the alignment is never a protection and the protection is
never an alignment. The allocate entry has **no** protection argument: it creates
the range with read+write current protection, read+write+execute maximum and copy
inheritance, all taken from the record.

The failure contract is structural rather than a rollback path: `mm::vm::map_region`

1. runs every check that can fail (bounds, window, occupancy, flag acceptance)
   before anything is placed or removed,
2. then reserves the frames **and** the page tables the new range needs,
3. and only then removes the mappings an overwrite request covers — after which
   no step can fail.

A non-zero status therefore leaves no range, no frame, no replaced mapping and no
address in the caller's cell. Two cases the record names explicitly are
implemented as their own steps: a range whose address cell cannot be written is
removed again before the call returns (status 10), and the reply of the private
message framing carries no address on the failure path. A shortage of frames
reports `RESOURCE_SHORTAGE` (6), which is *not* the exhausted-address-space
status (3).

### D3 — write, exit, the status word and no console

* `write` (4) is never answered with 78. A descriptor that is not open or is open
  for reading only is `EBADF` (9), a length above `0x7fffffff` is `EINVAL` (22), an
  unreadable buffer is `EFAULT` (14), a length of 0 returns 0, and a short
  transfer reports the count it took.
* With no console behind descriptors 1 and 2 the bytes are **accepted and
  discarded**: the call returns the number it was asked to write, sets no error
  and the program continues (`degradation_rule/no_console`). The console-presence
  flag in `drivers::uart` is the only switch, and the self-test flips it.
* `exit` (1) truncates its argument to the low 8 bits and produces the status
  word of `exit_status_encoding/wait_status_word`: signal field 0, exit code at
  bit 8. `exit(256)` ends with 0 and `exit(-1)` with 255.
* `abort_with_payload` (521) records the reason (namespace, code, payload size,
  whether a string was supplied), then raises the abort signal: the status word
  carries 6 in its low seven bits and an exit code of 0. `kill` (37) and
  `__pthread_kill` (328) take the same path for the abort signal. No handler can
  be installed here, so the signal always ends the caller — the record's
  "returns 0 while caught" branch cannot be reached, and that is stated next to
  the code.
* `wait4` (7) is the observing side: it writes the status word of the child the
  kernel started and reports `ECHILD` when nothing is waiting to be collected.

### Self-tests

`syscall::proc::selftest`, `syscall::vm_contract::selftest` and
`syscall::report_contract::selftest` run during boot and print one `PASS`/`FAIL`
line each. Every case drives the real trap handler or the real syscall handler
through the dispatcher, with the arguments in the registers the records assign
them, and compares the answer with the record — never with a second table written
next to the implementation. A regression prints `FAIL` on the case line and on the
summary line and makes the block's `PASS` line a `FAIL` one.

The runner of these checks — the QEMU command lines, the expected value of every
line, and the one-requirement-at-a-time edits that must turn a named line to
`FAIL` — is written down in `VERIFY_WALL_C.md`. Wall-B delivers implementation and
build; the execution of that list belongs to the verifying side.

The report test includes a run of the embedded EL0 program **with the console
switched off**: the program mmaps, writes, mprotects and exits with the code it
computes, the write is accepted and discarded, and the status word is read back.
That is the case `acceptance_criteria` R6 describes, run on the real program
rather than on a synthetic frame. (The run itself is Wall-C's to execute; see
`VERIFY_WALL_C.md`.)

## F1–F5: the name a request denotes, the two failures behind status 10, and the verdict from the program

These five changes come from the round-6 records
`vm_target_name_acceptance/task_target_denotation`,
`vm_failure_inspectability/memory_error_discrimination`,
`vm_status_selection/allocation_status.memory_error_discrimination`,
`degradation_rule/no_console.program_verdict` and
`unimplemented_detection/answered_by_response`.

### F1/F2 — the target argument is decided on what the name denotes

The target of a request of the VM family is resolved **in the caller's name
space** and the request is accepted exactly when what it resolves to is the
calling task (`syscall::ports::denote`). The three cases are kept apart for the
transcript: a name that carries the right that permits control of the caller
(`Kind::TaskSelf`), a name that resolves to something else (the thread's own
port, the host's, a reply port, a port the caller allocated), and a name that
carries no right at all (the all-zero name, or a name this name space does not
hold). Only the second and the third are refused, with `0x10000003`.

The decision is side-effect free. `ports::denote` only reads the table, so no
name slot is consumed, no name is inserted, no right and no user reference is
spent, and the value the caller's next allocation returns is the one it would
have returned anyway. The earlier implementation compared the argument with
`ports::self_port(Kind::TaskSelf)` — which *installs a name on every call*, so
each request consumed a slot, advanced the generation, and compared with a value
the caller had never seen. `__pthread_kill` had the same shape and is fixed the
same way (`ports::denotes_kind`).

`task_self_trap` installs a name for the one task object per call, so a caller
that asks twice holds two names for itself — the situation the record's
`more_than_one_name` describes, and the one a single remembered value cannot
answer. `vm_contract::selftest` asks twice and requires both to work on every
entry of the family.

Consequence for a caller that passes the all-zero name: it is refused. The
record lists it under `refused_names` and `a_caller_with_no_name` says a system
"must not accept the all-zero name". The built-in EL0 program that drives the
family (`build.rs`, the dylinker page) therefore keeps the name
`task_self_trap` hands out in `x20` and passes that.

### F3 — the two conditions behind status 10, told apart

The address argument of the family is now a `mm::vm::Cell` rather than a bare
`&mut u64`. The type exists so that the two moves of the cell cannot be confused
with a plain kernel load and store:

* `Cell::open` is step (2) and requires the caller's **read** permission, so a
  page that is present and not readable fails exactly like an absent one — the
  record's `why_one_value`;
* `Cell::store` is step (5) and requires the caller's **write** permission; a
  failure there is a failure of the whole operation, so the range placed in step
  (4) is removed before the call returns;
* `mm::uaccess::{page_access, range_has, load_u64, store_u64}` read the access
  the leaf descriptor grants to EL0, which is what makes a read-only cell a
  different condition from an unmapped one.

The order of the five steps (`target name → cell read → request judged → range
placed → cell written`) is the record's, and it is what makes the pair
decidable: an unreadable cell answers 10 whatever else the request holds, while
a readable cell without write access answers the operation's own status for a
request the operation rejects and 10 only for one that would otherwise succeed.

A request that carries the overwrite attribute decides the write-back **before**
it replaces the mappings it covers (`map_region_guarded`), because the frames of
the replaced pages are released and cannot be restored: the decision is a read of
the cell's permission, never a write of the cell, and it happens after the
request has been judged so a refused request still answers its own status.

The check of the second condition makes the record's two observations separately
— that the request would place the range (the same request with a writable cell
succeeds and reports the base) and that nothing of it remains (no mapping in the
range, the frames and regions back, and the same fixed request succeeding at the
same base). The read-only cell is a page the check maps itself, and the check
first asserts the premise (leaf access `Read`, a read that succeeds, a write that
is refused), so a page that is simply absent cannot pass for it.

### F4 — the console-less run is judged by the program's own values

`exec::report_run` runs a page generated by `build.rs` (`report_probe.bin`) whose
blocks derive their exit code from the answer of their own `write`:

| entry | call | code |
|---|---|---|
| `0x000` | `write(2, message, n)` | `n` accepted → `0x2a`, short → `0x30`, nothing → `0x50`, an error → `0x40` |
| `0x100` | `write(5, …)` | the closed descriptor's own error value → `0x49` |
| `0x200` | `write(2, 0, n)` | the null buffer's own error value → `0x4e` |

The parent reads that code out of the status word. Nothing in the check reads a
system-side log, a message the system wrote about the run, a configuration
switch, or "the process reached its end": `program_verdict.must_not_be_the_evidence`
names each of those. The two failing entries exist so that the code cannot be a
constant: the same program answers a different code for a different answer of the
same call. This kernel reports an error only through the carry flag and the value
in `x0`, so the record's "the error value is unchanged" is observed as "no error
value was produced" — the second carrier of the record with the only channel this
kernel has.

### F5 — "not implemented" is the answer of a call

`report_contract` no longer asks whether a handler is registered: the R8 line used
to read `has_bsd(4)` and now reads answers. Six entries (write, exit, wait4, kill, `__pthread_kill`, abort_with_payload) are
called once each with arguments valid for them, the value, the carry flag and the
error value of each answer are printed, and the verdict is taken from those: an
entry is absent when its answer carries the error value 78 and present only when
it carries the entry's success value **and** the effect the entry defines. The
other error values are the entry's own failures and are explicitly not evidence
of absence. `78` is generated from `answered_by_response` (cross-checked against
the error table of the syscall records) and compared with `abi::errno::ENOSYS` by
a compile-time assertion.

## G1–G4: the order of a request, the console a run lacked, the premises of a check, and the two ranges a program must never find mapped

`specs/12_page_zero_and_shared_region.jsonl`, the two fields of
`memory_error_discrimination` that fix how a check observes (`order_observability`
and `premise_independence`) and `degradation_rule/no_console.console_absence_observation`
are the records of this round. Each of them says the same thing in a different
place: a property that is *stated* is not a property that is *observed*, and a
check that assumes what it tests reports a fault of the system instead of a
verdict.

### G1 — the order of the five steps, one boundary per pair of runs

A request of the allocate/map family runs (1) decide the target name, (2) read the
address cell, (3) judge the rest of the request, (4) place the range, (5) write the
cell back. The kernel already ordered them that way; the check now *observes* it:
each boundary is decided by two runs of the same request that differ in **one
argument or one permission**, and the line names the step, not the operation.

| boundary | the pair | what a swapped implementation prints |
|---|---|---|
| (1) < (2) | the same refused name with a cell the caller unmapped and with a writable cell | `10` where `0x10000003` is required |
| (2) < (3) | one unmapped cell, acceptable flags vs one stray bit | the operation's own status instead of the second `10` |
| (3) < (4) | one unacceptable request at a free fixed base and at a base already mapped | a mapping at the free base, or a changed mapping at the occupied one |
| (4) < (5) | a writable cell, a read-only cell, and a request that cannot be placed with a cell holding a sentinel | a base in the cell, or a zero, where the caller's value must survive |

The fourth boundary keeps the record's own `limit`: an address space cannot be
exhausted by a check, so the two directions that remain open are observed (the
successful run, and the read-only-cell run), plus the "cannot be placed" run whose
status 3 leaves the cell alone.

### G3 — a premise is an observation, never the answer of the call under test

Every premise of those pairs is a line of its own, and every one of them is
confirmed by one of two things:

* a **query of the caller's own address space** — `paging::translate`,
  `vma::find`, the `AP` bits of the leaf (`mm::uaccess::page_access`), which report
  "no mapping" and "mapped read-only" without asking the call under test anything;
* the **published second fixed page** (`0xfffff4000`, `mm::commpage`), which is the
  one premise the record allows a check to use "without a query of the address
  space" because it needs no set-up step at all.

A premise that does not hold prints `FAIL premise: <name>: <what was seen>` and the
case that needed it prints `FAIL … not carried out`, with `ok` already false — so a
broken premise is a red block and never a green one, and the run does not go on to
an access it only believed safe. Nothing in a premise path dereferences a user
address directly: the guarded load and store (`mm::uaccess`) refuse before the
dereference, which is what keeps a broken premise from becoming a kernel fault.

### G2 — the console a run lacked is observed, not assumed

`degradation_rule/no_console` has two questions and they need two kinds of
evidence. The program's own values (count, error value, exit code) decide whether
the degradation is *correct*; they cannot decide whether it *happened*, because the
same values appear in a run whose bytes reached a destination. So the check adds
the record's three observations:

* the **descriptor-flags query** of call 92 (`fcntl`, `F_GETFD`) on descriptors 1
  and 2 — an open descriptor answers its flag word (`0`) with the carry clear, and
  a descriptor that is not open answers `-1` with `EBADF` 9. This also fixed a real
  behaviour: `sys_fcntl` used to answer `EBADF` for descriptors 0/1/2, which the
  descriptor contract says are open from the boot;
* the **destination side of the same program**: the UART sink keeps two taps, a
  counter of the bytes it accepted and a capture of the first 64, and the check
  compares the capture with the program's own report byte for byte. A run whose
  capture begins with the report had a destination; a console-less run's capture is
  empty;
* the **run that must not be possible**: a third run on the console-less
  configuration, after the descriptor query, whose bytes must reach nowhere.

The kernel's own lines are excluded from the verdict by construction: the capture is
armed around one run and compared with the program's bytes, and the count is only
used to say whether anything arrived at all.

### G4 — the guard that contains address 0 and the shared region of the artifact

`mm::page_zero` owns the guard. It is reserved — a `VmaKind::Guard` region of
`0x0..0x4000`, the largest `L3` leaf of the two table geometries the MMU record
states — at boot and again whenever an address space is created, with no frame and
no leaf descriptor. It lies below `paging::USER_BASE`, so a system-chosen allocation
never starts inside it; a fixed request that names it is refused; a release that
names it is refused; the loader's `__PAGEZERO` is *absorbed* into it by
`vma::insert`, so the range an image declares is the range that is reserved without
the second statement failing. No path in the kernel answers a read from the guard:
the guarded copy helpers refuse it, and an EL0 access traps.

The fault of that access is now recorded, not just printed. `exception::esr`
decodes the abort syndrome (`FaultKind`: translation or permission and the level;
`Direction`: read, write or fetch; the width from `SAS` **only while `ISV` is 1**),
`syscall::trace` keeps `last_fault()` for the check and prints

```
[trace]   fault record: address=0x… kind=translation direction=read width=not carried (ISV=0) call_in_progress=false ec=36
```

and `exec::page_zero_run` runs two generated EL0 blocks — `movz x0, #0; ldr w1, [x0]`
and `movz x0, #0; blr x0` — whose fault must end the context at 139 with the record
of `stop_point_classification/address_zero_read` row 0 and row 6. Each block would
pass a code of its own to `exit` if the access completed, so "the program continued"
is detectable and not assumed.

`mm::shared_region` owns the other range. The base is never a constant a program may
assume: `shared_region_check_np` (294) asks the module, which answers 0 and writes
the base into the caller's cell once an image is committed, 12 while only the
placeholder exists, and **22** when no region is configured — the degradation, which
is the state this kernel boots in because it carries no shared cache. The
placeholder is a `VmaKind::Guard` reservation: it translates nothing, a kernel or EL0
access into it answers no bytes, and nothing commits it lazily. A committed image is
mapped with its own protection and its content, and an address of the range that no
image covers still faults.

### Behaviour this round changed

* `sys_fcntl` (92) answers `0` with the carry clear for descriptors 0, 1 and 2
  (they are open and carry no flag) instead of `EBADF`; every other descriptor still
  answers `EBADF` unless the embedded file table holds it. This is
  `descriptor_contract/standard_descriptors` and the observation point of
  `console_absence_observation`.
* `shared_region_check_np` (294) delegates to `mm::shared_region`; the two sentinel
  arguments still answer 0, and every other argument answers 22 while no region is
  configured — the same value the previous round answered, now with the contract
  behind it.
* A read of address 0 now has a *record*: `trace::last_fault()` plus the
  `[trace] fault record:` line, with the kind, the direction and the width when the
  architecture carries one.

### SIMD and floating-point context

The 288-byte integer frame remains unchanged. A separate aligned 528-byte state
captures all 128 bits of V0–V31 and FPCR/FPSR before the exception handler runs.
The selected thread's state is restored on exception return. Initial exec and
created threads start with zero state, while the launcher restores its own
D8–D15 and FPCR/FPSR when the task exits.

The generated EC0 and SVC probe reports SIMD-1 and SIMD-2. The existing M1
two-thread program additionally checks clean child state (SIMD-3) and the full
restored parent state (SIMD-4) after a blocking message exchange. The state-loss
cause of the earlier null read is specified in
`12_page_zero_and_shared_region.jsonl/stop_point_cause/simd_state_loss_before_null_read`.
The address-zero guard continues to report translation faults.

## Milestone M1 — the spine: threads, exception delivery and port messages

M1 is the first milestone whose subject is the task rather than a single user
context. Nothing below has been executed: the groups report at boot, and the run
that decides them belongs to the verification wall (`VERIFY_WALL_C.md`, §7).

| Area | Files | Spec source |
|---|---|---|
| Thread table for one task (8 threads), state, wait reason, fault record, the four switch points | `src/thread/mod.rs` | `40_threads_and_scheduling.jsonl/{thread_model,thread_state,per_thread_value,scheduling_contract}` |
| Per-thread value: saved and restored with the frame on every switch, 0 at creation, never inherited from the creator, readable at EL0 | `src/thread/mod.rs`, `src/arch/vectors.S` (`TPIDRRO_EL0` in the frame) | `per_thread_value` |
| Port objects, message queues (5), right bookkeeping, message layout, the boot-time layout check against the generated tables | `src/ipc/mod.rs` | `42_port_messaging.jsonl/{struct,constant,right_lifecycle}` |
| `mach_msg_trap` / `mach_msg_overwrite_trap` / `mach_msg2_trap`: dispositions, rights, blocking with timeout, header rewrite at delivery, "a failed send moves nothing" | `src/ipc/msg.rs`, `src/syscall/m1.rs` | `42_port_messaging.jsonl/{message_transfer,concurrency_contract}` |
| Bootstrap name → echo service round trip, `mach_port_mod_refs` (19), the thread/task exception port set/clear requests | `src/ipc/service.rs`, `src/syscall/m1.rs`, `src/syscall/ports.rs` | `bootstrap_port_contract`, `control_message` |
| Exception delivery: kind from `ESR_EL1.ISS`, address and instruction word in the message, thread scope before task scope, status 0 re-executes the instruction, the task ends with the signal in the status word | `src/ipc/exception.rs`, `src/exception/mod.rs` | `41_exception_delivery.jsonl` (whole file) |
| The acceptance vectors as self-tests, each with the record's own row identifiers and named premises | `src/exec/m1_run.rs`, generated `m1_threads.bin` / `m1_bootstrap.bin` / `m1_fault.bin` | `43_m1_acceptance.jsonl/test_vector` |
| Build-time generation and checking: layout arithmetic, `msgh_bits` recomputation, descriptor words, reply identifier, status-word signals, trap index inversion, the gate labels | `build.rs` (`generate_m1_spec`, `generate_m1_programs`) | `43_m1_acceptance.jsonl/regression_gate`, `38_build_conventions.jsonl` |

The three groups M1 adds are `[threads]`, `[messages]` and `[faults]`. The `per_thread_scope` platform-entry verdict uses the real M1 two-thread observations V1-1 through V1-6 and V1-9, including the first read of the new thread. The
regression gate's eleven existing labels are unchanged, and `build.rs` refuses to
build if one of them stops appearing in `src/`.

### The eighth round: what a check may rest on

The eighth round of verification found eleven places where a check decided something
other than what it names. Each one is now arranged as the record asks, and the
arrangement is a build-time check where it can be:

| requirement | where it lives now | record |
|---|---|---|
| the fault vector writes its pattern **at** the address the map call returned and reads it back from the same address, and a mismatch is a named premise that stops the rows | `build.rs` (`m1_fault_program`, and the page check that decodes the store/read-back pair), `exec/m1_run.rs` (`fault_premises`) | `test_vector/exception_delivered_and_retried`, step S3 |
| the vector with no handler sends **no** set request; the build decodes the branch that skips it | `build.rs` (branch decoding), `exec/m1_run.rs` (premise over the program's own record and both scope masks) | `test_vector/fault_without_handler_ends_task`, premise |
| a fault no scope takes ends the task, and a run that produces no verdict is reported as `FAIL` instead of parking the machine (`thread::QUIESCENT_WORD`) | `thread/mod.rs` (`switch`), `exec/m1_run.rs` (`run_verdict`) | `reading_rule.no_verdict_outcome` |
| the end of a thread keeps the name of its port as a **dead name**: sends fail, the deallocation still answers 0 once, and names other threads hold are untouched | `syscall/ports.rs` (`mark_dead`, the dead-name right), `ipc/mod.rs` (`thread_end`), `syscall/m1.rs` | `thread_terminate.what_another_thread_observes`, `dead_name_contract/dead_and_absent` |
| the two identity names are resolved **at receipt**, inside the delivery, and are shown to be live names of the receiving space by two sends the program makes before it answers | `ipc/msg.rs` (`deliver_out` → `note_identity`), `build.rs` (steps H0a/H0b), `exec/m1_run.rs` | `exception_message/raise_message.identity_at_receipt`, row V3-10 |
| a check places its own pages outside the range it tests | `mm/shared_region.rs` (`own_page`), `exec/m1_run.rs` (`place_pages`) | `where_a_check_places_its_own_pages`, `premise_notes` |
| the release of an address space leaves the page-zero guard **and** no page of the old program, and the two statements hold in one run | `mm/vma.rs` (`count_placed`), `exec/milestone3b.rs` | `page_zero_contract/address_zero_inaccessible` |
| the created thread's **first** read of its per-thread value is observed before it installs one | `build.rs` (step C0), `exec/m1_run.rs` (row V1-9) | `per_thread_value/observing_the_initial_value` |
| a fault at another address fails the premise instead of turning the rows green | `thread/mod.rs` (`note_fault`), `ipc/exception.rs`, `exec/m1_run.rs` | `test_vector/*`, premise "the address does not translate" |
| the send-once reply right of a request to a system port is spent by its one answer, and both counters are printed | `ipc/mod.rs` (`hold_reply_right`/`spend_reply_right`, `Counters`), `ipc/service.rs` | `control_message.common.reply_rule` |
| a failed premise names itself and its dependent rows read `not carried out` | `exec/m1_run.rs` (`Judge`, `row!`, `premise!`) | `reading_rule.rows_of_a_failed_premise` |

## The filesystem layer (`50_vfs_contract.jsonl`)

A directory is an object. `open("/")` answers a descriptor, `fstat` on it reports
the type of a directory, and a name inside it opens from that descriptor with
`openat`. The layer is `src/vfs/`:

| module | what it owns |
|---|---|
| `vfs::tree` | the objects: the tree the build places (`backend_contract/staging_tree`) and the reserved surface (`constant/reserved_names`). A directory is derived from the paths below it, so it needs no table of its own, and an object is named by the location it sits at |
| `vfs` (`mod.rs`) | name resolution (`name_resolution/path_grammar`), the descriptor table, the current directory, the mount table and its one mount |
| `vfs::ops` | the calls, and the **order** in which they answer a refusal (`refusal_order/decision_order`) |
| `vfs::spec` | every number, generated by `build.rs` from the records |
| `vfs::selftest` | the eight acceptance vectors, 41 rows, run at EL1 through the real dispatcher |

### What a program can reach

| path | kind | note |
|---|---|---|
| `/` | directory | the mount table's root; `.` and `..` are both the root |
| `/dev/null` | regular file | empty |
| `/etc/motd`, `/hello` | regular file | content the build places |
| `/link` | symbolic link | target `/etc/motd`; `lstat` reports `0xA000` and the target's length |
| `/usr/bin/true`, `/usr/lib/dyld` | regular file | the images the loader maps |
| `/usr/share/pattern.bin` | regular file | 20 KiB of a deterministic pattern, the object the mapping vector maps |
| `/.vfs` | directory | the reserved name, answered before any backend is asked |
| `/.vfs/capabilities` | directory | one file per facility this system has; empty here |
| `/.vfs/mounts`, `/.vfs/mounts/0` | directory | one entry per mount, then the facts of that mount as files |

Each file under `/.vfs/mounts/0` is the value as bytes —
`mount_point` (`/`), `case_sensitive` (`1`), `normalization` (`none`),
`read_only` (`1`), `capabilities` (16 lowercase hexadecimal digits) — so a check
of the mount's policy reads a file and interprets nothing.

### The answers that are decided in an order

`refusal_order/decision_order` fixes six steps, and each handler applies them in
that order and no other: the arguments (14, 22), the descriptor (9), the name
(2, 20, 62, 63), the object's kind (21, 19), the mount (30), the facility (45).
Two consequences a program can see on its first call:

```
open("/missing", O_WRONLY)   -> -1, 2   (the name is decided before the mount)
open("/hello",   O_WRONLY)   -> -1, 30  (the mount refuses every change with one value)
read(dirfd, buf, 64)         -> -1, 21  (a refused operation, not a wrong argument;
                                         the enumeration position does not move)
open("/.vfs/capabilities/shared_cache") -> -1, 45
open("/.vfs/capabilities/anything_else") -> -1, 2
```

A capability name is a *known* name: the set of facility names is fixed, so the
answer about it is about the facility and never about the name. That is the whole
of "this system has no shared cache", in one call.

### Enumeration

`getdirentries(196)` writes one record per entry into the caller's buffer and
returns the number of bytes written, `0` at the end, and `EINVAL` for a buffer
that does not hold one record — a zero answer is reserved for the end of the
directory. A record is

```text
0   d_ino      8   the identity the type report answers for the same object
8   d_seekoff  8   written as 0
16  d_reclen   2   the length of this record; a multiple of 8
18  d_namlen   2   the length of the name in bytes
20  d_type     1   the type of `constant/entry_type` (4, 8, 10 for this tree)
21  d_name         the bytes, a zero, then padding to d_reclen
```

The record fixes the fields and their widths and leaves the order and the padding
to the platform's own interface; `build.rs` checks that the fixed fields are 13
bytes, that a record with a 255-byte name is 280 bytes and so inside the record's
512-byte bound, and that every entry type equals its file type shifted by twelve.
`.` and `..` are entries of every directory, and `lseek(fd, 0, SEEK_SET)` restarts
one pass.

### A read-only backend and a mapped file

Every change answers `EROFS` (30) and changes nothing: the table of
`backend_contract/staging_tree.changes` is **generated** into the kernel
(`spec::REFUSALS`, 21 rows) and `vfs::ops::install` registers a handler per row, so a call
cannot answer something the record does not state. A flush (`fsync`, `sync`)
answers 0 and does nothing.

`mmap` of a file copies the object's bytes into the mapping, so the mapping
outlives the descriptor that created it: a loader maps an image and closes the
file. The offset must be a multiple of the page size of the record
(`0x4000`, from the 16 KB `tt_geometry` entry), refused rather than rounded; a
mapping of a directory is `ENODEV`; a writable shared mapping of a descriptor open
read-only is `EACCES`. A page that starts at or beyond the object's length is not
mapped at all, so an access to it is a translation fault and not a read of zeros.

**One limit, stated rather than papered over**: this kernel maps with a 4 KiB
page, and the record's alignment is the 16 KiB one, so no leaf descriptor can end
the object inside its final page. The bytes between the object's last byte and the
end of that page therefore read as zero, while the pages that lie entirely outside
the object fault. A finer answer needs a smaller granule than the one this kernel
has.

### The self-test, and the two deviations

`[vfs]` prints one verdict line per vector and one line per row, naming the row id
and the value it observed:

```
[vfs] the filesystem layer (50_vfs_contract.jsonl)
[vfs]   7 placed node(s), 41 row(s) of 8 vector(s), 21 refusal(s) of the read-only table
[vfs]   VF1-1 ok   the root opens by name: value 3 carry false
...
[vfs] root and relative open: PASS
...
```

Two rows cannot be implemented as the record words them, and both are implemented
with their claim and their detection kept:

* `VF1-6` asks that a relative path answers 2 "while the current directory is the
  root and F is not a name at the root", but the same vector's step S6 requires the
  descriptor form of *that* name to succeed from a descriptor on the root, which is
  only possible when the name is at the root. The check therefore moves the current
  directory to a directory that does not hold the name, and the row still detects a
  path form that resolves from anywhere but the current directory.
* `VF4-5`/`VF4-6` require two paths built from "the directory of the premise" to
  reach the same object; with `..` that holds only when that directory is the root
  itself, so the root is the directory the two steps use.

Both readings are reported to the specification side; `specs/` was not changed.

### The initial stack

`macho_loader.jsonl/struct/entry_point_command.stacksize_rule` leaves the size to
the kernel ("0 => kernel default initial stack size"). 4 pages (16 KiB) was enough
for this kernel's own programs and not for a dynamic linker's startup, which reads
below that bottom and stops on a translation fault. The default is now 64 pages
(256 KiB), inside the region between `USRSTACK64` and the anonymous window. The
stack transcripts quoted elsewhere in this file were observed **before** that
change and name `[0x16fdfc000..0x16fe00000) 4 page(s)`; a run of this revision
reports `[0x16fdc0000..0x16fe00000) 64 page(s)`. That expectation is derived from
the constant, not observed.

## Notes / scope

* The specs state syscall *handler bodies* and the number→handler mapping live in
  the kernel and are not derivable from the dyld cache. This build supplies the
  full number→name/arity/noreturn tables plus a handler-hook registry.
* The chained-fixup resolver follows the arm64e bitfields from
  `macho_loader.jsonl` exactly. For the two plain 64-bit formats the spec fixes
  only the format ids, so the published non-PAC field layout is used (noted in
  `src/macho/fixups.rs`).
* PAC-authenticated pointers are decoded and materialised as plain addresses:
  the chained-fixup resolver never verifies or strips a signature (the spec's
  bind targets are ordinary stub addresses), and this holds whether or not the
  CPU has `FEAT_PAuth`. The kernel does opt EL0/EL1 into pointer authentication
  when the CPU implements it, but no instruction in the images `build.rs`
  generates is signed.
* `specs/` has no record for pointer authentication or BTI, so `src/arch/cpu.rs`
  carries the field positions, `SCTLR_EL1` control bits and the `AP*Key`
  system-register encodings straight from the Armv8.3-A/Armv8.5-A architecture
  standard. The keys are fixed non-zero constants rather than random material
  (the kernel has no entropy source yet), and a CPU that reports neither feature
  gets no `SCTLR_EL1` write at all.
* `specs/` *does* carry the `FEAT_PAuth_LR` group
  (`arm64_pauth_lr_emulation.jsonl`): the six masks/values, the
  undefined-instruction syndrome, the resume rules and the preconditions in
  `src/exception/pauth_lr.rs` are that record. `build.rs` repeats the mask table
  only to check the page it generates, and it also asserts the block offsets that
  the two `imm16` operands are computed from.
* The degradation is a deliberate, documented loss: a skipped `PACIBSPPC` also
  drops the implicit branch-target check the instruction would have performed
  (`bti_interaction.emulation_note`). That is acceptable here because no mapping
  sets the page-descriptor `GP` bit, so `BTI` enforces nothing at EL0 either way.
* The `EC 0` table keeps one row set per `mask`/`value` pair and nothing else:
  four `FEAT_CPA` encodings and six system-register encodings on top of the six
  `FEAT_PAuth_LR` words. The arithmetic rows are the only place where an
  operand field of `0b11111` means `SP` in one position (`Rn`, `Rd`) and `XZR` in
  another (`Rm`), which is why `cpa.rs` reads `Rm` through its own zero test
  rather than through `ArmSavedState64::read_reg`.
* `checked_result_rule` is implemented with `cpta_policy` fixed at `0`: with the
  policy at `1` the rule would force a deliberately non-canonical result, and
  this kernel follows the policy the specification requires so a word always
  produces the same value. `FEAT_CPA2`'s `SCTLR2_ELx.CPTA`/`CPTM` bits are never
  read, and no word of the group can raise an exception of its own.
* `negative_vector` 12 of `arm64_undefined_insn_emulation.jsonl`
  (`0x9a006000`) says in its `reason` that bits [15:13] = `0b011` leave the word
  unallocated but gives `"consumed as ADDPT"` as its `expected` value. The mask
  `0xffe0e000` decides, the entry file forbids widening a mask, and the word
  therefore stays fatal — it is exercised as a negative control so the choice is
  visible in the transcript rather than only in this note.
* The frame in `src/arch/vectors.S` no longer uses a guest register as scratch.
  Before that fix an EL0 context lost `x9` on entry and `x10` on return from
  every exception, which would have made an emulated word's "nothing else
  changes" claim false even though the C handler touched nothing.
* Pages whose `page_start` entry has the `START_MULTI` bit (shared-cache
  multi-start) are counted and skipped; no image this kernel loads produces
  them.
* Single core, no preemption, one user address space at a time. Loading a new
  image (or releasing the address space explicitly) returns every user frame and
  every emptied page table to the pool; the 3B run asserts that the counters come
  back to the baseline.
* Module sections are page-aligned one per run, so permissions are exact at the
  cost of padding; the module and heap windows are bump-allocated and never
  reuse released virtual space. `SHN_COMMON`, compressed sections and
  relocation types outside the supported set are rejected rather than guessed.
* Variadic `printk` forwards the integer argument registers only: floating-point
  varargs are not passed through, and width/precision modifiers are accepted
  but ignored.
* The universal-container layout is defined by `build.rs` (big-endian magic,
  `fat_arch`/`fat_arch_64` tables, 16-byte aligned slices), because `specs/` has
  no record for one. The same generator writes the commpage constants from
  `dyld_runtime_abi.jsonl`.
* The commpage signature (16 bytes), the layout revision, the cache line size and
  the CPU capability words are kernel facts, not spec facts: the records fix the
  offsets and widths only. Fields the kernel has no source for (time of day,
  boot time, memory pressure, dyld flags) are published as zero rather than
  invented, and 3B only asserts on the ones it can derive.
* `esr_ec_encodings` lists the EL1 abort classes; the lower-EL encodings
  (`0b100100` data abort, `0b100000` instruction abort) are the architected values
  of the same field and are added in `src/exception/esr.rs` so an EL0 fault can be
  named and recovered from.
* `mach_msg2_trap` (index 47) is named and dispatched but not implemented: the
  packed 64-bit message form needs an IPC object this kernel does not have, so it
  answers `KERN_FAILURE`. `mach_msg_trap`/`mach_msg_overwrite_trap` do run, over
  the private request/reply framing in `src/syscall/mach_vm.rs`.
* `csops` answers every op the spec defines, but the *content* is fixed by the
  image: ad-hoc, no cdhash, no entitlements, no team id, no identity — which is
  exactly `EINVAL`/`ERANGE`/`ENOENT` per the `csops_buffer` table.
* Syscall behaviour is trace-driven: a `sysctl` MIB or name that `specs/` does
  not define is logged with its full MIB array or key and answered `ENOENT`; an
  unregistered BSD number logs the call and returns `ENOSYS`; an empty Mach trap
  slot logs the trap and returns `KERN_INVALID_ARGUMENT`. Nothing is guessed to
  make a caller happy.
* The external payload bundle is build output, not a specification: `build.rs`
  decides the staging layout and the virtual-path mapping, the kernel sees only
  the generated `(path, bytes)` table, and the coordinates of an injected rootfs
  never appear in the sources. The dummy tree under `target/` is regenerated on
  every build for the same reason.
* The initial stack is 8-byte aligned only (`stack_alignment_rule`): the kernel
  performs no 16-byte rounding, leaving that to the linker after entry.
* The size of the guard that contains address 0 is not fixed by
  `page_zero_contract` ("this specification does not fix a size for it"), so this
  build reserves the largest `L3` leaf of the two table geometries
  `arm64_mmu_exceptions.jsonl` states (`0x4000`): it contains the page of address 0
  under either granule, and a `const` assertion in `mm::page_zero` keeps it a whole
  number of pages, a multiple of both leaves, and below `USER_BASE`.
* A request that names the guard answers status 1 and not the record's default 3,
  because the guard lies below `USER_BASE` and that is the family's documented
  "leaves the usable address range" case. The record allows this reading: a check
  "must not depend on the value beyond 'the request did not succeed and nothing was
  mapped there'", and that is what the check requires. A guard that ever reached
  into the window would answer 3 through the explicit belt in
  `mm::vm::map_region_guarded`.
* The command word of the descriptor-flags query is not in `specs/`: the record
  names the call (92) and its two answers only, so `F_GETFD` (`1`) is taken from the
  public BSD interface and documented next to the generated constant.
* `shared_region_bootstrap.returns.EFAULT` is answered only where a base would be
  written (the committed state). A configured region that does not exist answers 22
  without touching the caller's cell, which is the branch dyld's fallback depends on.
* The width of an access in the fault record is reported only when `ISS[24]`
  (`ISV`) says the syndrome is valid; a translation fault usually does not carry it,
  and the trace then says `not carried (ISV=0)` instead of inventing a size.

## Licence

MIT OR Apache-2.0 (original implementation).
