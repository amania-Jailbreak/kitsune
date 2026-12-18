//! Runtime support: the Rust entry point (`kernel_main`), the panic handler and
//! the print macros.
//!
//! Licence: MIT OR Apache-2.0.

use core::fmt::Write;
use core::panic::PanicInfo;

use crate::arch::cpu;
use crate::drivers::uart;
use crate::{abi, macho, syscall, vfs};

pub const KERNEL_NAME: &str = "Kitsune";
pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The Rust entry point reached from `_start` (see boot/start.S).
///
/// Never returns.
#[no_mangle]
pub extern "C" fn kernel_main() -> ! {
    // 1. Bring the console up.
    uart::init();

    // 1b. Opt EL0 into the architectural controls a user program expects:
    //     FP/SIMD, the counter-timer registers and CTR_EL0/DC ZVA. `start.S`
    //     has already set CPACR_EL1.FPEN so that Rust code may use NEON; this
    //     adds the EL0-only bits.
    unsafe { cpu::enable_el0_controls() };

    // 1c. FEAT_PAuth (Armv8.3-A) and FEAT_BTI (Armv8.5-A): read the ID
    //     registers and, when the CPU implements them, program the
    //     pointer-authentication keys and opt EL0 in. Both writes are
    //     read-modify-write on `SCTLR_EL1`, before `enable_mmu` adds its bits.
    let crypto = cpu::crypto_features();
    let pauth_enabled = unsafe { cpu::enable_pointer_auth(&crypto) };
    let bti_enabled = unsafe { cpu::enable_bti(&crypto) };

    println!();
    println!("==============================================");
    println!("  {} kernel v{}", KERNEL_NAME, KERNEL_VERSION);
    println!("  clean-room aarch64 (no_std) foundation");
    println!("==============================================");
    println!(
        "> Booted at EL{} (CurrentEL)",
        cpu::current_el()
    );
    println!("> MIDR_EL1   = {:#018x}", cpu::read_midr_el1());
    println!("> MPIDR_EL1  = {:#018x}", cpu::read_mpidr_el1());
    println!("> VBAR_EL1   = {:#018x}", cpu::read_vbar_el1());
    println!(
        "> CNTPCT_EL0 = {}",
        cpu::cntpct_el0()
    );
    println!(
        "> CPACR_EL1={:#x} (FPEN={:#x}) CNTKCTL_EL1={:#x} (EL0PCTEN={} EL0VCTEN={})",
        cpu::read_cpacr_el1(),
        (cpu::read_cpacr_el1() >> 20) & 0x3,
        cpu::read_cntkctl_el1(),
        cpu::read_cntkctl_el1() & 1,
        (cpu::read_cntkctl_el1() >> 1) & 1
    );
    println!(
        "> SCTLR_EL1={:#018x} (DZE={} UCT={})",
        cpu::read_sctlr_el1(),
        (cpu::read_sctlr_el1() >> 14) & 1,
        (cpu::read_sctlr_el1() >> 15) & 1
    );
    println!(
        "> ID_AA64ISAR1_EL1={:#010x} (APA={} API={} GPA={} GPI={})",
        crypto.isar1,
        crypto.apa(),
        crypto.api(),
        crypto.gpa(),
        crypto.gpi()
    );
    println!(
        "> ID_AA64ISAR2_EL1={:#010x} (APA3={} GPA3={}) ID_AA64PFR1_EL1={:#010x} (BT={})",
        crypto.isar2,
        crypto.apa3(),
        crypto.gpa3(),
        crypto.pfr1,
        crypto.bt()
    );
    println!(
        "> ID_AA64ISAR3_EL1={:#010x} (PACM={} CPA={}) -> FEAT_PAuth_LR {}, FEAT_CPA {}",
        crypto.isar3,
        crypto.pacm(),
        crypto.cpa(),
        if crypto.pauth_lr() {
            "implemented"
        } else {
            "absent (the six LR forms are emulated at EL0)"
        },
        if crypto.cpa_implemented() {
            "implemented"
        } else {
            "absent (the four pointer arithmetic words are emulated at EL0)"
        }
    );
    let ctl = cpu::read_sctlr_el1();
    println!(
        "> PAuth={} (EnIA={} EnIB={} EnDA={} EnDB={}) BTI={} (BT0={})",
        if pauth_enabled { "enabled" } else { "unsupported" },
        (ctl >> 31) & 1,
        (ctl >> 30) & 1,
        (ctl >> 27) & 1,
        (ctl >> 13) & 1,
        if bti_enabled { "enabled" } else { "unsupported" },
        (ctl >> 35) & 1
    );

    // 2. Re-install the vector table via the typed helper (idempotent) and
    //    verify it stuck.
    unsafe { crate::arch::vectors::install() };
    println!("> vector table installed (VBAR_EL1 = {:#018x})", cpu::read_vbar_el1());

    // 3. Report the ABI module status.
    abi::selftest();

    // 4. Report the Mach-O loader skeleton status.
    macho::selftest();

    // 5. Install the demo handlers and report dispatcher table status.
    syscall::bsd::install_demo_handlers();
    syscall::limits::install();
    syscall::mach::install_demo_handlers();
    syscall::clock::install();
    // Milestone 3A: the surface a dynamic linker bootstraps through.
    syscall::dyld_init::install();
    // The calls and the traps of milestone M1 (threads, port rights and the
    // message trap) are registered last, so the paths they replace are theirs.
    syscall::m1::install();
    // The filesystem layer: the calls of `50_vfs_contract.jsonl`. It is installed
    // last, so the descriptor table and the refusals it answers with are the ones
    // a program meets. It replaces no handler: every call number it binds is one
    // no earlier module bound, `write` (4) and `read` (3) stay with
    // `syscall::bsd` because the console route of both is there, and both
    // statements are refused by the build if they stop being true
    // (`src/vfs/ops.rs`, `const _`; `build.rs`, `verify_call_ownership`).
    vfs::ops::install();
    crate::drivers::virtio_net::udp::install();
    crate::drivers::virtio_net::tcp::install();
    crate::drivers::virtio_net::sockopt::install();
    syscall::selftest();
    syscall::dispatch_selftest();

    // 5b. The failure side of the five port-returning traps
    //     (`mach_trap_return/trap_return_convention.failure_conditions`): each
    //     condition this kernel can produce is produced, and x0 is 0 in it.
    let ports_ok = syscall::ports::selftest();
    let _ = ports_ok;

    // 6. Enable the MMU: identity-map kernel RAM + UART (EL1-only) and set up
    //    TTBR0 for user space.
    println!();
    println!("[mm] enabling MMU (4KB granule, TTBR0/TTBR1)...");
    uart::flush();
    unsafe { crate::mm::init_mmu() };
    println!("[mm] MMU enabled. TCR_EL1 set, VBAR still {:#x}.", cpu::read_vbar_el1());
    crate::drivers::virt_irq::selftest();
    // The page that contains address 0 is reserved as soon as there is an address
    // space to reserve it in, and before any program's first instruction
    // (`page_zero_contract/address_zero_inaccessible`: "the guard is present before
    // the program's first instruction"; duty "reserve, do not map"). Nothing is mapped
    // and no frame is taken.
    let _ = crate::mm::page_zero::reserve();

    // 7. Mach VM helpers + the Mach-trap reply path (needs the MMU up), then
    //    the BSD VM syscall handlers through the real dispatcher.
    println!();
    unsafe { syscall::mach_vm::install_and_selftest() };
    syscall::vm_dispatch_selftest();


    // 8. Load and run the embedded multi-segment arm64 Mach-O test program at
    //    EL0: segment mapping with an ASLR slide, chained-fixup relocation,
    //    mmap/mprotect from the program itself, then exit(0). It runs twice —
    //    once at a kernel-chosen ASLR base and once at an explicitly forced
    //    base — to show that any load address works.
    println!();
    println!("[exec] loading embedded Mach-O test program (5 segments) ...");
    uart::flush();
    let (aslr_status, aslr_img) = unsafe { crate::exec::run_test_program(None) };
    uart::flush();
    println!();
    println!(
        "[exec] re-loading the same image at a forced base {:#x} ...",
        crate::mm::USER_BASE
    );
    uart::flush();
    let (fixed_status, fixed_img) = unsafe {
        crate::exec::run_test_program(Some(crate::mm::USER_BASE))
    };
    crate::exec::describe_regions();
    crate::println!(
        "> mm: frames in use after both EL0 runs: {}/{}",
        crate::mm::paging::frames_in_use(),
        crate::mm::paging::frames_total()
    );

    println!();
    println!("==============================================");
    let mut ok = true;
    for (label, status, img) in [
        ("aslr ", aslr_status, aslr_img),
        ("fixed", fixed_status, fixed_img),
    ] {
        match img {
            Some(img) => {
                let run_ok = status == crate::exec::TEST_EXIT_CODE
                    && img.fixups.rebases >= 2
                    && img.fixups.binds >= 2
                    && img.segments >= 5;
                ok &= run_ok;
                println!(
                    "[exec] {}: exit={} base={:#x} slide={} segments={} pages={} rebase={} bind={} ({} )",
                    label,
                    status,
                    img.image_base,
                    img.slide as i64,
                    img.segments,
                    img.mapped_pages,
                    img.fixups.rebases,
                    img.fixups.binds,
                    if run_ok { "OK" } else { "NOT OK" }
                );
            }
            None => {
                ok = false;
                println!("[exec] {}: image did not load", label);
            }
        }
    }
    if ok {
        println!("[exec] MILESTONE 2C: PASS");
    } else {
        println!("[exec] MILESTONE 2C: FAIL");
    }
    println!("==============================================");
    uart::flush();

    // 9. Loadable kernel modules: load the embedded ELF64 `ET_REL` test image
    //    into the kernel module window, relocate it, bind its KPI imports, run
    //    `init_module`, then unload it through `cleanup_module`.
    println!();
    let kmod_ok = unsafe { crate::kmod::selftest() };
    uart::flush();
    let _ = kmod_ok;

    // 10. Milestone 3A: universal Mach-O slice selection, dynamic-linker load,
    //     dyld launch stack and the traced syscall/Mach-trap surface.
    println!();
    let exec_3a = unsafe { crate::exec::dyld::run() };
    uart::flush();
    let _ = exec_3a;

    // 11. Milestone 3B: the full 48-bit user address space, the commpage at its
    //     fixed address, and the dyld bootstrap surface driven from EL0.
    println!();
    let exec_3b = unsafe { crate::exec::milestone3b::run() };
    uart::flush();
    let _ = exec_3b;

    // 11a. The placement decision and the failure contract of the allocation
    //      family (`mach_ipc_vm.jsonl`, D1/D2), the encoding of the status word
    //      and the report path with the end of a process
    //      (`30_report_and_exit.jsonl`, D3). Each prints one PASS/FAIL line.
    //
    //      The `[vm-contract]` block installs the two published commpage pages
    //      itself if the address space does not hold them, because one of its cases
    //      uses the second page as a read-only cell that needs no set-up step of
    //      its own; the pages are not evidence for anything, the premise line of
    //      that block is.
    println!();
    // The two ranges a program must never find mapped by accident
    // (`12_page_zero_and_shared_region.jsonl`): the guard that contains address 0
    // and the shared region of the target artifact. Both blocks are bookkeeping and
    // address-space queries; neither runs a program.
    unsafe { let _ = crate::exec::release_address_space(); }
    let page_zero_ok = unsafe { crate::mm::page_zero::selftest() };
    let shared_region_ok = unsafe { crate::mm::shared_region::selftest() };
    // The stop a read of address 0 produces, observed through the record the fault
    // path leaves behind (`stop_point_classification/address_zero_read`).
    unsafe { let _ = crate::exec::release_address_space(); }
    let page_zero_fault_ok = unsafe { crate::exec::page_zero_run::run() };
    let status_word_ok = syscall::proc::selftest();
    let vm_contract_ok = unsafe { syscall::vm_contract::selftest() };
    let report_contract_ok = unsafe { syscall::report_contract::selftest() };
    let _ = (
        status_word_ok,
        vm_contract_ok,
        report_contract_ok,
        page_zero_ok,
        shared_region_ok,
        page_zero_fault_ok,
    );

    // 11b. FEAT_PAuth_LR: the six link-register authentication forms, which a
    //      core without the feature reports as undefined instructions, are run
    //      at EL0 to prove the degradation rules (no-op / return via X30) and
    //      that a genuine undefined instruction still ends the context.
    println!();
    let pauth_lr_ok = unsafe { crate::exec::pauth_lr_run::run() };
    uart::flush();
    let _ = pauth_lr_ok;

    // 11b2. svc routing: the trap number in x16 decides the path, and the three
    //       trap numbers the specification says must not return are checked
    //       against a real EL0 exception round trip.
    println!();
    let svc_ok = unsafe { crate::exec::svc_run::run() };
    uart::flush();
    let _ = svc_ok;

    // 11b3. The platform syscall entry: ordered rule 1 of `svc_dispatch_order`,
    //       served at EL0 - read, install, no-op, the marker shapes, the
    //       preserved flags, the per-thread value the thread itself reads
    //       through TPIDRRO_EL0, and the value next to the marker that is not
    //       this entry.
    println!();
    let platform_ok = unsafe { crate::exec::platform_run::run() };
    uart::flush();
    let _ = platform_ok;

    // 11c. EC 0 dispatch: the four FEAT_CPA pointer arithmetic instructions and
    //      the three system-register encodings of
    //      `arm64_undefined_insn_emulation.jsonl`, run at EL0 to prove the
    //      emulation rules and that an unmatched word still ends the context.
    println!();
    let ec0_ok = unsafe { crate::exec::undefined_run::run() };
    uart::flush();
    let _ = ec0_ok;

    // 11d. Milestone M1: the execution spine. The six acceptance vectors of
    //      `43_m1_acceptance.jsonl` run at EL0 - two threads of one task and the
    //      per-thread value, one round trip through the bootstrap service, and the
    //      four fault vectors - and each of the three groups prints one verdict
    //      line.
    println!();
    let m1_ok = unsafe { crate::exec::m1_run::run() };
    uart::flush();
    let _ = m1_ok;

    // 12. External payload: when the build was pointed at a tree with
    //     `KITSUNE_PAYLOAD_DIR`, boot its executable through the payload VFS
    //     with the traced syscall surface. Without the variable this does
    //     nothing at all.
    println!();
    crate::drivers::virtio_rng::init_boot();
    crate::drivers::virtio_net::prepare_admin();
    let payload_status = unsafe { crate::exec::payload_run::run() };
    uart::flush();
    let _ = payload_status;

    // 12b. The filesystem contract: the eight acceptance vectors of
    //      `50_vfs_contract.jsonl`, row by row, at EL1 through the real
    //      dispatcher. Each vector prints one verdict line and its rows name the
    //      value they observed.
    println!();
    // The block maps pages of its own, so the address space of the program that
    // ran before it is released first — the same order every other block of this
    // boot uses.
    unsafe {
        let _ = crate::exec::release_address_space();
    }
    let vfs_ok = unsafe { vfs::selftest::run() };
    uart::flush();
    let _ = vfs_ok;

    syscall::clock::selftest();
    crate::drivers::virtio_blk::selftest();
    crate::drivers::virtio_net::selftest();

    // 13. Exercise the EL1 exception vector table + register-frame dump.
    crate::exception::trigger_breakpoint_selftest();

    // Opt-in init owns the last EL0 slot. Ordinary boots keep the idle path.
    unsafe { crate::exec::payload_run::run_system_initialization(); }

    println!("[boot] Kitsune foundation initialised. Entering idle loop.");
    uart::flush();

    idle_loop()
}

/// Idle loop: expire the WFI-style wait, poll the console for a key so the
/// smoke test can exercise RX, and never return.
fn idle_loop() -> ! {
    let mut ticks: u64 = 0;
    loop {
        core::hint::spin_loop();
        if let Some(b) = uart::getc() {
            // Echo received characters back so the operator sees liveness.
            if b == 0x03 {
                // Ctrl-C: print a heartbeat and continue.
                println!("[idle] heartbeat at tick {}", ticks);
                uart::flush();
            } else {
                print!("{}", b as char);
            }
        }
        ticks = ticks.wrapping_add(1);
        if ticks % 50_000_000 == 0 && ticks != 0 {
            println!("[idle] tick {}", ticks);
            uart::flush();
        }
    }
}

#[panic_handler]
pub fn panic_handler_impl(info: &PanicInfo) -> ! {
    crate::drivers::uart::set_kernel_logs(true);
    // Best-effort console output; interrupts are already off in the kernel.
    let mut w = uart::console();
    let _ = writeln!(w);
    let _ = writeln!(w, "******** KERNEL PANIC ********");
    if let Some(loc) = info.location() {
        let _ = writeln!(w, " at {}:{}:{}", loc.file(), loc.line(), loc.column());
    }
    let _ = writeln!(w, " message: {}", info.message());
    let _ = writeln!(w, "******************************");
    uart::flush();
    crate::exception::halt_loop()
}
