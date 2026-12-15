//! Runtime support: the Rust entry point (`kernel_main`), the panic handler and
//! the print macros.
//!
//! Licence: MIT OR Apache-2.0.

use core::fmt::Write;
use core::panic::PanicInfo;

use crate::arch::cpu;
use crate::drivers::uart;
use crate::{abi, macho, syscall};

pub const KERNEL_NAME: &str = "Kitsune";
pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The Rust entry point reached from `_start` (see boot/start.S).
///
/// Never returns.
#[no_mangle]
pub extern "C" fn kernel_main() -> ! {
    // 1. Bring the console up.
    uart::init();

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
    syscall::mach::install_demo_handlers();
    syscall::selftest();
    syscall::dispatch_selftest();

    // 6. Enable the MMU: identity-map kernel RAM + UART (EL1-only) and set up
    //    TTBR0 for user space.
    println!();
    println!("[mm] enabling MMU (4KB granule, TTBR0/TTBR1)...");
    uart::flush();
    unsafe { crate::mm::init_mmu() };
    println!("[mm] MMU enabled. TCR_EL1 set, VBAR still {:#x}.", cpu::read_vbar_el1());

    // 7. Load and run the embedded arm64 Mach-O test program at EL0.
    println!();
    println!("[exec] loading embedded Mach-O test program ...");
    uart::flush();
    let status = unsafe { crate::exec::run_test_program() };

    println!();
    println!("==============================================");
    if status == crate::exec::TEST_EXIT_CODE {
        println!("[exec] EL0 program exited with status {} (EXPECTED).", status);
        println!("[exec] MILESTONE 2A: PASS");
    } else {
        println!("[exec] EL0 program exited with status {} (expected {}).", status, crate::exec::TEST_EXIT_CODE);
        println!("[exec] MILESTONE 2A: FAIL");
    }
    println!("==============================================");

    // 8. Exercise the EL1 exception vector table + register-frame dump.
    crate::exception::trigger_breakpoint_selftest();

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
