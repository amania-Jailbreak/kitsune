//! `_start` — the very first instructions executed after the bootloader/QEMU
//! hands control to the kernel image at 0x4008_0000.
//!
//! Responsibilities (per the task):
//!   1. mask interrupts, set up a stack
//!   2. clear .bss
//!   3. install the exception vector table in VBAR_EL1
//!   4. call into Rust `kernel_main`
//!
//! Licence: MIT OR Apache-2.0.

use core::arch::global_asm;

global_asm!(include_str!("start.S"));

extern "C" {
    /// Boot stack top (defined in start.S).
    static __boot_stack_top: u8;
    /// BSS bounds (defined in kernel.ld).
    static __bss_start: u8;
    static __bss_end: u8;
}

// Force the linker to keep .text.boot first.
#[used]
#[link_section = ".text.boot"]
static KEEP_TEXT_BOOT: u8 = 0;
