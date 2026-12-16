//! Syscall / Mach-trap tracing for the dynamic-linker bootstrap (Milestone 3A).
//!
//! A real `/usr/lib/dyld` calls the kernel through dozens of entry points before
//! it has done anything useful. When the trace is enabled the dispatcher logs
//! every call it sees: the selector, the symbolic name from the ABI tables, the
//! first six argument registers (`x0..x5`), the caller's `ELR_EL1` translated
//! into `image + offset`, and the reply. Entries with no registered handler are
//! marked `UNIMPLEMENTED` and answered with `ENOSYS` (BSD) or `KERN_FAILURE`
//! (Mach) instead of faulting, so a foreign binary can keep running and the
//! transcript still shows exactly where it touched an unimplemented surface.
//!
//! Counters are plain statics: the kernel is single-core and the dispatcher runs
//! with interrupts masked.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::dispatch;
use crate::arch::saved_state::ArmSavedState64;
use crate::exec::images;

/// Which dispatcher path a record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bsd,
    Mach,
}

/// Running totals for the summary line.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    pub bsd_calls: u32,
    pub bsd_missing: u32,
    pub mach_calls: u32,
    pub mach_missing: u32,
    pub faults: u32,
}

static mut ENABLED: bool = false;
static mut COUNTERS: Counters = Counters {
    bsd_calls: 0,
    bsd_missing: 0,
    mach_calls: 0,
    mach_missing: 0,
    faults: 0,
};

/// Start recording (called just before control passes to a traced image).
pub fn begin() {
    unsafe {
        let c = &mut *core::ptr::addr_of_mut!(COUNTERS);
        *c = Counters::default();
        core::ptr::write_volatile(core::ptr::addr_of_mut!(ENABLED), true);
    }
}

/// Stop recording.
pub fn end() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(ENABLED), false);
    }
}

/// True while the trace is on.
pub fn enabled() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ENABLED)) }
}

/// Snapshot the counters.
pub fn counters() -> Counters {
    unsafe { *core::ptr::addr_of!(COUNTERS) }
}

/// Present a program counter as `image+0xoffset` (or a bare address).
fn caller(pc: u64, buf: &mut [u8]) -> &str {
    use core::fmt::Write;
    let n = {
        let mut w = crate::exec::stack::StrBuf::new(buf);
        match images::describe(pc) {
            Some((name, off)) => {
                let _ = write!(w, "{}+{:#x}", name, off);
            }
            None => {
                let _ = write!(w, "{:#x}", pc);
            }
        }
        w.len()
    };
    crate::exec::stack::written(&buf[..n])
}

/// Log one BSD syscall record.
///
/// `elr` is `ELR_EL1` as saved by the vector code, i.e. the instruction *after*
/// the `svc`.
pub fn record_bsd(number: u32, args: &[u64; 8], elr: u64, value: u64, error: bool, handled: bool) {
    if !enabled() {
        return;
    }
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    c.bsd_calls += 1;
    if !handled {
        c.bsd_missing += 1;
    }
    let name = dispatch::bsd_lookup(number).map(|e| e.name).unwrap_or("?");
    let mut cbuf = [0u8; 40];
    let mut rbuf = [0u8; 24];
    let rn = {
        use core::fmt::Write;
        let mut w = crate::exec::stack::StrBuf::new(&mut rbuf);
        if error {
            let _ = write!(w, "errno {}", value as i32);
        } else {
            let _ = write!(w, "{:#x}", value);
        }
        w.len()
    };
    let reply = crate::exec::stack::written(&rbuf[..rn]);
    crate::println!(
        "[trace] bsd #{:<3} {}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}) <- {}{} -> {}",
        number,
        name,
        args[0],
        args[1],
        args[2],
        args[3],
        args[4],
        args[5],
        caller(elr, &mut cbuf),
        if handled { "" } else { " UNIMPLEMENTED" },
        reply
    );
}

/// Log one Mach trap record.
pub fn record_mach(index: u32, args: &[u64; 8], elr: u64, value: u64, handled: bool) {
    if !enabled() {
        return;
    }
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    c.mach_calls += 1;
    if !handled {
        c.mach_missing += 1;
    }
    let name = dispatch::mach_lookup(-(index as i64))
        .map(|e| e.name)
        .unwrap_or("?");
    let mut cbuf = [0u8; 40];
    crate::println!(
        "[trace] mach -{:<3} {}({:#x}, {:#x}, {:#x}, {:#x}) <- {}{} -> {:#x}",
        index,
        name,
        args[0],
        args[1],
        args[2],
        args[3],
        caller(elr, &mut cbuf),
        if handled { "" } else { " UNIMPLEMENTED" },
        value
    );
}

/// Log an exception taken from EL0 that is not an `svc` (fault, undefined
/// instruction, …) and count it.
pub fn user_fault(frame: &ArmSavedState64, ec_name: &str) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    c.faults += 1;
    let mut cbuf = [0u8; 40];
    crate::println!(
        "[trace] EL0 fault {} at {} (FAR={:#x}, ELR={:#x}, x16={:#x})",
        ec_name,
        caller(frame.pc, &mut cbuf),
        frame.far,
        frame.pc,
        frame.x[16]
    );
    crate::println!(
        "[trace]        x0={:#x} x1={:#x} x2={:#x} x3={:#x} x8={:#x} sp={:#x}",
        frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[8], frame.sp
    );
}

/// Print the end-of-run summary.
pub fn summary() {
    let c = counters();
    crate::println!(
        "[trace] totals: bsd {} call(s) ({} unimplemented), mach {} call(s) ({} unimplemented), faults {}",
        c.bsd_calls, c.bsd_missing, c.mach_calls, c.mach_missing, c.faults
    );
}
