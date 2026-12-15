//! Syscall and Mach-trap dispatcher.
//!
//! ABI rules (from `10_syscall_abi.jsonl`, `spec_syscall_abi.md`,
//! `mach_traps.jsonl`):
//!
//!   * selector register : x16
//!   * x16 >= 0          : BSD/Unix syscall path, x16 is not the number —
//!                         the BSD syscall *number* is also carried in x16 per
//!                         the spec ("indirect if x16==0"; the generic wrapper
//!                         puts the syscall number in x16). We treat the value
//!                         in x16 as the BSD syscall number when >= 0.
//!   * x16 < 0           : Mach trap. index = abs(x16); dispatch through the
//!                         Mach trap table (max 128).
//!   * arguments         : x0..x7
//!   * instruction       : svc #0x80
//!   * result            : x0
//!   * failure           : kernel sets carry (C) on failure; x0 = errno.
//!                         Success leaves C clear and x0 = result.
//!
//! Note: the specs explicitly state that the *table contents* (syscall ->
//! handler mapping) live in the kernel, not in the dyld cache. We provide the
//! table skeleton (names/arity/noreturn from `dispatch`) and a registry of
//! handler hooks that the rest of the kernel fills in. Unimplemented entries
//! return ENOSYS.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::dispatch::{self, BSD_SYSCALLS, MACH_TRAPS, MACH_TRAP_MAX};
use crate::abi::errno;
use crate::arch::saved_state::{self, ArmSavedState64};

pub mod bsd;
pub mod mach;
pub mod mach_vm;

/// Outcome of one syscall: either a value (carry clear) or an errno (carry set).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallResult {
    pub value: u64,
    /// true => carry set, `value` is the errno code
    pub error: bool,
}

impl SyscallResult {
    #[inline]
    pub const fn ok(v: u64) -> Self {
        Self { value: v, error: false }
    }
    #[inline]
    pub const fn err(e: i32) -> Self {
        Self {
            value: e as u64,
            error: true,
        }
    }
}

/// BSD syscall handler signature: arguments x0..x7 (x[0..8]).
pub type BsdHandler = fn(args: &[u64; 8]) -> SyscallResult;

/// Mach trap handler signature: arguments x0..x7.
pub type MachHandler = fn(args: &[u64; 8]) -> u64;

/// Maximum number of slots in the handler registry.
const HANDLER_SLOTS: usize = 1024;

/// A sparse handler registry: index -> optional fn pointer. Sparse storage
/// keeps the static footprint small. This is the *skeleton*: nothing is
/// registered by default, so every syscall returns ENOSYS unless a module
/// registers a hook during boot.
struct Registry {
    bsd: [Option<BsdHandler>; HANDLER_SLOTS],
    mach: [Option<MachHandler>; HANDLER_SLOTS],
}

impl Registry {
    const fn new() -> Self {
        Self {
            bsd: [None; HANDLER_SLOTS],
            mach: [None; HANDLER_SLOTS],
        }
    }
}

// The registry lives in .bss (mutable statics are fine in a single-core
// bootstrap kernel; the dispatcher runs with interrupts masked).
static mut REGISTRY: Registry = Registry::new();

/// Register a BSD syscall handler (number < HANDLER_SLOTS).
pub fn register_bsd(number: u32, h: BsdHandler) {
    unsafe {
        let reg = &mut *core::ptr::addr_of_mut!(REGISTRY);
        if (number as usize) < HANDLER_SLOTS {
            reg.bsd[number as usize] = Some(h);
        }
    }
}

/// Register a Mach trap handler (index < HANDLER_SLOTS).
pub fn register_mach(index: u32, h: MachHandler) {
    unsafe {
        let reg = &mut *core::ptr::addr_of_mut!(REGISTRY);
        if (index as usize) < HANDLER_SLOTS {
            reg.mach[index as usize] = Some(h);
        }
    }
}

fn lookup_bsd(number: u32) -> Option<BsdHandler> {
    unsafe {
        let reg = &*core::ptr::addr_of!(REGISTRY);
        reg.bsd.get(number as usize).copied().flatten()
    }
}

fn lookup_mach(index: u32) -> Option<MachHandler> {
    unsafe {
        let reg = &*core::ptr::addr_of!(REGISTRY);
        reg.mach.get(index as usize).copied().flatten()
    }
}

/// Dispatch from a saved exception frame (called by the exception layer for
/// an SVC #0x80 from a lower EL). Writes the result back into the frame.
pub fn dispatch_from_frame(frame: &mut ArmSavedState64) {
    let selector = frame.x16() as i64;
    let args: [u64; 8] = [
        frame.x[0], frame.x[1], frame.x[2], frame.x[3],
        frame.x[4], frame.x[5], frame.x[6], frame.x[7],
    ];

    if selector >= 0 {
        let number = selector as u32;
        let res = dispatch_bsd(number, &args);
        apply_result(frame, res);
    } else {
        // Mach trap: index = abs(selector)
        let index = (-selector) as u32;
        let ret = dispatch_mach(index, &args, &mut |frame, v| {
            frame.set_x0(v);
        });
        // Mach traps use a 32-bit return convention with no carry flag.
        frame.set_x0(ret.value);
        if ret.error {
            // For a Mach trap the failure is expressed in the return value
            // itself (kern_return_t / mach_msg_return_t); do not set carry.
        }
    }
    // NOTE: for AArch64 SVC, ELR_EL1 already holds the address of the
    // instruction *after* the SVC, so we must NOT advance pc here.
}

/// Result of a Mach trap dispatch (we keep the flag for symmetry).
pub struct MachRet {
    value: u64,
    error: bool,
}

fn apply_result(frame: &mut ArmSavedState64, res: SyscallResult) {
    frame.set_x0(res.value);
    // Encode carry in the saved CPSR: success => C=0, error => C=1.
    if res.error {
        frame.cpsr |= saved_state::PSR_C as u32;
    } else {
        frame.cpsr &= !(saved_state::PSR_C as u32);
    }
}

/// Dispatch a BSD syscall by number.
pub fn dispatch_bsd(number: u32, args: &[u64; 8]) -> SyscallResult {
    if let Some(h) = lookup_bsd(number) {
        return h(args);
    }
    // No handler registered: the spec's table is kernel-side; until a module
    // registers one we return ENOSYS (for numbers that are even *defined*) or
    // ENOSYS too for unknown ones (do not leak table membership).
    let _ = dispatch::bsd_lookup(number);
    SyscallResult::err(errno::ENOSYS)
}

/// Dispatch a Mach trap by index (abs of the negative x16 selector).
pub fn dispatch_mach(index: u32, args: &[u64; 8], _set_x0: &mut dyn FnMut(&mut ArmSavedState64, u64)) -> MachRet {
    if index > MACH_TRAP_MAX {
        return MachRet { value: 4, error: true }; // KERN_INVALID_ARGUMENT
    }
    if let Some(h) = lookup_mach(index) {
        return MachRet { value: h(args), error: false };
    }
    // Unimplemented trap: return a generic failure code (kern_return_t failure).
    MachRet { value: 5, error: true }
}

/// Drive the BSD virtual-memory handlers (`mmap` #197, `mprotect` #74,
/// `munmap` #73) through the real dispatcher with synthetic frames.
///
/// This runs after the MMU is up: it maps two pages, changes their protection,
/// releases them, and checks that a second `munmap` of the same range reports
/// EINVAL with the carry flag set.
pub fn vm_dispatch_selftest() {
    println!("---------------------------------------------");
    println!("[syscall] BSD virtual-memory handlers (#197/#74/#73)");

    // mmap(addr=0, len=8192, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE)
    let mut mmap_frame = ArmSavedState64::zeroed();
    mmap_frame.x[16] = 197;
    mmap_frame.x[0] = 0;
    mmap_frame.x[1] = 8192;
    mmap_frame.x[2] = 3; // PROT_READ | PROT_WRITE
    mmap_frame.x[3] = 0x1002; // MAP_ANON | MAP_PRIVATE
    mmap_frame.x[4] = u64::MAX; // fd = -1
    mmap_frame.x[5] = 0;
    dispatch_from_frame(&mut mmap_frame);
    let base = mmap_frame.x[0];
    let mapped_ok = (mmap_frame.cpsr & (saved_state::PSR_C as u32)) == 0 && base != 0;
    println!("[syscall] -> x0={:#x} carry={}", base, !mapped_ok);

    // mprotect(base, 8192, PROT_READ)
    let mut prot_frame = ArmSavedState64::zeroed();
    prot_frame.x[16] = 74;
    prot_frame.x[0] = base;
    prot_frame.x[1] = 8192;
    prot_frame.x[2] = 1; // PROT_READ
    dispatch_from_frame(&mut prot_frame);
    let prot_ok = (prot_frame.cpsr & (saved_state::PSR_C as u32)) == 0;
    println!("[syscall] -> x0={} carry={}", prot_frame.x[0], !prot_ok);

    // munmap(base, 8192) must release both frames
    let before = crate::mm::paging::frames_in_use();
    let mut munmap_frame = ArmSavedState64::zeroed();
    munmap_frame.x[16] = 73;
    munmap_frame.x[0] = base;
    munmap_frame.x[1] = 8192;
    dispatch_from_frame(&mut munmap_frame);
    let after = crate::mm::paging::frames_in_use();
    let unmap_ok = (munmap_frame.cpsr & (saved_state::PSR_C as u32)) == 0 && after + 2 == before;
    println!(
        "[syscall] -> x0={} frames {} -> {} carry={}",
        munmap_frame.x[0],
        before,
        after,
        !unmap_ok
    );

    // munmap of the same range again: nothing left to unmap => EINVAL + carry
    let mut again_frame = ArmSavedState64::zeroed();
    again_frame.x[16] = 73;
    again_frame.x[0] = base;
    again_frame.x[1] = 8192;
    dispatch_from_frame(&mut again_frame);
    let err_ok = (again_frame.cpsr & (saved_state::PSR_C as u32)) != 0
        && again_frame.x[0] as i32 == errno::EINVAL;
    println!(
        "[syscall] double munmap -> x0={} (EINVAL={}) carry={}",
        again_frame.x[0],
        errno::EINVAL,
        err_ok
    );
    println!(
        "[syscall] VM handler self-test: {}",
        if mapped_ok && prot_ok && unmap_ok && err_ok {
            "PASS"
        } else {
            "FAIL"
        }
    );
}

/// Print a status summary of the dispatch tables.
pub fn selftest() {
    println!(
        "> syscall: BSD table {} entries (max #{})",
        BSD_SYSCALLS.len(),
        dispatch::BSD_SYSCALL_MAX
    );
    println!(
        "> syscall: Mach trap table {} entries",
        MACH_TRAPS.len()
    );
    // Resolve a couple of well-known entries to prove the table is populated.
    if let Some(e) = dispatch::bsd_lookup(4) {
        println!("> syscall: BSD #{} = {} (nargs={})", e.number, e.name, e.nargs);
    }
    if let Some(e) = dispatch::bsd_lookup(338) {
        println!("> syscall: BSD #{} = {} (nargs={})", e.number, e.name, e.nargs);
    }
    for t in MACH_TRAPS.iter().take(2) {
        println!("> syscall: Mach trap -{} = {} (nargs={})", t.index, t.name, t.nargs);
    }
}

/// Drive the dispatcher with a synthetic frame to prove both the BSD
/// (x16 >= 0) and Mach-trap (x16 < 0) paths without needing a user task.
pub fn dispatch_selftest() {

    // --- BSD path: x16 = 20 (getpid) ---
    let mut bsd_frame = ArmSavedState64::zeroed();
    bsd_frame.x[16] = 20; // getpid
    bsd_frame.pc = 0x1_0000_0000;
    dispatch_from_frame(&mut bsd_frame);
    println!(
        "> syscall: synthetic BSD getpid -> x0={} carry={}",
        bsd_frame.x[0],
        (bsd_frame.cpsr & (saved_state::PSR_C as u32)) != 0
    );

    // --- BSD path failure: x16 = 999 (unimplemented) ---
    let mut err_frame = ArmSavedState64::zeroed();
    err_frame.x[16] = 999;
    dispatch_from_frame(&mut err_frame);
    println!(
        "> syscall: synthetic BSD #999 -> x0={} (ENOSYS={}) carry={}",
        err_frame.x[0],
        errno::ENOSYS,
        (err_frame.cpsr & (saved_state::PSR_C as u32)) != 0
    );

    // --- BSD failure: write() with an out-of-window user pointer -> EFAULT ---
    let mut efault_frame = ArmSavedState64::zeroed();
    efault_frame.x[16] = 4; // write
    efault_frame.x[0] = 1; // fd = stdout
    efault_frame.x[1] = 0xdead_0000; // not a user-mapped address
    efault_frame.x[2] = 8; // nbyte
    dispatch_from_frame(&mut efault_frame);
    println!(
        "> syscall: synthetic write(bad ptr) -> x0={} (EFAULT={}) carry={}",
        efault_frame.x[0],
        errno::EFAULT,
        (efault_frame.cpsr & saved_state::PSR_C as u32) != 0
    );

    // --- Mach path: x16 = -28 (task_self_trap) ---
    let mut mach_frame = ArmSavedState64::zeroed();
    mach_frame.x[16] = (-28i64) as u64;
    dispatch_from_frame(&mut mach_frame);
    println!(
        "> syscall: synthetic Mach task_self_trap -> x0={:#x}",
        mach_frame.x[0]
    );
}
