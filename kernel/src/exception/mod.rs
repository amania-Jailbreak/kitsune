//! Exception handling: decode ESR_EL1, diagnose, and dump the saved frame.
//!
//! EC encodings come from `arm64_mmu_exceptions.jsonl` (`esr_ec_encodings`).
//! VBAR layout comes from `exception_vector`.

use crate::arch::cpu;
use crate::arch::saved_state::ArmSavedState64;
use crate::arch::vectors::{ExceptionKind, ExceptionOrigin};
use crate::drivers::uart;
use core::fmt::Write;

pub mod cpa;
pub mod esr;
pub mod pauth_lr;
pub mod undefined;

pub use esr::{ExceptionClass, decode_ec};

/// Global count of exceptions handled (useful for smoke tests / IRQ loop).
static mut EXCEPTION_COUNT: u64 = 0;

/// User status recorded when an EL0 fault terminates a traced image
/// (128 + `SIGSEGV`, the conventional wait status).
pub const USER_FAULT_STATUS: i32 = 139;

/// When set, a synchronous exception from EL0 that is not an `svc` logs a trace
/// record and ends the user context instead of halting the kernel.
static mut USER_FAULT_RECOVERY: bool = false;

/// Maximum number of probes a single user context may take before the kernel
/// stops resuming it.
pub const MAX_PROBES: usize = 8;

/// One EL0 abort the kernel recovered from: `(ESR_EL1, FAR_EL1, ELR_EL1)`.
#[derive(Clone, Copy, Default)]
pub struct Probe {
    pub esr: u64,
    pub far: u64,
    pub elr: u64,
    /// Exception class as decoded from the ESR.
    pub ec: u32,
}

static mut PROBES: [Probe; MAX_PROBES] = [Probe {
    esr: 0,
    far: 0,
    elr: 0,
    ec: 0,
}; MAX_PROBES];
static mut PROBE_COUNT: usize = 0;
/// When set, an EL0 abort is recorded as a probe and execution resumes at the
/// instruction after the faulting one.
static mut PROBE_RECOVERY: bool = false;

/// Enable or disable recoverable EL0 abort probing.
pub fn set_probe_recovery(on: bool) {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PROBE_RECOVERY), on);
    }
    if on {
        clear_probes();
    }
}

/// Forget every recorded probe.
pub fn clear_probes() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PROBE_COUNT), 0);
    }
}

/// The probes recorded since the last [`clear_probes`].
pub fn probes() -> &'static [Probe] {
    unsafe {
        let n = core::ptr::read_volatile(core::ptr::addr_of!(PROBE_COUNT));
        let all = &*core::ptr::addr_of!(PROBES);
        &all[..n.min(MAX_PROBES)]
    }
}

/// Enable or disable EL0 fault recovery (used around traced image runs).
pub fn set_user_fault_recovery(on: bool) {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(USER_FAULT_RECOVERY), on);
    }
}

/// True while EL0 fault recovery is enabled.
pub fn user_fault_recovery() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(USER_FAULT_RECOVERY)) }
}

#[inline]
pub fn exception_count() -> u64 {
    unsafe { EXCEPTION_COUNT }
}

/// The C-ABI entry point invoked from `exc_common` in vectors.S.
///
/// Two things happen around [`handle_exception`] once a task is registered
/// (`crate::thread::active`):
///
/// * a fault of the two abort classes from EL0 is delivered to the registered
///   exception port instead of the fatal path
///   (`41_exception_delivery.jsonl/fault_kind_map/abort_to_exception`);
/// * the frame on its way back to EL0 is handed to
///   [`crate::thread::on_exception_return`], which is where a switch happens —
///   the only place, because a switch may only occur at one of the switch points
///   of `40_threads_and_scheduling.jsonl/scheduling_contract/switch_points_and_order`.
///
/// # Safety
/// Called only from the vector table with a valid frame pointer.
#[no_mangle]
pub unsafe extern "C" fn rust_exception_handler(
    frame: *mut ArmSavedState64,
    kind: u32,
    origin: u32,
    simd: *mut crate::arch::saved_state::SimdState,
) {
    EXCEPTION_COUNT += 1;
    let lower = origin_is_lower(ExceptionOrigin::from_idx(origin as usize));
    if lower { crate::syscall::child::usage_enter_kernel(); }
    if matches!(ExceptionKind::from_idx(kind as usize), ExceptionKind::Irq) {
        // The asynchronous path does not interpret ESR or enter the scheduler.
        // Only ordinary lower-EL alarm delivery can replace the saved frame.
        crate::drivers::virt_irq::dispatch(origin);
        if lower {
            crate::syscall::itimer::suspend_el0();
            crate::syscall::itimer::poll();
            crate::syscall::signals::on_return(&mut *frame, &mut *simd);
            if !crate::arch::exit_requested() { crate::syscall::itimer::arm_el0(); }
            crate::syscall::child::usage_leave_kernel();
            if !crate::arch::exit_requested() { crate::syscall::child::usage_resume_user(); }
        }
        return;
    }
    if lower { crate::syscall::itimer::suspend_el0(); }
    let f = &mut *frame;
    handle_exception(f, kind, origin);
    if lower { crate::syscall::child::usage_leave_kernel(); }

    let origin = ExceptionOrigin::from_idx(origin as usize);
    if lower && crate::syscall::child::supervising() {
        crate::syscall::child::on_exception_return(f, &mut *simd);
    }
    // If no process continuation handled the exit, return to the boot launcher.
    if crate::arch::exit_requested() {
        return;
    }
    if lower {
        crate::syscall::itimer::poll();
        crate::syscall::signals::on_return(f, &mut *simd);
        if crate::arch::exit_requested() && crate::syscall::child::has_running_child() {
            crate::syscall::child::on_exception_return(f, &mut *simd);
            if !crate::arch::exit_requested() {
                crate::syscall::signals::on_return(f, &mut *simd);
            }
        }
        if !crate::arch::exit_requested() { crate::syscall::itimer::arm_el0(); }
    }
    // A switch is a lower-EL (EL0) event here: the frame of an interrupted kernel
    // context is never replaced.
    if origin_is_lower(origin) && crate::thread::active() {
        crate::thread::on_exception_return(f, &mut *simd);
    }
    if lower && !crate::arch::exit_requested() { crate::syscall::child::usage_resume_user(); }
}

/// The body of one exception, before the frame goes back to its context.
///
/// # Safety
/// `frame` must be the frame the vector code built.
unsafe fn handle_exception(frame: &mut ArmSavedState64, kind: u32, origin: u32) {
    // Capture syndrome/return state that the assembly saved into the frame and
    // fresh system registers (both should agree; the frame is authoritative
    // for the interrupted context).
    let kind = ExceptionKind::from_idx(kind as usize);
    let origin = ExceptionOrigin::from_idx(origin as usize);

    let ec = decode_ec(frame.esr);
    let is_user = origin_is_lower(origin);

    match kind {
        ExceptionKind::Sync => {
            // If this is an SVC from AArch64 we route to the syscall
            // dispatcher. The route is decided by the trap number in x16 alone
            // (`mach_traps.jsonl`, `svc_dispatch_order`): the `svc` immediate
            // is a fixed constant and takes no part in the decision.
            if ec == ExceptionClass::Svc64 && is_user {
                // `ESR_EL1[15:0]` holds the immediate of the `svc` word. It is
                // handed to the entry so that a diagnostic can read it, and
                // takes no part in the routing decision
                // (`mach_trap_dispatch/svc_dispatch_order.immediate_invariance`).
                let immediate = (frame.esr & 0xffff) as u16;
                crate::syscall::dispatch_svc(frame, immediate);
                return;
            }
            // An undefined instruction from EL0 (`EC` 0, `IL` 1, `ISS` 0) may
            // match one row of the ordered dispatch table in
            // `arm64_undefined_insn_emulation.jsonl`: the six `FEAT_PAuth_LR`
            // link-register forms, the four `FEAT_CPA` pointer arithmetic
            // instructions, and three system-register encodings this
            // implementation does not decode. A matched word is executed on
            // behalf of EL0 and the frame is moved to where it continues;
            // everything else — any other `EC`, an `EC` 0 taken at EL1, a word
            // outside every mask — keeps falling through to the fatal path
            // below.
            if matches!(origin, ExceptionOrigin::LowerElA64) {
                if let Some(consumed) = undefined::emulate(frame) {
                    crate::syscall::trace::undefined_emulated(&consumed);
                    return;
                }
            }
            // M1: an abort from EL0 is delivered to the registered exception port
            // (`41_exception_delivery.jsonl`). The two classes are the ones the
            // record routes; every other class keeps the record it already has.
            if is_user && crate::thread::active() && is_lower_el_abort(ec) {
                let kind = crate::ipc::exception::kind_of(esr::iss(frame.esr));
                let insn = crate::ipc::exception::instruction_word(frame.pc);
                crate::ipc::exception::deliver_fault(frame, kind, frame.far, insn);
                // Delivered: the faulting thread is blocked and waits for the
                // answer. Not delivered: the task has ended and the hand-off is
                // requested. Either way this instruction does not run again.
                return;
            }
            // Probe mode: an EL0 abort is recorded and the faulting instruction
            // is skipped, so a test can prove that a range is unmapped without
            // ending the user context. Bounded by `MAX_PROBES`.
            if is_user && probe_recovery() && is_lower_el_abort(ec) {
                let n = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROBE_COUNT)) };
                if n < MAX_PROBES {
                    unsafe {
                        let probes = &mut *core::ptr::addr_of_mut!(PROBES);
                        probes[n] = Probe {
                            esr: frame.esr,
                            far: frame.far,
                            elr: frame.pc,
                            ec: ec.as_u32(),
                        };
                        core::ptr::write_volatile(core::ptr::addr_of_mut!(PROBE_COUNT), n + 1);
                    }
                    crate::println!(
                        "[fault] EL0 {} at {:#x} (FAR={:#x}) -> recorded, resuming at {:#x}",
                        ec.name(),
                        frame.pc,
                        frame.far,
                        frame.pc.wrapping_add(4)
                    );
                    frame.pc = frame.pc.wrapping_add(4);
                    return;
                }
            }
            // While a foreign image is being traced, an EL0 fault is reported
            // and the image is ended instead of halting the kernel.
            if is_user && user_fault_recovery() {
                crate::syscall::trace::user_fault(frame, ec.name());
                crate::arch::request_user_exit(USER_FAULT_STATUS);
                return;
            }
            // Otherwise it is a fault/trap: dump the frame. For a
            // software breakpoint (BRK) or other non-fatal trap taken from
            // the kernel, skip the faulting instruction so a demonstration
            // does not spin; fatal aborts/memory faults halt.
            dump_exception(frame, kind, origin, ec);
            match ec {
                ExceptionClass::BrkAArch64
                | ExceptionClass::WfiWfe
                | ExceptionClass::TrapSimdFp => {
                    // Advance past the faulting instruction and continue.
                    frame.pc = frame.pc.wrapping_add(4);
                }
                _ => {
                    // Fatal: remain halted after dumping.
                    dump_loop();
                }
            }
        }
        ExceptionKind::Irq => unreachable!("IRQ is dispatched before synchronous decoding"),
        ExceptionKind::Fiq => {}
        ExceptionKind::SError => {
            dump_exception(frame, kind, origin, ec);
        }
    }
}

/// True while probe recovery is enabled.
pub fn probe_recovery() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROBE_RECOVERY)) }
}

/// True when the class is an abort taken from a lower exception level.
#[inline]
fn is_lower_el_abort(ec: ExceptionClass) -> bool {
    matches!(
        ec,
        ExceptionClass::DAbortEl0 | ExceptionClass::IAbortEl0
    )
}

#[inline]
fn origin_is_lower(o: ExceptionOrigin) -> bool {
    matches!(o, ExceptionOrigin::LowerElA64 | ExceptionOrigin::LowerElA32)
}

fn kind_name(k: ExceptionKind) -> &'static str {
    match k {
        ExceptionKind::Sync => "Synchronous",
        ExceptionKind::Irq => "IRQ",
        ExceptionKind::Fiq => "FIQ",
        ExceptionKind::SError => "SError",
    }
}

fn origin_name(o: ExceptionOrigin) -> &'static str {
    match o {
        ExceptionOrigin::CurrentElSp0 => "Current EL, SP0",
        ExceptionOrigin::CurrentElSpx => "Current EL, SPx",
        ExceptionOrigin::LowerElA64 => "Lower EL, AArch64",
        ExceptionOrigin::LowerElA32 => "Lower EL, AArch32",
    }
}

/// Print a full register-frame dump to the serial console.
pub fn dump_exception(
    f: &ArmSavedState64,
    kind: ExceptionKind,
    origin: ExceptionOrigin,
    ec: ExceptionClass,
) {
    let mut w = uart::console();
    let _ = writeln!(w, "");
    let _ = writeln!(w, "================ EXCEPTION ================");
    let _ = writeln!(
        w,
        " kind      : {} ({})",
        kind_name(kind),
        kind as u32
    );
    let _ = writeln!(
        w,
        " origin    : {} ({})",
        origin_name(origin),
        origin as u32
    );
    let _ = writeln!(
        w,
        " EC        : {:#04x} {}",
        ec.as_u32() as u64,
        ec.name()
    );
    let _ = writeln!(w, " ESR_EL1   : {:#018x}", f.esr);
    let _ = writeln!(w, " FAR_EL1   : {:#018x}", f.far);
    let _ = writeln!(w, " CurrentEL : EL{}", crate::arch::cpu::current_el());
    let _ = writeln!(w, " ISS       : {:#x}", crate::exception::esr::iss(f.esr));
    let _ = writeln!(w, " PC        : {:#018x}", f.pc);
    let _ = writeln!(w, " CPSR      : {:#010x}", f.cpsr);
    let _ = writeln!(w, " SP        : {:#018x}", f.sp);
    let _ = writeln!(w, " LR (x30)  : {:#018x}", f.lr);
    let _ = writeln!(w, " FP (x29)  : {:#018x}", f.fp);
    let _ = writeln!(w, "-------------------------------------------");
    for i in 0..29 {
        let hint = if i == 16 { " <x16 selector>" } else { "" };
        let _ = writeln!(w, " x{:<2} = {:#018x}{}", i, f.x[i], hint);
    }
    let _ = writeln!(w, "===========================================");

    // Flash the UART so the frame reaches the console before we spin.
    uart::flush();
}

/// Minimal panic-visible spin (used after a fatal exception).
pub fn halt_loop() -> ! {
    cpu::dsb_sy();
    loop {
        core::hint::spin_loop();
    }
}

/// Spin forever after a fatal exception (frame already dumped).
fn dump_loop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Trigger a controlled synchronous exception to exercise the EL1 vector table
/// and the register-frame dump. Returns normally (the handler skips the BRK).
pub fn trigger_breakpoint_selftest() {
    crate::println!("> exception: triggering BRK_AARCH64 self-test ...");
    crate::drivers::uart::flush();
    unsafe {
        core::arch::asm!("brk #0", options(nostack));
    }
    crate::println!("> exception: BRK self-test returned normally.");
}
