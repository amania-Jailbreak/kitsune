//! Syscall / Mach-trap tracing for a traced user context (Milestones 3A/3B and
//! the external payload run).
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
//! Two output shapes share one set of counters:
//!
//! * the compact form the 3A/3B transcripts use (`[trace] bsd #5 ...`);
//! * the numbered payload form ([`begin_payload`], `[trace #12] bsd 5 (open)
//!   args=(...) at dyld+0x1104 -> 0x3`), which also bounds the run: a step
//!   ceiling and a ceiling on consecutive calls without a handler. Either
//!   ceiling stops the user context through [`LIMIT_STATUS`] instead of letting
//!   an unknown binary spin forever.
//!
//! Counters are plain statics: the kernel is single-core and the dispatcher runs
//! with interrupts masked.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::dispatch;
use crate::arch::saved_state::ArmSavedState64;
use crate::exception::esr;
use crate::exec::images;

/// The record of the most recent EL0 fault, as the observation set of
/// `stop_point_classification/address_zero_read` states it.
///
/// The record is what a check compares against, so it carries the four
/// observations that record names and nothing else:
///
/// | observation | where it comes from |
/// |---|---|
/// | the fault address | `FAR_EL1` of the frame, and no other value |
/// | the kind of the fault | `ISS[5:0]` of `ESR_EL1` (`esr::AbortSyndrome::kind`) |
/// | the access and its width | `ISS[24]`, `ISS[23:22]` and `ISS[6]` (`direction`, `width`) |
/// | whether a call was in progress | the exception class: a lower-EL abort (`EC` 32/36) means the program's own access, a same-EL abort (`EC` 33/37) means the kernel, i.e. a call, was running |
///
/// `program.body.seen` of the same record asks that the record exist somewhere a
/// supervisor can read it; this static is that place for the kernel's own
/// checks, and the `[trace] fault record` line is that place in a transcript.
#[derive(Clone, Copy)]
pub struct FaultRecord {
    /// `FAR_EL1`: the address the program accessed.
    pub far: u64,
    /// `ELR_EL1`: where the program was when the fault was taken.
    pub pc: u64,
    /// The raw syndrome.
    pub esr: u64,
    /// The exception class (`EC`).
    pub ec: u32,
    /// The decoded abort, or `None` when the `EC` is not an abort.
    pub syndrome: Option<esr::AbortSyndrome>,
    /// True when a call was in progress, i.e. the abort was taken at EL1.
    pub call_in_progress: bool,
    /// Set once one fault has been recorded, so a check can tell "no fault" from
    /// "a fault at 0".
    pub recorded: bool,
}

impl FaultRecord {
    /// The empty record.
    pub const NONE: Self = Self {
        far: 0,
        pc: 0,
        esr: 0,
        ec: 0,
        syndrome: None,
        call_in_progress: false,
        recorded: false,
    };

    /// The fault address, or `None` when no fault was recorded.
    pub fn address(&self) -> Option<u64> {
        if self.recorded {
            Some(self.far)
        } else {
            None
        }
    }

    /// The fault kind, or `None` when no fault (or a non-abort fault) was
    /// recorded.
    pub fn kind(&self) -> Option<esr::FaultKind> {
        self.syndrome.map(|s| s.kind)
    }

    /// The direction of the access the fault reports.
    pub fn direction(&self) -> Option<esr::Direction> {
        self.syndrome.map(|s| s.direction)
    }

    /// The width of the access, when the syndrome carries it.
    pub fn width(&self) -> Option<u8> {
        self.syndrome.and_then(|s| s.width)
    }

    /// True when the recorded fault is a translation fault at address `addr` in
    /// the direction `dir` — the observation `page_zero_contract` requires for a
    /// read of address 0.
    pub fn is_translation(&self) -> bool {
        self.kind().map(|k| k.is_translation()).unwrap_or(false)
    }
}

static mut LAST_FAULT: FaultRecord = FaultRecord::NONE;

/// The most recent EL0 fault, or [`FaultRecord::NONE`]'s fields when none was
/// recorded (`recorded` is then false).
pub fn last_fault() -> FaultRecord {
    unsafe { *core::ptr::addr_of!(LAST_FAULT) }
}

/// Forget the recorded fault (called when a run starts, so a check never reads a
/// fault of an earlier run).
pub fn clear_fault() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(LAST_FAULT), FaultRecord::NONE);
    }
}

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
    /// Calls of the platform syscall entry. They are counted here and nowhere
    /// else: `platform_entry.entry_purpose.table_use` says the call is counted
    /// neither as a Mach trap nor as a BSD syscall.
    pub platform_calls: u32,
    pub faults: u32,
}

/// Default ceiling on the number of calls a payload run traces.
pub const DEFAULT_STEP_LIMIT: u32 = 512;
/// Default ceiling on consecutive calls that no handler answers.
pub const DEFAULT_MISSING_LIMIT: u32 = 8;
/// Status handed to the user context when a ceiling stops it (128 + `SIGKILL`
/// style value beyond the kernel's own statuses).
pub const LIMIT_STATUS: i32 = 200;

static mut ENABLED: bool = false;
static mut COUNTERS: Counters = Counters {
    bsd_calls: 0,
    bsd_missing: 0,
    mach_calls: 0,
    mach_missing: 0,
    platform_calls: 0,
    faults: 0,
};

/// Numbered output with the argument tuple spelled out (payload runs).
static mut PAYLOAD_MODE: bool = false;
/// Sequence number of the most recent record.
static mut STEP: u32 = 0;
/// Calls allowed in this run (`0` = unlimited).
static mut STEP_LIMIT: u32 = 0;
/// Consecutive unhandled calls allowed (`0` = unlimited).
static mut MISSING_LIMIT: u32 = 0;
/// Consecutive calls that no handler answered.
static mut MISSING_STREAK: u32 = 0;
/// A ceiling has been crossed; the dispatcher must stop the user context.
static mut STOP: bool = false;
/// Initial records to print in resident init before switching to counting only.
const INIT_LOG_LIMIT: u32 = 32;
static mut RESIDENT_INIT: bool = false;

/// Start recording (called just before control passes to a traced image).
pub fn begin() {
    unsafe {
        let c = &mut *core::ptr::addr_of_mut!(COUNTERS);
        *c = Counters::default();
        core::ptr::write_volatile(core::ptr::addr_of_mut!(RESIDENT_INIT), false);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PAYLOAD_MODE), false);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STEP), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STEP_LIMIT), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(MISSING_LIMIT), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(MISSING_STREAK), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STOP), false);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(ENABLED), true);
    }
    clear_fault();
}

/// Start a numbered, bounded trace for one payload run.
///
/// `step_limit` caps the number of records, `missing_limit` the number of
/// consecutive calls that no handler answers; `0` disables that ceiling.
pub fn begin_payload(step_limit: u32, missing_limit: u32) {
    begin();
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PAYLOAD_MODE), true);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STEP_LIMIT), step_limit);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(MISSING_LIMIT), missing_limit);
    }
}

/// Trace the startup prefix, then count without printing or terminating init.
pub fn begin_system_initialization() {
    begin_payload(0, 0);
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(RESIDENT_INIT), true) };
}

fn suppress_resident_record() -> bool {
    let resident = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(RESIDENT_INIT)) };
    resident && step() >= INIT_LOG_LIMIT
}

/// Stop recording.
pub fn end() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(ENABLED), false);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(RESIDENT_INIT), false);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PAYLOAD_MODE), false);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STEP_LIMIT), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(MISSING_LIMIT), 0);
    }
}

/// True while the trace is on.
pub fn enabled() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ENABLED)) }
}

/// True while the numbered payload format is in use.
pub fn payload_mode() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PAYLOAD_MODE)) }
}

/// Snapshot the counters.
pub fn counters() -> Counters {
    unsafe { *core::ptr::addr_of!(COUNTERS) }
}

/// Sequence number of the most recent record.
pub fn step() -> u32 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(STEP)) }
}

/// Count one record, updating the missing streak, and report the sequence
/// number it takes. A payload run's ceilings are crossed here.
fn count_step(handled: bool) -> u32 {
    unsafe {
        let step = &mut *core::ptr::addr_of_mut!(STEP);
        *step += 1;
        let n = *step;
        if payload_mode() {
            let streak = &mut *core::ptr::addr_of_mut!(MISSING_STREAK);
            if handled {
                *streak = 0;
            } else {
                *streak = streak.saturating_add(1);
            }
            let stop = &mut *core::ptr::addr_of_mut!(STOP);
            if !*stop {
                let max_steps = core::ptr::read_volatile(core::ptr::addr_of!(STEP_LIMIT));
                let max_missing = core::ptr::read_volatile(core::ptr::addr_of!(MISSING_LIMIT));
                if (max_steps != 0 && n >= max_steps) || (max_missing != 0 && *streak >= max_missing)
                {
                    *stop = true;
                }
            }
        }
        n
    }
}

/// Take the reason a ceiling stopped the payload run, logging it once.
///
/// The dispatcher calls this after every record; a value means the user context
/// must be ended with that status.
pub fn take_stop_reason() -> Option<i32> {
    unsafe {
        if !core::ptr::read_volatile(core::ptr::addr_of!(STOP)) {
            return None;
        }
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STOP), false);
        let n = core::ptr::read_volatile(core::ptr::addr_of!(STEP));
        let streak = core::ptr::read_volatile(core::ptr::addr_of!(MISSING_STREAK));
        crate::println!(
            "[trace] limit reached: {} call(s) traced, {} consecutive without a handler -> stopping the user context (status {})",
            n,
            streak,
            LIMIT_STATUS
        );
        Some(LIMIT_STATUS)
    }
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
    c.bsd_calls = c.bsd_calls.saturating_add(1);
    if !handled {
        c.bsd_missing = c.bsd_missing.saturating_add(1);
    }
    if suppress_resident_record() {
        return;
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
    let step = count_step(handled);
    if payload_mode() {
        crate::println!(
            "[trace #{}] bsd #{} ({}) args=({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}) at {} -> {}{}",
            step,
            number,
            name,
            args[0],
            args[1],
            args[2],
            args[3],
            args[4],
            args[5],
            caller(elr, &mut cbuf),
            if handled { "" } else { "UNIMPLEMENTED " },
            reply
        );
        return;
    }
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
    c.mach_calls = c.mach_calls.saturating_add(1);
    if !handled {
        c.mach_missing = c.mach_missing.saturating_add(1);
    }
    if suppress_resident_record() {
        return;
    }
    let name = dispatch::mach_lookup(-(index as i64))
        .map(|e| e.name)
        .unwrap_or("?");
    let mut cbuf = [0u8; 40];
    let step = count_step(handled);
    if payload_mode() {
        crate::println!(
            "[trace #{}] mach -{} ({}) args=({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}) at {} -> {}{:#x}",
            step,
            index,
            name,
            args[0],
            args[1],
            args[2],
            args[3],
            args[4],
            args[5],
            caller(elr, &mut cbuf),
            if handled { "" } else { "UNIMPLEMENTED " },
            value
        );
        return;
    }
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

/// Log one call of the platform syscall entry.
///
/// `platform_entry.side_effects.diagnostics` allows a diagnostic event carrying
/// the operation code and the caller's registers, requires nothing observable of
/// it, and explicitly makes a system that records nothing conforming. The record
/// below is therefore free of status: it prints the code, the operation, `x0`
/// before and after, and the caller's `ELR_EL1`.
///
/// Two properties are not optional. The call is counted neither as a Mach trap
/// nor as a BSD syscall (`entry_purpose.table_use`), so it moves the platform
/// total only; and it is a served call, so it clears the consecutive
/// without-handler streak of a bounded payload run and still advances that run's
/// step counter, which is what keeps the ceiling meaningful after a call the
/// kernel now serves instead of ending the context.
pub fn record_platform(elr: u64, applied: &crate::syscall::platform::Applied) {
    if !enabled() {
        return;
    }
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    c.platform_calls = c.platform_calls.saturating_add(1);
    if suppress_resident_record() {
        return;
    }
    let mut cbuf = [0u8; 40];
    let step = count_step(true);
    if payload_mode() {
        crate::println!(
            "[trace #{}] platform x3={} ({}) x0 {:#x} -> {:#x} at {}",
            step,
            applied.code,
            applied.op.name(),
            applied.x0_in,
            applied.x0_out,
            caller(elr, &mut cbuf)
        );
        return;
    }
    crate::println!(
        "[trace] platform x3={} ({}) x0={:#x} -> {:#x} at {}",
        applied.code,
        applied.op.name(),
        applied.x0_in,
        applied.x0_out,
        caller(elr, &mut cbuf)
    );
}

/// Log one `FEAT_PAuth_LR` word that the kernel executed on behalf of EL0
/// because the core reports it as an undefined instruction.
///
/// The degradation rules neither sign nor verify anything, so the record only
/// has to say which of the six words was skipped, at which image offset, and
/// where EL0 continues: `+4` for the `PAC*`/`AUT*` forms, the value already in
/// `X30` for the `RET*` forms. `insn=` is the word read back out of the user
/// page, so the record shows the encoding the rule matched.
pub fn pauth_lr_emulated(applied: &crate::exception::pauth_lr::Applied) {
    use crate::exception::pauth_lr::Action;
    if !enabled() || suppress_resident_record() {
        return;
    }
    let mut cbuf = [0u8; 40];
    crate::println!(
        "[trace] EL0 undefined instruction {} at {} (insn={:#010x}, ELR_EL1={:#018x}) -> {} {:#x}",
        applied.mnemonic,
        caller(applied.pc, &mut cbuf),
        applied.insn,
        applied.pc,
        match applied.action {
            Action::Skip => "resume",
            Action::ReturnViaX30 => "branch to x30",
        },
        applied.resume
    );
}

/// Log one `EC` 0 word the kernel executed on behalf of EL0 — the rows of
/// `arm64_undefined_insn_emulation.jsonl` other than `FEAT_PAuth_LR`, which
/// keeps its own record through [`pauth_lr_emulated`].
///
/// The pointer arithmetic rows report the destination and the value written, so
/// a wrong operand rule is visible in the transcript rather than only in the
/// machine state; the system-register rows report that the value was zeroed or
/// discarded. Nothing is logged unless the trace is on, which is what
/// `acceptance_criteria` asks for.
pub fn undefined_emulated(consumed: &crate::exception::undefined::Consumed) {
    use crate::exception::undefined::Consumed;
    let mut cbuf = [0u8; 40];
    let mut dbuf = [0u8; 64];
    match consumed {
        Consumed::PauthLr(applied) => pauth_lr_emulated(applied),
        Consumed::Pointer(a) => {
            use crate::exception::cpa::Dest;
            let n = {
                use core::fmt::Write;
                let mut w = crate::exec::stack::StrBuf::new(&mut dbuf);
                // `Rd = 0b11111` is the stack pointer only in the two-source
                // forms; in the three-source forms it discards the result and no
                // register is written at all, which the record must say so that
                // a log cannot be read as a write (`operand_0b11111_table`).
                match a.dest {
                    Dest::Reg(reg) => {
                        let _ = write!(w, "x{}={:#x}", reg, a.value);
                    }
                    Dest::StackPointer => {
                        let _ = write!(w, "sp={:#x}", a.value);
                    }
                    Dest::Discard => {
                        let _ = write!(w, "discarded: no register written");
                    }
                }
                w.len()
            };
            crate::println!(
                "[trace] EL0 undefined instruction {} at {} (insn={:#010x}, ELR_EL1={:#018x}) -> resume {:#x} {}",
                a.mnemonic,
                caller(a.pc, &mut cbuf),
                a.insn,
                a.pc,
                a.resume,
                crate::exec::stack::written(&dbuf[..n])
            );
        }
        Consumed::SysReg(a) => {
            let n = {
                use core::fmt::Write;
                let mut w = crate::exec::stack::StrBuf::new(&mut dbuf);
                if a.write {
                    let _ = write!(w, "write of x{} discarded", a.rt);
                } else if a.rt == 31 {
                    let _ = write!(w, "zero discarded (Rt=31)");
                } else {
                    let _ = write!(w, "zero to x{}", a.rt);
                }
                w.len()
            };
            crate::println!(
                "[trace] EL0 undefined instruction {} at {} (insn={:#010x}, ELR_EL1={:#018x}) -> {}, resume {:#x}",
                a.mnemonic,
                caller(a.pc, &mut cbuf),
                a.insn,
                a.pc,
                crate::exec::stack::written(&dbuf[..n]),
                a.resume
            );
        }
    }
}

/// Log an exception taken from EL0 that is not an `svc` (fault, undefined
/// instruction, …) and count it.
///
/// The dump names the faulting image offset, every register that the frame
/// carries, and the instruction word at `ELR_EL1` (`insn=0x…`, or `insn=n/a`
/// when that address is not a mapped user-executable page), so a crash inside a
/// foreign binary can be placed in that binary without a debugger.
pub fn user_fault(frame: &ArmSavedState64, ec_name: &str) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COUNTERS) };
    c.faults += 1;

    // ---- the record a stop point is classified from ----
    //
    // `page_zero_contract/address_zero_inaccessible`, duty "report the fault",
    // and `stop_point_classification/address_zero_read`: the fault reaches the
    // supervisor "with the fault address 0 and with the kind of the access: read,
    // write or instruction fetch. The width of the access is carried as well, so
    // a read of one byte and a read of eight bytes are told apart." Nothing here
    // guesses: the address is `FAR_EL1`, the kind and the direction are the
    // syndrome of `ESR_EL1`, and the width is reported only when `ISS[24]` says
    // the syndrome is valid.
    let syndrome = esr::AbortSyndrome::from_esr(frame.esr);
    let ec = esr::decode_ec(frame.esr);
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(LAST_FAULT),
            FaultRecord {
                far: frame.far,
                pc: frame.pc,
                esr: frame.esr,
                ec: ec.as_u32(),
                syndrome,
                // A lower-EL abort (`DABORT_EL0` 36, `IABORT_EL0` 32) is the
                // program's own access; a same-EL one means the kernel was
                // running, which is a call in progress.
                call_in_progress: matches!(
                    ec,
                    esr::ExceptionClass::DAbortEl1 | esr::ExceptionClass::IAbortEl1
                ),
                recorded: true,
            },
        );
    }
    let mut cbuf = [0u8; 40];
    let mut ibuf = [0u8; 16];
    let insn = {
        use core::fmt::Write;
        let mut w = crate::exec::stack::StrBuf::new(&mut ibuf);
        match crate::exception::esr::instruction_word(frame.pc) {
            Some(word) => {
                let _ = write!(w, "insn={:#010x}", word);
            }
            None => {
                let _ = write!(w, "insn=n/a");
            }
        }
        w.len()
    };
    crate::println!(
        "[trace] EL0 fault {} at {} (FAR_EL1={:#018x}, ELR_EL1={:#018x}, ESR_EL1={:#018x}, {})",
        ec_name,
        caller(frame.pc, &mut cbuf),
        frame.far,
        frame.pc,
        frame.esr,
        crate::exec::stack::written(&ibuf[..insn])
    );
    crate::println!("[trace]   pc={:#018x} sp={:#018x} cpsr={:#010x}", frame.pc, frame.sp, frame.cpsr);
    // The decoded record, on one line, so a transcript shows the address, the
    // kind, the direction and the width next to the raw registers above.
    {
        let kind = syndrome.map(|s| s.kind.name()).unwrap_or("n/a");
        let direction = syndrome.map(|s| s.direction.name()).unwrap_or("n/a");
        let mut wbuf = [0u8; 24];
        let width = match syndrome.and_then(|s| s.width) {
            Some(bytes) => {
                let n = {
                    use core::fmt::Write;
                    let mut w = crate::exec::stack::StrBuf::new(&mut wbuf);
                    let _ = write!(w, "{} byte(s)", bytes);
                    w.len()
                };
                crate::exec::stack::written(&wbuf[..n])
            }
            // Not a number the architecture gave: say so instead of inventing
            // one — either the syndrome is not valid (`ISV` = 0) or the exception
            // is not an abort at all.
            None => {
                if syndrome.is_none() {
                    "n/a (not an abort)"
                } else {
                    "not carried (ISV=0)"
                }
            }
        };
        crate::println!(
            "[trace]   fault record: address={:#018x} kind={} direction={} width={} call_in_progress={} ec={}",
            frame.far,
            kind,
            direction,
            width,
            matches!(
                ec,
                esr::ExceptionClass::DAbortEl1 | esr::ExceptionClass::IAbortEl1
            ),
            ec.as_u32()
        );
    }
    for row in 0..8 {
        let base = row * 4;
        let mut buf = [0u8; 128];
        let n = {
            use core::fmt::Write;
            let mut w = crate::exec::stack::StrBuf::new(&mut buf);
            let _ = write!(w, "[trace]  ");
            for i in base..core::cmp::min(base + 4, 31) {
                let v = match i {
                    29 => frame.fp,
                    30 => frame.lr,
                    _ => frame.x[i],
                };
                let _ = write!(w, " x{:<2}={:#018x}", i, v);
            }
            w.len()
        };
        crate::println!("{}", crate::exec::stack::written(&buf[..n]));
    }
}

/// Print the end-of-run summary.
pub fn summary() {
    let c = counters();
    crate::println!(
        "[trace] totals: bsd {} call(s) ({} unimplemented), mach {} call(s) ({} unimplemented), platform {} call(s), faults {}",
        c.bsd_calls, c.bsd_missing, c.mach_calls, c.mach_missing, c.platform_calls, c.faults
    );
}
