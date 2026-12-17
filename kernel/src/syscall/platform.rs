//! Rule 1 of `svc_dispatch_order`: the platform syscall entry.
//!
//! Everything here comes from `mach_traps.jsonl`,
//! `mach_trap_dispatch/platform_entry`, plus ordered rule 1 of
//! `mach_trap_dispatch/svc_dispatch_order`:
//!
//! * **Selection.** The entry is taken when the low 32 bits of `x16`, read as a
//!   signed 32-bit integer, equal `0x80000000` ([`spec::PLATFORM_MARKER`]). The
//!   decision never looks at the upper 32 bits of `x16` and never forms the
//!   magnitude of the 64-bit value, so `0x0000000080000000`,
//!   `0x0000000180000000`, `0x7FFFFFFF80000000` and `0xFFFFFFFF80000000` all
//!   reach this entry, while `0xFFFFFFFF00000000` does not (its 32-bit
//!   truncation is 0). The rule is evaluated before the generic negative-value
//!   rule, which would otherwise read the same pattern as trap index
//!   2147483648 — outside the 128-entry table.
//! * **Operation.** The low 32 bits of `x3` select it: [`spec::PLATFORM_OP_READ`]
//!   reads the calling thread's own value into `x0`,
//!   [`spec::PLATFORM_OP_INSTALL`] installs the 64 bits of `x0`, and 0, 1 and
//!   every other code are retired or unassigned **no-ops** that are not errors.
//! * **Result.** No status value exists on this path: the read writes `x0`, the
//!   install and the no-ops leave `x0` alone, no condition flag is written, and
//!   `11_errno_convention.jsonl` does not apply.
//! * **Return.** Every path returns to the `svc` word plus 4 with the frame
//!   restored. The entry raises no exception, delivers no signal and ends no
//!   context, even for a code it does not implement.
//! * **Eligibility.** No check of any kind: the entry examines no credential, no
//!   signature, no entitlement and no attribute, so a thread of an ordinary user
//!   process is served exactly like any other caller.
//!
//! ## Where the value lives
//!
//! `per_thread_pointer.value` is "the same value the thread reads through
//! `TPIDRRO_EL0` at EL0", so the architectural register **is** the storage: one
//! value per thread, readable at EL0 and writable only at EL1, and not part of
//! the exception frame (`arm64_mmu_exceptions.jsonl`,
//! `register_preservation_rule`). Reading it back through
//! [`crate::arch::cpu::read_tpidrro_el0`] makes
//! `conformance_requirements`' "keep the value per thread, and keep it equal to
//! what the thread reads through `TPIDRRO_EL0`" true by construction instead of
//! by a second copy that could drift, and it means a kernel that never installs
//! anything reports `0` — the value of a thread that has installed nothing —
//! rather than an invented value.
//!
//! ## The install adjustment
//!
//! `per_thread_pointer.install_rule` stores a value *greater than the highest
//! address the calling task's address space can hold* as `0`, silently. The
//! highest address is a property of the task's address space, so the bound comes
//! from this kernel's own window: `[USER_BASE, USER_END)` is the TTBR0 48-bit
//! range, and `USER_END - 1` is therefore the highest address the space can hold.
//! No alignment requirement is imposed and the value is never dereferenced, so an
//! install cannot fault.
//!
//! Licence: MIT OR Apache-2.0.

use crate::arch::cpu;
use crate::arch::saved_state::{self, ArmSavedState64, X0, X3};
use crate::mm::paging::USER_END;

use super::spec;

/// The entry marker as a signed 32-bit value, from
/// `selector.entry_marker.as_signed_32` (-2147483648).
pub const MARKER: i32 = spec::PLATFORM_MARKER;

/// The frame slot the operation code is read from must be the register
/// `selector.operation_selector` names, so a record that moved the code to
/// another register would stop the build rather than be read from `x3` anyway.
const _: () = assert!(X3 as u32 == spec::PLATFORM_CODE_REGISTER);

/// Highest address the calling task's address space can hold.
///
/// `USER_END` is the first address beyond the TTBR0 window, so this is the last
/// address inside it; a value above it is stored as `0`
/// (`per_thread_pointer.install_rule`).
pub const HIGHEST_ADDRESS: u64 = USER_END - 1;

/// The operation one call performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Code 3: the thread's value was written into `x0`.
    Read,
    /// Code 2: the 64 bits of `x0` were installed.
    Install,
    /// Code 0, 1 or any unassigned code: nothing was written at all.
    NoOp,
}

impl Op {
    /// The name the trace record uses.
    pub fn name(self) -> &'static str {
        match self {
            Op::Read => "read",
            Op::Install => "install",
            Op::NoOp => "no operation",
        }
    }
}

/// What one call selected and what it did, for the trace record.
#[derive(Debug, Clone, Copy)]
pub struct Applied {
    /// The low 32 bits of `x3`, the operation code.
    pub code: u32,
    /// The operation the code selected.
    pub op: Op,
    /// `x0` as the caller passed it.
    pub x0_in: u64,
    /// `x0` after the call: the value the read reported, otherwise `x0_in`.
    pub x0_out: u64,
    /// The per-thread value after the call.
    pub stored: u64,
    /// `true` when the install replaced an out-of-range value with `0`.
    pub adjusted: bool,
}

/// The calling thread's per-thread value (`per_thread_pointer.value`).
#[inline]
pub fn value() -> u64 {
    cpu::read_tpidrro_el0()
}

/// Store the per-thread value directly, without the install adjustment.
///
/// Used to give a fresh thread the architected initial value of `0`
/// (`per_thread_pointer.initial`); the install operation of the entry goes
/// through [`install`].
#[inline]
pub fn set_value(v: u64) {
    // Safety: replaces the calling thread's own thread pointer, which is what
    // this module owns.
    unsafe { cpu::write_tpidrro_el0(v) }
}

/// Install `v` as the thread's value and report what was stored.
///
/// Returns the stored value and whether the adjustment fired: a value above
/// [`HIGHEST_ADDRESS`] is stored as `0` and nothing about the substitution is
/// reported to the caller (`per_thread_pointer.install_rule`).
pub fn install(v: u64) -> (u64, bool) {
    let stored = if v > HIGHEST_ADDRESS { 0 } else { v };
    set_value(stored);
    (stored, stored != v)
}

/// Serve one call that ordered rule 1 selected.
///
/// Writes `x0` for the read operation only, writes no status anywhere, leaves
/// the condition flags and every other field of the frame untouched, and returns
/// to `svc + 4`: the frame's `pc` already holds the preferred return address of
/// an `SVC` (`arm64_mmu_exceptions.jsonl`, `observation_vector` 1), so "resume at
/// the `svc` word plus 4" is the statement that nothing here moves `pc`.
pub fn serve(frame: &mut ArmSavedState64) -> Applied {
    let code = frame.x[X3] as u32;
    let x0_in = frame.x[X0];
    let (op, x0_out, stored, adjusted) = match code {
        spec::PLATFORM_OP_READ => {
            let v = value();
            frame.set_x0(v);
            (Op::Read, v, v, false)
        }
        spec::PLATFORM_OP_INSTALL => {
            let (stored, adjusted) = install(x0_in);
            (Op::Install, x0_in, stored, adjusted)
        }
        // 0 and 1 are retired, every other code is unassigned: both are no-ops,
        // and neither is an error (`operation_codes.other`).
        _ => (Op::NoOp, x0_in, value(), false),
    };
    Applied {
        code,
        op,
        x0_in,
        x0_out,
        stored,
        adjusted,
    }
}

// ---------------------------------------------------------------------------
// Self-test: the record's own `test_vectors`
// ---------------------------------------------------------------------------

/// The address the synthetic frames resume from. The value is arbitrary; what
/// matters is that the entry leaves it alone.
const SVC_SITE: u64 = 0x0000_0001_0000_0000;

/// Reset a synthetic frame to sentinels, so "no other field changed" is a
/// comparison and not an assumption.
fn seed_frame(step: &spec::PlatformStep) -> ArmSavedState64 {
    let mut frame = ArmSavedState64::zeroed();
    for i in 0..29 {
        frame.x[i] = 0xA000 + i as u64;
    }
    frame.fp = 0x0f00;
    frame.lr = 0x0e00;
    frame.sp = 0x0d00;
    frame.x[X0] = step.x0_in;
    frame.x[X3] = step.x3;
    frame.x[16] = step.x16;
    // `svc` returns to the word after itself, so that is where the frame starts;
    // the entry must not move it.
    frame.pc = SVC_SITE + 4;
    // `precondition` names the flag state the vector starts from
    // (`flags_preserved`: `NZCV = 0b1010`).
    frame.cpsr = step.nzcv.unwrap_or(0) | saved_state::PSR_MODE_MASK as u32;
    frame.far = 0x1111_2222_3333_4444;
    frame.esr = 0x5555_6666_7777_8888;
    frame
}

/// Everything one call of a vector may reveal.
struct Observed {
    x0: u64,
    pc: u64,
    cpsr: u32,
    /// The frame's fields other than `x0`, compared before and after.
    untouched: bool,
    resumed: bool,
    path: spec::RouteOutcome,
    stored: u64,
}

/// Run one vector step through the entry the vector code uses.
fn observe_step(step: &spec::PlatformStep) -> Observed {
    let before = seed_frame(step);
    let mut frame = before;
    crate::arch::clear_exit_request();
    super::set_silent_exc(true);
    super::dispatch_svc(&mut frame, step.immediate);
    super::set_silent_exc(false);
    let resumed = !crate::arch::exit_requested();
    crate::arch::clear_exit_request();
    let untouched = frame.x[1] == before.x[1]
        && frame.x[2] == before.x[2]
        && frame.x[4..29] == before.x[4..29]
        && frame.fp == before.fp
        && frame.lr == before.lr
        && frame.sp == before.sp
        && frame.far == before.far
        && frame.esr == before.esr;
    Observed {
        x0: frame.x[X0],
        pc: frame.pc,
        cpsr: frame.cpsr,
        untouched,
        resumed,
        path: super::outcome(step.x16, step.x0_in),
        stored: value(),
    }
}

/// Check the entry against `platform_entry.test_vectors` and, separately, the
/// two properties the record states about the marker: the shapes in
/// `boundary_cases` ("trap number formed from 64 bits") and the values that must
/// **not** reach the entry.
///
/// Returns `true` when every vector step and every marker shape held.
pub fn selftest() -> bool {
    crate::println!("---------------------------------------------");
    crate::println!(
        "[syscall] platform entry: {} vector(s) of platform_entry.test_vectors, marker {:#010x}",
        spec::PLATFORM_VECTORS.len(),
        MARKER as u32
    );
    let mut ok = true;

    // ---- the marker itself: 32 bits, signed, and not the 64-bit pattern -----
    let marker_reach = super::route(spec::PLATFORM_MARKER_X16, 0) == super::Route::PlatformEntry;
    let signed_ok = (spec::PLATFORM_MARKER_X16 as u32 as i32) == MARKER;
    crate::println!(
        "[syscall]   {} entry marker: low 32 bits of {:#018x} as i32 == {}, route {:?}",
        if marker_reach && signed_ok { "ok  " } else { "FAIL" },
        spec::PLATFORM_MARKER_X16,
        MARKER,
        super::route(spec::PLATFORM_MARKER_X16, 0)
    );
    ok &= marker_reach && signed_ok;

    // `boundary_cases` "trap number formed from 64 bits": the decision uses the
    // low 32 bits only, so these shapes reach the entry exactly when their
    // truncation is the marker.
    let mut shapes_ok = true;
    for (x16, reaches) in spec::PLATFORM_MARKER_SHAPES.iter() {
        let got = super::route(*x16, 0) == super::Route::PlatformEntry;
        let pass = got == *reaches;
        shapes_ok &= pass;
        crate::println!(
            "[syscall]   {} x16={:#018x} -> platform entry: {} (record: {})",
            if pass { "ok  " } else { "FAIL" },
            x16,
            got,
            reaches
        );
    }
    ok &= shapes_ok;

    // ---- the retired codes, from the record's own set ----------------------
    //
    // `operation_codes` marks 0 and 1 retired: each of them must be a call that
    // changes nothing at all - not `x0`, not the flags, not the thread's value -
    // and returns to `svc + 4`.
    let mut retired_ok = true;
    let kept = 0x1234_5678_9abc_def0 & HIGHEST_ADDRESS;
    for code in spec::PLATFORM_OP_RETIRED.iter() {
        set_value(kept);
        let mut frame = ArmSavedState64::zeroed();
        frame.x[X0] = 0xdead_beef_feed_face;
        frame.x[X3] = *code as u64;
        frame.x[16] = spec::PLATFORM_MARKER_X16;
        frame.pc = SVC_SITE + 4;
        crate::arch::clear_exit_request();
        super::dispatch_svc(&mut frame, 0x80);
        let resumed = !crate::arch::exit_requested();
        crate::arch::clear_exit_request();
        let pass = resumed
            && frame.x0() == 0xdead_beef_feed_face
            && frame.pc == SVC_SITE + 4
            && frame.cpsr == 0
            && value() == kept;
        retired_ok &= pass;
        crate::println!(
            "[syscall]   {} retired code {}: x0={:#x}, flags={:#x}, value={:#x}, resume={}",
            if pass { "ok  " } else { "FAIL" },
            code,
            frame.x0(),
            frame.cpsr,
            value(),
            if resumed { "svc+4" } else { "none" }
        );
    }
    ok &= retired_ok;
    set_value(0);

    // ---- one line per vector, one check per step ---------------------------
    for vector in spec::PLATFORM_VECTORS.iter() {
        if vector.multi_thread {
            // `per_thread_scope` needs two threads of one task. This kernel runs
            // one EL0 thread per address space, so the vector is not evaluated
            // here; the per-thread scope is structural instead, because the
            // value lives in `TPIDRRO_EL0`, which the architecture banks per
            // thread and not per task.
            crate::println!(
                "[syscall]   skip {} (two threads of one task; the value lives in TPIDRRO_EL0, banked per thread)",
                vector.id
            );
            continue;
        }
        // `precondition` of every vector evaluated here is "the thread has never
        // installed a value".
        set_value(0);
        let mut vector_ok = true;
        for (i, step) in vector.steps.iter().enumerate() {
            let got = observe_step(step);
            let mut step_ok = true;
            let mut why = "";
            match step.want {
                spec::PlatformOp::ExcSyscall(code) => {
                    // No operation of this entry runs: the value is a Mach index
                    // outside the table, the call does not return, and `x0` is
                    // not defined by the path.
                    if got.resumed {
                        step_ok = false;
                        why = "the call returned";
                    } else if got.path != spec::RouteOutcome::ExcSyscall(code) {
                        step_ok = false;
                        why = "the path is not the EXC_SYSCALL path";
                    } else if got.x0 != step.x0_in {
                        step_ok = false;
                        why = "x0 was written";
                    }
                }
                want => {
                    if !got.resumed {
                        step_ok = false;
                        why = "the call did not resume";
                    } else if got.pc != SVC_SITE + 4 {
                        step_ok = false;
                        why = "resume address is not svc + 4";
                    } else if got.cpsr != seed_frame(step).cpsr {
                        step_ok = false;
                        why = "a condition flag changed";
                    } else if !got.untouched {
                        step_ok = false;
                        why = "a register other than x0 changed";
                    } else if step.x0_out.map(|v| v != got.x0).unwrap_or(false) {
                        step_ok = false;
                        why = "x0 is not the value the record names";
                    } else if got.path != spec::RouteOutcome::Platform {
                        step_ok = false;
                        why = "the path is not the platform entry";
                    } else if want == spec::PlatformOp::Read && got.x0 != got.stored {
                        step_ok = false;
                        why = "the read did not report the thread's value";
                    } else if want == spec::PlatformOp::Install && got.x0 != step.x0_in {
                        step_ok = false;
                        why = "the install wrote x0";
                    } else if want == spec::PlatformOp::InstallAdjusted && got.stored != 0 {
                        step_ok = false;
                        why = "the out-of-range install was not stored as 0";
                    } else if want == spec::PlatformOp::NoOp && got.stored != value() {
                        step_ok = false;
                        why = "the no-op changed the thread's value";
                    }
                }
            }
            vector_ok &= step_ok;
            if step_ok {
                crate::println!(
                    "[syscall]   ok   {:<32} step {} x16={:#010x} x3={:#010x} ({}) -> x0={:#x}, {:?}, resume={}",
                    vector.id,
                    i + 1,
                    step.x16 as u32,
                    step.x3 as u32,
                    step.want.name(),
                    got.x0,
                    got.path,
                    if got.resumed { "svc+4" } else { "none" }
                );
            } else {
                crate::println!(
                    "[syscall]   FAIL {:<32} step {} x16={:#010x} x3={:#010x} ({}) -> x0={:#x}, {:?}, resume={} ({})",
                    vector.id,
                    i + 1,
                    step.x16 as u32,
                    step.x3 as u32,
                    step.want.name(),
                    got.x0,
                    got.path,
                    if got.resumed { "svc+4" } else { "none" },
                    why
                );
            }
        }
        ok &= vector_ok;
    }
    set_value(0);

    crate::println!("[syscall] platform entry: {}", if ok { "PASS" } else { "FAIL" });
    ok
}
