//! The fault half of M1: `41_exception_delivery.jsonl`.
//!
//! A fault of the two abort classes is turned into the message of
//! `exception_message/raise_message`, delivered to the port registered for the
//! scope the triage reaches first, and the faulting thread waits for the answer
//! (`delivery_semantics/reply_and_resume`):
//!
//! | the handler answers | what happens |
//! |---|---|
//! | status 0 | the faulting thread resumes **at the instruction that faulted**, which is re-executed from its start |
//! | any other status | the next scope is tried, and the end of the list ends the task |
//! | nothing, reply right alive | the thread stays blocked; this is defined behaviour and not a failure |
//! | nothing, reply right dead | the delivery counts as not handled: the next scope, and at the end the end of the task |
//! | no port registered for the type at either scope | every thread of the task ends and the status word carries the signal of the fault kind |
//!
//! Two properties are structural here rather than checked:
//!
//! * the reply right is a **send-once** right, so exactly one answer exists per
//!   delivery (`exactly_once`);
//! * the frame of the faulting thread is the frame the exception entry built, whose
//!   `pc` is the address of the instruction that faulted (the architecture's
//!   `ELR_EL1`), so "resume at the instruction" is the statement that the frame is
//!   loaded back unchanged.
//!
//! Licence: MIT OR Apache-2.0.

use crate::arch::saved_state::ArmSavedState64;
use crate::mm::vm;
use crate::syscall::ports::{self, Right};
use crate::thread::{self, Scope, State, Wait};

use super::*;

/// The scope and the port the triage selects for the fault of `index`.
///
/// `exception_port_contract/registration.precedence`: the thread scope of the
/// faulting thread, then the task scope, and nothing further.
fn registration(scope: Scope, ty: u32, index: usize) -> Option<u16> {
    let obj = match scope {
        Scope::Thread => {
            let t = thread::at(index)?;
            if t.exc_mask & (1 << ty) == 0 {
                return None;
            }
            t.exc[ty as usize]
        }
        Scope::Task => {
            if task_scope_mask() & (1 << ty) == 0 {
                return None;
            }
            task_scope_port(ty)
        }
        Scope::None => return None,
    };
    if obj == NONE_OBJECT {
        return None;
    }
    // `lifetime`: when the receive right of the registered port is destroyed the
    // system's send right becomes a dead name and delivery is impossible, so that
    // fault takes the no-handler path.
    Some(obj).filter(|o| alive(*o))
}

/// The signal `termination_rule/status_word` pairs with a fault kind.
///
/// "the low seven bits hold the signal number of the kind of the fault: 11
/// (SIGSEGV) for the invalid-address kind and 10 (SIGBUS) for the protection
/// kind".
pub fn signal_of(kind: u8) -> u32 {
    if kind == KERN_PROTECTION_FAILURE as u8 {
        SIGBUS
    } else {
        SIGSEGV
    }
}

/// The instruction word at `pc`, or 0 when it cannot be read
/// (`fault_kind_map/abort_to_exception.code_words[2]`: "when the system cannot read
/// them, the word is 0 and no exception is raised about it").
///
/// # Safety
/// Reads the faulting thread's own user memory.
pub unsafe fn instruction_word(pc: u64) -> u32 {
    let mut b = [0u8; 4];
    match vm::read_user(pc, &mut b) {
        Some(_) => u32::from_le_bytes(b),
        None => 0,
    }
}

/// Classify a fault from the syndrome of the frame
/// (`fault_kind_map/abort_to_exception.fault_kind`): ISS bits 5:0 are the fault
/// status, `0b0001xx` is a translation fault and `0b0011xx` a permission fault.
pub fn kind_of(fault_status: u32) -> u8 {
    match (fault_status & 0x3f) as u64 {
        0b0001_00..=0b0001_11 => KERN_INVALID_ADDRESS as u8,
        0b0011_00..=0b0011_11 => KERN_PROTECTION_FAILURE as u8,
        _ => KERN_INVALID_ADDRESS as u8,
    }
}

/// Deliver the fault of the running thread.
///
/// Returns `true` when the message was delivered — the thread is then blocked and
/// waits for the answer — and `false` when no handler took it, in which case the
/// task has ended with the status word of the fault kind.
///
/// # Safety
/// `frame` must be the exception frame of the faulting thread.
pub unsafe fn deliver_fault(
    frame: &mut ArmSavedState64,
    kind: u8,
    address: u64,
    insn: u32,
) -> bool {
    let index = thread::current_index();
    if index == usize::MAX {
        return false;
    }
    // The address and the kind of the fault are recorded on the task before any
    // scope is consulted, so the record exists on every path — delivered, refused
    // and unhandled — and outlives the thread that faulted. A check can then
    // confirm that the fault it decided about happened at the address its vector
    // arranged, instead of accepting any fault that came first.
    let port = thread::at(index).map(|t| t.port).unwrap_or(NONE_OBJECT);
    thread::note_fault(address, kind, port);
    let scope = match thread::at(index) {
        Some(t) => {
            t.fault.kind = kind;
            t.fault.address = address;
            t.fault.insn = insn;
            t.fault.reply = NONE_OBJECT;
            t.fault.scope
        }
        None => return false,
    };
    deliver_at(frame, index, scope, kind, address, insn)
}

/// The loop of `delivery_semantics/answers`: one delivery per scope, and the next
/// scope only when the previous handler refused.
unsafe fn deliver_at(
    frame: &mut ArmSavedState64,
    index: usize,
    mut scope: Scope,
    kind: u8,
    address: u64,
    insn: u32,
) -> bool {
    loop {
        if scope == Scope::None {
            // "M1 has no system-wide level. A fault that is not taken at the task
            // scope follows termination_rule/unhandled_fault".
            thread::end_task_with(thread::fault_word(signal_of(kind)));
            return false;
        }
        if let Some(port) = registration(scope, EXC_BAD_ACCESS, index) {
            if deliver_raise(frame, index, scope, port, kind, address, insn) {
                return true;
            }
        }
        scope = scope.next();
        if let Some(t) = thread::at(index) {
            t.fault.scope = scope;
            t.fault.reply = NONE_OBJECT;
        }
    }
}

/// Build the raise message of one scope, queue it, and block the faulting thread
/// on its reply right.
unsafe fn deliver_raise(
    frame: &mut ArmSavedState64,
    index: usize,
    scope: Scope,
    port: u16,
    kind: u8,
    address: u64,
    insn: u32,
) -> bool {
    // The reply right of this delivery: a send-once right of an object of its own,
    // held by the system. The handler answers on the name it receives
    // (`exception_message.raise_message.msgh_local_port`).
    let reply_obj = new_exception_reply(index);
    if reply_obj == NONE_OBJECT {
        return false;
    }
    let thread_port = thread::at(index).map(|t| t.port).unwrap_or(NONE_OBJECT);
    let m = raise_message(kind, address, insn, thread_port, reply_obj);
    if !push_raw(port, m) {
        // The registered port cannot take the message: `termination_rule.when`
        // lists a delivery that could not be made as an unhandled case.
        return false;
    }
    note_fault_delivery();
    thread::wake_waiting(port, thread::is_receive);
    // "The faulting thread runs no instruction between the fault and the answer",
    // and the wait has no timeout (`waiting.no_timeout`).
    if let Some(t) = thread::at(index) {
        t.fault.reply = reply_obj;
        t.fault.scope = scope;
        t.state = State::Blocked;
        t.wait = Wait::ExceptionReply(reply_obj);
        t.deadline = None;
        t.frame = *frame;
        t.value = crate::syscall::platform::value();
    }
    true
}

/// The message a fault produces (`exception_message/raise_message`).
///
/// The two names it carries are left at 0 here: `descriptor[0].name`,
/// `descriptor[1].name` and `msgh_local_port` are the receiver's names for the
/// three rights, and the delivery installs them (`msg::deliver_out`).
///
/// The function exists on its own so that [`verify_raise`] can compare what it
/// builds with the record's own layout at boot, field by field.
pub fn raise_message(kind: u8, address: u64, insn: u32, thread_port: u16, reply_obj: u16) -> Msg {
    let mut m = Msg::new();
    let size = spec::RAISE_SIZE as usize;
    for b in m.bytes[..size].iter_mut() {
        *b = 0;
    }
    m.len = size as u16;
    m.complex = true;
    // `exception_message/raise_message.layout`, field by field.
    m.set_u32(OFF_BITS, spec::RAISE_BITS);
    m.set_u32(OFF_SIZE, spec::RAISE_SIZE);
    m.set_u32(OFF_REMOTE, 0);
    m.set_u32(OFF_LOCAL, 0); // the receiver's name, written at delivery
    m.set_u32(OFF_VOUCHER, 0);
    m.set_u32(OFF_ID, RAISE_ID);
    m.set_u32(24, 2); // msgh_descriptor_count
    m.set_u32(28, 0); // descriptor[0].name, written at delivery
    m.set_u32(32, spec::DESCRIPTOR_COPY_SEND);
    m.set_u32(36, 0);
    m.set_u32(40, 0); // descriptor[1].name, written at delivery
    m.set_u32(44, spec::DESCRIPTOR_COPY_SEND);
    m.set_u32(48, 0);
    m.set_u32(52, EXC_BAD_ACCESS);
    m.set_u32(56, 3); // code_count
    m.set_u32(60, 0);
    m.set_u64(64, kind as u64);
    m.set_u64(72, address);
    m.set_u64(80, insn as u64);
    // The two identity descriptors are copies of send rights of the faulting
    // thread's port and of the task port (`descriptor_meaning`).
    m.desc[0] = Some(Xfer {
        obj: thread_port,
        right: Right::Send,
    });
    m.desc[1] = Some(Xfer {
        obj: TASK_PORT,
        right: Right::Send,
    });
    m.local = Some(Xfer {
        obj: reply_obj,
        right: Right::SendOnce,
    });
    m
}

/// A fresh object for the reply right of one delivery.
fn new_exception_reply(index: usize) -> u16 {
    // The reply objects come from the system's supply of port objects; their kind
    // says who services a message sent to one.
    super::new_object(Kind::ExceptionReply, index as u16)
}

/// The answer of a handler arrived on the reply right `obj`, carrying `status`.
///
/// `delivery_semantics/answers`: status 0 resumes the faulting thread at the
/// instruction that faulted; any other status means the handler did not take the
/// fault and the next scope is tried; the end of the list ends the task. "The status
/// the handler returns is not passed to the program".
pub fn answer(obj: u16, status: u32) {
    let index = (0..thread::MAX_THREADS)
        .find(|i| matches!(thread::at(*i), Some(t) if t.wait == Wait::ExceptionReply(obj)));
    let index = match index {
        Some(i) => i,
        // "an answer that arrives after the thread was ended changes nothing".
        None => return,
    };
    let (kind, address, insn, scope) = match thread::at(index) {
        Some(t) => (t.fault.kind, t.fault.address, t.fault.insn, t.fault.scope),
        None => return,
    };
    // The reply right is a send-once right and this answer spent it.
    release_right(obj, Right::Receive);
    if status == KERN_SUCCESS {
        if let Some(t) = thread::at(index) {
            t.fault.reply = NONE_OBJECT;
            t.wait = Wait::None;
            t.deadline = None;
        }
        // The frame still holds the faulting instruction, so making the thread
        // runnable is the whole of "resume at the instruction and re-execute it".
        thread::make_runnable(index);
        return;
    }
    // The handler refused: the next scope, with the same record.
    if let Some(t) = thread::at(index) {
        t.fault.reply = NONE_OBJECT;
        t.wait = Wait::None;
        t.fault.scope = scope.next();
    }
    let mut next = scope.next();
    loop {
        if next == Scope::None {
            thread::end_task_with(thread::fault_word(signal_of(kind)));
            return;
        }
        if let Some(port) = registration(next, EXC_BAD_ACCESS, index) {
            // The frame of the faulting thread is already saved, so the delivery
            // writes into that copy.
            let mut frame = match thread::at(index) {
                Some(t) => t.frame,
                None => return,
            };
            if unsafe { deliver_raise(&mut frame, index, next, port, kind, address, insn) } {
                if let Some(t) = thread::at(index) {
                    t.frame = frame;
                }
                return;
            }
        }
        next = next.next();
        if let Some(t) = thread::at(index) {
            t.fault.scope = next;
        }
    }
}

/// The reply right of the delivery `obj` is gone before an answer was sent.
///
/// `delivery_semantics/waiting.reply_right_death`: "the delivery counts as not
/// handled and the next scope is tried". The caller reports the death through
/// [`rights_gone`].
pub fn right_refused(obj: u16) {
    // A dead reply right is an answer that is not a success, from a handler that is
    // no longer there.
    answer(obj, KERN_FAILURE);
}

/// A handle on the state of one delivery, for the transcript.
pub fn pending_delivery() -> Option<u16> {
    (0..thread::MAX_THREADS).find_map(|i| match thread::at(i) {
        Some(t) if t.wait.object().is_some() && matches!(t.wait, Wait::ExceptionReply(_)) => {
            t.wait.object()
        }
        _ => None,
    })
}

/// The name of a right, for the transcript.
pub fn right_name(r: Right) -> &'static str {
    match r {
        Right::Receive => "receive",
        Right::Send => "send",
        Right::SendOnce => "send-once",
        Right::Dead => "dead name",
    }
}

/// Resolve a name and report what it holds, for a harness that wants to check the
/// right a delivery gave the handler.
pub fn rights_gone(name: u32) -> bool {
    ports::resolved(name).is_none()
}
