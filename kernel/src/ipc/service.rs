//! What the system answers on the ports of the objects it owns: the two
//! exception-control requests of `41_exception_delivery.jsonl/control_message`, the
//! bootstrap lookup and the echo service of
//! `42_port_messaging.jsonl/bootstrap_port_contract/task_start`.
//!
//! `message_transfer/inline_only.exceptions` is the rule that puts these messages
//! here: "the control requests [...] and the exception message [...] do carry
//! descriptors. They are read and produced by the system at the ports of the objects
//! it owns, and the rule above does not apply to them."
//!
//! Every request is answered on the send-once right its `msgh_local_port` named
//! (`control_message.common.reply_rule`: "the reply is sent to the send-once right of
//! msgh_local_port, so exactly one answer exists per request and a second answer
//! cannot be produced"), and a request that carries no reply right changes nothing
//! that would make an answer impossible: it is accepted and unanswered.
//!
//! Licence: MIT OR Apache-2.0.

use crate::syscall::ports::{self, Right};
use crate::thread;

use super::msg::{Attempt, Outgoing};
use super::*;

/// Service one message that was sent to an object the system owns.
///
/// A request the system services is *accepted* like any other send, so the
/// references its moving dispositions spend fall here: the ordinary path spends
/// them in [`super::msg::commit_send`], and a request that never reaches a queue
/// has no other moment at which they could fall
/// (`right_lifecycle/move.rule`: "the caller's reference count falls by one at the
/// moment the message is accepted"). The reply right is the one reference the
/// system *takes* rather than spends: it holds it until the answer is delivered and
/// spends it exactly there ([`hold_reply_right`], [`spend_reply_right`]), which is
/// what makes one answer per request and no second answer possible
/// (`control_message.common.reply_rule`).
pub fn service(obj: u16, kind: Kind, out: &Outgoing, local: u32) -> Attempt {
    // The reply right is the caller's own receive port, named in `msgh_local_port`
    // with `MAKE_SEND_ONCE`; the system then holds a send-once right of it.
    let reply = match (local, out.m.local) {
        (MAKE_SEND_ONCE, Some(x)) if x.right == Right::SendOnce => Some(x),
        (MOVE_SEND_ONCE, Some(x)) if x.right == Right::SendOnce => Some(x),
        _ => None,
    };
    // The request was accepted: the references its dispositions moved are spent
    // now, once, and a request that is refused below spends nothing (the checks
    // of `super::msg::send` all ran before this call).
    for name in out.spend {
        if name != 0 {
            ports::spend_reference(name);
        }
    }
    if reply.is_some() {
        hold_reply_right();
    }
    let m = &out.m;
    match kind {
        Kind::ExceptionReply => {
            // The answer of an exception handler. It is consumed here, and it
            // resumes, advances or ends the faulting thread. The answer is the one
            // delivery of this reply right, so the right is spent here.
            let code = if (m.len as usize) >= 28 { m.u32_at(24) } else { 0 };
            spend_reply_right();
            exception::answer(obj, code);
            return Attempt::Done(MACH_MSG_SUCCESS);
        }
        _ => {}
    }
    let reply_msg = match kind {
        Kind::Bootstrap => bootstrap(m),
        Kind::Service => echo(m),
        Kind::Task => control(true, obj, m),
        Kind::Thread => control(false, obj, m),
        Kind::Host | Kind::Plain | Kind::ExceptionReply => {
            // Nothing is serviced on these in M1; the request is answered with
            // KERN_FAILURE if it named a reply right, and swallowed if it did not.
            Some((KERN_FAILURE, control_reply_shape(m, KERN_FAILURE)))
        }
    };
    let mut reply_msg = match reply_msg {
        Some((_status, Some(r))) => r,
        // No reply exists to be delivered, so the right the request carried cannot
        // be spent by an answer: it is spent here rather than kept, because a right
        // nobody can answer on must not stay held.
        _ => {
            if reply.is_some() {
                spend_reply_right();
            }
            return Attempt::Done(MACH_MSG_SUCCESS);
        }
    };
    match reply {
        Some(rt) => {
            reply_msg.desc = NO_XFER_ARRAY;
            if push_raw(rt.obj, reply_msg) {
                // The send-once right the request carried is spent by this one
                // answer (`reply_convention.reply_right`), and the thread waiting
                // on the reply port runs again.
                spend_reply_right();
                thread::wake_waiting(rt.obj, thread::is_receive);
                Attempt::Done(MACH_MSG_SUCCESS)
            } else {
                // The reply could not be queued: no answer was delivered, so the
                // right is not spent by one, and the caller is told the request
                // could not be completed.
                spend_reply_right();
                Attempt::Done(MACH_SEND_NO_BUFFER)
            }
        }
        // A request without a reply right: the object accepted the message and
        // there is no one to answer.
        None => Attempt::Done(MACH_MSG_SUCCESS),
    }
}

/// `bootstrap_port_contract/task_start.lookup_request`: the request that turns the
/// bootstrap name into a name of the echo service.
///
/// `lookup_reply.rule`: the reply always arrives on the reply port of the request
/// and always carries the status and the echoed key; "a status other than 0 is never
/// accompanied by a name in msgh_local_port".
fn bootstrap(m: &Msg) -> Option<(u32, Option<Msg>)> {
    if m.u32_at(OFF_ID) != LOOKUP_ID {
        return Some((KERN_FAILURE, control_reply_shape(m, KERN_FAILURE)));
    }
    let key = if (m.len as usize) >= 32 { m.u64_at(24) } else { 0 };
    let mut reply = Msg::new();
    reply.len = spec::LOOKUP_REPLY_SIZE as u16;
    reply.set_u32(OFF_BITS, spec::LOOKUP_REPLY_BITS);
    reply.set_u32(OFF_SIZE, spec::LOOKUP_REPLY_SIZE);
    reply.set_u32(OFF_REMOTE, 0);
    reply.set_u32(OFF_LOCAL, 0);
    reply.set_u32(OFF_VOUCHER, 0);
    reply.set_u32(OFF_ID, LOOKUP_REPLY_ID);
    let status = if key == ECHO_KEY {
        // The answer carries one send right of the service port: the local field's
        // disposition is `MOVE_SEND`, which is what `lookup_reply.msgh_bits` says.
        reply.local = Some(Xfer {
            obj: SERVICE_PORT,
            right: Right::Send,
        });
        KERN_SUCCESS
    } else {
        // "any other value is answered with a non-zero status and no right".
        reply.local = NO_XFER;
        KERN_INVALID_ARGUMENT
    };
    reply.set_u64(24, status as u64);
    reply.set_u64(32, key);
    Some((status, Some(reply)))
}

/// `bootstrap_port_contract/task_start.echo_service`: the round trip with inline
/// data and nothing else.
///
/// What the request carried comes back unchanged, in the same order, and the
/// identifier of the reply is the identifier of the request plus 100.
fn echo(m: &Msg) -> Option<(u32, Option<Msg>)> {
    if m.u32_at(OFF_ID) != ECHO_ID {
        return Some((KERN_FAILURE, control_reply_shape(m, KERN_FAILURE)));
    }
    let mut reply = Msg::new();
    reply.len = spec::ECHO_REPLY_SIZE as u16;
    reply.set_u32(OFF_BITS, 0); // "no right travels back"
    reply.set_u32(OFF_SIZE, spec::ECHO_REPLY_SIZE);
    reply.set_u32(OFF_REMOTE, 0);
    reply.set_u32(OFF_LOCAL, 0);
    reply.set_u32(OFF_VOUCHER, 0);
    reply.set_u32(OFF_ID, ECHO_REPLY_ID);
    let n = (m.len as usize)
        .saturating_sub(HEADER_SIZE)
        .min((spec::ECHO_REPLY_SIZE as usize) - HEADER_SIZE);
    reply.bytes[HEADER_SIZE..HEADER_SIZE + n].copy_from_slice(&m.bytes[HEADER_SIZE..HEADER_SIZE + n]);
    reply.local = NO_XFER;
    Some((KERN_SUCCESS, Some(reply)))
}

/// The answer an unknown identifier produces: the request's identifier plus 100 and
/// the status in the body, in the same shape every reply of these two records has.
fn control_reply_shape(m: &Msg, status: u32) -> Option<Msg> {
    let mut reply = Msg::new();
    reply.len = spec::CONTROL_REPLY_SIZE as u16;
    reply.set_u32(OFF_BITS, 0);
    reply.set_u32(OFF_SIZE, spec::CONTROL_REPLY_SIZE);
    reply.set_u32(OFF_REMOTE, 0);
    reply.set_u32(OFF_LOCAL, 0);
    reply.set_u32(OFF_VOUCHER, 0);
    reply.set_u32(OFF_ID, m.u32_at(OFF_ID) + 100);
    reply.set_u32(24, status);
    reply.set_u32(28, 0);
    reply.local = NO_XFER;
    Some(reply)
}

/// `41_exception_delivery.jsonl/control_message`: the set and the clear request.
///
/// `rules`: "a request whose stated size does not hold the fields of its layout is
/// refused with KERN_INVALID_ARGUMENT in the reply and changes no registration" and
/// "a descriptor is read only for the set request; a set request that does not carry
/// exactly one port descriptor is refused". `must_not`: "must not change a
/// registration before the reply is queued".
///
/// `through` is the object the request was sent to. It decides *whose*
/// registration a thread-scope request changes: the thread port of a thread is the
/// object, so the registration belongs to the thread that owns that port and not to
/// the thread that happened to send the message (`registration.scopes[0]`: "the
/// thread port of the thread").
fn control(task_scope: bool, through: u16, m: &Msg) -> Option<(u32, Option<Msg>)> {
    let id = m.u32_at(OFF_ID);
    let size = m.len as usize;
    let mut status = KERN_INVALID_ARGUMENT;
    let mut change: Option<(u32, u16, u32, u32)> = None;
    if id == spec::EXC_SET_ID {
        if size >= spec::SET_REQUEST_SIZE as usize {
            let count = m.u32_at(24);
            let port_name = m.u32_at(28);
            let word = m.u32_at(32);
            let mask = m.u32_at(40);
            let behavior = m.u32_at(44);
            let flavor = m.u32_at(48);
            let ty = (word >> 24) & 0xff;
            let disposition = (word >> 16) & 0xff;
            let shaped = count == 1
                && ty == 0
                && matches!(disposition, MAKE_SEND | MOVE_SEND)
                && behavior == EXCEPTION_DEFAULT
                && flavor == FLAVOR_NONE;
            if shaped {
                match ports::resolved(port_name) {
                    // `MAKE_SEND` requires the receive right, and the system keeps
                    // its own send right so the registration survives the caller's
                    // name (`set_request.arguments[1]`).
                    Some(r) if r.holds(Right::Receive) => {
                        change = Some((mask, r.obj, disposition, port_name));
                    }
                    // `MOVE_SEND` spends the caller's send right, so a name that
                    // holds a send right is enough for it.
                    Some(r) if disposition == MOVE_SEND && r.sends() => {
                        change = Some((mask, r.obj, disposition, port_name));
                    }
                    _ => status = KERN_INVALID_ARGUMENT,
                }
            }
        }
    } else if id == spec::EXC_CLEAR_ID {
        if size >= spec::CLEAR_REQUEST_SIZE as usize {
            let mask = m.u32_at(24);
            // "Removing a type that is not registered is not a failure and answers
            // KERN_SUCCESS."
            clear(task_scope, mask);
            status = KERN_SUCCESS;
        }
    } else {
        status = KERN_FAILURE;
    }

    // The reply is shaped first so that a registration is changed only once the
    // answer exists (`must_not`: "must not change a registration before the reply
    // is queued").
    let mut reply = Msg::new();
    reply.len = spec::CONTROL_REPLY_SIZE as u16;
    reply.set_u32(OFF_BITS, 0);
    reply.set_u32(OFF_SIZE, spec::CONTROL_REPLY_SIZE);
    reply.set_u32(OFF_REMOTE, 0);
    reply.set_u32(OFF_LOCAL, 0);
    reply.set_u32(OFF_VOUCHER, 0);
    reply.set_u32(OFF_ID, id + 100);
    reply.set_u32(28, 0);
    if let Some((mask, scope_obj, disposition, name)) = change {
        if mask == 0 {
            // "A mask of 0 registers nothing and answers KERN_SUCCESS."
            status = KERN_SUCCESS;
        } else if register(task_scope, mask, scope_obj, through, disposition, name) {
            status = KERN_SUCCESS;
        } else {
            // "KERN_FAILURE when the system holds no free registration".
            status = KERN_FAILURE;
        }
    }
    reply.set_u32(24, status);
    Some((status, Some(reply)))
}

/// Install one registration (`set_request.effect`: one registration per scope and
/// per type, and a later request for the same scope and type replaces the port).
///
/// `scope_obj` is the port object the registration names, and `through` is the
/// object the request was sent to: the task port for the task scope, the thread
/// port for the thread scope.
fn register(
    task_scope: bool,
    mask: u32,
    scope_obj: u16,
    through: u16,
    disposition: u32,
    name: u32,
) -> bool {
    if task_scope {
        for ty in 0..32u32 {
            if mask & (1 << ty) != 0 {
                set_task_scope_port(ty, scope_obj);
            }
        }
    } else {
        // The thread scope belongs to the thread whose port the request was sent
        // to.
        let owner = object(through).map(|o| o.owner).unwrap_or(u16::MAX);
        match thread::at(owner as usize) {
            Some(cur) => {
                for ty in 0..32u32 {
                    if mask & (1 << ty) != 0 {
                        cur.exc[ty as usize] = scope_obj;
                        cur.exc_mask |= 1 << ty;
                    }
                }
            }
            None => return false,
        }
    }
    if disposition == MOVE_SEND {
        // "MOVE_SEND spends the caller's send right"; the system holds its own, so
        // the registration survives the caller's name.
        let _ = name;
        ports::spend_reference(name);
    }
    true
}

/// Remove the registrations of `mask`. A type that was not registered is not a
/// failure (`clear_request.effect`).
fn clear(task_scope: bool, mask: u32) {
    for ty in 0..32u32 {
        if mask & (1 << ty) == 0 {
            continue;
        }
        if task_scope {
            set_task_scope_port(ty, NONE_OBJECT);
        } else if let Some(cur) = thread::current() {
            cur.exc[ty as usize] = NONE_OBJECT;
            cur.exc_mask &= !(1 << ty);
        }
    }
}
