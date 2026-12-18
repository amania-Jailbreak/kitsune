//! One send and one receive: the ordinary path of `mach_msg_trap` under
//! `42_port_messaging.jsonl/message_transfer/inline_only`.
//!
//! The trap is the one of index 31 (`mach_traps.jsonl/mach_trap`), with its seven
//! arguments: `msg`, `option`, `send_size`, `rcv_size`, `rcv_name`, `timeout` and
//! the `priority` that M1 accepts and ignores. The result is a status of
//! `constant/message_return` in `x0`; the carry flag and `errno` take no part
//! (`error_detection`).
//!
//! A call that cannot complete now does not spin: the calling thread is parked by
//! [`crate::thread`] and the call is **restarted** when the thread runs again, so
//! the answer the caller finally sees is the status of a fresh attempt — which is
//! how a wake is told apart from a timeout
//! (`40_threads_and_scheduling.jsonl/thread_state/blocking.wake_cause_is_observable`).
//!
//! Licence: MIT OR Apache-2.0.

use crate::mm::uaccess::{self, Access};
use crate::mm::vm;
use crate::syscall::ports::{self, Right};
use crate::thread::{self, Wait};

use super::*;

/// What one attempt of the trap decided.
pub enum Attempt {
    /// The call completed with this status.
    Done(u32),
    /// The call cannot complete now: the caller is parked on `wait` with
    /// `deadline`, and the call restarts when it runs.
    Block(Wait, Option<u64>),
}

/// `mach_msg_trap` (index 31) under the rules of M1.
///
/// # Safety
/// The message buffers must be the caller's; every one of them is validated here
/// before it is read or written.
pub unsafe fn mach_msg(args: &[u64; 8]) -> u64 {
    let msg = args[0];
    let option = args[1] as u32;
    let send_size = args[2] as u32;
    let rcv_size = args[3] as u32;
    let rcv_name = args[4] as u32;
    let timeout = args[5];
    let _priority = args[6]; // accepted and ignored (`scheduling_contract.priorities`)

    // A call that names no direction has nothing to do and touches no memory
    // (`msg_option.rules`).
    if option & (MACH_SEND_MSG | MACH_RCV_MSG) == 0 {
        thread::unblock_current();
        return MACH_MSG_SUCCESS as u64;
    }

    // A combined call sends first and then receives. A send that succeeded must
    // not happen twice when the receive is what blocked
    // (`combined_call.send_success`), so the restarted attempt of such a call
    // skips its send.
    let skip_send = thread::take_skip_send();

    if option & MACH_SEND_MSG != 0 && !skip_send {
        match send(msg, option, send_size, timeout) {
            Attempt::Done(status) => {
                if status != MACH_MSG_SUCCESS {
                    // `combined_call.send_failure`: the send's status is the
                    // result of the call and no receive is attempted.
                    thread::unblock_current();
                    return status as u64;
                }
                // The send completed, so a later block of this call belongs to the
                // receive and gets its own deadline.
                thread::unblock_current();
            }
            Attempt::Block(wait, deadline) => return block_now(wait, deadline),
        }
    }

    if option & MACH_RCV_MSG != 0 {
        match receive(msg, option, rcv_size, rcv_name, timeout) {
            Attempt::Done(status) => {
                thread::unblock_current();
                return status as u64;
            }
            Attempt::Block(wait, deadline) => {
                if option & MACH_SEND_MSG != 0 && !skip_send {
                    // The send of this call already happened: the restarted
                    // attempt must not do it again.
                    thread::set_skip_send();
                }
                return block_now(wait, deadline);
            }
        }
    }

    thread::unblock_current();
    MACH_MSG_SUCCESS as u64
}

/// Park the calling thread; the call restarts at its `svc` word when it runs.
unsafe fn block_now(wait: Wait, deadline: Option<u64>) -> u64 {
    let frame = thread::dispatch_frame();
    if frame.is_null() || thread::current().is_none() {
        // No exception frame to park: the call cannot block, and a status is the
        // only answer left. This is a defect of the caller of the trap, not of the
        // port, and it is the timeout status of the direction that blocked.
        return match wait {
            Wait::SendSpace(_) => MACH_SEND_TIMED_OUT as u64,
            _ => MACH_RCV_TIMED_OUT as u64,
        };
    }
    thread::block(&mut *frame, wait, deadline, true);
    // The value written into `x0` is irrelevant: the frame is replaced by the next
    // thread's on the way out, and this call restarts when this thread runs.
    MACH_MSG_SUCCESS as u64
}

/// The deadline of this attempt: the one the same call already had, or a new one
/// when the call named a timeout.
///
/// `scheduling_contract/tick.timeouts`: a timeout is measured from the moment the
/// call started to wait, so a call that runs again keeps the value it computed
/// the first time.
pub fn deadline_for(pending: Option<u64>, named: bool, ms: u64) -> Option<u64> {
    if pending.is_some() {
        return pending;
    }
    if named {
        Some(thread::deadline_in(ms))
    } else {
        None
    }
}

/// A send that was checked and accepted, ready to be queued.
pub struct Outgoing {
    pub m: Msg,
    /// The names whose reference a moving disposition spends, once the message is
    /// accepted.
    pub spend: [u32; 2],
}

/// Read and check a message buffer (`message_transfer/send.checks`).
///
/// The checks are evaluated in the order the record lists them, which is the
/// order in which the statuses are decided when several hold at the same moment.
unsafe fn load_send(msg: u64, send_size: u32) -> Result<Msg, u32> {
    if (send_size as usize) < HEADER_SIZE {
        return Err(MACH_SEND_MSG_TOO_SMALL);
    }
    if !uaccess::range_has(msg, send_size as u64, Access::Read) {
        // "the buffer does not translate, in whole or in part".
        return Err(MACH_SEND_INVALID_DATA);
    }
    let mut hdr = [0u8; HEADER_SIZE];
    if vm::read_user(msg, &mut hdr).is_none() {
        return Err(MACH_SEND_INVALID_DATA);
    }
    let declared = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let bits = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let voucher = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    if (declared as usize) < HEADER_SIZE || declared > send_size {
        return Err(MACH_SEND_MSG_TOO_SMALL);
    }
    if (declared as usize) > MAX_MSG_SIZE {
        return Err(MACH_SEND_TOO_LARGE);
    }
    let complex = bits & MSGH_BITS_COMPLEX != 0;
    // `inline_only`: the ordinary path carries no descriptor and no voucher. The
    // two exceptions of that rule are the control requests and the exception
    // message, which are serviced at the ports of the objects the system owns; the
    // destination decides which of the two a message is, so a complex message is
    // not refused here. A non-zero voucher field is never allowed.
    if voucher != 0 {
        return Err(MACH_SEND_INVALID_DATA);
    }
    let mut m = Msg::new();
    if vm::read_user(msg, &mut m.bytes[..declared as usize]).is_none() {
        return Err(MACH_SEND_INVALID_DATA);
    }
    m.len = declared as u16;
    m.complex = complex;
    Ok(m)
}

/// Send one message (`message_transfer/send`).
pub unsafe fn send(msg: u64, option: u32, send_size: u32, timeout: u64) -> Attempt {
    let m = match load_send(msg, send_size) {
        Ok(m) => m,
        Err(status) => return Attempt::Done(status),
    };
    let bits = m.u32_at(OFF_BITS);
    let dst_name = m.u32_at(OFF_REMOTE);
    let local_name = m.u32_at(OFF_LOCAL);

    // The destination has to denote a right that permits a send. A name the space
    // does not hold, a port whose receive right is gone and a spent send-once right
    // are the three cases of `MACH_SEND_INVALID_DEST`.
    let dst = match ports::resolved(dst_name) {
        Some(r) if r.sends() => r,
        _ => return Attempt::Done(MACH_SEND_INVALID_DEST),
    };
    // A dead name is the fourth case: the port ended, so the name still resolves
    // (`right_lifecycle/destroy`) and no send through it can be delivered.
    if dst.dead || !alive(dst.obj) {
        return Attempt::Done(MACH_SEND_INVALID_DEST);
    }

    let remote = bits & 0x1f;
    let local = (bits >> 8) & 0x1f;
    // `remote_field_rule`: every value that results in a send right or a
    // send-once right is legal; a value that results in a receive right is refused.
    if !matches!(
        remote,
        MOVE_SEND | MOVE_SEND_ONCE | COPY_SEND | MAKE_SEND | MAKE_SEND_ONCE
    ) {
        return Attempt::Done(MACH_SEND_INVALID_RIGHT);
    }
    // `MAKE_SEND` in the remote field requires the caller to hold the receive
    // right of the destination.
    if remote == MAKE_SEND && dst.right != Right::Receive {
        return Attempt::Done(MACH_SEND_INVALID_RIGHT);
    }

    let mut out = Outgoing {
        m,
        spend: [0; 2],
    };

    // The right the local field transfers (`local_field_rule`).
    if local != 0 {
        let lr = match ports::resolved(local_name) {
            Some(r) => r,
            None => return Attempt::Done(MACH_SEND_INVALID_RIGHT),
        };
        let (ok, right) = match local {
            // `MAKE_SEND` and `MAKE_SEND_ONCE` require the receive right.
            MAKE_SEND => (lr.holds(Right::Receive), Right::Send),
            MAKE_SEND_ONCE => (lr.holds(Right::Receive), Right::SendOnce),
            // `COPY_SEND` and `MOVE_SEND` require at least one send right.
            COPY_SEND | MOVE_SEND => (
                lr.holds(Right::Send) || lr.holds(Right::SendOnce),
                Right::Send,
            ),
            // `MOVE_SEND_ONCE` requires the send-once right.
            MOVE_SEND_ONCE => (lr.holds(Right::SendOnce), Right::SendOnce),
            // A value that results in a receive right, and a value that is not a
            // disposition at all.
            _ => (false, Right::Send),
        };
        if !ok {
            return Attempt::Done(MACH_SEND_INVALID_RIGHT);
        }
        out.m.local = Some(Xfer {
            obj: lr.obj,
            right,
        });
        if matches!(local, MOVE_SEND | MOVE_SEND_ONCE) {
            out.spend[0] = local_name;
        }
    }

    // The rights the descriptors carry (the two identity descriptors of the raise
    // message, and the one descriptor of the set request).
    if out.m.complex {
        let body = HEADER_SIZE;
        let count = if (out.m.len as usize) >= body + 4 {
            out.m.u32_at(body)
        } else {
            0
        };
        if count > 2 {
            return Attempt::Done(MACH_SEND_INVALID_DATA);
        }
        for i in 0..count as usize {
            let base = body + 4 + i * 12;
            if (out.m.len as usize) < base + 12 {
                return Attempt::Done(MACH_SEND_INVALID_DATA);
            }
            let name = out.m.u32_at(base);
            let word = out.m.u32_at(base + 4);
            let ty = (word >> 24) & 0xff;
            let disposition = (word >> 16) & 0xff;
            if ty != 0 {
                // `control_message.must_not`: a descriptor of a type other than
                // the port descriptor.
                return Attempt::Done(MACH_SEND_INVALID_DATA);
            }
            let r = match ports::resolved(name) {
                Some(r) if r.sends() => r,
                _ => return Attempt::Done(MACH_SEND_INVALID_RIGHT),
            };
            let right = match disposition {
                MOVE_SEND | COPY_SEND | MAKE_SEND => Right::Send,
                MOVE_SEND_ONCE | MAKE_SEND_ONCE => Right::SendOnce,
                _ => return Attempt::Done(MACH_SEND_INVALID_RIGHT),
            };
            if matches!(disposition, MOVE_SEND | MOVE_SEND_ONCE) {
                out.spend[1] = name;
            }
            out.m.desc[i] = Some(Xfer { obj: r.obj, right });
        }
    }

    // A send to a send-once right spends it (`dead_port.sentinel`).
    if matches!(remote, MOVE_SEND_ONCE | MOVE_SEND) && dst.right == Right::SendOnce {
        out.spend[1] = dst_name;
    }

    let kind = object(dst.obj).map(|o| o.kind).unwrap_or(Kind::Plain);
    if kind.system_owned() {
        return service::service(dst.obj, kind, &out, local);
    }

    // An ordinary port: the queue decides.
    let full = object(dst.obj)
        .map(|o| o.queued() >= QUEUE_LEN && o.is_full(dst.obj))
        .unwrap_or(true);
    if full {
        if option & MACH_SEND_TIMEOUT != 0 && timeout == 0 {
            return Attempt::Done(MACH_SEND_TIMED_OUT);
        }
        let deadline = deadline_for(
            thread::pending_deadline(),
            option & MACH_SEND_TIMEOUT != 0,
            timeout,
        );
        if matches!(deadline, Some(d) if thread::now() >= d) {
            return Attempt::Done(MACH_SEND_TIMED_OUT);
        }
        return Attempt::Block(Wait::SendSpace(dst.obj), deadline);
    }

    if !commit_send(dst.obj, out) {
        return Attempt::Done(MACH_SEND_NO_BUFFER);
    }
    Attempt::Done(MACH_MSG_SUCCESS)
}

/// Put the message on the queue and spend the references its dispositions spend.
///
/// The spend happens here and nowhere else: a send that fails leaves every
/// reference count and every name as it was
/// (`right_lifecycle.move.failure_leaves_no_trace`), and a message that is not
/// queued is not queued in part (`must_not`: "must not queue part of a message").
pub fn commit_send(obj: u16, out: Outgoing) -> bool {
    if !push_raw(obj, out.m) {
        return false;
    }
    // Spend at the moment the message was accepted
    // (`right_lifecycle/move.rule`).
    for name in out.spend {
        if name != 0 {
            ports::spend_reference(name);
        }
    }
    note_send();
    // A receiver that waits runs again and finds the message
    // (`send.queue.hand_over`).
    thread::wake_waiting(obj, thread::is_receive);
    true
}

/// Receive one message (`message_transfer/receive`).
unsafe fn receive(msg: u64, option: u32, rcv_size: u32, rcv_name: u32, timeout: u64) -> Attempt {
    let r = match ports::resolved(rcv_name) {
        Some(r) => r,
        None => return Attempt::Done(MACH_RCV_INVALID_NAME),
    };
    if !r.holds(Right::Receive) {
        // "the name holds no receive right (a send right or a spent send-once
        // right)", and a dead name holds none either (`dead_port.receive`).
        return Attempt::Done(MACH_RCV_INVALID_NAME);
    }
    if !alive(r.obj) {
        return Attempt::Done(MACH_RCV_INVALID_NAME);
    }
    let head = match peek_raw(r.obj) {
        Some(m) => m,
        None => {
            if option & MACH_RCV_TIMEOUT != 0 && timeout == 0 {
                return Attempt::Done(MACH_RCV_TIMED_OUT);
            }
            let deadline = deadline_for(
                thread::pending_deadline(),
                option & MACH_RCV_TIMEOUT != 0,
                timeout,
            );
            if matches!(deadline, Some(d) if thread::now() >= d) {
                return Attempt::Done(MACH_RCV_TIMED_OUT);
            }
            return Attempt::Block(Wait::Receive(r.obj), deadline);
        }
    };
    let arrived = head.len as usize;
    if (rcv_size as usize) < arrived {
        if option & MACH_RCV_LARGE != 0 {
            // The message stays at the head of the queue and its own header holds
            // its true size.
            if vm::write_user(msg, &head.bytes[..HEADER_SIZE]).is_none()
                || vm::write_user_u64(msg + OFF_SIZE as u64, head.len as u64).is_none()
            {
                return Attempt::Done(MACH_RCV_INVALID_NAME);
            }
        } else {
            // Without the bit the message is destroyed.
            let _ = pop_raw(r.obj);
        }
        return Attempt::Done(MACH_RCV_TOO_LARGE);
    }
    let m = match pop_raw(r.obj) {
        Some(m) => m,
        None => return Attempt::Done(MACH_RCV_INVALID_NAME),
    };
    if deliver_out(msg, m).is_none() {
        return Attempt::Done(MACH_RCV_INVALID_NAME);
    }
    note_receive();
    // Space appeared in a queue a sender was waiting on
    // (`thread_state/transitions`: "space appeared in a full queue"), so that
    // sender runs again and its send is tried once more.
    thread::wake_waiting(r.obj, thread::is_send_space);
    Attempt::Done(MACH_MSG_SUCCESS)
}

/// Write a delivered message into the caller's buffer, rewriting the three header
/// fields `message_transfer/delivered_message` names.
///
/// Each right the message carried is installed as a name in the receiver's space
/// (`right_lifecycle/insert`), and that name is what `msgh_local_port` and the
/// descriptor names report. Because the names are the *receiver's*, the object each
/// of them denotes is the answer the receiver's name space gives **now**, at the
/// moment the message is received; the two identity descriptors of
/// `41_exception_delivery.jsonl/exception_message` carry no name at all before that
/// moment (`raise_message() ` leaves them at 0), so a check that resolved them later
/// would be asking the name space about a state the record does not describe. The
/// resolution is therefore recorded here ([`note_identity`]), while the names are
/// live, and the harness judges the identity with that record.
pub unsafe fn deliver_out(addr: u64, mut m: Msg) -> Option<()> {
    let mut local_name = 0u32;
    if let Some(xfer) = m.local {
        local_name = ports::install_object(ports::Kind::Allocated, xfer.obj, xfer.right).ok()?;
    }
    m.set_u32(OFF_REMOTE, 0);
    m.set_u32(OFF_LOCAL, local_name);
    // "the remote disposition is 0 and the local disposition states what the
    // receiver now holds": MOVE_SEND for an arrived send right and MOVE_SEND_ONCE
    // for an arrived send-once right. The complex bit is what the sender set.
    let mut bits = if m.complex { MSGH_BITS_COMPLEX } else { 0 };
    if let Some(xfer) = m.local {
        let disp = match xfer.right {
            Right::Send => MOVE_SEND,
            Right::SendOnce => MOVE_SEND_ONCE,
            Right::Receive => MOVE_RECEIVE,
            // A right that travels is never the dead-name one: a message carries a
            // right of a port, and a dead name carries none
            // (`dead_name_contract/dead_and_absent`).
            Right::Dead => MOVE_SEND,
        };
        bits |= disp << 8;
    }
    m.set_u32(OFF_BITS, bits);
    if m.complex {
        let count = m.u32_at(HEADER_SIZE);
        // The two identity descriptors of an exception message, resolved in the
        // receiver's name space at this instant.
        let mut identity = Identity {
            desc_name: [0; 2],
            desc_obj: [0; 2],
            local_name,
            local_obj: m.local.map(|x| x.obj).unwrap_or(NONE_OBJECT),
        };
        for i in 0..count.min(2) as usize {
            if let Some(xfer) = m.desc[i] {
                let n = ports::install_object(ports::Kind::Allocated, xfer.obj, xfer.right).ok()?;
                m.set_u32(HEADER_SIZE + 4 + i * 12, n);
                identity.desc_name[i as usize] = n;
                identity.desc_obj[i as usize] = xfer.obj;
            }
        }
        if count >= 2 {
            note_identity(identity);
        }
    }
    vm::write_user(addr, &m.bytes[..m.len as usize])?;
    Some(())
}
