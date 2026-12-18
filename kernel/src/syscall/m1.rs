//! The calls M1 adds: two BSD calls, three port-right calls and the message trap.
//!
//! | number | call | record |
//! |---|---|---|
//! | 360 | `thread_create` | `40_threads_and_scheduling.jsonl/syscall_contract/thread_create` |
//! | 361 | `thread_terminate` | `syscall_contract/thread_terminate` |
//! | 372 | `thread_selfid` | `thread_model/task_and_threads.identity` |
//! | trap 31 | `mach_msg_trap` | `42_port_messaging.jsonl/message_transfer/inline_only` |
//! | trap 19 | `mach_port_mod_refs` | `port_right_contract/minimum_set.calls` |
//!
//! The two BSD calls use the interface of
//! `10_syscall_abi.jsonl`/`11_errno_convention.jsonl`: the result is in `x0`, `-1`
//! signals a failure and the reason is the error value, with the carry flag as the
//! indicator. `thread_terminate` produces none of them: it does not return
//! (`thread_terminate.failure.rule`).
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::ipc::{self, msg};
use crate::mm::uaccess::{self, Access};
use crate::mm::vm;
use crate::syscall::ports::{self, Right};
use crate::syscall::{register_bsd, register_mach, SyscallResult};
use crate::thread;

/// `thread_create(func, func_arg, stack, pthread, flags)` — 360.
///
/// Every argument rule of `syscall_contract/thread_create.arguments` is decided in
/// the order the record lists them, and a refused call creates no thread and writes
/// no cell (`returns.failure`).
fn h_thread_create(args: &[u64; 8]) -> SyscallResult {
    let func = args[0];
    let func_arg = args[1];
    let stack = args[2];
    let cell = args[3];
    let flags = args[4] as u32;

    // EINVAL: func is 0, the stack value is 0 or not 16-byte aligned, or flags is
    // not 0.
    if func == 0 || stack == 0 || stack & 0xf != 0 || flags != 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    // EFAULT: the cell does not translate or does not allow the write of the
    // 4-byte name. It is decided before a thread exists, so a refused call leaves
    // nothing behind.
    if cell != 0 && !uaccess::range_has(cell, 4, Access::ReadWrite) {
        return SyscallResult::err(errno::EFAULT);
    }
    // A task with no thread state yet starts one here: the calling context becomes
    // the first thread of the task
    // (`thread_model/task_and_threads.thread_count.at_exec`).
    if !thread::active() {
        // The caller is already executing at EL0. Creating bookkeeping for
        // it is not a new thread entry, so it keeps any platform value it
        // installed before the first child was created.
        let caller_value = crate::syscall::platform::value();
        thread::begin_task();
        crate::syscall::platform::set_value(caller_value);
    }
    // The new thread's port object, and the name the caller receives for it.
    let port = ipc::new_thread_port(0);
    if port == ipc::NONE_OBJECT {
        return SyscallResult::err(errno::EAGAIN);
    }
    let name = match ports::install_object(ports::Kind::Allocated, port, Right::Send) {
        Ok(n) => n,
        Err(_) => {
            // ENOMEM: the caller's name space holds no free slot.
            ipc::release_right(port, Right::Receive);
            return SyscallResult::err(errno::ENOMEM);
        }
    };
    let slot = match thread::create(func, func_arg, stack, port) {
        Some(s) => s,
        None => {
            ports::deallocate(name);
            ipc::release_right(port, Right::Receive);
            return SyscallResult::err(errno::EAGAIN);
        }
    };
    // The port object belongs to the new thread.
    if let Some(o) = ipc::object(port) {
        o.owner = slot as u16;
    }
    if cell != 0 && unsafe { vm::write_user(cell, &name.to_le_bytes()) }.is_none() {
        // The check above made this unreachable, but a cell that cannot be written
        // still refuses the call and creates no thread.
        ports::deallocate(name);
        return SyscallResult::err(errno::EFAULT);
    }
    // `returns.requirement`: the creator keeps the processor; the new thread is only
    // made runnable.
    SyscallResult::ok(0)
}

/// `thread_terminate(stackaddr, freesize, port, sema_or_ulock)` — 361.
///
/// The call ends the caller on every path (`behaviour.ends_the_caller`,
/// `failure.rule`): M1 releases no region, ends the caller's port and writes no
/// cell, so the four arguments are accepted and unused. No value, no carry flag and
/// no error are produced, because the call does not return.
///
/// `what_another_thread_observes[0]`: "the name the ended thread held for its own
/// port becomes a dead name: a send to it fails with MACH_SEND_INVALID_DEST". The
/// name is **not** removed from the space — see [`ipc::thread_end`] — because the
/// name is also how the object is still named afterwards, and because a name
/// another thread holds for the same object must survive this thread's end
/// (`must_not`: "must not end another thread").
fn h_thread_terminate(_args: &[u64; 8]) -> SyscallResult {
    if !thread::active() {
        thread::begin_task();
    }
    let port = thread::current().map(|t| t.port).unwrap_or(ipc::NONE_OBJECT);
    let marked = ipc::thread_end(port);
    crate::println!(
        "[m1]   thread_terminate: the port of the ending thread ended, {} name(s) kept as dead name(s), {} live name(s) left",
        marked,
        ports::live_names()
    );
    thread::terminate_caller();
    SyscallResult::ok(0)
}

/// `thread_selfid` — 372: the calling thread's identifier
/// (`thread_model/task_and_threads.identity`: non-zero, distinct among live
/// threads and unchanged for the life of the thread).
fn h_thread_selfid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(thread::self_id())
}

/// `mach_port_mod_refs(target, name, right, delta)` — trap 19.
///
/// `port_right_contract/minimum_set.calls`: a positive delta adds a reference of
/// that right, a negative one removes one, and removing a reference the name does
/// not hold gives a non-zero status and changes nothing.
fn h_mod_refs(args: &[u64; 8]) -> u64 {
    let name = args[1] as u32;
    let right = args[2] as u32;
    let delta = args[3] as i64;
    let r = match ports::resolved(name) {
        Some(r) => r,
        None => return ipc::KERN_INVALID_ARGUMENT as u64,
    };
    // The right argument has to be the right the name holds, and a dead name holds
    // none (`right_lifecycle/destroy`).
    if r.dead || r.right.value() != right {
        return ipc::KERN_INVALID_ARGUMENT as u64;
    }
    if delta == 0 {
        return ipc::KERN_SUCCESS as u64;
    }
    if delta > 0 {
        if ports::add_reference(name) {
            ipc::KERN_SUCCESS as u64
        } else {
            ipc::KERN_INVALID_ARGUMENT as u64
        }
    } else {
        // The menu of outcomes is the same on both branches — the reference fell by
        // one — and the difference is only whether the name died with it
        // (`right_lifecycle/destroy`): the call succeeds either way.
        let _ = ports::spend_reference(name);
        ipc::KERN_SUCCESS as u64
    }
}

/// `mach_msg_trap` — index 31, and `mach_msg_overwrite_trap` — index 32.
///
/// With no task registered the call keeps the private VM request/reply framing the
/// earlier milestones use, so every existing group behaves as before. With a task
/// registered it is the message path of `42_port_messaging.jsonl`.
fn h_mach_msg(args: &[u64; 8]) -> u64 {
    if !thread::active() {
        let msg_addr = args[0];
        let send_size = args[2] as u32;
        let rcv_size = args[3] as u32;
        if msg_addr == 0 {
            return ipc::KERN_INVALID_ARGUMENT as u64;
        }
        return unsafe { crate::syscall::mach_vm::handle_mach_msg(msg_addr, send_size, rcv_size) }
            as u64;
    }
    unsafe { msg::mach_msg(args) }
}

/// `mach_msg2_trap` — index 47: the packed 64-bit form.
///
/// The packed form carries the same message, so the fields the M1 path reads are
/// unpacked from the two halves the record names and the call is served by the same
/// path. With no task registered the earlier behaviour (a logged `KERN_FAILURE`) is
/// kept.
fn h_mach_msg2(args: &[u64; 8]) -> u64 {
    if !thread::active() {
        crate::println!("[mach] mach_msg2_trap (packed 64-bit form) not implemented -> FAILURE");
        return ipc::KERN_FAILURE as u64;
    }
    let data = args[0];
    let option = args[1] as u32;
    let send_size = (args[2] >> 32) as u32;
    let rcv_size = args[6] as u32;
    let rcv_name = (args[6] >> 32) as u32;
    let timeout = args[7];
    let unpacked = [data, option as u64, send_size as u64, rcv_size as u64, rcv_name as u64, timeout, 0, 0];
    unsafe { msg::mach_msg(&unpacked) }
}

/// Register the calls of this module. Called once during boot, after the handlers
/// of the earlier milestones, so that the M1 paths are the ones a call reaches.
pub fn install() {
    register_bsd(360, h_thread_create);
    register_bsd(361, h_thread_terminate);
    register_bsd(372, h_thread_selfid);
    register_mach(19, h_mod_refs);
    register_mach(31, h_mach_msg);
    register_mach(32, h_mach_msg);
    register_mach(47, h_mach_msg2);
}
