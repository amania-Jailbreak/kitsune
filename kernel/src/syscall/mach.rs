//! Mach trap handlers.
//!
//! Traps (negative svc number, index = abs(number)), from `mach_traps.jsonl`:
//!   -26 mach_reply_port  (returns a port)
//!   -27 thread_self_trap (returns a port)
//!   -28 task_self_trap   (returns a port)
//!   -31 mach_msg_trap    (7 args, returns mach_msg_return_t)
//!   -47 mach_msg2_trap   (8 packed args, returns mach_msg_return_t)
//!
//! `mach_msg_trap` is wired to the VM reply foundation in `mach_vm`: a request
//! whose `msgh_id` names one of the kernel's private VM routines is executed and
//! answered in place; anything else reports a generic failure. `mach_msg2_trap`
//! uses the packed 64-bit argument form and is likewise answered through the
//! same path when the packed send-size/local-port fields form a valid request.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::mach_port_name;
use crate::syscall::mach_vm;
use crate::syscall::register_mach;

/// Return a stable fake port name for the self traps.
fn fake_port(index: u32, generation: u8) -> u64 {
    mach_port_name(index, generation) as u64
}

fn h_mach_reply_port(_args: &[u64; 8]) -> u64 {
    fake_port(0x10, 1)
}

fn h_thread_self(_args: &[u64; 8]) -> u64 {
    fake_port(0x20, 1)
}

fn h_task_self(_args: &[u64; 8]) -> u64 {
    fake_port(0x30, 1)
}

/// mach_msg_trap(msg, option, send_size, rcv_size, rcv_name, timeout, priority)
fn h_mach_msg(args: &[u64; 8]) -> u64 {
    let msg = args[0];
    let send_size = args[2] as u32;
    let rcv_size = args[3] as u32;
    if msg == 0 {
        return 4; // KERN_INVALID_ARGUMENT
    }
    unsafe { mach_vm::handle_mach_msg(msg, send_size, rcv_size) as u64 }
}

/// mach_msg2_trap(data, options, packed...): the send size and local port are
/// packed as 32-bit halves. The message pointer and send size are enough to
/// reach the reply framing.
fn h_mach_msg2(args: &[u64; 8]) -> u64 {
    let data = args[0];
    if data == 0 {
        return 4; // KERN_INVALID_ARGUMENT
    }
    // msgh_bits_and_send_size: low 32 bits = msgh_bits, high 32 = send_size.
    let send_size = (args[2] >> 32) as u32;
    // rcv_size_and_priority: low 32 bits = rcv_size.
    let rcv_size = args[6] as u32;
    unsafe { mach_vm::handle_mach_msg(data, send_size, rcv_size) as u64 }
}

/// Register the demo Mach trap handlers.
pub fn install_demo_handlers() {
    register_mach(26, h_mach_reply_port);
    register_mach(27, h_thread_self);
    register_mach(28, h_task_self);
    register_mach(31, h_mach_msg);
    register_mach(47, h_mach_msg2);
}
