//! Minimal Mach trap handlers for the bootstrap skeleton.
//!
//! Traps (negative svc number, index = abs(number)), from `mach_traps.jsonl`:
//!   -26 mach_reply_port  (returns a port)
//!   -27 thread_self_trap (returns a port)
//!   -28 task_self_trap   (returns a port)
//!   -31 mach_msg_trap    (7 args, returns mach_msg_return_t)
//!   -47 mach_msg2_trap   (8 packed args, returns mach_msg_return_t)
//!
//! These handlers return fixed pseudo port names and a failure result for the
//! message traps, which is enough to prove the negative-selector path.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::mach_port_name;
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

fn h_mach_msg(_args: &[u64; 8]) -> u64 {
    // mach_msg_return_t: 0 = SUCCESS; we currently have no IPC, so report a
    // failure (MACH_SEND_INVALID_DEST = 0x10000003 style is not specified in
    // the spec, so we use KERN_FAILURE (5) as a generic failure).
    5
}

fn h_mach_msg2(_args: &[u64; 8]) -> u64 {
    5
}

/// Register the demo Mach trap handlers.
pub fn install_demo_handlers() {
    register_mach(26, h_mach_reply_port);
    register_mach(27, h_thread_self);
    register_mach(28, h_task_self);
    register_mach(31, h_mach_msg);
    register_mach(47, h_mach_msg2);
}
