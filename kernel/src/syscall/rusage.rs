//! Darwin LP64 usage queries for the bounded ordinary-task profile.
//! Licence: MIT OR Apache-2.0.

use crate::{
    abi::errno,
    mm::{uaccess::{self, Access}, vm},
};
use super::SyscallResult;

// Two 16-byte timevals and fourteen 8-byte counters, including LP64 padding.
const SIZE: usize = 144;
const SELF: i32 = 0;
const CHILDREN: i32 = -1;

pub(super) fn getrusage(args: &[u64; 8]) -> SyscallResult {
    match args[0] as i32 {
        SELF => return SyscallResult::err(errno::ENOTSUP),
        CHILDREN => (),
        _ => return SyscallResult::err(errno::EINVAL),
    }
    // The ordinary external entry does not support creation of child
    // processes (both the fork and spawn paths require system initialization).
    // Never substitute this known-empty history for an init or child task.
    if !super::signals::active() {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let addr = args[1];
    let usage = [0u8; SIZE];
    if uaccess::range_has(addr, SIZE as u64, Access::ReadWrite)
        && unsafe { vm::write_user(addr, &usage) } == Some(SIZE)
    {
        SyscallResult::ok(0)
    } else {
        SyscallResult::err(errno::EFAULT)
    }
}
