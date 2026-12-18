//! Opt-in identity view of a process, never a machine-wide identity change.
//! SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{abi::errno, exec::space, mm::{uaccess::{self, Access}, vm}};
use super::SyscallResult;

// Single boot CPU, syscall and lifecycle paths only. Exec retains the logical
// slot, never the temporary replacement MMU slot. Retire clears before reuse.
static mut DARWIN: [bool; space::COUNT] = [false; space::COUNT];
fn modes() -> &'static mut [bool; space::COUNT] {
    unsafe { &mut *core::ptr::addr_of_mut!(DARWIN) }
}
pub(crate) fn clear(slot: usize) { modes()[slot] = false; }
pub(crate) fn inherit(child: usize) {
    let table = modes();
    table[child] = table[space::current()];
}
pub(super) fn ostype() -> &'static [u8] {
    if modes()[space::current()] { b"Darwin\0" } else { b"Kitsune\0" }
}
pub(super) fn enable(args: &[u64; 8]) -> SyscallResult {
    if !super::child::ordinary_profile() || crate::thread::active()
        || super::signals::in_handler()
    { return SyscallResult::err(errno::ENOTSUP); }
    if args[2] != 0 || args[3] != 0 || args[5] != 1 {
        return SyscallResult::err(errno::EINVAL);
    }
    let mut mode = [0u8; 1];
    if !uaccess::range_has(args[4], 1, Access::Read)
        || unsafe { vm::read_user(args[4], &mut mode) } != Some(1)
    { return SyscallResult::err(errno::EFAULT); }
    if mode != [1] { return SyscallResult::err(errno::EINVAL); }
    modes()[space::current()] = true;
    SyscallResult::ok(0)
}
