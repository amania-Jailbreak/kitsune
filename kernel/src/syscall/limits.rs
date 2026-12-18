//! Fixed limits enforced by the current descriptor and process models.
//! SPDX-License-Identifier: MIT OR Apache-2.0

use crate::abi::errno;
use crate::exec::space;
use crate::mm::{uaccess::{self, Access}, vm};
use super::{install_table, Binding, SyscallResult};

pub(super) const GETRLIMIT: u32 = 194;
const RLIMIT_NPROC: u32 = 7;
const RLIMIT_NOFILE: u32 = 8;

pub(crate) const fn process_capacity() -> usize {
    // The supervisor occupies one slot and shares the single modeled UID.
    space::LAST_CHILD - space::FIRST_CHILD + 2
}

pub(crate) const fn descriptor_capacity() -> usize {
    crate::vfs::FIRST_FD as usize + crate::vfs::MAX_FDS
}

fn getrlimit(args: &[u64; 8]) -> SyscallResult {
    let capacity = match args[0] as u32 {
        RLIMIT_NPROC => process_capacity(),
        RLIMIT_NOFILE => descriptor_capacity(),
        // The selectors exist in Darwin, but these policies have not been
        // modeled as rlimits. Do not claim they are fixed or unlimited.
        0..=6 => return SyscallResult::err(errno::ENOTSUP),
        _ => return SyscallResult::err(errno::EINVAL),
    };
    let output = args[1];
    let mut record = [0; 16];
    if !uaccess::range_has(output, record.len() as u64, Access::ReadWrite) {
        return SyscallResult::err(errno::EFAULT);
    }
    // Fixed capacities are both the effective (soft) and maximum (hard) value.
    let limit = (capacity as u64).to_le_bytes();
    record[..8].copy_from_slice(&limit);
    record[8..].copy_from_slice(&limit);
    match unsafe { vm::write_user(output, &record) } {
        Some(n) if n == record.len() => SyscallResult::ok(0),
        _ => SyscallResult::err(errno::EFAULT),
    }
}

pub(crate) fn install() {
    install_table(&[Binding { number: 194, handler: getrlimit }]);
}
