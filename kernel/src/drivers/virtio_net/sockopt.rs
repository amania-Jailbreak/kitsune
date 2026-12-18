// SPDX-License-Identifier: MIT OR Apache-2.0
//! Options that select actual invariants of the bounded TCP transport.
use crate::{abi::errno, syscall::{register_bsd, SyscallResult}, vfs};
use super::{admin, tcp};
pub(crate) fn install() {
    if tcp::enabled() { register_bsd(105, set); }
}
fn set(a: &[u64;8]) -> SyscallResult {
    fn err(e:i32)->SyscallResult { SyscallResult::err(e) }
    let fd=a[0] as i32;
    if !vfs::is_open(fd) { return err(errno::EBADF); }
    if !vfs::tcp_endpoint(fd) {
        return err(if vfs::udp_endpoint(fd).is_some() {errno::ENOPROTOOPT} else {errno::ENOTSOCK});
    }
    // This TCP stack never generates SIGPIPE and has no delayed-Nagle
    // coalescing path. Refuse to change either actual invariant.
    if !matches!((a[1] as i32,a[2] as i32),(0xffff,0x1022)|(6,1)) {
        return err(errno::ENOPROTOOPT);
    }
    if a[4] as u32 != 4 { return err(errno::EINVAL); }
    let mut value=[0;4];
    if !admin::read(a[3],&mut value) { return err(errno::EFAULT); }
    if i32::from_le_bytes(value)!=1 { return err(errno::EOPNOTSUPP); }
    SyscallResult::ok(0)
}
