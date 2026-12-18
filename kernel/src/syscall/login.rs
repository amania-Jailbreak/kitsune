//! The login label of the active ordinary session, never inferred from uid,
//! environment variables or a process's passwd record.
//! Licence: MIT OR Apache-2.0.

use super::{proc, Binding, SyscallResult};
use crate::{abi::errno, mm::{uaccess::{self, Access}, vm}};

const LIMIT: usize = 64;
struct Login { active: bool, length: usize, bytes: [u8; LIMIT] }
static mut LOGIN: Login = Login { active: false, length: 0, bytes: [0; LIMIT] };

fn state() -> &'static mut Login {
    // Session access is on the boot CPU; syscall dispatch is not reentrant.
    unsafe { &mut *core::ptr::addr_of_mut!(LOGIN) }
}
pub(crate) fn begin() { *state()=Login { active: true, length: 0, bytes: [0; LIMIT] }; }
pub(crate) fn end() { *state()=Login { active: false, length: 0, bytes: [0; LIMIT] }; }

fn get(args: &[u64;8]) -> SyscallResult {
    let s=state();
    if !s.active { return SyscallResult::err(errno::ENOTSUP); }
    if s.length==0 { return SyscallResult::err(errno::ENOENT); }
    let size=s.length+1;
    if (args[1] as u32 as usize)<size { return SyscallResult::err(errno::ERANGE); }
    if !uaccess::range_has(args[0],size as u64,Access::ReadWrite)
        || unsafe { vm::write_user(args[0],&s.bytes[..size]) }!=Some(size) {
        return SyscallResult::err(errno::EFAULT);
    }
    SyscallResult::ok(0)
}

fn set(args: &[u64;8]) -> SyscallResult {
    let s=state();
    if !s.active { return SyscallResult::err(errno::ENOTSUP); }
    if proc::uid()!=0 { return SyscallResult::err(errno::EPERM); }
    let mut bytes=[0; LIMIT];
    for i in 0..LIMIT {
        let Some(address)=args[0].checked_add(i as u64) else {
            return SyscallResult::err(errno::EFAULT);
        };
        if !uaccess::range_has(address,1,Access::Read)
            || unsafe { uaccess::copy_from_user(address,&mut bytes[i..=i]) }!=Some(1) {
            return SyscallResult::err(errno::EFAULT);
        }
        if bytes[i]==0 {
            if core::str::from_utf8(&bytes[..i]).is_err()
                || bytes[..i].iter().any(|b| b.is_ascii_control()) {
                return SyscallResult::err(errno::EINVAL);
            }
            s.bytes=bytes;
            s.length=i;
            return SyscallResult::ok(0);
        }
    }
    SyscallResult::err(errno::ENAMETOOLONG)
}

pub(crate) const CALLS: &[Binding]=&[
    Binding { number:49, handler:get },
    Binding { number:50, handler:set },
];
