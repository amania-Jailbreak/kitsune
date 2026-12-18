//! The syscall / Mach-trap surface a dynamic linker touches while bootstrapping.
//!
//! Everything here is driven by `specs/`:
//!
//!   * numbers, names and argument shapes — `bsd_syscalls.jsonl`,
//!     `bsd_syscalls_extended.jsonl` (`syscall_abi`, `syscall_error_rules`),
//!     `mach_traps.jsonl` (`mach_trap`, `mach_trap_descriptor`);
//!   * `sysctl` MIB tree and rules — `bsd_syscalls_extended.jsonl`
//!     (`sysctl_mib`, `sysctl_resolution`, `sysctl_absent_key`, flags);
//!   * code-signing ops, buffer formats, status bits and permission model —
//!     `csops_ops`, `csops_buffer`, `cs_status_flags`, `csops_rules`;
//!   * `kdebug` stub tolerance — `kdebug_contract`;
//!   * `csrctl` ops and `shared_region_check_np` return values — `syscall_abi`
//!     records 483 and 294 in `bsd_syscalls_extended.jsonl`;
//!   * `kern_return_t` values — `mach_ipc_vm.jsonl`.
//!
//! Anything not registered falls through the dispatcher, which logs the number,
//! `x0..x5` and the caller's `image+offset`, then answers `ENOSYS` (BSD) or
//! `KERN_INVALID_ARGUMENT` (empty Mach slot). Values this kernel invents are
//! limited to its own runtime facts: the page size, the single CPU, the stack
//! top, and the strings naming the kernel.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::{CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64};
use crate::abi::contract::{entries, status};
use crate::abi::errno;
use crate::abi::structs::{Stat64, Timespec};
use crate::mm::uaccess;
use crate::mm::vm::{self, kern_return, Cell};
use crate::syscall::{mach_vm, ports, register_bsd, register_mach, vfs, SyscallResult};

/// Longest path/name string read from user space.
const MAX_PATH: usize = 1024; // MAXPATHLEN, per `syscall_error_rules` for 274
/// `S_IFREG | 0444`: a regular read-only file (POSIX file-type bits).
const S_IFREG_RDONLY: u16 = 0o100444;

/// The only process this kernel has; `csops` and the id syscalls report it.
const SELF_PID: i32 = 1;

// -- `csops_ops` -------------------------------------------------------------
const CS_OPS_STATUS: u32 = 0;
const CS_OPS_MARKINVALID: u32 = 1;
const CS_OPS_MARKHARD: u32 = 2;
const CS_OPS_MARKKILL: u32 = 3;
const CS_OPS_CDHASH: u32 = 5;
const CS_OPS_PIDOFFSET: u32 = 6;
const CS_OPS_ENTITLEMENTS_BLOB: u32 = 7;
const CS_OPS_MARKRESTRICT: u32 = 8;
const CS_OPS_SET_STATUS: u32 = 9;
const CS_OPS_BLOB: u32 = 10;
const CS_OPS_IDENTITY: u32 = 11;
const CS_OPS_CLEARINSTALLER: u32 = 12;
const CS_OPS_CLEARPLATFORM: u32 = 13;
const CS_OPS_TEAMID: u32 = 14;
const CS_OPS_CLEAR_LV: u32 = 15;
const CS_OPS_DER_ENTITLEMENTS_BLOB: u32 = 16;
const CS_OPS_VALIDATION_CATEGORY: u32 = 17;
const CS_OPS_CDHASH_WITH_INFO: u32 = 18;

// -- `cs_status_flags` -------------------------------------------------------
/// `CS_VALID`: the image carries a verified signature (it does not).
const CS_VALID: u32 = 0x0000_0001;
/// `CS_ADHOC`: the embedded images are ad-hoc, i.e. unsigned.
const CS_ADHOC: u32 = 0x0000_0002;
/// `CS_RESTRICT` / `CS_FORCED_LV` are the only mutable bits this kernel keeps.
const CS_RESTRICT: u32 = 0x0000_0800;
const CS_FORCED_LV: u32 = 0x0000_0010;
/// `CS_CDHASH_LEN` (`cs_status_flags.derived_rules`).
const CS_CDHASH_LEN: usize = 20;

// -- `csrctl` (`syscall_abi` 483) --------------------------------------------
const CSR_SYSCALL_CHECK: u32 = 0;
const CSR_SYSCALL_GET_ACTIVE_CONFIG: u32 = 1;
/// Active configuration: no system-integrity restriction is enforced, so every
/// non-empty mask reports `EPERM` from `CSR_SYSCALL_CHECK`.
const CSR_ACTIVE_CONFIG: u32 = 0;

// -- `kdebug_contract` -------------------------------------------------------
const KDEBUG_TYPEFILTER: u32 = 177;
const KDEBUG_TRACE_STRING: u32 = 178;
const KDEBUG_TRACE64: u32 = 179;
const KDEBUG_TRACE: u32 = 180;
/// kdebug event class reserved for the kernel (`error_rules`).
const KDEBUG_CLASS_SYSTEM: u32 = 7;
/// `DBG_FUNC_START`/`DBG_FUNC_END` qualifiers carried by the low debugid bits.
const KDEBUG_FUNC_QUALIFIERS: u32 = 0x3;
/// The one string id this kernel issues from `kdebug_trace_string`.
const KDEBUG_STRING_ID: u64 = 1;

// -- sysctl constants, all from `sysctl_mib` records -------------------------
const CTL_KERN: i32 = 1;
const CTL_VM: i32 = 2;
const CTL_HW: i32 = 6;
const CTL_MAXID: i32 = 9;
/// `CTL_MAXNAME`: most components a path may carry.
const CTL_MAXNAME: usize = 12;

// `kern` ids
const KERN_OSTYPE: i32 = 1;
const KERN_OSRELEASE: i32 = 2;
const KERN_OSREV: i32 = 3;
const KERN_VERSION: i32 = 4;
const KERN_MAXPROC: i32 = 6;
const KERN_ARGMAX: i32 = 8;
const KERN_SECURELEVEL: i32 = 9;
const KERN_HOSTNAME: i32 = 10;
const KERN_USRSTACK64: i32 = 59;
const KERN_OSVERSION: i32 = 65;

// `hw` ids
const HW_NCPU: i32 = 3;
const HW_BYTEORDER: i32 = 4;
const HW_PHYSMEM: i32 = 5;
const HW_USERMEM: i32 = 6;
const HW_PAGESIZE_COMPAT: i32 = 7;
const HW_CACHELINESIZE_COMPAT: i32 = 16;
const HW_MEMSIZE: i32 = 24;
const HW_ACTIVECPU: i32 = 25;
const HW_TARGET: i32 = 26;
const HW_PRODUCT: i32 = 27;

/// Physical memory this kernel manages (its own frame pool plus windows).
const PHYS_MEM_BYTES: u64 = crate::mm::commpage::PHYS_MEM_BYTES;
/// `hw.byteorder`: 4321 is big-endian, 1234 little-endian.
const BYTEORDER_LITTLE: u32 = 1234;

/// Copy a NUL-terminated user string into `out` and borrow it.
fn read_cstr<'a>(addr: u64, out: &'a mut [u8]) -> Option<&'a str> {
    if addr == 0 {
        return None;
    }
    for n in 0..out.len() {
        if !uaccess::validate_user_buffer(addr + n as u64, 1) {
            return None;
        }
        let b = unsafe { core::ptr::read_volatile((addr + n as u64) as *const u8) };
        if b == 0 {
            return core::str::from_utf8(&out[..n]).ok();
        }
        out[n] = b;
    }
    None
}

/// Write a POD struct into user memory through the page tables.
unsafe fn put_struct<T>(addr: u64, v: &T) -> bool {
    let bytes: &[u8] =
        core::slice::from_raw_parts(v as *const T as *const u8, core::mem::size_of::<T>());
    vm::write_user(addr, bytes).is_some()
}

/// Publish `data` at `old` and its full length at `oldlenp`.
///
/// Implements `syscall_error_rules` for 202/274: a null `old` writes only the
/// size; a short buffer still gets the required size written back and reports
/// `ENOMEM`.
fn publish(old: u64, oldlenp: u64, data: &[u8]) -> SyscallResult {
    if oldlenp == 0 {
        return SyscallResult::err(errno::EFAULT);
    }
    let avail = match unsafe { vm::read_user_u64(oldlenp) } {
        Some(v) => v,
        None => return SyscallResult::err(errno::EFAULT),
    };
    if old == 0 {
        return match unsafe { vm::write_user_u64(oldlenp, data.len() as u64) } {
            Some(()) => SyscallResult::ok(0),
            None => SyscallResult::err(errno::EFAULT),
        };
    }
    let n = core::cmp::min(avail as usize, data.len());
    if n > 0 && unsafe { vm::write_user(old, &data[..n]) }.is_none() {
        return SyscallResult::err(errno::EFAULT);
    }
    if unsafe { vm::write_user_u64(oldlenp, data.len() as u64) }.is_none() {
        return SyscallResult::err(errno::EFAULT);
    }
    if avail < data.len() as u64 {
        return SyscallResult::err(errno::ENOMEM);
    }
    SyscallResult::ok(0)
}

fn publish_u32(old: u64, oldlenp: u64, v: u32) -> SyscallResult {
    publish(old, oldlenp, &v.to_le_bytes())
}

fn publish_u64(old: u64, oldlenp: u64, v: u64) -> SyscallResult {
    publish(old, oldlenp, &v.to_le_bytes())
}

/// Fill a `stat64` for an embedded file.
fn publish_stat(addr: u64, size: u64, ino: u64) -> SyscallResult {
    if addr == 0 {
        return SyscallResult::err(errno::EFAULT);
    }
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let st = Stat64 {
        st_dev: 1,
        st_mode: S_IFREG_RDONLY,
        st_nlink: 1,
        st_ino: ino,
        st_uid: 0,
        st_gid: 0,
        st_rdev: 0,
        _pad0: 0,
        st_atimespec: zero,
        st_mtimespec: zero,
        st_ctimespec: zero,
        st_birthtimespec: zero,
        st_size: size as i64,
        st_blocks: ((size + 511) / 512) as i64,
        st_blksize: crate::mm::desc::PAGE_SIZE as u32,
        st_flags: 0,
        st_gen: 0,
        st_lspare: 0,
        st_qspare: [0; 2],
    };
    if unsafe { put_struct(addr, &st) } {
        SyscallResult::ok(0)
    } else {
        SyscallResult::err(errno::EFAULT)
    }
}

/// Stable inode-like id for a path (FNV-1a).
fn path_id(path: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in path.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

// ---------------------------------------------------------------------------
// open / close / fcntl / pread
// ---------------------------------------------------------------------------
fn h_open(args: &[u64; 8]) -> SyscallResult {
    let mut buf = [0u8; MAX_PATH];
    let path = match read_cstr(args[0], &mut buf) {
        Some(p) => p,
        None => return SyscallResult::err(errno::EFAULT),
    };
    match vfs::open(path) {
        Ok(fd) => {
            crate::println!("[vfs] open(\"{}\", flags={:#x}) -> fd {}", path, args[1], fd);
            SyscallResult::ok(fd as u64)
        }
        Err(e) => {
            // The requested path is traced before the failure, so the transcript
            // shows exactly which file a loader asked for.
            crate::println!(
                "[vfs] open(\"{}\", flags={:#x}) -> errno {} (not in the embedded file table)",
                path,
                args[1],
                e
            );
            SyscallResult::err(e)
        }
    }
}

fn h_close(args: &[u64; 8]) -> SyscallResult {
    match vfs::close(args[0] as i32) {
        Ok(()) => SyscallResult::ok(0),
        Err(e) => SyscallResult::err(e),
    }
}

fn h_fcntl(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let cmd = args[1] as i32;
    // `degradation_rule/no_console.console_absence_observation`: the descriptor
    // flags query of this call "on descriptor 1 and on descriptor 2, which
    // transfers no bytes: -1 in the return register with the error value 9 for a
    // descriptor that is not open, and the descriptor's flag word with the carry
    // flag clear for one that is open (0 when no flag is set)". The three standard
    // descriptors are open from the start (`descriptor_contract/
    // standard_descriptors`, `boot_program_rule`) and carry no flag, so the query
    // answers 0 for them and 9 for every other descriptor this kernel does not
    // hold open.
    if matches!(fd, 0 | 1 | 2) {
        // F_GETFD (1) reads the flag word, F_SETFD (2) sets it from the third
        // argument. Nothing in this kernel can be set on a console descriptor, so
        // the setter accepts the call and changes nothing — the flag word stays 0
        // and a later query still reports 0.
        let _ = args[2];
        return match cmd {
            c if c == crate::abi::contract::console::F_GETFD => {
                SyscallResult::ok(crate::abi::contract::console::OPEN_FLAGS)
            }
            // F_SETFD (2) would set the flag word; no flag of this kernel can be
            // set on a console descriptor, so the call is accepted and the word
            // stays 0.
            _ => SyscallResult::ok(0),
        };
    }
    if vfs::size(fd).is_err() {
        return SyscallResult::err(errno::EBADF);
    }
    // Descriptors of the embedded file table carry no flags: every command is a
    // no-op that reports success.
    SyscallResult::ok(0)
}

fn h_pread(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let buf = args[1];
    let nbyte = args[2];
    let off = args[3];
    if nbyte == 0 {
        return SyscallResult::ok(0);
    }
    if buf == 0 || !uaccess::validate_user_buffer(buf, nbyte) {
        return SyscallResult::err(errno::EFAULT);
    }
    let mut tmp = [0u8; 128];
    let mut done = 0u64;
    while done < nbyte {
        let want = core::cmp::min(tmp.len() as u64, nbyte - done) as usize;
        match vfs::read_at(fd, off + done, &mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if unsafe { vm::write_user(buf + done, &tmp[..n]) }.is_none() {
                    return SyscallResult::err(errno::EFAULT);
                }
                done += n as u64;
            }
            Err(e) => {
                if done == 0 {
                    return SyscallResult::err(e);
                }
                break;
            }
        }
    }
    SyscallResult::ok(done)
}

// ---------------------------------------------------------------------------
// stat family
// ---------------------------------------------------------------------------
fn h_fstat(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    match vfs::size(fd) {
        Ok(size) => publish_stat(args[1], size, fd as u64),
        Err(e) => SyscallResult::err(e),
    }
}

fn h_stat(args: &[u64; 8]) -> SyscallResult {
    let mut buf = [0u8; MAX_PATH];
    let path = match read_cstr(args[0], &mut buf) {
        Some(p) => p,
        None => return SyscallResult::err(errno::EFAULT),
    };
    match vfs::lookup(path) {
        Some(data) => publish_stat(args[1], data.len() as u64, path_id(path)),
        None => {
            crate::println!("[vfs] stat(\"{}\") -> ENOENT", path);
            SyscallResult::err(errno::ENOENT)
        }
    }
}

fn h_fstatat(args: &[u64; 8]) -> SyscallResult {
    // (fd, path, ub, flag)
    let mut buf = [0u8; MAX_PATH];
    match read_cstr(args[1], &mut buf) {
        Some("") | None => h_fstat(&[args[0], args[2], 0, 0, 0, 0, 0, 0]),
        Some(path) => match vfs::lookup(path) {
            Some(data) => publish_stat(args[2], data.len() as u64, path_id(path)),
            None => {
                crate::println!("[vfs] fstatat(\"{}\") -> ENOENT", path);
                SyscallResult::err(errno::ENOENT)
            }
        },
    }
}

// ---------------------------------------------------------------------------
// code signing (`csops_ops`, `csops_buffer`, `cs_status_flags`, `csops_rules`)
// ---------------------------------------------------------------------------
//
// The kernel serves one embedded, unsigned process, so the *content* of the
// code-signing answers is fixed: no cdhash, no entitlements, no team id, no
// identity. What the specification pins down — and what this layer therefore
// implements exactly — is the op numbering, the buffer formats, the exact-versus-
// minimum size rules, and the errno each situation produces.

/// Code-signing status word of the current process.
static mut CS_STATUS: u32 = CS_ADHOC;
/// Validation category reported for the embedded images (the specification
/// defines the field, not its value).
static mut VALIDATION_CATEGORY: u32 = 0;

fn cs_status() -> u32 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CS_STATUS)) }
}

fn set_cs_status(v: u32) {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(CS_STATUS), v);
    }
}

fn validation_category() -> u32 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(VALIDATION_CATEGORY)) }
}

/// Copy a `u32` out of user space.
unsafe fn user_u32(addr: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    vm::read_user(addr, &mut b)?;
    Some(u32::from_le_bytes(b))
}

/// Publish a `u32`.
fn write_u32(addr: u64, v: u32) -> SyscallResult {
    match unsafe { vm::write_user(addr, &v.to_le_bytes()) } {
        Some(_) => SyscallResult::ok(0),
        None => SyscallResult::err(errno::EFAULT),
    }
}

/// Publish a `u64`.
fn write_u64(addr: u64, v: u64) -> SyscallResult {
    match unsafe { vm::write_user(addr, &v.to_le_bytes()) } {
        Some(_) => SyscallResult::ok(0),
        None => SyscallResult::err(errno::EFAULT),
    }
}

/// `TEAMID`/`IDENTITY` buffer form (`csops_buffer`): an 8-byte header whose first
/// four bytes are zero and whose next four hold the total length
/// (`8 + strlen + 1`) in network byte order, followed by the NUL-terminated
/// string.
fn cs_publish_string(addr: u64, size: usize, text: &str) -> Result<(), i32> {
    let total = 8 + text.len() + 1;
    if total > 64 {
        return Err(errno::ENAMETOOLONG);
    }
    if size < 8 {
        return Err(errno::ERANGE);
    }
    if addr == 0 {
        return Err(errno::EINVAL);
    }
    let mut buf = [0u8; 64];
    buf[4..8].copy_from_slice(&(total as u32).to_be_bytes());
    let n = text.len().min(63);
    buf[8..8 + n].copy_from_slice(&text.as_bytes()[..n]);
    // Header first (always, even when the buffer cannot hold the body), then the
    // body, then the size verdict.
    let header = core::cmp::min(size, 8);
    if unsafe { vm::write_user(addr, &buf[..header]) }.is_none() {
        return Err(errno::EFAULT);
    }
    if size < total {
        return Err(errno::ERANGE);
    }
    if unsafe { vm::write_user(addr + 8, &buf[8..8 + n + 1]) }.is_none() {
        return Err(errno::EFAULT);
    }
    Ok(())
}

fn csops_common(args: &[u64; 8], audittoken: bool) -> SyscallResult {
    let pid = args[0] as i32;
    let ops = args[1] as u32;
    let addr = args[2];
    let size = args[3] as usize;

    // "pid == 0 addresses the calling process"; the kernel has exactly one.
    if pid != 0 && pid != SELF_PID {
        crate::println!("[csops] ops={} pid={} -> ESRCH", ops, pid);
        return SyscallResult::err(errno::ESRCH);
    }
    if audittoken && args[4] != 0 {
        // `audit_token_t` is 8 u32 values; index 5 carries the pid.
        match unsafe { user_u32(args[4] + 5 * 4) } {
            Some(p) if p as i32 == SELF_PID => {}
            Some(p) => {
                crate::println!("[csops] audit token pid={} -> ESRCH", p);
                return SyscallResult::err(errno::ESRCH);
            }
            None => return SyscallResult::err(errno::EFAULT),
        }
    }

    match ops {
        CS_OPS_STATUS => {
            // "a null buffer performs no write and still succeeds".
            if addr == 0 {
                return SyscallResult::ok(0);
            }
            // The status is composed from kernel state: the images are ad-hoc,
            // carry no platform identity and are never CS_FORCED_LV, so
            // CS_REQUIRE_LV needs no adjustment.
            let status = cs_status();
            crate::println!("[csops] CS_OPS_STATUS -> {:#x} (ad-hoc)", status);
            write_u32(addr, status)
        }
        CS_OPS_CDHASH => {
            if size != CS_CDHASH_LEN {
                crate::println!(
                    "[csops] CS_OPS_CDHASH needs exactly {} byte(s), caller passed {} -> EINVAL",
                    CS_CDHASH_LEN,
                    size
                );
                return SyscallResult::err(errno::EINVAL);
            }
            // No text vnode and no signature, so no hash exists.
            crate::println!("[csops] CS_OPS_CDHASH -> EINVAL (embedded image has no cdhash)");
            SyscallResult::err(errno::EINVAL)
        }
        CS_OPS_CDHASH_WITH_INFO => {
            if size != CS_CDHASH_LEN + 1 {
                crate::println!(
                    "[csops] CS_OPS_CDHASH_WITH_INFO needs exactly {} byte(s), caller passed {} -> EINVAL",
                    CS_CDHASH_LEN + 1,
                    size
                );
                return SyscallResult::err(errno::EINVAL);
            }
            crate::println!(
                "[csops] CS_OPS_CDHASH_WITH_INFO -> EINVAL (embedded image has no cdhash)"
            );
            SyscallResult::err(errno::EINVAL)
        }
        CS_OPS_ENTITLEMENTS_BLOB | CS_OPS_DER_ENTITLEMENTS_BLOB => {
            if size < 8 {
                crate::println!(
                    "[csops] ops={} needs at least 8 byte(s), caller passed {} -> ERANGE",
                    ops,
                    size
                );
                return SyscallResult::err(errno::ERANGE);
            }
            // "a null blob writes an 8-byte zeroed header and succeeds", but the
            // target must be CS_VALID or CS_DEBUGGED first.
            if addr == 0 || unsafe { vm::write_user(addr, &[0u8; 8]) }.is_some() {
                if cs_status() & CS_VALID == 0 {
                    crate::println!(
                        "[csops] ops={} -> EINVAL (image is not CS_VALID and carries no blob)",
                        ops
                    );
                    return SyscallResult::err(errno::EINVAL);
                }
                return SyscallResult::ok(0);
            }
            SyscallResult::err(errno::EFAULT)
        }
        CS_OPS_TEAMID => match cs_publish_string(addr, size, "") {
            // An embedded image carries no team identifier, so the published
            // string is empty; the header still reports its own length.
            Ok(()) => {
                crate::println!("[csops] CS_OPS_TEAMID -> header only (no team id)");
                SyscallResult::ok(0)
            }
            Err(e) => SyscallResult::err(e),
        },
        CS_OPS_IDENTITY => {
            if size < 8 {
                return SyscallResult::err(errno::ERANGE);
            }
            crate::println!("[csops] CS_OPS_IDENTITY -> ENOENT (embedded image has no identity)");
            SyscallResult::err(errno::ENOENT)
        }
        CS_OPS_PIDOFFSET => {
            if addr == 0 || size < 8 {
                return SyscallResult::err(errno::EINVAL);
            }
            let off = crate::exec::images::slice_offset();
            crate::println!("[csops] CS_OPS_PIDOFFSET -> {:#x} (active slice)", off);
            write_u64(addr, off)
        }
        CS_OPS_VALIDATION_CATEGORY => {
            if addr == 0 || size < 4 {
                return SyscallResult::err(errno::EINVAL);
            }
            write_u32(addr, validation_category())
        }
        CS_OPS_SET_STATUS => {
            if addr == 0 || size < 4 {
                return SyscallResult::err(errno::EINVAL);
            }
            match unsafe { user_u32(addr) } {
                Some(v) => {
                    set_cs_status(v);
                    crate::println!("[csops] CS_OPS_SET_STATUS <- {:#x}", v);
                    SyscallResult::ok(0)
                }
                None => SyscallResult::err(errno::EFAULT),
            }
        }
        CS_OPS_MARKRESTRICT => {
            set_cs_status(cs_status() | CS_RESTRICT);
            crate::println!("[csops] CS_OPS_MARKRESTRICT -> {:#x}", cs_status());
            SyscallResult::ok(0)
        }
        CS_OPS_CLEAR_LV => {
            set_cs_status(cs_status() & !(CS_FORCED_LV | 0x0000_2000));
            crate::println!("[csops] CS_OPS_CLEAR_LV -> {:#x}", cs_status());
            SyscallResult::ok(0)
        }
        CS_OPS_BLOB => {
            crate::println!("[csops] CS_OPS_BLOB -> EINVAL (embedded image has no blob)");
            SyscallResult::err(errno::EINVAL)
        }
        CS_OPS_MARKINVALID | CS_OPS_MARKHARD | CS_OPS_MARKKILL | CS_OPS_CLEARINSTALLER
        | CS_OPS_CLEARPLATFORM => {
            crate::println!(
                "[csops] ops={} -> EINVAL (embedded image has no mutable signature state)",
                ops
            );
            SyscallResult::err(errno::EINVAL)
        }
        other => {
            crate::println!("[csops] ops={} not defined by the spec -> EINVAL", other);
            SyscallResult::err(errno::EINVAL)
        }
    }
}

fn h_csops(args: &[u64; 8]) -> SyscallResult {
    csops_common(args, false)
}

fn h_csops_audittoken(args: &[u64; 8]) -> SyscallResult {
    csops_common(args, true)
}

// ---------------------------------------------------------------------------
// sysctl: the spec's MIB tree only
// ---------------------------------------------------------------------------
/// Resolve `kern.<id>` to a published value.
fn kern_value(id: i32, old: u64, oldlenp: u64) -> Option<SyscallResult> {
    Some(match id {
        KERN_OSTYPE => publish(old, oldlenp, b"Kitsune\0"),
        KERN_OSRELEASE => publish(old, oldlenp, b"kitsune-0.1\0"),
        KERN_OSREV => publish_u32(old, oldlenp, 1),
        KERN_VERSION => publish(old, oldlenp, b"Kitsune aarch64 (no_std)\0"),
        KERN_OSVERSION => publish(old, oldlenp, b"0.1\0"),
        KERN_MAXPROC => publish_u32(old, oldlenp, 64),
        KERN_ARGMAX => publish_u32(old, oldlenp, 2048),
        KERN_SECURELEVEL => publish_u32(old, oldlenp, 0),
        KERN_HOSTNAME => publish(old, oldlenp, b"kitsune\0"),
        KERN_USRSTACK64 => publish_u64(old, oldlenp, crate::exec::stack::USRSTACK64),
        _ => return None,
    })
}

/// Resolve `hw.<id>` to a published value.
fn hw_value(id: i32, old: u64, oldlenp: u64) -> Option<SyscallResult> {
    let page = crate::mm::desc::PAGE_SIZE as u32;
    Some(match id {
        HW_NCPU => publish_u32(old, oldlenp, 1),
        HW_BYTEORDER => publish_u32(old, oldlenp, BYTEORDER_LITTLE),
        HW_PHYSMEM => publish_u32(old, oldlenp, PHYS_MEM_BYTES as u32),
        HW_USERMEM => publish_u32(old, oldlenp, PHYS_MEM_BYTES as u32),
        HW_PAGESIZE_COMPAT => publish_u32(old, oldlenp, page),
        HW_CACHELINESIZE_COMPAT => publish_u32(old, oldlenp, 64),
        HW_MEMSIZE => publish_u64(old, oldlenp, PHYS_MEM_BYTES),
        HW_ACTIVECPU => publish_u32(old, oldlenp, 1),
        HW_TARGET => publish(old, oldlenp, b"kitsune,1\0"),
        HW_PRODUCT => publish(old, oldlenp, b"kitsune\0"),
        _ => return None,
    })
}

/// Resolve a name-based (`OID_AUTO`) key that has no numeric id.
fn auto_value(name: &str, old: u64, oldlenp: u64) -> Option<SyscallResult> {
    let page = crate::mm::desc::PAGE_SIZE as u32;
    Some(match name {
        "hw.pagesize" => publish_u64(old, oldlenp, page as u64),
        "hw.cachelinesize" => publish_u64(old, oldlenp, 64),
        "hw.physicalcpu" | "hw.physicalcpu_max" => publish_u32(old, oldlenp, 1),
        "hw.logicalcpu" | "hw.logicalcpu_max" => publish_u32(old, oldlenp, 1),
        "hw.cputype" => publish_u32(old, oldlenp, CPU_TYPE_ARM64),
        "hw.cpusubtype" => publish_u32(old, oldlenp, CPU_SUBTYPE_ARM64_ALL),
        "hw.cpu64bit_capable" => publish_u32(old, oldlenp, 1),
        "hw.optional.floatingpoint" => publish_u32(old, oldlenp, 1),
        // "shared region format version (3 in this kernel)"
        "vm.shared_region_version" => publish_u32(old, oldlenp, 3),
        _ => return None,
    })
}

/// Log an unresolvable request, printing the MIB the caller asked for.
fn log_mib(mib: &[i32]) {
    let mut buf = [0u8; 64];
    let mut n = 0usize;
    for (i, c) in mib.iter().enumerate() {
        use core::fmt::Write;
        let mut w = crate::exec::stack::StrBuf::new(&mut buf[n..]);
        let _ = write!(w, "{}{}", if i == 0 { "" } else { "," }, c);
        n += w.len();
    }
    crate::println!(
        "[sysctl] undefined MIB [{}] namelen={} -> ENOENT",
        core::str::from_utf8(&buf[..n]).unwrap_or("?"),
        mib.len()
    );
}

fn h_sysctl(args: &[u64; 8]) -> SyscallResult {
    let mut name = args[0];
    let namelen = args[1] as usize;
    let old = args[2];
    let oldlenp = args[3];
    // "namelen < 2 or namelen > CTL_MAXNAME (12) gives EINVAL".
    if namelen < 2 || namelen > CTL_MAXNAME || name == 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    // Writing is not supported by any node this kernel registers.
    if args[4] != 0 || args[5] != 0 {
        return SyscallResult::err(errno::EPERM);
    }
    let mut mib = [0i32; CTL_MAXNAME];
    let mut raw = [0u8; 4];
    for slot in mib.iter_mut().take(namelen) {
        if unsafe { vm::read_user(name, &mut raw) }.is_none() {
            return SyscallResult::err(errno::EFAULT);
        }
        *slot = i32::from_le_bytes(raw);
        name += 4;
    }
    if mib[0] < 0 || mib[0] >= CTL_MAXID {
        log_mib(&mib[..namelen]);
        return SyscallResult::err(errno::ENOENT);
    }
    // A third component only makes sense for a parameterised node.
    let res = match mib[0] {
        CTL_KERN if namelen == 2 => kern_value(mib[1], old, oldlenp),
        CTL_HW if namelen == 2 => hw_value(mib[1], old, oldlenp),
        CTL_KERN | CTL_HW => return SyscallResult::err(errno::EISDIR),
        CTL_VM => None,
        _ => None,
    };
    match res {
        Some(r) => r,
        None => {
            log_mib(&mib[..namelen]);
            SyscallResult::err(errno::ENOENT)
        }
    }
}

fn h_sysctlbyname(args: &[u64; 8]) -> SyscallResult {
    let namelen = args[1] as usize;
    // "namelen >= MAXPATHLEN (1024) gives ENAMETOOLONG".
    if namelen >= MAX_PATH || args[0] == 0 {
        return SyscallResult::err(errno::ENAMETOOLONG);
    }
    let old = args[2];
    let oldlenp = args[3];
    if args[4] != 0 || args[5] != 0 {
        return SyscallResult::err(errno::EPERM);
    }
    let mut buf = [0u8; MAX_PATH];
    for i in 0..namelen {
        if !uaccess::validate_user_buffer(args[0] + i as u64, 1) {
            return SyscallResult::err(errno::EFAULT);
        }
        buf[i] = unsafe { core::ptr::read_volatile((args[0] + i as u64) as *const u8) };
    }
    let name = match core::str::from_utf8(&buf[..namelen]) {
        Ok(n) => n,
        Err(_) => return SyscallResult::err(errno::ENOENT),
    };
    if let Some(r) = auto_value(name, old, oldlenp) {
        crate::println!("[sysctl] name=\"{}\" -> served", name);
        return r;
    }
    // Resolve the dotted path through the numeric tree.
    let (head, tail) = match name.split_once('.') {
        Some(p) => p,
        None => {
            crate::println!("[sysctl] name=\"{}\" -> ENOENT (no such node)", name);
            return SyscallResult::err(errno::ENOENT);
        }
    };
    let sub = |table: &[(&str, i32)]| table.iter().find(|(n, _)| *n == tail).map(|(_, id)| *id);
    let id = match head {
        "kern" => sub(&[
            ("ostype", KERN_OSTYPE),
            ("osrelease", KERN_OSRELEASE),
            ("osrevision", KERN_OSREV),
            ("version", KERN_VERSION),
            ("maxproc", KERN_MAXPROC),
            ("argmax", KERN_ARGMAX),
            ("securelevel", KERN_SECURELEVEL),
            ("hostname", KERN_HOSTNAME),
            ("usrstack64", KERN_USRSTACK64),
            ("osversion", KERN_OSVERSION),
        ]),
        "hw" => sub(&[
            ("ncpu", HW_NCPU),
            ("byteorder", HW_BYTEORDER),
            ("physmem", HW_PHYSMEM),
            ("usermem", HW_USERMEM),
            ("pagesize_compat", HW_PAGESIZE_COMPAT),
            ("cachelinesize_compat", HW_CACHELINESIZE_COMPAT),
            ("memsize", HW_MEMSIZE),
            ("activecpu", HW_ACTIVECPU),
            ("target", HW_TARGET),
            ("product", HW_PRODUCT),
        ]),
        _ => None,
    };
    let res = match (head, id) {
        ("kern", Some(id)) => kern_value(id, old, oldlenp),
        ("hw", Some(id)) => hw_value(id, old, oldlenp),
        _ => None,
    };
    match res {
        Some(r) => {
            crate::println!("[sysctl] name=\"{}\" -> served", name);
            r
        }
        None => {
            crate::println!("[sysctl] name=\"{}\" namelen={} -> ENOENT", name, namelen);
            SyscallResult::err(errno::ENOENT)
        }
    }
}

// ---------------------------------------------------------------------------
// miscellaneous bootstrap calls
// ---------------------------------------------------------------------------
/// `shared_region_check_np` (`syscall_abi` 294) — the bootstrap query of the
/// shared region.
///
/// `shared_region_contract/base_and_unmapped_access`: "a program obtains the base
/// from the bootstrap query of the shared region … A program that assumes
/// 0x180000000 instead of asking contradicts this record even when the value it
/// assumed happens to be right". The answer therefore comes from
/// [`crate::mm::shared_region`] and from nowhere else:
///
/// | state of the region | answer |
/// |---|---|
/// | no region configured (this kernel carries no shared cache) | 22 (`EINVAL`), and nothing is mapped at any base it could report |
/// | reserved but empty | 12 (`ENOMEM`) |
/// | committed images | 0, with the base written to the caller's 64-bit cell |
/// | the caller's cell cannot be written | 14 (`EFAULT`) |
///
/// The two sentinel argument values are answered first, as
/// `shared_region_bootstrap` states: `-1` forbids any further `map_with_linking`
/// use and answers 0, and 0 drops the region reference and answers 0. Neither of
/// them is a base and neither of them maps anything.
fn h_shared_region_check_np(args: &[u64; 8]) -> SyscallResult {
    let start_address = args[0];
    match unsafe { crate::mm::shared_region::query(start_address) } {
        Ok(0) if start_address == u64::MAX => {
            crate::println!("[dyld] shared_region_check_np(0xffffffffffffffff) -> 0 (map_with_linking forbidden)");
            SyscallResult::ok(0)
        }
        Ok(0) if start_address == 0 => {
            crate::println!("[dyld] shared_region_check_np(0) -> 0 (shared region reference dropped)");
            SyscallResult::ok(0)
        }
        Ok(base) => {
            crate::println!(
                "[dyld] shared_region_check_np({:#x}) -> 0, base {:#x} (written to the caller's cell)",
                start_address,
                base
            );
            SyscallResult::ok(0)
        }
        Err(e) => {
            crate::println!(
                "[dyld] shared_region_check_np({:#x}) -> errno {} ({}), nothing mapped at any base",
                start_address,
                e,
                match e {
                    crate::mm::shared_region::ERRNO_NOT_CONFIGURED => "no shared region configured",
                    crate::mm::shared_region::ERRNO_EMPTY => "region empty or incomplete",
                    _ => "the cell is not a valid user address",
                }
            );
            SyscallResult::err(e)
        }
    }
}

fn h_bsdthread_register(args: &[u64; 8]) -> SyscallResult {
    crate::println!(
        "[dyld] bsdthread_register(threadstart={:#x}, wqthread={:#x}, flags={:#x}, stack_hint={:#x}, targetconc={:#x}, dq_offset={}, tsd_offset={}) -> 0",
        args[0],
        args[1],
        args[2],
        args[3],
        args[4],
        args[5],
        args[6]
    );
    SyscallResult::ok(0)
}

fn h_thread_selfid(_args: &[u64; 8]) -> SyscallResult {
    // One thread, one stable id.
    SyscallResult::ok(0x4b49_5453_0001)
}

fn h_getpid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(SELF_PID as u64)
}

fn h_getuid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

fn h_geteuid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

fn h_getgid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

fn h_getegid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

/// `issetugid`: the embedded process is never privileged.
fn h_issetugid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

/// `csrctl` (`syscall_abi` 483): two ops, an exact 4-byte buffer, and the active
/// configuration value this kernel reports.
fn h_csrctl(args: &[u64; 8]) -> SyscallResult {
    let op = args[0] as u32;
    let addr = args[1];
    let size = args[2];
    if op != CSR_SYSCALL_CHECK && op != CSR_SYSCALL_GET_ACTIVE_CONFIG {
        crate::println!("[csrctl] op={} not defined by the spec -> ENOSYS", op);
        return SyscallResult::err(errno::ENOSYS);
    }
    if addr == 0 || size != 4 {
        return SyscallResult::err(errno::EINVAL);
    }
    match op {
        CSR_SYSCALL_CHECK => match unsafe { user_u32(addr) } {
            Some(mask) => {
                let enabled = mask & CSR_ACTIVE_CONFIG == mask;
                crate::println!(
                    "[csrctl] CSR_SYSCALL_CHECK(mask={:#x}) -> {}",
                    mask,
                    if enabled { "0" } else { "EPERM" }
                );
                if enabled {
                    SyscallResult::ok(0)
                } else {
                    SyscallResult::err(errno::EPERM)
                }
            }
            None => SyscallResult::err(errno::EFAULT),
        },
        _ => write_u32(addr, CSR_ACTIVE_CONFIG),
    }
}

/// `kdebug_typefilter` (177): reports the (empty) type-filter buffer.
fn h_kdebug_typefilter(args: &[u64; 8]) -> SyscallResult {
    // "addr == 0 or size == 0 gives EINVAL"; tracing disabled means no filter
    // exists, so both outputs are published as zero.
    if args[0] == 0 || args[1] == 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    if unsafe { vm::write_user_u64(args[0], 0) }.is_none()
        || unsafe { vm::write_user_u64(args[1], 0) }.is_none()
    {
        return SyscallResult::err(errno::EFAULT);
    }
    SyscallResult::ok(0)
}

/// `kdebug_trace_string` (178).
fn h_kdebug_trace_string(args: &[u64; 8]) -> SyscallResult {
    let debugid = args[0] as u32;
    let str_id = args[1];
    let str_ptr = args[2];
    if debugid & KDEBUG_FUNC_QUALIFIERS != 0 {
        crate::println!(
            "[kdebug] trace_string(debugid={:#x}) -> EINVAL (function qualifier)",
            debugid
        );
        return SyscallResult::err(errno::EINVAL);
    }
    if str_id != 0 {
        // Only the id this kernel issued is known; releasing it succeeds, any
        // other id has no matching signature tag.
        if str_id == KDEBUG_STRING_ID {
            return SyscallResult::ok(0);
        }
        crate::println!("[kdebug] trace_string(str_id={:#x}) -> EINVAL (unknown id)", str_id);
        return SyscallResult::err(errno::EINVAL);
    }
    if str_ptr == 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    let mut buf = [0u8; 273];
    let text = match read_cstr(str_ptr, &mut buf) {
        Some(t) => t,
        None => return SyscallResult::err(errno::EINVAL),
    };
    // "a string shorter than 2 bytes including its NUL gives EINVAL", longer
    // than 272 bytes is truncated rather than refused.
    if text.is_empty() {
        crate::println!("[kdebug] trace_string(\"\") -> EINVAL (string too short)");
        return SyscallResult::err(errno::EINVAL);
    }
    crate::println!("[kdebug] trace_string(\"{}\") -> id {}", text, KDEBUG_STRING_ID);
    SyscallResult::ok(KDEBUG_STRING_ID)
}

/// `kdebug_trace64` (179) and `kdebug_trace` (180): silent success while tracing
/// is disabled, `EPERM` for the kernel-reserved event class
/// (`kdebug_contract.stub_tolerance` / `error_rules`).
fn h_kdebug_trace(args: &[u64; 8]) -> SyscallResult {
    let code = args[0] as u32;
    if code >> 24 == KDEBUG_CLASS_SYSTEM {
        crate::println!(
            "[kdebug] trace(code={:#x}) -> EPERM (kernel-reserved class)",
            code
        );
        return SyscallResult::err(errno::EPERM);
    }
    SyscallResult::ok(0)
}

/// `getattrlist` (220): the path is resolved through the embedded file table so a
/// missing file reports `ENOENT`; a present file has no attribute buffer in this
/// kernel, so it answers `ENOTSUP`.
fn h_getattrlist(args: &[u64; 8]) -> SyscallResult {
    let mut buf = [0u8; MAX_PATH];
    let path = match read_cstr(args[0], &mut buf) {
        Some(p) => p,
        None => return SyscallResult::err(errno::EFAULT),
    };
    match vfs::lookup(path) {
        Some(_) => {
            crate::println!("[vfs] getattrlist(\"{}\") -> ENOTSUP (no attribute buffer)", path);
            SyscallResult::err(errno::ENOTSUP)
        }
        None => {
            crate::println!("[vfs] getattrlist(\"{}\") -> ENOENT", path);
            SyscallResult::err(errno::ENOENT)
        }
    }
}

fn h_getentropy(args: &[u64; 8]) -> SyscallResult {
    let buf = args[0];
    let len = args[1];
    if len == 0 {
        return SyscallResult::ok(0);
    }
    if buf == 0 || !uaccess::validate_user_buffer(buf, len) {
        return SyscallResult::err(errno::EFAULT);
    }
    let mut seed = crate::arch::cpu::cntpct_el0() ^ 0x9e37_79b9_7f4a_7c15;
    let mut written = 0u64;
    let mut chunk = [0u8; 32];
    while written < len {
        let n = core::cmp::min(chunk.len() as u64, len - written) as usize;
        for b in chunk[..n].iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        if unsafe { vm::write_user(buf + written, &chunk[..n]) }.is_none() {
            return SyscallResult::err(errno::EFAULT);
        }
        written += n as u64;
    }
    SyscallResult::ok(0)
}

// ---------------------------------------------------------------------------
// Mach traps (`mach_traps.jsonl` numbers, `mach_ipc_vm.jsonl` results)
// ---------------------------------------------------------------------------
// The five port-returning traps hand their work to `syscall::ports`, which owns
// the name table. Each of them reports *failure* as `0` in `x0` and a *success*
// as a non-zero name, and never a status value
// (`mach_trap_return/trap_return_convention.value_rules`,
// `mach_trap_descriptor/trap_table_entry_semantics.returns_port_failure`).

/// `mach_reply_port` — index 26.
fn h_mach_reply_port(_args: &[u64; 8]) -> u64 {
    ports::reply_port() as u64
}

/// `thread_self_trap` — index 27.
fn h_thread_self(_args: &[u64; 8]) -> u64 {
    ports::self_port(ports::Kind::ThreadSelf) as u64
}

/// `task_self_trap` — index 28.
fn h_task_self(_args: &[u64; 8]) -> u64 {
    ports::self_port(ports::Kind::TaskSelf) as u64
}

/// `host_self_trap` — index 29.
fn h_host_self(_args: &[u64; 8]) -> u64 {
    ports::self_port(ports::Kind::HostSelf) as u64
}

/// `thread_get_special_reply_port` — index 50.
fn h_special_reply_port(_args: &[u64; 8]) -> u64 {
    ports::special_reply_port() as u64
}

/// `mach_port_allocate(target_task, right, name*)` — index 16.
///
/// This trap is **not** port-returning: the name goes into the caller's buffer
/// and `x0` carries a `kern_return_t`, so a shortage is reported as a non-zero
/// status and never as `0`.
fn h_mach_port_allocate(args: &[u64; 8]) -> u64 {
    let name_ptr = args[2];
    let port = match ports::allocate() {
        Ok(name) => name,
        Err(_) => return kern_return::NO_SPACE as u64,
    };
    if unsafe { vm::write_user_u64(name_ptr, port as u64) }.is_none() {
        ports::deallocate(port);
        return kern_return::INVALID_ARGUMENT as u64;
    }
    kern_return::SUCCESS as u64
}

/// `mach_port_deallocate` — index 18: release one name and the right behind it.
///
/// The release is what makes a bounded namespace usable, and it is also the
/// teardown path `port_namespace.refcount_rule` describes.
fn h_mach_port_deallocate(args: &[u64; 8]) -> u64 {
    match ports::deallocate(args[1] as u32) {
        Some(_) => kern_return::SUCCESS as u64,
        None => kern_return::INVALID_ARGUMENT as u64,
    }
}

/// `mach_port_mod_refs` — index 19: the reference count is not modelled, so the
/// trap reports success without changing the namespace.
fn h_mach_port_noop(_args: &[u64; 8]) -> u64 {
    kern_return::SUCCESS as u64
}

/// `_kernelrpc_mach_vm_allocate_trap(target_task, address*, size, flags)` —
/// trap index 10.
///
/// The placement is decided by the ANYWHERE bit of `x3` and by nothing else: a
/// non-zero address cell is a **hint** for an anywhere request, and an occupied
/// hint must not turn into a failure (`vm_address_selection/
/// allocation_request_kind.anywhere.must_not`). The cell is read before the
/// operation, written only after a success, and a failure leaves it naming no
/// range.
fn h_mach_vm_allocate(args: &[u64; 8]) -> u64 {
    let target = args[entries::allocate::TARGET] as u32;
    let addr_ptr = args[entries::allocate::ADDRESS];
    let size = args[entries::allocate::SIZE];
    let flags = args[entries::allocate::FLAGS] as u32;
    // Step (1): the name is decided before any other argument is read.
    if !target_denotes_caller(target) {
        return status::INVALID_DESTINATION as u64;
    }
    // Step (2): the cell. A page the caller cannot read is the same failure as an
    // absent one, and nothing of the request has run yet.
    let mut cell = match unsafe { Cell::open(addr_ptr) } {
        Some(c) => c,
        None => return status::MEMORY_ERROR as u64,
    };
    // Steps (3) and (4): judged and placed. Step (5) — the write-back, and the
    // removal of a range whose address cannot be handed back — is the last step
    // of the operation itself (`syscall::mach_vm`).
    unsafe { mach_vm::mach_vm_allocate(&mut cell, size, flags) as u64 }
}

/// `_kernelrpc_mach_vm_deallocate_trap(target_task, address, size)` — index 12.
fn h_mach_vm_deallocate(args: &[u64; 8]) -> u64 {
    if !target_denotes_caller(args[0] as u32) {
        return status::INVALID_DESTINATION as u64;
    }
    match unsafe { vm::unmap(args[1], args[2]) } {
        Ok(()) => status::SUCCESS as u64,
        Err(e) => e.kern_return() as u64,
    }
}

/// `_kernelrpc_mach_vm_protect_trap(target_task, address, size, set_maximum,
/// new_protection)` — index 14.
fn h_mach_vm_protect(args: &[u64; 8]) -> u64 {
    if !target_denotes_caller(args[0] as u32) {
        return status::INVALID_DESTINATION as u64;
    }
    let set_maximum = args[3] != 0;
    match unsafe { vm::protect(args[1], args[2], args[4] as i32) } {
        Ok(()) => {
            let _ = set_maximum;
            status::SUCCESS as u64
        }
        Err(e) => e.kern_return() as u64,
    }
}

/// `_kernelrpc_mach_vm_map_trap(target_task, address*, size, alignment, flags,
/// new_protection)` — trap index 15.
///
/// The six arguments are read by position and width
/// (`vm_op_arguments/mach_vm_map`): `x3` is the 64-bit **alignment mask**, `x4`
/// is the 32-bit flag word and `x5` is the 32-bit `vm_prot_t`. `3`, `7` and `15`
/// are legal values in either position, so a request that reads the alignment as
/// a protection is wrong whatever the caller passed — that is what the masks in
/// the argument list are for.
fn h_mach_vm_map(args: &[u64; 8]) -> u64 {
    let target = args[entries::map::TARGET] as u32;
    let addr_ptr = args[entries::map::ADDRESS];
    let size = args[entries::map::SIZE];
    let alignment = args[entries::map::ALIGNMENT];
    let flags = args[entries::map::FLAGS] as u32;
    let protection = args[entries::map::PROTECTION] as i32;
    if !target_denotes_caller(target) {
        return status::INVALID_DESTINATION as u64;
    }
    let mut cell = match unsafe { Cell::open(addr_ptr) } {
        Some(c) => c,
        None => return status::MEMORY_ERROR as u64,
    };
    unsafe { mach_vm::mach_vm_map(&mut cell, size, alignment, flags, protection) as u64 }
}

/// True when `name` denotes the calling task in the caller's name space.
///
/// `vm_target_name_acceptance/task_target_denotation` decides the target
/// argument on the **meaning** of the name and never on its numeric value:
///
/// * a name that carries, in this name space, a right permitting control of the
///   calling task is accepted — every such name, including one the caller did not
///   receive from `task_self_trap` (`must_accept`, `more_than_one_name`);
/// * only a name that does not denote the calling task is refused
///   (`may_refuse`): a name the caller does not hold, the all-zero name, a name
///   whose port is gone, and a name that reaches something else (the running
///   thread's own port, the host's, a reply port, a port the caller allocated);
/// * the decision is side-effect free (`side_effect_free`): [`ports::denote`]
///   only reads the table, so no name slot is consumed, no name is inserted and no
///   right is spent — in particular this function never installs a name of its own
///   in order to have something to compare the argument with, which is what the
///   earlier `name == ports::self_port(..)` test did, once per request.
///
/// This kernel runs one task, so a name that reaches *another* task cannot occur
/// here; the transcript says so where the case would be listed.
fn target_denotes_caller(name: u32) -> bool {
    ports::denotes_caller(name)
}

/// `mach_msg_trap` (index 31) and `mach_msg_overwrite_trap` (index 32).
///
/// Both hand the message to the private request/reply framing in
/// `syscall::mach_vm`. The specification does not define `mach_msg_return_t`
/// values, so the kernel reports its `kern_return_t` table here.
fn h_mach_msg(args: &[u64; 8]) -> u64 {
    let msg = args[0];
    let send_size = args[2] as u32;
    let rcv_size = args[3] as u32;
    unsafe { mach_vm::handle_mach_msg(msg, send_size, rcv_size) as u64 }
}

/// `mach_msg2_trap` (index 47): the packed 64-bit option form is not implemented.
///
/// The arguments arrive as packed LO/HI halves of the message header
/// (`mach_traps.jsonl`), which this kernel has no IPC object to interpret. The
/// call is logged and answered with the failure status so a caller can fall back.
fn h_mach_msg2(_args: &[u64; 8]) -> u64 {
    crate::println!("[mach] mach_msg2_trap (packed 64-bit form) not implemented -> FAILURE");
    kern_return::FAILURE as u64
}

/// Register every handler above. Called once during boot.
pub fn install() {
    register_bsd(5, h_open); // open
    register_bsd(398, h_open); // open_nocancel
    register_bsd(6, h_close); // sys_close
    register_bsd(399, h_close); // close_nocancel
    register_bsd(92, h_fcntl); // sys_fcntl
    register_bsd(406, h_fcntl); // fcntl_nocancel
    register_bsd(153, h_pread); // pread
    register_bsd(414, h_pread); // pread_nocancel
    register_bsd(188, h_stat); // stat
    register_bsd(338, h_stat); // stat64
    register_bsd(189, h_fstat); // sys_fstat
    register_bsd(339, h_fstat); // sys_fstat64
    register_bsd(469, h_fstatat); // fstatat
    register_bsd(470, h_fstatat); // fstatat64
    register_bsd(169, h_csops); // csops
    register_bsd(170, h_csops_audittoken); // csops_audittoken
    register_bsd(202, h_sysctl); // sysctl
    register_bsd(220, h_getattrlist); // getattrlist
    register_bsd(274, h_sysctlbyname); // sys_sysctlbyname
    register_bsd(294, h_shared_region_check_np); // shared_region_check_np
    register_bsd(366, h_bsdthread_register); // bsdthread_register
    register_bsd(372, h_thread_selfid); // thread_selfid
    register_bsd(483, h_csrctl); // csrctl
    register_bsd(500, h_getentropy); // getentropy
    // Identity and ownership: one process, uid/gid 0, never privileged.
    register_bsd(20, h_getpid); // getpid
    register_bsd(24, h_getuid); // getuid
    register_bsd(25, h_geteuid); // geteuid
    register_bsd(43, h_getegid); // getegid
    register_bsd(47, h_getgid); // getgid
    register_bsd(327, h_issetugid); // issetugid
    // kdebug family (`kdebug_contract.numbers`).
    register_bsd(177, h_kdebug_typefilter); // kdebug_typefilter
    register_bsd(178, h_kdebug_trace_string); // kdebug_trace_string
    register_bsd(179, h_kdebug_trace); // kdebug_trace64
    register_bsd(180, h_kdebug_trace); // kdebug_trace

    // Port-returning traps (`mach_trap_descriptor`, `returns_port` = 1).
    register_mach(26, h_mach_reply_port);
    register_mach(27, h_thread_self);
    register_mach(28, h_task_self);
    register_mach(29, h_host_self);
    register_mach(50, h_special_reply_port);
    // Kernel RPC VM traps.
    register_mach(10, h_mach_vm_allocate);
    register_mach(12, h_mach_vm_deallocate);
    register_mach(14, h_mach_vm_protect);
    register_mach(15, h_mach_vm_map);
    register_mach(16, h_mach_port_allocate);
    register_mach(18, h_mach_port_deallocate);
    register_mach(19, h_mach_port_noop);
    // Message traps.
    register_mach(31, h_mach_msg);
    register_mach(32, h_mach_msg);
    register_mach(47, h_mach_msg2);
}
