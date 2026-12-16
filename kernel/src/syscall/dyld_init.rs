//! The syscall / Mach-trap surface a dynamic linker touches while bootstrapping.
//!
//! Everything here is driven by `specs/`:
//!
//!   * numbers, names and argument shapes — `bsd_syscalls.jsonl`,
//!     `bsd_syscalls_extended.jsonl` (`syscall_abi`, `syscall_error_rules`),
//!     `mach_traps.jsonl` (`mach_trap`, `mach_trap_descriptor`);
//!   * `sysctl` MIB tree and rules — `bsd_syscalls_extended.jsonl`
//!     (`sysctl_mib`, `sysctl_resolution`, `sysctl_absent_key`, flags);
//!   * code-signing ops and status bits — `csops_ops`, `cs_status_flags`,
//!     `csops_rules`;
//!   * `kdebug` stub tolerance — `kdebug_contract`;
//!   * `kern_return_t` values — `mach_ipc_vm.jsonl`.
//!
//! Anything not registered falls through the dispatcher, which logs the number,
//! `x0..x5` and the caller's `image+offset`, then answers `ENOSYS` (BSD) or
//! `KERN_INVALID_ARGUMENT` (empty Mach slot). Values this kernel invents are
//! limited to its own runtime facts: the page size, the single CPU, the stack
//! top, and the strings naming the kernel.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::{
    mach_port_name, CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64,
};
use crate::abi::errno;
use crate::abi::structs::{Stat64, Timespec};
use crate::mm::uaccess;
use crate::mm::vm::{self, kern_return};
use crate::syscall::{mach_vm, register_bsd, register_mach, vfs, SyscallResult};

/// Longest path/name string read from user space.
const MAX_PATH: usize = 1024; // MAXPATHLEN, per `syscall_error_rules` for 274
/// `S_IFREG | 0444`: a regular read-only file (POSIX file-type bits).
const S_IFREG_RDONLY: u16 = 0o100444;
/// `CS_OPS_STATUS` (`csops_ops`).
const CS_OPS_STATUS: i32 = 0;
/// `CS_OPS_CDHASH` / `CS_OPS_CDHASH_WITH_INFO` (`csops_ops`).
const CS_OPS_CDHASH: i32 = 5;
const CS_OPS_CDHASH_WITH_INFO: i32 = 18;
/// `CS_ADHOC` (`cs_status_flags`): the embedded images carry no signature.
const CS_ADHOC: u32 = 0x0000_0002;
/// `CS_CDHASH_LEN` (`cs_status_flags.derived_rules`).
const CS_CDHASH_LEN: usize = 20;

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
const PHYS_MEM_BYTES: u64 = 64 * 1024 * 1024;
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
        Err(e) => SyscallResult::err(e),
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
    if vfs::size(fd).is_err() {
        return SyscallResult::err(errno::EBADF);
    }
    // Descriptors carry no flags in this kernel: every command is a no-op that
    // reports success.
    let _ = args[1];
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
        None => SyscallResult::err(errno::ENOENT),
    }
}

fn h_fstatat(args: &[u64; 8]) -> SyscallResult {
    // (fd, path, ub, flag)
    let mut buf = [0u8; MAX_PATH];
    match read_cstr(args[1], &mut buf) {
        Some("") | None => h_fstat(&[args[0], args[2], 0, 0, 0, 0, 0, 0]),
        Some(path) => match vfs::lookup(path) {
            Some(data) => publish_stat(args[2], data.len() as u64, path_id(path)),
            None => SyscallResult::err(errno::ENOENT),
        },
    }
}

// ---------------------------------------------------------------------------
// code signing (`csops_ops`, `cs_status_flags`, `csops_rules`)
// ---------------------------------------------------------------------------
fn h_csops(args: &[u64; 8]) -> SyscallResult {
    let ops = args[1] as i32;
    let addr = args[2];
    let size = args[3] as usize;
    match ops {
        CS_OPS_STATUS => {
            if addr == 0 {
                // A null buffer performs no write and still succeeds.
                return SyscallResult::ok(0);
            }
            if size < 4 || !uaccess::validate_user_buffer(addr, 4) {
                return SyscallResult::err(errno::EINVAL);
            }
            // The embedded images are ad-hoc: no signature, no enforcement.
            let status = CS_ADHOC;
            if unsafe { vm::write_user(addr, &status.to_le_bytes()) }.is_none() {
                return SyscallResult::err(errno::EFAULT);
            }
            crate::println!("[csops] CS_OPS_STATUS -> {:#x} (ad-hoc)", status);
            SyscallResult::ok(0)
        }
        CS_OPS_CDHASH | CS_OPS_CDHASH_WITH_INFO => {
            // No code hash is available for an embedded image.
            let want = if ops == CS_OPS_CDHASH {
                CS_CDHASH_LEN
            } else {
                CS_CDHASH_LEN + 1
            };
            crate::println!(
                "[csops] ops={} needs {} byte(s), caller passed {}",
                ops,
                want,
                size
            );
            SyscallResult::err(errno::EINVAL)
        }
        other => {
            crate::println!("[csops] ops={} not implemented", other);
            SyscallResult::err(errno::EINVAL)
        }
    }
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
        KERN_USRSTACK64 => publish_u64(old, oldlenp, crate::mm::paging::USER_END - 16),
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
fn h_shared_region_check_np(args: &[u64; 8]) -> SyscallResult {
    // No shared region exists in this kernel; a caller learns that by the
    // failure and falls back to loading images from the file table.
    let _ = args;
    crate::println!("[dyld] shared_region_check_np -> no shared region (ENOENT)");
    SyscallResult::err(errno::ENOENT)
}

fn h_bsdthread_register(args: &[u64; 8]) -> SyscallResult {
    crate::println!(
        "[dyld] bsdthread_register(start_routine={:#x}, wq_routine={:#x}) -> 0",
        args[0],
        args[1]
    );
    SyscallResult::ok(0)
}

fn h_thread_selfid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0x4b49_5453_0001)
}

/// `kdebug_trace` and its siblings succeed silently while tracing is off
/// (`kdebug_contract.stub_tolerance`).
fn h_kdebug_trace(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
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
fn h_mach_reply_port(_args: &[u64; 8]) -> u64 {
    mach_port_name(0x10, 1) as u64
}

fn h_thread_self(_args: &[u64; 8]) -> u64 {
    mach_port_name(0x20, 1) as u64
}

fn h_task_self(_args: &[u64; 8]) -> u64 {
    mach_port_name(0x30, 1) as u64
}

fn h_host_self(_args: &[u64; 8]) -> u64 {
    mach_port_name(0x40, 1) as u64
}

fn h_special_reply_port(_args: &[u64; 8]) -> u64 {
    mach_port_name(0x18, 1) as u64
}

/// `mach_port_allocate(target_task, right, name*)` — index 16.
fn h_mach_port_allocate(args: &[u64; 8]) -> u64 {
    let name_ptr = args[2];
    let port = mach_port_name(0x50, 1) as u64;
    if unsafe { vm::write_user_u64(name_ptr, port) }.is_none() {
        return kern_return::INVALID_ARGUMENT as u64;
    }
    kern_return::SUCCESS as u64
}

/// `mach_port_deallocate` / `mach_port_mod_refs` — the port namespace is a stub,
/// so both report success.
fn h_mach_port_noop(_args: &[u64; 8]) -> u64 {
    kern_return::SUCCESS as u64
}

/// `_kernelrpc_mach_vm_allocate_trap(target_task, address*, size, flags)`.
///
/// `address == 0` is this kernel's "anywhere" request: the `VM_FLAGS_*` bit that
/// would carry it is kernel-side and not pinned by the specs.
fn h_mach_vm_allocate(args: &[u64; 8]) -> u64 {
    let addr_ptr = args[1];
    let size = args[2];
    let mut addr = match unsafe { vm::read_user_u64(addr_ptr) } {
        Some(v) => v,
        None => return kern_return::INVALID_ARGUMENT as u64,
    };
    let anywhere = addr == 0;
    let kr = unsafe { mach_vm::mach_vm_allocate(&mut addr, size, anywhere) };
    if kr == kern_return::SUCCESS && unsafe { vm::write_user_u64(addr_ptr, addr) }.is_none() {
        return kern_return::INVALID_ARGUMENT as u64;
    }
    kr as u64
}

/// `_kernelrpc_mach_vm_deallocate_trap(target_task, address, size)`.
fn h_mach_vm_deallocate(args: &[u64; 8]) -> u64 {
    match unsafe { vm::unmap(args[1], args[2]) } {
        Ok(()) => kern_return::SUCCESS as u64,
        Err(e) => vm::errno_to_kern_return(e) as u64,
    }
}

/// `_kernelrpc_mach_vm_protect_trap(target_task, address, size, set_maximum,
/// new_protection)`.
fn h_mach_vm_protect(args: &[u64; 8]) -> u64 {
    match unsafe { vm::protect(args[1], args[2], args[4] as i32) } {
        Ok(()) => kern_return::SUCCESS as u64,
        Err(e) => vm::errno_to_kern_return(e) as u64,
    }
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
    register_bsd(170, h_csops); // csops_audittoken
    register_bsd(202, h_sysctl); // sysctl
    register_bsd(274, h_sysctlbyname); // sys_sysctlbyname
    register_bsd(294, h_shared_region_check_np); // shared_region_check_np
    register_bsd(366, h_bsdthread_register); // bsdthread_register
    register_bsd(372, h_thread_selfid); // thread_selfid
    register_bsd(180, h_kdebug_trace); // kdebug_trace
    register_bsd(500, h_getentropy); // getentropy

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
    register_mach(16, h_mach_port_allocate);
    register_mach(18, h_mach_port_noop);
    register_mach(19, h_mach_port_noop);
}
