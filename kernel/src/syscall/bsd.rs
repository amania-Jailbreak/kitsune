//! BSD syscall handlers.
//!
//! These implement the set required to run the embedded Mach-O test program
//! (`write`, `exit`, `getpid`, `issetugid`, `getuid`/`geteuid` and a few basic
//! inquiry syscalls) plus the virtual-memory family (`mmap`, `munmap`,
//! `mprotect`) that Milestone 2C needs.
//!
//! Syscall numbers and flag values follow `bsd_syscalls.jsonl`,
//! `bsd_syscalls_extended.jsonl` (`mmap_prot_and_flags`) and `mach_ipc_vm.jsonl`
//! (`vm_prot_t`); the flag semantics are the BSD `mmap(2)` ones:
//!
//!   mmap(addr, len, prot, flags, fd, pos)   #197
//!   munmap(addr, len)                       #73
//!   mprotect(addr, len, prot)               #74
//!
//! ABI (from `10_syscall_abi.jsonl` / `11_errno_convention.jsonl`):
//!   - arguments in x0..x7, result in x0;
//!   - on failure the kernel sets carry and x0 = errno; the dispatcher encodes
//!     C in the saved CPSR and the user stub would return -1 after setting
//!     errno. Here the user program sees x0 = errno and C = 1 directly.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::mmap_flags::{MAP_ANON, MAP_FIXED, MAP_PRIVATE, MAP_SHARED};
use crate::abi::errno;
use crate::drivers::uart;
use crate::mm::uaccess;
use crate::mm::vm::{self as vmops, PROT_ALL};
use crate::mm::vma::VmaKind;
use crate::syscall::{register_bsd, SyscallResult};

// stdin / stdout / stderr are the console.
const STDOUT: i32 = 1;
const STDERR: i32 = 2;

/// write(fd, cbuf, nbyte) — copy a user buffer to the PL011 UART.
fn h_write(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let buf = args[1];
    let nbyte = args[2];

    if fd != STDOUT && fd != STDERR {
        return SyscallResult::err(errno::EBADF);
    }
    if buf == 0 {
        return SyscallResult::err(errno::EFAULT);
    }
    if nbyte == 0 {
        return SyscallResult::ok(0);
    }
    // Validate the entire range is a mapped user buffer (bounds + presence).
    if !uaccess::validate_user_buffer(buf, nbyte) {
        return SyscallResult::err(errno::EFAULT);
    }

    // Copy through a small kernel buffer so a bad user page cannot fault the
    // kernel mid-write, then emit bytes (translating \n -> \r\n).
    let mut tmp = [0u8; 128];
    let mut written = 0u64;
    while written < nbyte {
        let remaining = (nbyte - written).min(tmp.len() as u64) as usize;
        let got = match unsafe { uaccess::copy_from_user(buf + written, &mut tmp[..remaining]) } {
            Some(g) => g,
            None => {
                if written == 0 {
                    return SyscallResult::err(errno::EFAULT);
                }
                break;
            }
        };
        if got == 0 {
            break;
        }
        for &b in &tmp[..got] {
            if b == b'\n' {
                uart::console().write_str_raw(b'\r');
            }
            uart::console().write_str_raw(b);
        }
        written += got as u64;
    }
    uart::flush();
    SyscallResult::ok(written)
}

/// read(fd, cbuf, nbyte) — simple console read into a user buffer.
fn h_read(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let buf = args[1];
    let nbyte = args[2];
    if fd < 0 {
        return SyscallResult::err(errno::EBADF);
    }
    if buf == 0 {
        return SyscallResult::err(errno::EFAULT);
    }
    if !uaccess::validate_user_buffer(buf, nbyte.min(1)) {
        return SyscallResult::err(errno::EFAULT);
    }
    let mut got = 0u64;
    while got < nbyte {
        match uart::getc() {
            Some(b) => {
                if !uaccess::validate_user_buffer(buf + got, 1) {
                    break;
                }
                unsafe { core::ptr::write_volatile((buf + got) as *mut u8, b) };
                got += 1;
            }
            None => break,
        }
    }
    SyscallResult::ok(got)
}

/// exit(status) — log the status and hand control back to the kernel launcher.
///
/// We do NOT eret back to user after this: the vector code detects
/// `user_exit_requested` and unwinds to the kernel's `enter_user` caller.
fn h_exit(args: &[u64; 8]) -> SyscallResult {
    let code = args[0] as i32;
    crate::println!("[syscall] exit(status={}) — returning to kernel.", code);
    unsafe {
        crate::arch::request_user_exit(code);
    }
    // Value is irrelevant; the exit path discards the frame.
    SyscallResult::ok(0)
}

fn h_getpid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(101)
}

/// issetugid() — the test program is not setuid.
fn h_issetugid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

fn h_getuid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(501)
}

fn h_geteuid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(501)
}

fn h_getgid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(20)
}

fn h_getegid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(20)
}

fn h_getppid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(100)
}

fn h_gettimeofday(args: &[u64; 8]) -> SyscallResult {
    let tp = args[0];
    if tp != 0 {
        if !uaccess::validate_user_buffer(tp, 16) {
            return SyscallResult::err(errno::EFAULT);
        }
        let ticks = crate::arch::cpu::cntpct_el0();
        let sec = (ticks / 1_000_000_000) as i64;
        let usec = ((ticks % 1_000_000_000) / 1000) as i32;
        unsafe {
            core::ptr::write_volatile(tp as *mut i64, sec);
            core::ptr::write_volatile((tp + 8) as *mut i32, usec);
            core::ptr::write_volatile((tp + 12) as *mut i32, 0);
        }
    }
    SyscallResult::ok(0)
}

/// Render a `VM_PROT_*` mask as `rwx`.
fn prot_str(prot: i32) -> [char; 3] {
    [
        if prot & 1 != 0 { 'r' } else { '-' },
        if prot & 2 != 0 { 'w' } else { '-' },
        if prot & 4 != 0 { 'x' } else { '-' },
    ]
}

/// mmap(addr, len, prot, flags, fd, pos) — map anonymous zeroed memory.
///
/// The kernel has no file-backed objects yet, so `MAP_ANON` is required; a
/// request without it is rejected with EINVAL rather than silently mapping
/// unrelated file contents. `MAP_FIXED` honours the requested address (and
/// replaces what was there), otherwise an unused page-aligned range in the user
/// window is chosen and its base returned.
fn h_mmap(args: &[u64; 8]) -> SyscallResult {
    let addr = args[0];
    let len = args[1];
    let prot = args[2] as i32;
    let flags = args[3] as i32;

    if flags & MAP_ANON == 0 {
        // No vnode-backed mappings: MAP_FILE / fd mappings are unsupported.
        crate::println!(
            "[syscall] mmap(flags={:#x}) rejected: MAP_ANON required",
            flags
        );
        return SyscallResult::err(errno::EINVAL);
    }
    if len == 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    if prot & !PROT_ALL != 0 {
        return SyscallResult::err(errno::EINVAL);
    }
    let _ = (MAP_SHARED, MAP_PRIVATE); // both are accepted for anonymous memory
    let fixed = flags & MAP_FIXED != 0;
    let p = prot_str(prot);
    let res = unsafe {
        vmops::map_anon(
            addr,
            len,
            prot,
            fixed,
            VmaKind::Anon,
            if fixed { "mmap.fixed" } else { "mmap" },
        )
    };
    match res {
        Ok(base) => {
            crate::println!(
                "[syscall] mmap(hint={:#x}, len={}, prot={}{}{}, flags={:#x}) -> {:#x}",
                addr,
                len,
                p[0],
                p[1],
                p[2],
                flags,
                base
            );
            uart::flush();
            SyscallResult::ok(base)
        }
        Err(e) => {
            crate::println!(
                "[syscall] mmap(hint={:#x}, len={}, prot={}{}{}) failed: errno={}",
                addr,
                len,
                p[0],
                p[1],
                p[2],
                e
            );
            uart::flush();
            SyscallResult::err(e.errno)
        }
    }
}

/// munmap(addr, len) — unmap `[addr, addr+len)` and release its frames.
fn h_munmap(args: &[u64; 8]) -> SyscallResult {
    let addr = args[0];
    let len = args[1];
    match unsafe { vmops::unmap(addr, len) } {
        Ok(()) => {
            crate::println!("[syscall] munmap(addr={:#x}, len={}) -> 0", addr, len);
            uart::flush();
            SyscallResult::ok(0)
        }
        Err(e) => {
            crate::println!(
                "[syscall] munmap(addr={:#x}, len={}) failed: errno={}",
                addr,
                len,
                e
            );
            uart::flush();
            SyscallResult::err(e.errno)
        }
    }
}

/// mprotect(addr, len, prot) — rewrite page permissions of a live mapping.
fn h_mprotect(args: &[u64; 8]) -> SyscallResult {
    let addr = args[0];
    let len = args[1];
    let prot = args[2] as i32;
    let p = prot_str(prot);
    match unsafe { vmops::protect(addr, len, prot) } {
        Ok(()) => {
            crate::println!(
                "[syscall] mprotect(addr={:#x}, len={}, prot={}{}{}) -> 0",
                addr,
                len,
                p[0],
                p[1],
                p[2]
            );
            uart::flush();
            SyscallResult::ok(0)
        }
        Err(e) => {
            crate::println!(
                "[syscall] mprotect(addr={:#x}, len={}) failed: errno={}",
                addr,
                len,
                e
            );
            uart::flush();
            SyscallResult::err(e.errno)
        }
    }
}

/// Register the handlers used by the milestone. Called once during boot.
pub fn install_demo_handlers() {
    register_bsd(1, h_exit); // exit
    register_bsd(3, h_read); // read
    register_bsd(4, h_write); // write
    register_bsd(20, h_getpid); // getpid
    register_bsd(24, h_getuid); // getuid
    register_bsd(25, h_geteuid); // geteuid
    register_bsd(39, h_getppid); // getppid
    register_bsd(47, h_getgid); // getgid
    register_bsd(43, h_getegid); // getegid
    register_bsd(116, h_gettimeofday); // gettimeofday
    register_bsd(327, h_issetugid); // issetugid
    register_bsd(73, h_munmap); // munmap
    register_bsd(74, h_mprotect); // mprotect
    register_bsd(197, h_mmap); // mmap
}
