//! BSD syscall handlers for the EL0 milestone.
//!
//! These implement the small set required to run the embedded Mach-O test
//! program: `write`, `exit`, `getpid`, `issetugid`, `getuid`/`geteuid` and a few
//! basic inquiry syscalls.
//!
//! ABI (from `10_syscall_abi.jsonl` / `11_errno_convention.jsonl`):
//!   - arguments in x0..x7, result in x0;
//!   - on failure the kernel sets carry and x0 = errno; the dispatcher encodes
//!     C in the saved CPSR and the user stub would return -1 after setting
//!     errno. Here the user program sees x0 = errno and C = 1 directly.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::drivers::uart;
use crate::mm::uaccess;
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
}
