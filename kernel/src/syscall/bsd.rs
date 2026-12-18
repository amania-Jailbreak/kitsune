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
use crate::abi::contract::{signals, status_word, write_entry};
use crate::abi::errno;
use crate::drivers::uart;
use crate::mm::uaccess;
use crate::mm::vm::{self as vmops, PROT_ALL};
use crate::mm::vma::VmaKind;
use crate::syscall::{install_table, ports, proc, repetitions, Binding, SyscallResult};

/// stdin / stdout / stderr, from `descriptor_contract/standard_descriptors`.
const STDIN: i32 = write_entry::FD_STDIN;
const STDOUT: i32 = write_entry::FD_STDOUT;

/// write(fd, cbuf, nbyte) — put the bytes of a user buffer on a stream.
///
/// The contract is `syscall_contract/write`:
///
/// * a descriptor that is not open, or is open for reading only, is `EBADF` and
///   nothing is transferred (descriptor 0 is the read-only one);
/// * a length above `0x7fffffff` is `EINVAL`, whatever the buffer;
/// * a length of 0 returns 0 and transfers nothing — a success;
/// * an unreadable buffer is `EFAULT` and nothing is transferred;
/// * a short transfer reports the number of bytes it accepted and is not an
///   error, and a destination that cannot take the bytes reports the count it
///   took, never the whole length;
/// * with no console the bytes are **accepted and discarded** and the count is
///   the one asked for (`degradation_rule/no_console`): a report is never the
///   reason a program stops.
///
/// The call is never answered with 78 (`required_surface.refusal`): a program
/// whose only way of reporting is this call has no fallback.
///
/// This is the only handler of call 4, and it decides between the destinations a
/// descriptor number may be bound to
/// (`backend_contract/staging_tree.one_binding_per_call`): the three standard
/// descriptors here, and a descriptor open on an object of the mount through
/// [`crate::vfs::ops::write_file`]. The standard descriptors reach none of the
/// six steps of `refusal_order/decision_order`, and 30 is never their answer —
/// "a system that applies step 5 to them answers a console write with a refusal
/// from a store that was never asked".
pub(crate) fn h_write(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    if !crate::vfs::is_open(fd) { return SyscallResult::err(errno::EBADF); }
    if crate::vfs::tcp_endpoint(fd) {
        return crate::drivers::virtio_net::tcp::write(args[1], args[2], crate::vfs::tcp_nonblocking(fd));
    }
    if crate::vfs::is_console_endpoint(fd) {
        return if crate::vfs::tty_writable(fd) {
            console_write(STDOUT, args[1], args[2])
        } else {
            SyscallResult::err(errno::EBADF)
        };
    }
    pipe_park_or_return(crate::vfs::ops::write_file(fd, args[1], args[2]), fd, args[1], args[2], true)
}

/// Put `nbyte` bytes of the user buffer at `buf` on the console.
///
/// Descriptor 0 is the standard input and is open for reading only, so a write on
/// it is `EBADF` and nothing is transferred. The bytes have to be readable by the
/// caller whether or not a destination exists: an unreadable buffer is a failure
/// of its own.
fn console_write(fd: i32, buf: u64, nbyte: u64) -> SyscallResult {
    if fd == STDIN {
        return SyscallResult::err(write_entry::EBADF);
    }
    if nbyte > write_entry::MAX_LENGTH {
        return SyscallResult::err(write_entry::EINVAL);
    }
    if nbyte == 0 {
        return SyscallResult::ok(0);
    }
    if buf == 0 {
        return SyscallResult::err(write_entry::EFAULT);
    }
    if !uaccess::validate_user_buffer(buf, nbyte) {
        return SyscallResult::err(write_entry::EFAULT);
    }
    // No console: accept the bytes, discard them and report the full count. The
    // program continues as if the bytes had been shown.
    if !uart::console_present() {
        return SyscallResult::ok(nbyte);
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
                    return SyscallResult::err(write_entry::EFAULT);
                }
                break;
            }
        };
        if got == 0 {
            break;
        }
        super::tty::write(&tmp[..got]);
        written += got as u64;
    }
    uart::flush();
    // `ordering`: the bytes are on the destination before a later call on the
    // same descriptor is answered, and the count is what was accepted.
    SyscallResult::ok(written)
}

/// read(fd, cbuf, nbyte) — simple console read into a user buffer.
pub(crate) fn h_read(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let buf = args[1];
    let nbyte = args[2];
    if !crate::vfs::is_open(fd) { return SyscallResult::err(errno::EBADF); }
    if crate::vfs::tcp_endpoint(fd) {
        return crate::drivers::virtio_net::tcp::read(args[1], args[2], crate::vfs::tcp_nonblocking(fd));
    }
    if crate::vfs::is_console_endpoint(fd) {
        return if crate::vfs::tty_readable(fd) {
            // Treat physical input polling as blocked time, not CPU usage.
            super::child::usage_pause_kernel();
            let result = super::tty::read(STDIN, buf, nbyte);
            super::child::usage_unpause_kernel();
            result
        } else {
            SyscallResult::err(errno::EBADF)
        };
    }
    pipe_park_or_return(crate::vfs::ops::read_file(fd, buf, nbyte), fd, buf, nbyte, false)
}

fn pipe_park_or_return(result: SyscallResult, fd: i32, addr: u64, len: u64, writing: bool) -> SyscallResult {
    if result.error && result.value == errno::EAGAIN as u64 && !crate::vfs::pipe_nonblocking(fd) {
        if let Some(pipe) = crate::vfs::ParkedPipe::for_fd(fd, writing) {
            if super::child::park_pipe(pipe, fd, addr, len) {
                // Dispatcher logs only the final result in the resumed frame.
                return SyscallResult::ok(0);
            }
            return SyscallResult::err(errno::ENOTSUP);
        }
    }
    result
}

/// exit(rval) — end the process with a status its parent can read.
///
/// `syscall_contract/exit`: the low 8 bits of the argument become the exit code
/// and the other 24 bits are discarded, so `exit(256)` and `exit(0)` are the same
/// end and `exit(-1)` ends with 255. The call does not return: the vector code
/// unwinds to the kernel launcher instead of ereting back to the caller, which is
/// what "a system that resumes the caller has not implemented it" asks for.
///
/// The call does not flush a library buffer (the record says so explicitly), so a
/// report is written first — which is why the write path is above.
fn h_exit(args: &[u64; 8]) -> SyscallResult {
    let rval = args[0] as i32;
    // The status word of an ordinary end: exit code in its byte, signal field 0
    // (`exit_status_encoding/wait_status_word`).
    let word = proc::record_exit(rval);
    let code = status_word::exit_code(word);
    crate::println!(
        "[syscall] exit(rval={}) -> status word {:#06x} (exit code {}, signal 0), pid={}.",
        rval,
        word,
        code,
        proc::current_pid()
    );
    unsafe {
        crate::arch::request_user_exit(code);
    }
    // Value is irrelevant; the exit path discards the frame.
    SyscallResult::ok(0)
}

/// wait4(pid, status*, options, rusage) — read the status of an ended child.
///
/// `exit_status_encoding/wait_status_word.observation`: the status word is
/// written to the cell on success and the cell may be 0 when the caller does not
/// want it; the return value is the identifier of the child whose status was
/// read, or -1 with the error value and the carry flag set.
///
/// This kernel has no scheduler and one process at a time, so the child is the
/// EL0 context the kernel itself started. A caller with nothing to collect is
/// told `ECHILD` rather than being given a word that means nothing.
fn h_wait4(args: &[u64; 8]) -> SyscallResult {
    if super::child::supervising() {
        return super::child::wait4(args);
    }
    let pid = args[0] as i32;
    let status_ptr = args[1];
    // 0x1 no-hang, 0x2 also report a stopped child: this kernel can neither hang
    // (there is no scheduler to wait on) nor stop a child, so both options are
    // accepted and change nothing.
    match proc::collect(pid) {
        Ok((child, word)) => {
            if status_ptr != 0 {
                if !uaccess::validate_user_buffer(status_ptr, 4) {
                    return SyscallResult::err(errno::EFAULT);
                }
                unsafe {
                    core::ptr::write_volatile(status_ptr as *mut u32, word);
                }
            }
            SyscallResult::ok(child as u64)
        }
        Err(e) => SyscallResult::err(e),
    }
}

/// abort_with_payload(namespace, code, payload, size, reason_string, flags) —
/// end abnormally with a recorded reason.
///
/// `abnormal_termination/signal_path`: the call records the reason and then
/// raises the **abort signal** on the calling thread, so the parent reads a
/// status word whose low seven bits are the signal number and whose exit-code
/// field is 0. The record's degradation rule forbids answering 78 and leaving the
/// program alive with no record of its reason.
///
/// This kernel has no signal facility, so no handler can be installed and the
/// signal is never caught: the call does not return, and the reason is kept where
/// the kernel's own supervisor path reports it. A system that could catch the
/// signal would return 0 to the caller instead.
fn h_abort_with_payload(args: &[u64; 8]) -> SyscallResult {
    let namespace = args[0] as u32;
    let code = args[1];
    let payload = args[2];
    let payload_size = args[3] as u32;
    let reason_string = args[4];
    let flags = args[5];
    proc::record_reason(namespace, code, payload_size, reason_string != 0);
    crate::println!(
        "[syscall] abort_with_payload(ns={}, code={}, payload={:#x}+{}, string={:#x}, flags={:#x}) -> recorded, SIGABRT {}",
        namespace,
        code,
        payload,
        payload_size,
        reason_string,
        flags,
        signals::ABORT
    );
    // The reason is written before the end (the record's
    // `ordering_with_report`), and nothing here ends the process before the
    // report call was answered.
    crate::println!("[syscall]   reason recorded: {} byte(s) of payload, signal number in the low 7 bits of the status word", payload_size);
    let word = proc::record_signal(signals::ABORT);
    unsafe {
        crate::arch::request_user_exit(word as i32);
    }
    SyscallResult::ok(0)
}

/// kill(pid, signal, posix) — raise a signal on a process.
///
/// Only this process exists, so `0`, `-1` and the caller's own identifier select
/// it and any other identifier is `ESRCH`. The one signal whose default action
/// this kernel models is the abort signal: it ends the caller through the signal
/// path, with the number in the low seven bits of the status word. Every other
/// signal is accepted without an effect, because this kernel has no signal
/// facility to give it one; a caller is never told that a signal it raised was
/// outside the specification.
fn h_kill(args: &[u64; 8]) -> SyscallResult {
    let pid = args[0] as i32;
    let sig = args[1] as i32;
    if pid <= 0 && super::child::ordinary_group().is_some() {
        return super::child::kill_ordinary_group(pid, sig);
    }
    if pid > 0 && super::child::ordinary_group().is_some() {
        return super::child::kill_ordinary_peer(pid, sig);
    }
    if proc::is_system_initialization() || super::child::running_pid().is_some() || super::child::has_child(pid) {
        return super::child::kill(pid, sig);
    }
    raise_on_self(pid, sig)
}

/// __pthread_kill(thread_name, signal) — the same signal path for one thread.
///
/// The kernel has one thread, so the thread name is accepted as it stands when it
/// is the calling thread's own or the null name, and everything else is `ESRCH`.
fn h_pthread_kill(args: &[u64; 8]) -> SyscallResult {
    let thread = args[0] as u32;
    let sig = args[1] as i32;
    // The null name and a name this name space holds for the calling thread are
    // accepted. The name is resolved rather than compared with a freshly
    // installed one: installing a name inside a decision would consume a slot and
    // spend the value the caller's next allocation would have returned
    // (`vm_target_name_acceptance/task_target_denotation.side_effect_free`, which
    // the thread-name decision of this call shares).
    if thread != 0 && !ports::denotes_kind(thread, ports::Kind::ThreadSelf) {
        return SyscallResult::err(errno::ESRCH);
    }
    raise_on_self(proc::current_pid(), sig)
}

/// The shared body of `kill` and `__pthread_kill`.
fn raise_on_self(pid: i32, sig: i32) -> SyscallResult {
    if super::signals::active() { return super::signals::raise(pid,sig); }
    // `-1` and `0` select any child, and there is one process, so both select
    // this one; any other identifier names a process that does not exist.
    if pid != crate::abi::contract::process_identity::KERNEL_OR_SELECTOR_PID
        && pid != -1 && pid != proc::current_pid()
    {
        return SyscallResult::err(errno::ESRCH);
    }
    // Signal 0 is the existence check: it produces no signal at all.
    if sig == 0 {
        return SyscallResult::ok(0);
    }
    if sig < 0 || sig > 31 {
        return SyscallResult::err(errno::EINVAL);
    }
    if sig == signals::ABORT {
        let word = proc::record_signal(signals::ABORT);
        crate::println!(
            "[syscall] kill(pid={}, sig={}) -> status word {:#06x} (signal {}, exit code 0)",
            pid,
            sig,
            word,
            status_word::signal(word)
        );
        unsafe {
            crate::arch::request_user_exit(word as i32);
        }
        return SyscallResult::ok(0);
    }
    // No other signal has a modelled default action here.
    SyscallResult::ok(0)
}

pub(crate) fn h_getpid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(proc::current_pid() as u64)
}

/// issetugid() — the test program is not setuid.
fn h_issetugid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(0)
}

fn h_getuid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(proc::uid())
}

fn h_geteuid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(proc::euid())
}

fn h_getgid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(proc::gid())
}

fn h_getegid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(proc::egid())
}

fn h_getppid(_args: &[u64; 8]) -> SyscallResult {
    SyscallResult::ok(proc::parent_pid() as u64)
}

fn h_gettimeofday(args: &[u64; 8]) -> SyscallResult {
    let (tp, tz) = (args[0], args[1]);
    if (tp != 0 && !uaccess::range_has(tp, 16, uaccess::Access::ReadWrite))
        || (tz != 0 && !uaccess::range_has(tz, 8, uaccess::Access::ReadWrite))
    {
        return SyscallResult::err(errno::EFAULT);
    }
    if tp != 0 {
        let Some(seconds) = crate::drivers::pl031::seconds() else {
            return SyscallResult::err(errno::ENODEV);
        };
        // Darwin arm64 timeval holds signed seconds, micros and padding.
        // PL031 itself delivers one-second precision.
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&i64::from(seconds).to_le_bytes());
        if unsafe { crate::mm::vm::write_user(tp, &bytes) } != Some(bytes.len()) {
            return SyscallResult::err(errno::EFAULT);
        }
    }
    // This guest keeps its hardware clock in UTC, has no local zone or DST.
    // The legacy timezone structure is two signed 32-bit values, both zero.
    if tz != 0 && unsafe { crate::mm::vm::write_user(tz, &[0; 8]) } != Some(8) {
        return SyscallResult::err(errno::EFAULT);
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
        // The bytes of a file of the mount table
        // (`mmap_contract/read_only_backing`): the offset is aligned to the
        // record's page size, a directory answers 19, and a writable shared
        // mapping of a read-only descriptor answers 13.
        return crate::vfs::ops::map_file(args);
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

/// The calls this module binds, one row per call number.
///
/// The table is the claim: `install_table` writes each row once, and
/// [`repetitions`] refuses the same number twice in this module at compile time.
/// `vfs::ops` declares in its own table that it does not bind the calls named
/// here, so neither `read` (3) nor `write` (4) — the two calls whose console
/// route lives in this file — can be bound a second time by the filesystem
/// layer.
pub(crate) const CALLS: &[Binding] = &[
    Binding { number: crate::abi::contract::exit_entry::NUMBER as u32, handler: h_exit }, // exit (1)
    Binding { number: 54, handler: super::tty::ioctl }, // ioctl (serial tty subset)
    Binding { number: 3, handler: h_read }, // read
    Binding { number: write_entry::NUMBER as u32, handler: h_write }, // write (4)
    Binding { number: 7, handler: h_wait4 }, // wait4, the observing side
    Binding { number: 2, handler: super::child::fork }, // raw ARM64 fork
    Binding { number: 59, handler: super::child::execve }, // scoped child exec
    Binding { number: 244, handler: super::child::spawn }, // posix_spawn, static bootstrap subset
    Binding { number: 400, handler: h_wait4 }, // wait4_nocancel (no cancellation state)
    Binding { number: 37, handler: h_kill }, // kill
    Binding { number: 328, handler: h_pthread_kill }, // __pthread_kill
    Binding {
        number: crate::abi::contract::abnormal::ABORT_WITH_PAYLOAD as u32,
        handler: h_abort_with_payload,
    }, // abort_with_payload (521)
    Binding { number: 20, handler: h_getpid }, // getpid
    Binding { number: 23, handler: super::credentials::setuid },
    Binding { number: 181, handler: super::credentials::setgid },
    Binding { number: 182, handler: super::credentials::setegid },
    Binding { number: 183, handler: super::credentials::seteuid },
    Binding { number: 24, handler: h_getuid }, // getuid
    Binding { number: 25, handler: h_geteuid }, // geteuid
    Binding { number: 39, handler: h_getppid }, // getppid
    Binding { number: 81, handler: super::tty::getpgrp }, // getpgrp
    Binding { number: 82, handler: super::tty::setpgid }, // setpgid
    Binding { number: 83, handler: super::itimer::set }, // setitimer
    Binding { number: 86, handler: super::itimer::get }, // getitimer
    Binding { number: 47, handler: h_getgid }, // getgid
    Binding { number: 43, handler: h_getegid }, // getegid
    Binding { number: 116, handler: h_gettimeofday }, // gettimeofday
    Binding { number: 117, handler: super::rusage::getrusage }, // getrusage
    Binding { number: 327, handler: h_issetugid }, // issetugid
    Binding { number: 73, handler: h_munmap }, // munmap
    Binding { number: 74, handler: h_mprotect }, // mprotect
    Binding { number: 197, handler: h_mmap }, // mmap
];

/// One implementation per call number, checked before the image is built.
const _: () = assert!(
    repetitions(CALLS) == 0,
    "syscall::bsd binds the same call number twice: one number, one implementation"
);

/// Register the handlers used by the milestone. Called once during boot.
pub fn install_demo_handlers() {
    install_table(CALLS);
    install_table(super::signals::CALLS);
    install_table(super::login::CALLS);
}
