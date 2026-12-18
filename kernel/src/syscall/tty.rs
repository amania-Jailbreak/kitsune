//! Minimal Darwin LP64 termios and a shared PL011 serial line discipline.
//! ABI and scope: specs/tty_console_darwin.jsonl. Licence: MIT OR Apache-2.0.

use crate::{abi::errno, arch::cpu, drivers::uart, mm::{uaccess::{self, Access}, vm}};
use super::SyscallResult;

const GET: u64 = 0x4048_7413;
const SET: u64 = 0x8048_7414;
const SET_WAIT: u64 = 0x8048_7415;
const SET_FLUSH: u64 = 0x8048_7416;
// Darwin public ttycom.h: _IOR/_IOW('t', 119/118, int).
const GET_PGRP: u64 = 0x4004_7477;
const SET_PGRP: u64 = 0x8004_7476;
const GET_WINSIZE: u64 = 0x4008_7468;

const SIZE: usize = 72;
const CC: usize = 32;
const MAX_INPUT: usize = 1024;

const INLCR: u64 = 0x40;
const IGNCR: u64 = 0x80;
const ICRNL: u64 = 0x100;
const OPOST: u64 = 1;
const ONLCR: u64 = 2;
const ECHOE: u64 = 2;
const ECHOK: u64 = 4;
const ECHO: u64 = 8;
const ECHONL: u64 = 16;
const ISIG: u64 = 0x80;
const ICANON: u64 = 0x100;
const NOFLSH: u64 = 0x8000_0000;

const VEOF: usize = 0;
const VEOL: usize = 1;
const VEOL2: usize = 2;
const VERASE: usize = 3;
const VKILL: usize = 5;
const VINTR: usize = 8;
const VMIN: usize = 16;
const VTIME: usize = 17;
const DISABLED: u8 = 0xff;

const fn initial_termios() -> [u8; SIZE] {
    let mut t = [0; SIZE];
    t[1] = 1; // ICRNL
    t[8] = (OPOST | ONLCR) as u8;
    t[17] = 0x0b; // CS8 and CREAD (fixed PL011 framing)
    t[24] = (ECHO | ECHOE | ECHOK | ISIG) as u8;
    t[25] = 1; // ICANON
    t[CC + VEOF] = 4;
    t[CC + VEOL] = DISABLED;
    t[CC + VEOL2] = DISABLED;
    t[CC + VERASE] = 127;
    t[CC + VKILL] = 21;
    t[CC + VINTR] = 3;
    t[CC + VMIN] = 1;
    t[CC + VTIME] = 0;
    // 115200 in both LP64 speed members.
    t[57] = 0xc2;
    t[58] = 1;
    t[65] = 0xc2;
    t[66] = 1;
    t
}

struct Terminal {
    control_sid: i32,
    foreground_pgid: i32,
    settings: [u8; SIZE],
    pending: [u8; MAX_INPUT],
    used: usize,
    at: usize,
    ready: bool,
}

static mut TERMINAL: Terminal = Terminal {
    control_sid: 0,
    foreground_pgid: 0,
    settings: initial_termios(),
    pending: [0; MAX_INPUT],
    used: 0,
    at: 0,
    ready: false,
};

fn terminal() -> &'static mut Terminal {
    // This is one physical TTY. All its callers run on the boot CPU with IRQs
    // masked; the UART has no interrupt handler that could reenter this code.
    unsafe { &mut *core::ptr::addr_of_mut!(TERMINAL) }
}

// An ordinary stand-alone payload is the leader and sole member of its
// own session and process group. launchd and its descendants are not enrolled.
#[derive(Clone, Copy)]
struct OrdinarySession {
    sid: i32,
    pgid: i32,
}
static mut ORDINARY_SESSION: Option<OrdinarySession> = None;

fn session() -> Option<OrdinarySession> {
    // Serialized by the same single boot CPU as the terminal.
    unsafe { ORDINARY_SESSION }.filter(|s| super::signals::active()
        && s.sid == super::proc::current_pid())
}

pub(super) fn begin_ordinary(pid: i32) {
    unsafe { ORDINARY_SESSION = Some(OrdinarySession { sid: pid, pgid: pid }); }
    let tty = terminal();
    tty.control_sid = pid;
    tty.foreground_pgid = pid;
}

pub(super) fn end_ordinary() {
    unsafe { ORDINARY_SESSION = None; }
    let tty = terminal();
    tty.control_sid = 0;
    tty.foreground_pgid = 0;
}

pub(super) fn getpgrp(_: &[u64; 8]) -> SyscallResult {
    if let Some(group) = super::child::ordinary_group() { return SyscallResult::ok(group as u64); }
    match session() {
        Some(s) => SyscallResult::ok(s.pgid as u64),
        None => SyscallResult::err(errno::EOPNOTSUPP),
    }
}

pub(super) fn setpgid(args: &[u64; 8]) -> SyscallResult {
    let (pid, pgid) = (args[0] as i32, args[1] as i32);
    if super::child::ordinary_group().is_some() {
        return match super::child::set_ordinary_group(pid, pgid) {
            Ok(()) => SyscallResult::ok(0), Err(e) => SyscallResult::err(e),
        };
    }
    let Some(s) = session() else { return SyscallResult::err(errno::EOPNOTSUPP); };
    SyscallResult::err(if pgid < 0 {
        errno::EINVAL
    } else if pid != 0 && pid != s.sid {
        errno::ESRCH
    } else {
        // setpgid cannot change a session leader, including to its own PGID.
        errno::EPERM
    })
}

fn flag(t: &[u8; SIZE], off: usize) -> u64 {
    u64::from_le_bytes(t[off..off + 8].try_into().unwrap())
}

/// Called only by the parked ordinary scheduler. Preserve every normal byte
/// for the next actual terminal read, without running line editing or echo.
pub(super) fn deferred_interrupt_byte(raw: u8) -> bool {
    let t = terminal();
    if super::child::ordinary_session() != Some(t.control_sid)
        || flag(&t.settings, 24) & ISIG == 0
        || !t.map_input(raw).is_some_and(|b| t.control(VINTR, b))
    { return false; }
    let _ = super::child::interrupt_foreground(t.control_sid, t.foreground_pgid);
    true
}

impl Terminal {
    fn clear_input(&mut self) {
        self.used = 0;
        self.at = 0;
        self.ready = false;
    }

    fn control(&self, n: usize, byte: u8) -> bool {
        let value = self.settings[CC + n];
        value != DISABLED && value == byte
    }

    fn canonical(&self) -> bool {
        flag(&self.settings, 24) & ICANON != 0
    }

    // No software output queue: output already handed to PL011 is not recalled.
    fn interrupt_char(&mut self, b: u8) -> Option<(bool, bool)> {
        let lf = flag(&self.settings, 24);
        if lf & ISIG == 0 || !self.control(VINTR, b)
            || (super::child::ordinary_session() != Some(self.control_sid)
                && !session().is_some_and(|s| s.sid == self.control_sid && s.pgid == self.foreground_pgid))
        {
            return None;
        }
        let flush = lf & NOFLSH == 0;
        if flush { self.clear_input(); }
        let interrupt = if super::child::ordinary_session().is_some() {
            super::child::interrupt_foreground(self.control_sid, self.foreground_pgid)
        } else { super::signals::terminal_interrupt() };
        Some((flush, interrupt))
    }

    fn read_line(&mut self, output: &mut [u8]) -> Result<usize, i32> {
        let lf = flag(&self.settings, 24);
        let of = flag(&self.settings, 8);
        while !self.ready {
            if super::itimer::poll() { return Err(errno::EINTR); }
            let Some(raw) = uart::getc() else {
                core::hint::spin_loop();
                continue;
            };
            let Some(b) = self.map_input(raw) else { continue };
            if let Some((_, interrupt)) = self.interrupt_char(b) {
                if interrupt { return Err(errno::EINTR); }
                continue;
            }
            if self.control(VEOF, b) {
                self.ready = true;
            } else if self.control(VERASE, b) {
                if self.used != 0 {
                    self.used -= 1;
                    if lf & ECHO != 0 {
                        if lf & ECHOE != 0 {
                            for b in [8, b' ', 8] { output_byte(of, b); }
                        } else {
                            output_byte(of, b);
                        }
                    }
                }
            } else if self.control(VKILL, b) {
                self.used = 0;
                if lf & ECHO != 0 {
                    output_byte(of, if lf & ECHOK != 0 { b'\n' } else { b });
                }
            } else {
                let end = b == b'\n' || self.control(VEOL, b) || self.control(VEOL2, b);
                // Keep room for the delimiter even after a long line.
                if self.used < MAX_INPUT - usize::from(!end) {
                    self.pending[self.used] = b;
                    self.used += 1;
                    if lf & ECHO != 0 || (lf & ECHONL != 0 && b == b'\n') {
                        output_byte(of, b);
                    }
                }
                self.ready = end;
            }
        }
        Ok(self.take_pending(output))
    }

    fn take_pending(&mut self, output: &mut [u8]) -> usize {
        let n = output.len().min(self.used - self.at);
        output[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
        self.at += n;
        if self.at == self.used {
            self.clear_input();
        }
        n
    }

    fn map_input(&self, b: u8) -> Option<u8> {
        let flags = flag(&self.settings, 0);
        Some(match b {
            b'\r' if flags & IGNCR != 0 => return None,
            b'\r' if flags & ICRNL != 0 => b'\n',
            b'\n' if flags & INLCR != 0 => b'\r',
            _ => b,
        })
    }

    fn read_raw(&mut self, output: &mut [u8]) -> Result<usize, i32> {
        let mut n = self.take_pending(output);
        let min = usize::from(self.settings[CC + VMIN]).min(output.len());
        let tenths = u64::from(self.settings[CC + VTIME]);
        let duration = cpu::read_cntfrq_el0().saturating_mul(tenths).div_ceil(10);
        let mut since = cpu::cntpct_el0();
        while n < output.len() {
            if super::itimer::poll() {
                return if n != 0 { Ok(n) } else { Err(errno::EINTR) };
            }
            if let Some(byte) = uart::getc() {
                let Some(byte) = self.map_input(byte) else { continue };
                if let Some((flush, interrupt)) = self.interrupt_char(byte) {
                    if flush { n = 0; since = cpu::cntpct_el0(); }
                    if interrupt {
                        return if n != 0 { Ok(n) } else { Err(errno::EINTR) };
                    }
                    continue;
                }
                output[n] = byte;
                n += 1;
                if flag(&self.settings, 24) & ECHO != 0 {
                    output_byte(flag(&self.settings, 8), byte);
                }
                if tenths != 0 {
                    since = cpu::cntpct_el0();
                    // MIN==0,TIME>0: one byte is sufficient.
                    if min == 0 { break; }
                }
            } else {
                if n >= min && (n != 0 || tenths == 0) {
                    break;
                }
                if tenths != 0 && (min == 0 || n != 0)
                    && cpu::cntpct_el0().wrapping_sub(since) >= duration
                {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        Ok(n)
    }
}

fn output_byte(flags: u64, byte: u8) {
    let mut out = uart::console();
    if flags & (OPOST | ONLCR) == OPOST | ONLCR && byte == b'\n' {
        out.write_str_raw(b'\r');
    }
    out.write_str_raw(byte);
}

pub(super) fn write(bytes: &[u8]) {
    let of = flag(&terminal().settings, 8);
    for &byte in bytes {
        output_byte(of, byte);
    }
}

pub(super) fn read(fd: i32, addr: u64, len: u64) -> SyscallResult {
    if fd != 0 {
        return SyscallResult::err(errno::EBADF);
    }
    if len == 0 {
        return SyscallResult::ok(0);
    }
    if super::child::ordinary_group().is_some_and(|group| group != terminal().foreground_pgid) {
        // Background-reader SIGTTIN stops are not implemented. Do not let a
        // background process consume the foreground group's serial bytes.
        return SyscallResult::err(errno::ENOTSUP);
    }
    let count = len.min(MAX_INPUT as u64);
    if !uaccess::range_has(addr, count, Access::ReadWrite) {
        return SyscallResult::err(errno::EFAULT);
    }
    if !uart::console_present() {
        return SyscallResult::ok(0);
    }
    let mut bytes = [0; MAX_INPUT];
    let out = &mut bytes[..count as usize];
    let t = terminal();
    let n = match if t.canonical() { t.read_line(out) } else { t.read_raw(out) } {
        Ok(n) => n,
        Err(e) => return SyscallResult::err(e),
    };
    if n != 0 && unsafe { vm::write_user(addr, &out[..n]) } != Some(n) {
        return SyscallResult::err(errno::EFAULT);
    }
    SyscallResult::ok(n as u64)
}

fn copyout(addr: u64, bytes: &[u8]) -> SyscallResult {
    if uaccess::range_has(addr, bytes.len() as u64, Access::ReadWrite)
        && unsafe { vm::write_user(addr, bytes) } == Some(bytes.len())
    {
        SyscallResult::ok(0)
    } else {
        SyscallResult::err(errno::EFAULT)
    }
}

pub(super) fn ioctl(args: &[u64; 8]) -> SyscallResult {
    let fd = args[0] as i32;
    let [_, request, addr, ..] = *args;
    if crate::vfs::udp_endpoint(fd).is_some() {
        return crate::drivers::virtio_net::admin::ioctl(request, addr);
    }
    if !crate::vfs::is_tty(fd) {
        return SyscallResult::err(if crate::vfs::is_open(fd) {
            errno::ENOTTY
        } else {
            errno::EBADF
        });
    }

    match request {
        GET_PGRP | SET_PGRP => {
            let scope = super::child::ordinary_session().zip(super::child::ordinary_group());
            let Some((sid, pgid)) = scope.or_else(|| session().map(|s| (s.sid, s.pgid))) else {
                return SyscallResult::err(errno::ENOTTY);
            };
            let t = terminal();
            if sid != t.control_sid {
                return SyscallResult::err(errno::ENOTTY);
            }
            if request == GET_PGRP {
                return copyout(addr, &t.foreground_pgid.to_le_bytes());
            }
            let mut bytes = [0; 4];
            if !uaccess::range_has(addr, 4, Access::Read)
                || unsafe { vm::read_user(addr, &mut bytes) } != Some(4)
            {
                return SyscallResult::err(errno::EFAULT);
            }
            let group = i32::from_le_bytes(bytes);
            if group <= 0 {
                return SyscallResult::err(errno::EINVAL);
            }
            if group != pgid && !super::child::ordinary_group_exists(group) {
                return SyscallResult::err(errno::EPERM);
            }
            if pgid != t.foreground_pgid && !super::signals::terminal_ttou_suppressed() {
                // Do not pretend to generate SIGTTOU stops. A process may
                // explicitly block it when reclaiming the controlling tty.
                return SyscallResult::err(errno::ENOTSUP);
            }
            t.foreground_pgid = group;
            SyscallResult::ok(0)
        }
        GET => {
            let bytes = terminal().settings;
            copyout(addr, &bytes)
        }
        GET_WINSIZE => copyout(addr, &[24, 0, 80, 0, 0, 0, 0, 0]),
        SET | SET_WAIT | SET_FLUSH => {
            let mut bytes = [0; SIZE];
            if !uaccess::range_has(addr, SIZE as u64, Access::Read)
                || unsafe { vm::read_user(addr, &mut bytes) } != Some(SIZE)
            {
                return SyscallResult::err(errno::EFAULT);
            }
            bytes[52..56].fill(0);
            let t = terminal();
            if request != SET {
                uart::flush();
            }
            if request == SET_FLUSH {
                t.clear_input();
                uart::clear_deferred_rx();
                // The PL011 RX FIFO has at most 16 entries. Bound polling
                // even if the remote side keeps supplying fresh input.
                for _ in 0..256 {
                    if uart::getc().is_none() { break; }
                }
            }
            t.settings = bytes;
            SyscallResult::ok(0)
        }
        _ => SyscallResult::err(errno::ENOTTY),
    }
}
