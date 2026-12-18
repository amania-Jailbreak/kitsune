//! Global console writer backed by the PL011.
//!
//! Provides a `core::fmt::Write` adapter so kernel code can use `writeln!`.
//! Uses a single statically-initialised UART handle.

use crate::drivers::pl011::Pl011;
use core::fmt;

/// The single system console.
static CONSOLE: Pl011 = Pl011::uart0();
const RX_CAP: usize = 256;
struct DeferredRx { bytes: [u8; RX_CAP], first: usize, used: usize }
static mut DEFERRED_RX: DeferredRx = DeferredRx { bytes: [0; RX_CAP], first: 0, used: 0 };
fn deferred_rx() -> &'static mut DeferredRx {
    // Only IRQ-masked scheduler/console code changes FIFO contents. IRQ just
    // masks the source and publishes an event.
    unsafe { &mut *core::ptr::addr_of_mut!(DEFERRED_RX) }
}
pub(crate) fn rx_room() -> bool { console_present() && deferred_rx().used < RX_CAP }
pub(crate) fn rx_irq(enable: bool) { CONSOLE.receive_irq(enable); }
/// Only an explicit tty input flush may discard the software backlog.
pub(crate) fn clear_deferred_rx() { deferred_rx().used = 0; }
/// Inspect only bytes that can be retained; never read UART DR when full.
/// The callback may consume a recognized device control byte only.
pub(crate) fn defer_rx(mut consume: impl FnMut(u8) -> bool) {
    while rx_room() {
        let Some(b) = CONSOLE.getc() else { break; };
        if consume(b) { continue; }
        let fifo = deferred_rx();
        fifo.bytes[(fifo.first + fifo.used) % RX_CAP] = b;
        fifo.used += 1;
    }
}

/// Whether a console destination exists at all.
///
/// `degradation_rule/no_console` describes a system that runs a program but has
/// no console device behind descriptors 1 and 2: the bytes of a write are
/// accepted and discarded, the call reports the number it was asked to write and
/// the program continues. The flag is what makes that case testable on a machine
/// that does have a UART, and it is the only thing that decides the difference —
/// the write path is the same code either way.
static mut CONSOLE_PRESENT: bool = true;

/// Bytes that really reached the device.
///
/// `degradation_rule/no_console.console_absence_observation` needs an observation
/// of "the destination side of the same program": "bytes that the call reported
/// accepted, and that arrive at a destination in the second run, show that the
/// second run had a destination … Bytes that arrive nowhere, while the call
/// reported them accepted and the program's three values are the ones requirement
/// asks for, are the observation that the bytes were discarded."
///
/// This counter is that observation and nothing else: it counts the bytes the sink
/// accepted, it carries no message about the run, and a check reads the difference
/// between two runs of the **same program**. It is not a log of the system: a
/// message the kernel writes about itself would move it too, which is why the
/// check compares it against the program's own report length and never treats the
/// kernel's own output as evidence.
static mut DELIVERED: u64 = 0;

/// How many bytes a capture keeps.
pub const TAP_CAPACITY: usize = 64;

/// The first bytes the destination accepted after [`tap_arm`].
///
/// `degradation_rule/no_console.console_absence_observation.observations[1]` asks
/// for an observation of "the destination side of the same program": whether the
/// bytes the program reported accepted arrived at a destination. A count alone would
/// also count the lines the kernel writes about itself, so the check needs the bytes
/// themselves: this capture holds them, and a check compares them with the program's
/// own report.
static mut TAP: [u8; TAP_CAPACITY] = [0; TAP_CAPACITY];
static mut TAP_USED: usize = 0;
static mut TAP_ARMED: bool = false;

/// Start capturing the bytes the destination accepts.
///
/// # Safety
/// Not thread safe; this kernel runs one context at a time.
pub unsafe fn tap_arm() {
    core::ptr::write_volatile(core::ptr::addr_of_mut!(TAP_USED), 0);
    core::ptr::write_volatile(core::ptr::addr_of_mut!(TAP_ARMED), true);
}

/// Stop capturing.
///
/// # Safety
/// Not thread safe.
pub unsafe fn tap_disarm() {
    core::ptr::write_volatile(core::ptr::addr_of_mut!(TAP_ARMED), false);
}

/// The bytes captured since [`tap_arm`], in the order the destination accepted them.
pub fn tap_bytes() -> &'static [u8] {
    unsafe {
        let used = core::ptr::read_volatile(core::ptr::addr_of!(TAP_USED));
        let all = &*core::ptr::addr_of!(TAP);
        &all[..used.min(TAP_CAPACITY)]
    }
}

/// Keep one byte that really reached the device.
#[inline]
fn tap_byte(b: u8) {
    unsafe {
        if !core::ptr::read_volatile(core::ptr::addr_of!(TAP_ARMED)) {
            return;
        }
        let used = core::ptr::read_volatile(core::ptr::addr_of!(TAP_USED));
        if used < TAP_CAPACITY {
            let all = &mut *core::ptr::addr_of_mut!(TAP);
            all[used] = b;
            core::ptr::write_volatile(core::ptr::addr_of_mut!(TAP_USED), used + 1);
        }
    }
}

/// The number of bytes the destination has accepted since boot.
#[inline]
pub fn delivered_bytes() -> u64 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DELIVERED)) }
}

/// Record `n` bytes as accepted by the device.
#[inline]
fn delivered(n: usize) {
    unsafe {
        let cur = core::ptr::read_volatile(core::ptr::addr_of!(DELIVERED));
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(DELIVERED),
            cur.wrapping_add(n as u64),
        );
    }
}

/// True when a console destination exists.
#[inline]
pub fn console_present() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CONSOLE_PRESENT)) }
}

/// Declare whether a console destination exists (boot sets it once; the
/// no-console self-test switches it off and back on).
///
/// # Safety
/// Not thread safe; this kernel runs one context at a time.
pub unsafe fn set_console_present(present: bool) {
    core::ptr::write_volatile(core::ptr::addr_of_mut!(CONSOLE_PRESENT), present);
}

/// Initialise the console (call once during boot).
pub fn init() {
    unsafe {
        CONSOLE.init();
    }
}

/// Print a byte slice to the console.
pub fn write_bytes(s: &[u8]) {
    if !console_present() {
        // No destination: the bytes are discarded, not refused.
        return;
    }
    CONSOLE.write_bytes(s);
    delivered(s.len());
    for &b in s {
        tap_byte(b);
    }
}

/// Print a string (no formatting).
pub fn puts(s: &str) {
    write_bytes(s.as_bytes());
}

/// Blocking read of one byte from the console.
pub fn getc() -> Option<u8> {
    if !console_present() {
        return None;
    }
    let fifo = deferred_rx();
    if fifo.used == 0 { return CONSOLE.getc(); }
    let value = fifo.bytes[fifo.first];
    fifo.first = (fifo.first + 1) % RX_CAP;
    fifo.used -= 1;
    Some(value)
}

/// Flush the console TX FIFO.
pub fn flush() {
    if !console_present() {
        return;
    }
    CONSOLE.flush();
}

/// A `fmt::Write` wrapper around the PL011.
pub struct Console;

impl Console {
    /// Write a single raw byte (no newline translation).
    #[inline]
    pub fn write_str_raw(&mut self, b: u8) {
        if console_present() {
            CONSOLE.putc(b);
            delivered(1);
            tap_byte(b);
        }
    }
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

/// Obtain a fresh console writer (cheap, stateless).
#[inline]
pub fn console() -> Console {
    Console
}

// Kernel formatting is separate from the guest TTY's raw byte output.
static KERNEL_LOGS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

pub fn set_kernel_logs(enabled: bool) {
    KERNEL_LOGS.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

pub fn kernel_log(args: core::fmt::Arguments<'_>) {
    if KERNEL_LOGS.load(core::sync::atomic::Ordering::Relaxed) {
        use core::fmt::Write as _;
        let _ = console().write_fmt(args);
    }
}
