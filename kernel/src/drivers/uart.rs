//! Global console writer backed by the PL011.
//!
//! Provides a `core::fmt::Write` adapter so kernel code can use `writeln!`.
//! Uses a single statically-initialised UART handle.

use crate::drivers::pl011::Pl011;
use core::fmt;

/// The single system console.
static CONSOLE: Pl011 = Pl011::uart0();

/// Whether a console destination exists at all.
///
/// `degradation_rule/no_console` describes a system that runs a program but has
/// no console device behind descriptors 1 and 2: the bytes of a write are
/// accepted and discarded, the call reports the number it was asked to write and
/// the program continues. The flag is what makes that case testable on a machine
/// that does have a UART, and it is the only thing that decides the difference —
/// the write path is the same code either way.
static mut CONSOLE_PRESENT: bool = true;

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
    CONSOLE.getc()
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
