//! Global console writer backed by the PL011.
//!
//! Provides a `core::fmt::Write` adapter so kernel code can use `writeln!`.
//! Uses a single statically-initialised UART handle.

use crate::drivers::pl011::Pl011;
use core::fmt;

/// The single system console.
static CONSOLE: Pl011 = Pl011::uart0();

/// Initialise the console (call once during boot).
pub fn init() {
    unsafe {
        CONSOLE.init();
    }
}

/// Print a byte slice to the console.
pub fn write_bytes(s: &[u8]) {
    CONSOLE.write_bytes(s);
}

/// Print a string (no formatting).
pub fn puts(s: &str) {
    CONSOLE.write_bytes(s.as_bytes());
}

/// Blocking read of one byte from the console.
pub fn getc() -> Option<u8> {
    CONSOLE.getc()
}

/// Flush the console TX FIFO.
pub fn flush() {
    CONSOLE.flush();
}

/// A `fmt::Write` wrapper around the PL011.
pub struct Console;

impl Console {
    /// Write a single raw byte (no newline translation).
    #[inline]
    pub fn write_str_raw(&mut self, b: u8) {
        CONSOLE.putc(b);
    }
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        CONSOLE.write_bytes(s.as_bytes());
        Ok(())
    }
}

/// Obtain a fresh console writer (cheap, stateless).
#[inline]
pub fn console() -> Console {
    Console
}
