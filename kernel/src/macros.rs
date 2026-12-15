//! Kernel print macros.
//!
//! Declared before all other modules (via `#[macro_use]`) so they are visible
//! crate-wide.
//!
//! Licence: MIT OR Apache-2.0.

/// `print!` — write formatted output to the serial console.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let mut w = $crate::drivers::uart::console();
        let _ = write!(w, $($arg)*);
    }};
}

/// `println!` — like `print!` but with a trailing newline.
#[macro_export]
macro_rules! println {
    () => {{
        $crate::print!("\n");
    }};
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let mut w = $crate::drivers::uart::console();
        let _ = writeln!(w, $($arg)*);
    }};
}
