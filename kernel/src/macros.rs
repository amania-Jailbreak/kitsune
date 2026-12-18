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
        $crate::drivers::uart::kernel_log(core::format_args!($($arg)*));
    }};
}

/// `println!` — like `print!` but with a trailing newline.
#[macro_export]
macro_rules! println {
    () => {{
        $crate::print!("\n");
    }};
    ($($arg:tt)*) => {{
        $crate::drivers::uart::kernel_log(core::format_args!("{}\n", core::format_args!($($arg)*)));
    }};
}
