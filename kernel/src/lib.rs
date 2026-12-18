//! # Kitsune kernel — freestanding `no_std` aarch64 foundation
//!
//! Clean-room implementation of the bootstrap, exception handling, PL011 UART,
//! BSD/Mach ABI types, the syscall dispatcher and a Mach-O loader skeleton,
//! derived **only** from the objective specifications in `specs/`.
//!
//! Licence: MIT OR Apache-2.0.

#![no_std]
#![allow(dead_code)]
#![allow(clippy::missing_safety_doc)]

#[macro_use]
pub mod macros;
#[macro_use]
pub mod lib_support;

pub mod abi;
pub mod arch;
pub mod boot;
pub mod drivers;
pub mod exception;
pub mod exec;
pub mod ipc;
pub mod kmod;
pub mod macho;
pub mod mm;
pub mod syscall;
pub mod thread;
pub mod vfs;

pub use lib_support::{kernel_main, panic_handler_impl};
