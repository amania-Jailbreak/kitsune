//! Kitsune kernel binary entry.
//!
//! `_start` lives in `src/boot/start.S` and is pulled in by the library's
//! `global_asm!`. The kernel is linked as a freestanding image; this `main`
//! exists only to give Cargo a binary target. All real work happens in
//! `kitsune_kernel::kernel_main`, which `_start` calls directly.

#![no_std]
#![no_main]

use kitsune_kernel as _;
