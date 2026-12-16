//! Kernel-provided user-space syscall stubs.
//!
//! A real macOS process gets `_write`, `_exit`, `_strlen`, … from
//! `libsystem_kernel`/`libsystem_c`. This kernel has no shared libraries, so it
//! maps one read-execute page of EL0 trampolines at a fixed user address and
//! binds `LC_DYLD_CHAINED_FIXUPS` imports to them by symbol name.
//!
//! Each stub is a few hand-encoded instructions (encodings produced with
//! `llvm-mc` and kept verbatim below):
//!
//! ```text
//! _write             mov x16, #4  ; svc #0x80 ; ret            (BSD write)
//! _exit              mov x16, #1  ; svc #0x80 ; ret            (BSD exit)
//! _strlen            mov x1, x0 ; mov x0, #0 ; loop: ldrb w2,[x1,x0]
//!                    cbz w2, done ; add x0, x0, #1 ; b loop ; done: ret
//! ___stack_chk_fail  mov x0, #127 ; mov x16, #1 ; svc #0x80 ; brk #1
//! <unresolved>       mov x0, #78  ; mov x16, #1 ; svc #0x80 ; brk #1
//! ```
//!
//! `x16` carries the BSD syscall number and `svc #0x80` is the trap, matching
//! `10_syscall_abi.jsonl`.
//!
//! Licence: MIT OR Apache-2.0.

use crate::mm::desc::{Attributes, PAGE_SIZE};
use crate::mm::paging::{alloc_pages, map_user_page_at};
use crate::mm::vma::{self, Vma, VmaKind};

/// Fixed user address of the stub page: above the main executable and linker
/// slots, below the initial stack (`USRSTACK64`) and far below the anonymous
/// region.
pub const STUB_BASE: u64 = 0x0000_0001_5000_0000;
/// The page is one 4 KiB read-execute mapping.
pub const STUB_SIZE: u64 = PAGE_SIZE as u64;

/// Entry offsets inside the stub page.
pub const OFF_WRITE: u64 = 0x000;
pub const OFF_EXIT: u64 = 0x020;
pub const OFF_STRLEN: u64 = 0x040;
pub const OFF_STACK_CHK_FAIL: u64 = 0x080;
pub const OFF_UNRESOLVED: u64 = 0x0C0;

/// `(page offset, instruction word)` for every stub instruction.
const STUB_CODE: &[(u64, u32)] = &[
    // _write: mov x16, #4 ; svc #0x80 ; ret
    (OFF_WRITE, 0xd280_0090),
    (OFF_WRITE + 4, 0xd400_1001),
    (OFF_WRITE + 8, 0xd65f_03c0),
    // _exit: mov x16, #1 ; svc #0x80 ; ret
    (OFF_EXIT, 0xd280_0030),
    (OFF_EXIT + 4, 0xd400_1001),
    (OFF_EXIT + 8, 0xd65f_03c0),
    // _strlen: mov x1, x0 ; mov x0, #0 ; ldrb w2, [x1, x0] ; cbz w2, +0x10
    //          add x0, x0, #1 ; b -0xc ; ret
    (OFF_STRLEN, 0xaa00_03e1),
    (OFF_STRLEN + 4, 0xd280_0000),
    (OFF_STRLEN + 8, 0x3860_6822),
    (OFF_STRLEN + 12, 0x3400_0062),
    (OFF_STRLEN + 16, 0x9100_0400),
    (OFF_STRLEN + 20, 0x17ff_fffd),
    (OFF_STRLEN + 24, 0xd65f_03c0),
    // ___stack_chk_fail: mov x0, #127 ; mov x16, #1 ; svc #0x80 ; brk #1
    (OFF_STACK_CHK_FAIL, 0xd280_0fe0),
    (OFF_STACK_CHK_FAIL + 4, 0xd280_0030),
    (OFF_STACK_CHK_FAIL + 8, 0xd400_1001),
    (OFF_STACK_CHK_FAIL + 12, 0xd420_0020),
    // unresolved import: mov x0, #78 (ENOSYS) ; mov x16, #1 ; svc ; brk #1
    (OFF_UNRESOLVED, 0xd280_09c0),
    (OFF_UNRESOLVED + 4, 0xd280_0030),
    (OFF_UNRESOLVED + 8, 0xd400_1001),
    (OFF_UNRESOLVED + 12, 0xd420_0020),
];

/// The symbols the stub page satisfies, as they appear in Mach-O import tables
/// (leading underscore included).
pub const SYMBOLS: &[(&str, u64)] = &[
    ("_write", OFF_WRITE),
    ("_exit", OFF_EXIT),
    ("_strlen", OFF_STRLEN),
    ("___stack_chk_fail", OFF_STACK_CHK_FAIL),
];

/// Address of the "this import is not implemented" handler.
pub fn unresolved() -> u64 {
    STUB_BASE + OFF_UNRESOLVED
}

/// Resolve an import name to its stub address.
pub fn lookup(name: &str) -> Option<u64> {
    SYMBOLS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, off)| STUB_BASE + *off)
}

/// Map the stub page and record its VMA. Returns the number of pages mapped.
///
/// # Safety
/// Requires the MMU to be up.
pub unsafe fn install() -> usize {
    let pa = match alloc_pages(1) {
        Some(p) => p,
        None => return 0,
    };
    // Fill the frame through the kernel's identity mapping.
    for (off, word) in STUB_CODE {
        core::ptr::write_volatile((pa + *off) as *mut u32, *word);
    }
    if !map_user_page_at(STUB_BASE, pa, Attributes::USER_RX) {
        return 0;
    }
    if !vma::insert(Vma::new(
        STUB_BASE,
        STUB_BASE + STUB_SIZE,
        1 | 4,
        VmaKind::Stubs,
        "stubs",
    )) {
        return 0;
    }
    1
}
