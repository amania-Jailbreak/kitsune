//! Initial process stack construction.
//!
//! The layout is `initial_stack_layout` / `apple_vector_rules` /
//! `exec_stack_build` / `stack_alignment_rule` in
//! `specs/dyld_runtime_abi.jsonl`, summarised as `initial_process_stack` in
//! `specs/macho_loader.jsonl`. From the lowest address (`SP`) upwards:
//!
//! ```text
//! SP + 0x00          main_executable_mach_header   (only when a linker is loaded)
//! SP + 0x08          argc                          (u32 in a pointer-size slot)
//! SP + 0x10          argv[0] … argv[argc-1]
//!                    argv terminating NULL
//!                    envp[0] … envp[envc-1]
//!                    envp terminating NULL
//!                    apple[0] (= "executable_path=<path>") … apple[applec-1]
//!                    apple terminating NULL
//!                    string area: the keyed executable path first, up to 7 NUL
//!                    padding bytes, then the argv strings, the env strings and
//!                    the remaining apple key strings, NUL separated
//! stack_top - 16     16-byte reserved area (not user data)
//! ```
//!
//! Without a dynamic linker the `main_executable_mach_header` slot does not
//! exist and `SP` is the `argc` slot.
//!
//! Alignment: only pointer size (8 bytes) is guaranteed. No step rounds to 16
//! bytes — `stack_alignment_rule` states that 16-byte alignment is the AAPCS64
//! obligation of the dynamic linker after entry. Every area ends pointer
//! aligned, so the whole block is 8-byte aligned.
//!
//! Licence: MIT OR Apache-2.0.

use crate::mm::desc::{Attributes, PAGE_SIZE};
use crate::mm::paging::{alloc_pages, map_user_page_at, translate};
use crate::mm::vma::{self, Vma, VmaKind};

/// Default stack top (`USRSTACK64` in `lc_main_contract`): the initial stack
/// grows downward from here before any ASLR slide.
pub const USRSTACK64: u64 = 0x0000_0001_6fe0_0000;

/// Maximum number of argv/envp/apple entries the builder accepts.
pub const MAX_VEC: usize = 48;
/// Combined exec argv and environment string budget, with terminating NULs.
pub const EXEC_ARG_BYTES: usize = 4096;
/// Pages of initial stack used when the image requests none.
///
/// `macho_loader.jsonl/struct/entry_point_command.stacksize_rule` leaves the size
/// to the kernel ("0 => kernel default initial stack size"). 4 pages (16 KiB) is
/// enough for this kernel's own programs and not enough for a dynamic linker's
/// startup, which reads below that bottom and stops on a translation fault. The
/// default is therefore 64 pages (256 KiB): a quarter of the frame pool's 1024
/// pages, and still well inside the region between `USRSTACK64` and the anonymous
/// window, which `exec::milestone3b` asserts.
pub const DEFAULT_STACK_PAGES: usize = 64;
/// Reserved area at the very top of the stack region (not user data).
pub const RESERVED_TOP_BYTES: u64 = 16;
/// Prefix of `apple[0]`; the pointer targets the key, not the bare path.
pub const EXECUTABLE_PATH_KEY: &str = "executable_path=";

/// What to place on the initial stack.
pub struct StackRequest<'a> {
    pub argv: &'a [&'a str],
    pub envp: &'a [&'a str],
    /// `apple[1..]`: key=value strings. `apple[0]` is generated from
    /// `exec_path` as `executable_path=<path>`.
    pub apple: &'a [&'a str],
    /// Path exactly as passed to the exec call (not resolved).
    pub exec_path: &'a str,
    /// Virtual address of the main executable's `mach_header_64`; `None` means
    /// no dynamic linker was loaded, so the slot is omitted.
    pub main_mach_header: Option<u64>,
    /// Stack size in pages (`0` = [`DEFAULT_STACK_PAGES`]).
    pub stack_pages: usize,
}

/// Where everything ended up, for the boot transcript and the entry trampoline.
#[derive(Debug, Clone, Copy)]
pub struct StackLayout {
    /// Initial stack pointer: the `main_executable_mach_header` slot when a
    /// linker is loaded, otherwise the `argc` slot. 8-byte aligned.
    pub sp: u64,
    pub argc: u64,
    pub argv: u64,
    pub envp: u64,
    pub apple: u64,
    /// Address of the `main_executable_mach_header` slot (0 when absent).
    pub mach_header_slot: u64,
    /// `argc` slot address; `sp + 8` when a linker is loaded.
    pub argc_slot: u64,
    /// Address of `apple[0]`, i.e. of the keyed executable path string.
    pub exec_path_string: u64,
    /// Byte count from the `argc` slot to the top of the string area: the value
    /// the process-args interface reports.
    pub arg_bytes: u64,
    /// Mapped stack region.
    pub base: u64,
    pub top: u64,
    pub pages: usize,
}

/// Stack construction failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackError {
    /// No frames left, or a page could not be mapped.
    OutOfMemory,
    /// The strings and vectors do not fit in the requested stack size.
    Overflow,
}

/// Fixed-size `core::fmt::Write` sink so numbers can be rendered without an
/// allocator (`write!(buf, "pfz=0x{:x}", v)`).
pub struct StrBuf<'a> {
    data: &'a mut [u8],
    len: usize,
}

impl<'a> StrBuf<'a> {
    /// Wrap a byte buffer.
    pub fn new(data: &'a mut [u8]) -> Self {
        Self { data, len: 0 }
    }

    /// Number of bytes written, NUL excluded.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when nothing was written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes written so far, as a string.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for StrBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.data.len() {
            return Err(core::fmt::Error);
        }
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// Read back a NUL-terminated string previously rendered into `buf`.
pub fn written(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}

/// Stack region `(base, top)` for `pages` pages; `top` is exclusive and
/// page-aligned, `base` is `top - pages * PAGE_SIZE`.
pub fn geometry(pages: usize) -> (u64, u64) {
    let pages = if pages == 0 { DEFAULT_STACK_PAGES } else { pages };
    let top = USRSTACK64;
    (top - (pages * PAGE_SIZE) as u64, top)
}

#[inline]
fn align8(v: u64) -> u64 {
    (v + 7) & !7
}

#[inline]
fn cstr_len(bytes: &[u8]) -> u64 {
    bytes.len() as u64 + 1
}

/// Write `bytes` and a NUL terminator through the page tables.
unsafe fn put_str(va: u64, bytes: &[u8]) -> Result<(), StackError> {
    for (i, &b) in bytes.iter().enumerate() {
        let pa = translate(va + i as u64).ok_or(StackError::Overflow)?;
        core::ptr::write_volatile(pa as *mut u8, b);
    }
    let pa = translate(va + bytes.len() as u64).ok_or(StackError::Overflow)?;
    core::ptr::write_volatile(pa as *mut u8, 0u8);
    Ok(())
}

/// Write a pointer-size word through the page tables.
unsafe fn put_u64(va: u64, v: u64) -> Result<(), StackError> {
    let pa = translate(va).ok_or(StackError::Overflow)?;
    core::ptr::write_volatile(pa as *mut u64, v);
    Ok(())
}

/// Map and fill the initial process stack.
///
/// # Safety
/// Must run at EL1 with the MMU up; the caller owns the address space (call
/// [`crate::mm::vma::reset`] first for a fresh window).
pub unsafe fn build(req: &StackRequest) -> Result<StackLayout, StackError> {
    let argc = req.argv.len();
    let envc = req.envp.len();
    let applec = req.apple.len();
    if argc > MAX_VEC || envc > MAX_VEC || applec >= MAX_VEC {
        return Err(StackError::Overflow);
    }
    let (base, top) = geometry(req.stack_pages);
    let pages = ((top - base) / PAGE_SIZE as u64) as usize;

    // 1. Map zeroed EL0 read/write stack pages.
    for i in 0..pages {
        let va = base + (i * PAGE_SIZE) as u64;
        let pa = alloc_pages(1).ok_or(StackError::OutOfMemory)?;
        if !map_user_page_at(va, pa, Attributes::USER_RW) {
            return Err(StackError::OutOfMemory);
        }
    }
    if !vma::insert(Vma::new(base, top, 1 | 2, VmaKind::Stack, "stack")) {
        return Err(StackError::OutOfMemory);
    }

    // 2. Size the string area: keyed path first, then padding to a pointer
    //    boundary, then argv strings, env strings and the remaining apple keys.
    let apple_total = applec + 1; // apple[0] is the keyed executable path

    let exec_area = EXECUTABLE_PATH_KEY.len() as u64 + cstr_len(req.exec_path.as_bytes());
    let argv_bytes: u64 = req.argv[..argc].iter().map(|s| cstr_len(s.as_bytes())).sum();
    let envp_bytes: u64 = req.envp[..envc].iter().map(|s| cstr_len(s.as_bytes())).sum();
    let apple_bytes: u64 = req.apple[..applec].iter().map(|s| cstr_len(s.as_bytes())).sum();
    let padded_exec = align8(exec_area);
    let strings_size = align8(padded_exec + argv_bytes + envp_bytes + apple_bytes);

    let vector_slots =
        (argc as u64 + envc as u64 + apple_total as u64 + 3) * core::mem::size_of::<u64>() as u64;
    let mh_slot_bytes = if req.main_mach_header.is_some() { 8 } else { 0 };
    // Pad the string area above the vectors, not between the launch words.
    // This keeps header/argc/argv contiguous while satisfying AArch64 SP
    // alignment for either vector-count parity.
    let stack_words_size = vector_slots + 8 + mh_slot_bytes;
    let unaligned = RESERVED_TOP_BYTES + strings_size + stack_words_size;
    let area_size = strings_size + ((16 - unaligned % 16) % 16);
    let need = RESERVED_TOP_BYTES + area_size + stack_words_size;
    if base + need > top {
        return Err(StackError::Overflow);
    }

    // 3. Place the string area directly below the reserved area.
    let data_top = top - RESERVED_TOP_BYTES;
    let area_start = data_top - area_size;
    let exec_keyed_va = area_start;

    // The keyed path is one string: "executable_path=" + path.
    let mut keyed = [0u8; 512];
    let key = EXECUTABLE_PATH_KEY.as_bytes();
    if key.len() + req.exec_path.len() + 1 > keyed.len() {
        return Err(StackError::Overflow);
    }
    keyed[..key.len()].copy_from_slice(key);
    keyed[key.len()..key.len() + req.exec_path.len()].copy_from_slice(req.exec_path.as_bytes());
    put_str(exec_keyed_va, &keyed[..key.len() + req.exec_path.len()])?;

    let mut cursor = area_start + padded_exec;
    let mut argv_vas = [0u64; MAX_VEC];
    for i in 0..argc {
        argv_vas[i] = cursor;
        put_str(cursor, req.argv[i].as_bytes())?;
        cursor += cstr_len(req.argv[i].as_bytes());
    }
    let mut envp_vas = [0u64; MAX_VEC];
    for i in 0..envc {
        envp_vas[i] = cursor;
        put_str(cursor, req.envp[i].as_bytes())?;
        cursor += cstr_len(req.envp[i].as_bytes());
    }
    let mut apple_vas = [0u64; MAX_VEC];
    for i in 0..applec {
        apple_vas[i] = cursor;
        put_str(cursor, req.apple[i].as_bytes())?;
        cursor += cstr_len(req.apple[i].as_bytes());
    }

    // 4. Pointer area directly below the strings:
    //    argv[], NULL, envp[], NULL, apple[], NULL.
    let eight = core::mem::size_of::<u64>() as u64;
    let argv_ptr = data_top - area_size - vector_slots;
    let envp_ptr = argv_ptr + (argc as u64 + 1) * eight;
    let apple_ptr = envp_ptr + (envc as u64 + 1) * eight;
    for i in 0..argc {
        put_u64(argv_ptr + i as u64 * eight, argv_vas[i])?;
    }
    put_u64(argv_ptr + argc as u64 * eight, 0)?; // argv NULL
    for i in 0..envc {
        put_u64(envp_ptr + i as u64 * eight, envp_vas[i])?;
    }
    put_u64(envp_ptr + envc as u64 * eight, 0)?; // envp NULL
    put_u64(apple_ptr, exec_keyed_va)?; // apple[0] = keyed executable path
    for i in 0..applec {
        put_u64(apple_ptr + (i as u64 + 1) * eight, apple_vas[i])?;
    }
    put_u64(apple_ptr + apple_total as u64 * eight, 0)?; // apple NULL

    // 5. The argc slot, then the main image's mach_header slot below it.
    let argc_slot = argv_ptr - 8;
    let pa = translate(argc_slot).ok_or(StackError::Overflow)?;
    // argc is a 32-bit value in the low half of the pointer-size slot.
    core::ptr::write_volatile(pa as *mut u32, argc as u32);

    let (sp, mh_slot) = match req.main_mach_header {
        Some(mh) => {
            let slot_va = argc_slot - 8;
            put_u64(slot_va, mh)?;
            (slot_va, slot_va)
        }
        None => (argc_slot, 0),
    };

    Ok(StackLayout {
        sp,
        argc: argc as u64,
        argv: argv_ptr,
        envp: envp_ptr,
        apple: apple_ptr,
        mach_header_slot: mh_slot,
        argc_slot,
        exec_path_string: exec_keyed_va,
        arg_bytes: (area_start + area_size) - argc_slot,
        base,
        top,
        pages,
    })
}
