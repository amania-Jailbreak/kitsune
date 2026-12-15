//! User-space image loader and process entry.
//!
//! Loads a multi-segment Mach-O `MH_EXECUTE` (CPU_TYPE_ARM64) image into the
//! user virtual window (TTBR0), applies `LC_DYLD_CHAINED_FIXUPS` relocations,
//! builds the initial process stack per the `initial_process_stack` layout in
//! `specs/macho_loader.jsonl`, and drops to EL0 via `enter_user`.
//!
//! Segment handling (`segment_mapping` in `macho_loader.jsonl`):
//!
//! ```text
//! __PAGEZERO    ---   guard range, filesize=0, nothing mapped
//! __TEXT        r-x   code + rodata, LC_MAIN entry base
//! __DATA_CONST  rw-   const data; becomes r-- after relocation (SG_READ_ONLY)
//! __DATA        rw-   mutable data; filesize < vmsize => .bss is zero-filled
//! __LINKEDIT    r--   chained fixups, symbol/import tables
//! ```
//!
//! All segments are placed at `vmaddr + slide`, where `slide` is chosen so that
//! `__TEXT` lands on a page-aligned address inside the user window (ASLR).
//!
//! Stack layout (from spec, high -> low):
//!   16B pad
//!   STRING AREA (argv+env strings, NUL-sep)
//!   PATH AREA (exec_path)
//!   0 (applev NULL)
//!   applev[n..1]
//!   applev[0]=exec_path ptr
//!   0 (envp NULL)
//!   envp[n..0]
//!   0 (argv NULL)
//!   argv[argc-1..0]
//!   argc (8B slot)  <-- SP points here
//!
//! `sp` is 16-byte aligned; pointer arrays 8-byte aligned.
//!
//! Licence: MIT OR Apache-2.0.

pub mod stubs;

use crate::abi::constants::*;
use crate::abi::structs::SegmentCommand64;
use crate::macho::fixups::{self, FixupStats};
use crate::macho::{MachOImage, ParseError};
use crate::mm::desc::{Attributes, PAGE_SIZE};
use crate::mm::paging::{alloc_pages, flush_tlb, map_user_page_at, translate};
use crate::mm::vm::{self, PROT_READ};
use crate::mm::vma::{self, Vma, VmaKind};
use crate::mm::paging::{USER_BASE, USER_END};

/// Maximum argv/envp entries supported by the initial stack builder.
const MAX_VEC: usize = 16;
/// Maximum number of load-command segments we place.
pub const MAX_SEGMENTS: usize = 8;
/// Number of ASLR slots for the image base (each 16 MiB).
const MAX_IMAGE_SLOTS: u64 = 0x30;
/// ASLR granularity.
const SLIDE_GRANULE: u64 = 0x10_0000;
/// Pages of initial user stack when `LC_MAIN.stacksize` is 0.
const DEFAULT_STACK_PAGES: usize = 4;

/// Result of a load attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    Parse(ParseError),
    NoEntry,
    NoText,
    BadAddr,
    OutOfMemory,
    NotExecute,
    TooManySegments,
    Fixups(fixups::FixupError),
    SegmentData,
}

impl From<ParseError> for LoadError {
    fn from(e: ParseError) -> Self {
        LoadError::Parse(e)
    }
}

/// A loaded user process ready to run.
pub struct LoadedImage {
    /// ASLR slide applied to every `vmaddr`.
    pub slide: u64,
    /// Runtime address of the mach header.
    pub image_base: u64,
    pub entry: u64,
    pub user_sp: u64,
    pub argc: u64,
    pub argv: u64,
    pub envp: u64,
    pub segments: usize,
    pub mapped_pages: usize,
    pub fixups: FixupStats,
}

fn page_align_down(v: u64) -> u64 {
    v & !(PAGE_SIZE as u64 - 1)
}
fn page_align_up(v: u64) -> u64 {
    (v + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1)
}

/// Map one segment at `vmaddr + slide`, copying its file-backed prefix and
/// zero-filling the rest (`filesize..vmsize`, e.g. `.bss`).
///
/// # Safety
/// Must run at EL1 with the MMU up.
unsafe fn map_segment(
    seg: &SegmentCommand64,
    file_data: &[u8],
    slide: u64,
    mapped: &mut usize,
) -> Result<u64, LoadError> {
    let va_start = seg.vmaddr.wrapping_add(slide);
    let start = page_align_down(va_start);
    let end = page_align_up(va_start + seg.vmsize);
    if start < USER_BASE || end > USER_END || end <= start {
        return Err(LoadError::BadAddr);
    }
    let attrs = vm::attrs_from_prot(seg.initprot);
    let file_end = va_start.saturating_add(seg.filesize);

    let mut va = start;
    while va < end {
        let pa = match alloc_pages(1) {
            Some(p) => p,
            None => return Err(LoadError::OutOfMemory),
        };
        // Copy the part of this page that is backed by the file image.
        let lo = core::cmp::max(va, va_start);
        let hi = core::cmp::min(va + PAGE_SIZE as u64, file_end);
        if lo < hi {
            let src_off = (lo - va_start) as usize;
            let dst_off = (lo - va) as usize;
            let n = (hi - lo) as usize;
            if src_off + n > file_data.len() {
                return Err(LoadError::SegmentData);
            }
            core::ptr::copy_nonoverlapping(
                file_data.as_ptr().add(src_off),
                (pa + dst_off as u64) as *mut u8,
                n,
            );
        }
        if !map_user_page_at(va, pa, attrs) {
            return Err(LoadError::OutOfMemory);
        }
        *mapped += 1;
        va += PAGE_SIZE as u64;
    }

    if !vma::insert(Vma::new(
        start,
        end,
        seg.initprot,
        VmaKind::Segment,
        seg.name(),
    )) {
        return Err(LoadError::OutOfMemory);
    }
    Ok(start)
}

/// Bind an import name to a kernel-provided user stub, logging the resolution so
/// the boot transcript shows what the relocation pass did.
fn bind_symbol(name: &str) -> Option<u64> {
    match stubs::lookup(name) {
        Some(addr) => {
            crate::println!("> exec: bind {} -> {:#x} (user stub)", name, addr);
            Some(addr)
        }
        None => {
            crate::println!(
                "> exec: bind {} -> {:#x} (unresolved, fallback handler)",
                name,
                stubs::unresolved()
            );
            None
        }
    }
}

/// Choose the image base for ASLR.
///
/// `preferred_base` is the lowest non-guard `vmaddr`; the returned slide puts
/// that segment at a page-aligned, 16 MiB-granular address inside the window.
fn choose_slide(preferred_base: u64, span: u64) -> u64 {
    let entropy = crate::arch::cpu::cntpct_el0();
    let max_slot = {
        let mut slot = MAX_IMAGE_SLOTS;
        // Keep the image below the stub page / stack area.
        while slot > 0 && USER_BASE + slot * SLIDE_GRANULE + span > stubs::STUB_BASE {
            slot -= 1;
        }
        slot.max(1)
    };
    let slot_index = (entropy / 4096) % max_slot;
    let base = USER_BASE + slot_index * SLIDE_GRANULE;
    base.wrapping_sub(preferred_base)
}

/// Load a Mach-O image into user space at an ASLR-chosen base, relocate it and
/// build its initial stack.
///
/// # Safety
/// Must run at EL1 after `mm::init_mmu` with TTBR0 active.
pub unsafe fn load(
    image: &[u8],
    argv: &[&str],
    envp: &[&str],
) -> Result<LoadedImage, LoadError> {
    load_at(image, argv, envp, None)
}

/// Load a Mach-O image at an explicit base address (`Some`) or at an
/// ASLR-chosen one (`None`).
///
/// Any in-window base works: the slide is `base - __TEXT.vmaddr`, so every
/// segment, the entry point and both rebase formats follow the chosen load
/// address.
///
/// # Safety
/// Must run at EL1 after `mm::init_mmu` with TTBR0 active.
pub unsafe fn load_at(
    image: &[u8],
    argv: &[&str],
    envp: &[&str],
    fixed_base: Option<u64>,
) -> Result<LoadedImage, LoadError> {
    let macho = MachOImage::parse(image)?;
    if macho.header.filetype != MH_EXECUTE {
        return Err(LoadError::NotExecute);
    }

    // Fresh address space bookkeeping for the new image.
    vma::reset();

    // ---- collect the segments ----
    let mut segs: [Option<(SegmentCommand64, &[u8])>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
    let mut nsegs = 0usize;
    for (seg, data) in macho.iter_segments() {
        if nsegs >= MAX_SEGMENTS {
            return Err(LoadError::TooManySegments);
        }
        segs[nsegs] = Some((seg, data));
        nsegs += 1;
    }

    // ---- pick the ASLR slide ----
    let mut preferred_base = 0u64;
    let mut image_top = 0u64;
    let mut saw_text = false;
    for s in segs[..nsegs].iter().flatten() {
        let (seg, _) = *s;
        if seg.name() == "__TEXT" {
            saw_text = true;
        }
        let is_guard = seg.filesize == 0 && seg.initprot == 0;
        if is_guard {
            continue;
        }
        if preferred_base == 0 || seg.vmaddr < preferred_base {
            preferred_base = seg.vmaddr;
        }
        image_top = core::cmp::max(image_top, seg.vmaddr + seg.vmsize);
    }
    if !saw_text {
        return Err(LoadError::NoText);
    }
    if preferred_base == 0 || image_top <= preferred_base {
        return Err(LoadError::BadAddr);
    }
    let span = page_align_up(image_top - preferred_base);
    let image_base = match fixed_base {
        Some(b) => {
            if b % PAGE_SIZE as u64 != 0 || b < USER_BASE || b + span > USER_END {
                return Err(LoadError::BadAddr);
            }
            b
        }
        None => preferred_base.wrapping_add(choose_slide(preferred_base, span)),
    };
    let slide = image_base.wrapping_sub(preferred_base);

    // ---- map every segment ----
    let mut mapped = 0usize;
    for s in segs[..nsegs].iter().flatten() {
        let (seg, data) = *s;
        let is_guard = seg.filesize == 0 && seg.initprot == 0;
        if is_guard {
            crate::println!(
                "> exec: {:<14} vmaddr 0x{:x}..0x{:x} guard (reserved, not mapped)",
                seg.name(),
                seg.vmaddr,
                seg.vmaddr.wrapping_add(seg.vmsize)
            );
            continue;
        }
        if seg.vmsize == 0 {
            continue;
        }
        let start = map_segment(&seg, data, slide, &mut mapped)?;
        crate::println!(
            "> exec: {:<14} [0x{:08x}..0x{:08x}) {}{}{} file={:#x}+{:#x}{}",
            seg.name(),
            start,
            page_align_up(seg.vmaddr + slide + seg.vmsize),
            if seg.initprot & VM_PROT_READ != 0 { 'r' } else { '-' },
            if seg.initprot & VM_PROT_WRITE != 0 { 'w' } else { '-' },
            if seg.initprot & VM_PROT_EXECUTE != 0 { 'x' } else { '-' },
            seg.fileoff,
            seg.filesize,
            if seg.vmsize > seg.filesize { " (bss zero-filled)" } else { "" }
        );
    }

    // ---- syscall stub page ----
    let stub_pages = stubs::install();
    crate::println!(
        "> exec: stubs          [0x{:08x}..0x{:08x}) r-x ({} page, {} symbol(s))",
        stubs::STUB_BASE,
        stubs::STUB_BASE + stubs::STUB_SIZE,
        stub_pages,
        stubs::SYMBOLS.len()
    );

    // ---- chained fixups ----
    let mut stats = FixupStats::default();
    if let Some(lc) = macho.chained_fixups() {
        let linkedit = macho.find_segment("__LINKEDIT").ok_or(LoadError::BadAddr)?;
        let blob_off = linkedit.fileoff as usize + lc.dataoff as usize;
        crate::println!(
            "> exec: LC_DYLD_CHAINED_FIXUPS at file {:#x} ({} bytes, relative to __LINKEDIT.fileoff={:#x})",
            blob_off,
            lc.datasize,
            linkedit.fileoff
        );
        stats = fixups::apply(
            image,
            blob_off,
            lc.datasize as usize,
            image_base,
            slide,
            bind_symbol,
        )
        .map_err(LoadError::Fixups)?;
        crate::println!(
            "> exec: fixups applied: {} page chain(s), {} rebase(s), {} bind(s), {} unresolved",
            stats.chains,
            stats.rebases,
            stats.binds,
            stats.unresolved
        );
    } else {
        crate::println!("> exec: no LC_DYLD_CHAINED_FIXUPS (static image)");
    }

    // ---- write-protect the relocated constant data ----
    for s in segs[..nsegs].iter().flatten() {
        let (seg, _) = *s;
        let readonly_after_reloc =
            seg.name() == "__DATA_CONST" || seg.flags & SG_READ_ONLY != 0;
        if !readonly_after_reloc || seg.vmsize == 0 {
            continue;
        }
        let va = page_align_down(seg.vmaddr + slide);
        let len = page_align_up(seg.vmaddr + slide + seg.vmsize) - va;
        match vm::protect(va, len, PROT_READ) {
            Ok(()) => crate::println!(
                "> exec: {} -> r-- after relocation [0x{:08x}..0x{:08x})",
                seg.name(),
                va,
                va + len
            ),
            Err(e) => crate::println!("> exec: {} mprotect failed (errno={})", seg.name(), e),
        }
    }

    // ---- entry point ----
    let entry = macho.entry_vmaddr().ok_or(LoadError::NoEntry)?.wrapping_add(slide);
    if entry < USER_BASE || entry >= USER_END {
        return Err(LoadError::BadAddr);
    }
    if translate(entry & !(PAGE_SIZE as u64 - 1)).is_none() {
        return Err(LoadError::BadAddr);
    }

    // ---- initial stack ----
    let stacksize = macho.entry_point().map(|e| e.stacksize).unwrap_or(0);
    let stack_pages = if stacksize == 0 {
        DEFAULT_STACK_PAGES
    } else {
        ((stacksize as usize) / PAGE_SIZE).max(1)
    };
    let (user_sp, argc, argv_ptr, envp_ptr) = build_initial_stack(argv, envp, "kitsune-test", stack_pages)?;

    flush_tlb();
    Ok(LoadedImage {
        slide,
        image_base,
        entry,
        user_sp,
        argc,
        argv: argv_ptr,
        envp: envp_ptr,
        segments: nsegs,
        mapped_pages: mapped + stub_pages,
        fixups: stats,
    })
}

/// Lay out the initial process stack in the user window.
///
/// Returns `(sp, argc, argv_ptr, envp_ptr)` where `sp` points at the `argc`
/// slot and is 16-byte aligned.
unsafe fn build_initial_stack(
    argv: &[&str],
    envp: &[&str],
    exec_path: &str,
    stack_pages: usize,
) -> Result<(u64, u64, u64, u64), LoadError> {
    let stack_top = USER_END; // exclusive upper bound of the user window
    let stack_base = stack_top - (stack_pages * PAGE_SIZE) as u64;

    // 1. Map zeroed, EL0 read/write stack pages.
    for i in 0..stack_pages {
        let va = stack_base + (i * PAGE_SIZE) as u64;
        let pa = alloc_pages(1).ok_or(LoadError::OutOfMemory)?;
        if !map_user_page_at(va, pa, Attributes::USER_RW) {
            return Err(LoadError::OutOfMemory);
        }
    }
    if !vma::insert(Vma::new(
        stack_base,
        stack_top,
        1 | 2,
        VmaKind::Stack,
        "stack",
    )) {
        return Err(LoadError::OutOfMemory);
    }

    // Write helpers that go through the translation tables (the kernel stack has
    // no room for a 4 KiB scratch buffer).
    unsafe fn put(va: u64, bytes: &[u8]) -> Option<()> {
        let pa = crate::mm::paging::translate(va)?;
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), pa as *mut u8, bytes.len());
        Some(())
    }

    // Grow downward from the top of the window.
    let mut cur = stack_top - 16; // 16-byte alignment headroom at the very top

    let push_str = |cur: &mut u64, s: &str| -> Option<u64> {
        *cur -= s.len() as u64 + 1;
        let va = *cur;
        put(va, s.as_bytes())?;
        put(va + s.len() as u64, &[0u8])?;
        Some(va)
    };
    let push_u64 = |cur: &mut u64, v: u64| -> Option<u64> {
        *cur -= 8;
        let va = *cur;
        put(va, &v.to_le_bytes())?;
        Some(va)
    };
    let oom = || LoadError::OutOfMemory;

    // ---- string area (highest addresses) ----
    let exec_path_va = push_str(&mut cur, exec_path).ok_or_else(oom)?;
    cur &= !7;
    let mut envp_vas = [0u64; MAX_VEC];
    let envc = envp.len().min(MAX_VEC);
    for i in 0..envc {
        envp_vas[i] = push_str(&mut cur, envp[i]).ok_or_else(oom)?;
    }
    cur &= !7;
    let mut argv_vas = [0u64; MAX_VEC];
    let argc = argv.len().min(MAX_VEC);
    for i in 0..argc {
        argv_vas[i] = push_str(&mut cur, argv[i]).ok_or_else(oom)?;
    }
    cur &= !7;

    // ---- apple[] + NULL (applev[0] = exec_path) ----
    push_u64(&mut cur, 0).ok_or_else(oom)?;
    push_u64(&mut cur, exec_path_va).ok_or_else(oom)?;
    // ---- envp[] + NULL ----
    push_u64(&mut cur, 0).ok_or_else(oom)?;
    for i in (0..envc).rev() {
        push_u64(&mut cur, envp_vas[i]).ok_or_else(oom)?;
    }
    // ---- argv[] + NULL ----
    push_u64(&mut cur, 0).ok_or_else(oom)?;
    for i in (0..argc).rev() {
        push_u64(&mut cur, argv_vas[i]).ok_or_else(oom)?;
    }

    // ---- argc slot: SP points here and is 16-byte aligned ----
    while (cur - 8) & 0xF != 0 {
        cur -= 1;
        put(cur, &[0u8]).ok_or_else(oom)?;
    }
    let sp = push_u64(&mut cur, argc as u64).ok_or_else(oom)?;

    // Pointer values: argv[0] sits immediately above the argc slot.
    let argv_ptr = sp + 8;
    // envp[0] follows argv[] plus its NULL terminator.
    let envp_ptr = argv_ptr + argc as u64 * 8 + 8;

    Ok((sp, argc as u64, argv_ptr, envp_ptr))
}

// ---------------------------------------------------------------------------
// Embedded test program
// ---------------------------------------------------------------------------

/// The arm64 Mach-O test binary generated by `build.rs`.
///
/// It is a positional-independent `MH_EXECUTE` with `__PAGEZERO`, `__TEXT`,
/// `__DATA_CONST`, `__DATA` and `__LINKEDIT`, and it carries an
/// `LC_DYLD_CHAINED_FIXUPS` blob with rebases in two pointer formats and binds
/// for `_write` and `_strlen`. At EL0 it:
///
///   1. reads the rebased message pointer out of `__DATA_CONST`,
///   2. calls the bound `_strlen` stub,
///   3. `mmap`s anonymous memory and copies the message into it,
///   4. copies it on into the `__DATA` bss buffer reached through the
///      `DYLD_CHAINED_PTR_64_OFFSET` rebase, and compares the two,
///   5. writes the message with the bound `_write` stub,
///   6. `mprotect`s the mapping read-only,
///   7. `exit(0)`.
pub static TEST_PROG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/test_prog.bin"));

/// The exit status the embedded test program passes to `exit(1)` on success.
pub const TEST_EXIT_CODE: i32 = 0;

/// Load and run the embedded test Mach-O program at EL0.
///
/// Returns the user exit status once the program calls `exit`.
///
/// The `enter_user` trampoline saves the kernel stack/PC; when `exit` fires the
/// exception vector unwinds back to `user_return_resume`, which returns to this
/// function.
///
/// # Safety
/// Must run at EL1 after MMU init; no other user context may be active.
pub unsafe fn run_test_program(fixed_base: Option<u64>) -> (i32, Option<LoadedImage>) {
    let argv = ["test-prog"];
    let envp = ["KITSUNE=1"];

    let img = match load_at(TEST_PROG, &argv, &envp, fixed_base) {
        Ok(i) => i,
        Err(e) => {
            crate::println!("> exec: load FAILED: {:?}", e);
            crate::drivers::uart::flush();
            return (-1, None);
        }
    };

    crate::println!(
        "> exec: slide={} (0x{:x}) image_base={:#x} segments={} pages={}",
        img.slide as i64,
        img.slide,
        img.image_base,
        img.segments,
        img.mapped_pages
    );
    crate::println!(
        "> exec: launching EL0 program (entry={:#x}, sp={:#x}, argc={}, argv={:#x}, envp={:#x})",
        img.entry,
        img.user_sp,
        img.argc,
        img.argv,
        img.envp
    );
    crate::println!("---------------------------------------------");
    crate::drivers::uart::flush();

    // Clear any stale exit request, then drop to EL0. Control returns here
    // (via the vector longjmp) once the program calls exit().
    crate::arch::clear_exit_request();
    crate::arch::run_user(img.entry, img.user_sp, img.argc, img.argv, img.envp);

    let status = core::ptr::read_volatile(
        core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32,
    ) as i32;
    (status, Some(img))
}

/// Print the region table for the loaded image (diagnostics).
pub fn describe_regions() {
    vma::describe();
}
