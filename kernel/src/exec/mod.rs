//! User-space image loader and process entry.
//!
//! Loads a multi-segment Mach-O `MH_EXECUTE` (CPU_TYPE_ARM64) image into the
//! 48-bit TTBR0 user window (see `mm::paging::USER_BASE`), applies
//! `LC_DYLD_CHAINED_FIXUPS` relocations, builds the initial process stack per the
//! `initial_process_stack` layout in `specs/macho_loader.jsonl`, and drops to EL0
//! via `enter_user`.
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
//! Stack layout (from spec, high -> low): see [`stack`], which is the single
//! implementation of `initial_stack_layout` / `exec_stack_build`. Only pointer
//! size (8-byte) alignment is guaranteed.
//!
//! Milestone 3A adds the dynamic-linker path: the main image is mapped at
//! [`MAIN_BASE`], `/usr/lib/dyld` at [`dyld::DYLD_BASE`], and control passes to
//! dyld's `LC_UNIXTHREAD` entry with the `dyld_runtime_abi.jsonl` stack
//! (`exec::stack`). Chained fixups are *not* applied for that path: the
//! dynamic linker owns relocation once it runs, so the kernel only inspects and
//! reports the blob.
//!
//! Milestone 3B maps the same layout inside the full 48-bit window: the commpage
//! page at its fixed address (`mm::commpage`), `__PAGEZERO` as a frame-less guard
//! region, the stack at `USRSTACK64`, and the anonymous region from
//! `vma::USER_ANON_BASE` upwards ([`milestone3b`]). [`release_address_space`]
//! hands every user frame and every page table back to the pool.
//!
//! Licence: MIT OR Apache-2.0.

pub mod dyld;
pub mod images;
pub mod m1_run;
pub mod milestone3b;
pub mod page_zero_run;
pub mod pauth_lr_run;
pub mod payload;
pub mod payload_run;
#[cfg(feature = "experimental-hfsplus-root")]
pub(crate) mod hfsplus_run;
pub mod process_image;
pub mod platform_run;
pub mod report_run;
pub mod space;
pub mod stack;
pub mod stubs;
pub mod svc_run;
mod simd_run;
pub mod undefined_run;

use crate::abi::constants::*;
use crate::abi::structs::{MachHeader64, SegmentCommand64};
use crate::macho::fixups::{self, FixupStats};
use crate::macho::{fat, MachOImage, ParseError};
use crate::mm::desc::PAGE_SIZE;
use crate::mm::paging::{alloc_pages, flush_tlb, map_user_page_at, translate};
use crate::mm::vm::{self, PROT_READ};
use crate::mm::vma::{self, Vma, VmaKind};
use crate::mm::paging::{USER_BASE, USER_END};

/// Maximum number of load-command segments we place.
pub const MAX_SEGMENTS: usize = 8;
/// Number of ASLR slots for the image base (each 16 MiB).
const MAX_IMAGE_SLOTS: u64 = 0x30;
/// ASLR granularity.
const SLIDE_GRANULE: u64 = 0x10_0000;
/// Fixed user slot of the main executable when a dynamic linker is present.
pub const MAIN_BASE: u64 = USER_BASE;

/// Result of a load attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    Parse(ParseError),
    NoEntry,
    NoText,
    BadAddr,
    GuardReservation,
    OutOfMemory,
    NotExecute,
    TooManySegments,
    Fixups(fixups::FixupError),
    SegmentData,
    Fat(fat::FatError),
    /// The image is not of the file type this load path requires.
    WrongFiletype(u32),
}

impl From<fat::FatError> for LoadError {
    fn from(e: fat::FatError) -> Self {
        LoadError::Fat(e)
    }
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

/// Segment layout of an image: where its lowest segment starts and how much
/// virtual space the non-guard segments span.
#[derive(Debug, Clone, Copy)]
pub struct ImagePlan {
    /// Lowest non-guard `vmaddr` (the image's link-time base).
    pub preferred_base: u64,
    /// One past the highest `vmaddr + vmsize`.
    pub image_top: u64,
    /// Page-aligned span of the image.
    pub span: u64,
    /// Number of `LC_SEGMENT_64` commands (guards included).
    pub segments: usize,
}

impl ImagePlan {
    /// Compute the layout, rejecting images without `__TEXT` or without any
    /// mappable segment.
    pub fn of(macho: &MachOImage) -> Result<Self, LoadError> {
        // The lowest non-guard segment is the image's link-time base. It may be
        // zero: a dynamic linker image links at `vmaddr 0`.
        let mut lowest: Option<u64> = None;
        let mut image_top = 0u64;
        let mut saw_text = false;
        let mut segments = 0usize;
        for (seg, _) in macho.iter_segments() {
            if segments >= MAX_SEGMENTS {
                return Err(LoadError::TooManySegments);
            }
            segments += 1;
            if seg.name() == "__TEXT" {
                saw_text = true;
            }
            let is_guard = seg.filesize == 0 && seg.initprot == 0;
            if is_guard {
                continue;
            }
            if lowest.map_or(true, |b| seg.vmaddr < b) {
                lowest = Some(seg.vmaddr);
            }
            image_top = core::cmp::max(image_top, seg.vmaddr.wrapping_add(seg.vmsize));
        }
        if !saw_text {
            return Err(LoadError::NoText);
        }
        let preferred_base = lowest.ok_or(LoadError::BadAddr)?;
        if image_top <= preferred_base {
            return Err(LoadError::BadAddr);
        }
        let span = page_align_up(image_top.wrapping_sub(preferred_base));
        Ok(Self {
            preferred_base,
            image_top,
            span,
            segments,
        })
    }
}

/// Map every non-guard `LC_SEGMENT_64` at `vmaddr + slide`, printing one line
/// per segment.
///
/// # Safety
/// Must run at EL1 with the MMU up and the user window free in the target range.
pub(crate) unsafe fn map_segments_at(
    macho: &MachOImage,
    slide: u64,
    mapped: &mut usize,
) -> Result<(), LoadError> {
    for (seg, data) in macho.iter_segments() {
        if seg.vmsize == 0 {
            continue;
        }
        let is_guard = seg.filesize == 0 && seg.initprot == 0;
        if is_guard {
            let start = seg.vmaddr.wrapping_add(slide);
            let end = start.checked_add(seg.vmsize).ok_or(LoadError::BadAddr)?;
            // The segment may not start execution without the reservation
            // required by page_zero_contract/address_zero_inaccessible.
            if !vma::insert(Vma::new(start, end, 0, VmaKind::Guard, seg.name())) {
                crate::println!(
                    "> exec: {:<14} guard reservation failed at 0x{:x}..0x{:x}",
                    seg.name(), start, end
                );
                return Err(LoadError::GuardReservation);
            }
            crate::println!(
                "> exec: {:<14} vmaddr 0x{:x}..0x{:x} guard (reserved, no frame)",
                seg.name(), start, end
            );
            continue;
        }
        let start = map_segment(&seg, data, slide, mapped)?;
        crate::println!(
            "> exec: {:<14} [0x{:08x}..0x{:08x}) {}{}{} file={:#x}+{:#x}{}",
            seg.name(),
            start,
            page_align_up(seg.vmaddr.wrapping_add(slide).wrapping_add(seg.vmsize)),
            if seg.initprot & VM_PROT_READ != 0 { 'r' } else { '-' },
            if seg.initprot & VM_PROT_WRITE != 0 { 'w' } else { '-' },
            if seg.initprot & VM_PROT_EXECUTE != 0 { 'x' } else { '-' },
            seg.fileoff,
            seg.filesize,
            if seg.vmsize > seg.filesize { " (bss zero-filled)" } else { "" }
        );
    }
    Ok(())
}

/// An image mapped into the user window, without any stack or relocation work.
#[derive(Clone, Copy)]
pub struct MappedImage {
    pub header: MachHeader64,
    /// Runtime address of the mach header (`__TEXT` start).
    pub image_base: u64,
    pub slide: u64,
    /// Entry point: `LC_MAIN` (`__TEXT.vmaddr + entryoff`) or `LC_UNIXTHREAD`.
    pub entry: u64,
    pub segments: usize,
    pub pages: usize,
    pub filetype: u32,
    /// Page-aligned virtual span of the image from `image_base`.
    pub span: u64,
}

/// Parse a thin or fat Mach-O (`fat.rs` slice selection) and map it at
/// `image_base`, which must be page-aligned inside the user window.
///
/// This is the shared front half of both load paths: the Milestone 2C program
/// loader continues with fixups/stack, while the dynamic-linker path hands the
/// rest to `/usr/lib/dyld`.
///
/// # Safety
/// Must run at EL1 with the MMU up; the caller owns the address-space
/// bookkeeping ([`vma::reset`] for a fresh window).
pub unsafe fn map_image_only(bytes: &[u8], image_base: u64) -> Result<MappedImage, LoadError> {
    let selected = fat::select_arm64_image(bytes)?;
    let macho = MachOImage::parse(selected.bytes)?;
    let plan = ImagePlan::of(&macho)?;
    if image_base % PAGE_SIZE as u64 != 0
        || image_base < USER_BASE
        || image_base.saturating_add(plan.span) > USER_END
    {
        return Err(LoadError::BadAddr);
    }
    let slide = image_base.wrapping_sub(plan.preferred_base);
    images::set_slice_offset(selected.slice.map(|s| s.offset).unwrap_or(0));
    let mut mapped = 0usize;
    map_segments_at(&macho, slide, &mut mapped)?;
    let entry = macho
        .entry_vmaddr_any()
        .ok_or(LoadError::NoEntry)?
        .wrapping_add(slide);
    images::register(&macho, image_base, plan.span);
    Ok(MappedImage {
        header: macho.header,
        image_base,
        slide,
        entry,
        segments: plan.segments,
        pages: mapped,
        filetype: macho.header.filetype,
        span: plan.span,
    })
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

    // An image switch releases the previous user address space first: its
    // frames, its page tables and its VMA bookkeeping.
    release_address_space();

    // ---- segment layout + ASLR slide ----
    let plan = ImagePlan::of(&macho)?;
    let nsegs = plan.segments;
    let image_base = match fixed_base {
        Some(b) => {
            if b % PAGE_SIZE as u64 != 0
                || b < USER_BASE
                || b.saturating_add(plan.span) > USER_END
            {
                return Err(LoadError::BadAddr);
            }
            b
        }
        None => plan
            .preferred_base
            .wrapping_add(choose_slide(plan.preferred_base, plan.span)),
    };
    let slide = image_base.wrapping_sub(plan.preferred_base);
    images::register(&macho, image_base, plan.span);

    // ---- map every segment ----
    let mut mapped = 0usize;
    map_segments_at(&macho, slide, &mut mapped)?;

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
    for (seg, _) in macho.iter_segments() {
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
        stack::DEFAULT_STACK_PAGES
    } else {
        ((stacksize as usize) / PAGE_SIZE).max(1)
    };
    let exec_path = "kitsune-test";
    let layout = stack::build(&stack::StackRequest {
        argv,
        envp,
        apple: &[],
        exec_path,
        main_mach_header: None,
        stack_pages,
    })
    .map_err(|_| LoadError::OutOfMemory)?;

    flush_tlb();
    Ok(LoadedImage {
        slide,
        image_base,
        entry,
        user_sp: layout.sp,
        argc: layout.argc,
        argv: layout.argv,
        envp: layout.envp,
        segments: nsegs,
        mapped_pages: mapped + stub_pages,
        fixups: stats,
    })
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
    crate::arch::run_user(img.entry, img.user_sp, img.argc, img.argv, img.envp, 0);

    let status = core::ptr::read_volatile(
        core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32,
    ) as i32;
    (status, Some(img))
}

/// Print the region table for the loaded image (diagnostics).
pub fn describe_regions() {
    vma::describe();
}

/// Tear the current user address space down: every EL0 leaf frame in
/// `[USER_BASE, USER_END)`, every page table that becomes empty, and all VMA and
/// image bookkeeping.
///
/// Returns `(frames released, page tables released)`. Kernel mappings (RAM, the
/// UART, the module and heap windows) are untouched.
///
/// # Safety
/// Requires the MMU to be up; no user context may be running.
pub unsafe fn release_address_space() -> (usize, usize) {
    let released = crate::mm::paging::release_user_space();
    vma::reset();
    images::reset();
    // The page that contains address 0 is reserved again for the address space that
    // follows: `page_zero_contract/address_zero_inaccessible`, duty "reserve, do
    // not map" and "the guard is present before the program's first instruction".
    // Nothing is mapped here and no frame is taken; the range is recorded so the
    // placement search cannot hand it out.
    let _ = crate::mm::page_zero::reserve();
    // The shared region of a fresh address space is not mapped either: an image
    // configures it when it needs it, and this kernel carries no shared cache
    // (`shared_region_contract/degradation`: the query answers 22 and maps nothing).
    crate::mm::shared_region::reset();
    released
}
