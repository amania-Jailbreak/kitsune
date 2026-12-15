//! User-space image loader and process entry.
//!
//! Loads a Mach-O `MH_EXECUTE` (CPU_TYPE_ARM64) image into the user virtual
//! window (TTBR0), builds the initial process stack per the `initial_process_stack`
//! layout in `specs/macho_loader.jsonl`, and drops to EL0 via `enter_user`.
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

use crate::abi::constants::{VM_PROT_EXECUTE, VM_PROT_WRITE};
use crate::abi::structs::SegmentCommand64;
use crate::macho::{MachOImage, ParseError};
use crate::mm::desc::{Attributes, PAGE_SIZE};
use crate::mm::paging::{map_user_page, USER_BASE, USER_END};

/// Maximum argv/envp entries supported by the initial stack builder.
const MAX_VEC: usize = 16;

/// Result of a load attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    Parse(ParseError),
    NoEntry,
    NoText,
    BadAddr,
    OutOfMemory,
    NotExecute,
}

impl From<ParseError> for LoadError {
    fn from(e: ParseError) -> Self {
        LoadError::Parse(e)
    }
}

/// A loaded user process ready to run.
pub struct LoadedImage {
    pub entry: u64,
    pub user_sp: u64,
    pub argc: u64,
    pub argv: u64,
    pub envp: u64,
    pub mapped_pages: usize,
}

/// Choose mapping attributes from Mach-O protection bits.
fn attrs_for(initprot: i32) -> Attributes {
    let w = initprot & VM_PROT_WRITE != 0;
    let x = initprot & VM_PROT_EXECUTE != 0;
    // Choose the base permission, then override the execute bits from the
    // Mach-O protection so an RX segment is truly executable at EL0.
    let mut a = if w { Attributes::USER_RW } else { Attributes::USER_RO };
    a.uxn = !x;   // EL0 execute only if the segment is executable
    a.pxn = true; // never allow the kernel to execute user pages
    a
}

fn page_align_down(v: u64) -> u64 {
    v & !(PAGE_SIZE as u64 - 1)
}
fn page_align_up(v: u64) -> u64 {
    (v + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1)
}

/// Map a segment range `[vmaddr, vmaddr+vmsize)` and copy `file_data` into it.
/// `file_data` corresponds to `[vmaddr, vmaddr+filesize)` (the file-backed
/// portion); the remainder (`filesize..vmsize`, e.g. .bss) is zero-filled.
unsafe fn map_segment(
    seg: &SegmentCommand64,
    file_data: &[u8],
    mapped: &mut usize,
) -> Result<(), LoadError> {
    if seg.vmsize == 0 {
        return Ok(());
    }
    // Reject segments we cannot place (e.g. __PAGEZERO at 0).
    if seg.filesize == 0 && seg.initprot == 0 {
        // __PAGEZERO guard: skip (no pages).
        return Ok(());
    }
    let start = page_align_down(seg.vmaddr);
    let end = page_align_up(seg.vmaddr + seg.vmsize);
    if start < USER_BASE || end > USER_END {
        return Err(LoadError::BadAddr);
    }
    let attrs = attrs_for(seg.initprot);

    let mut va = start;
    while va < end {
        // Bytes of this page that come from the file image.
        let page_off_in_seg = va.wrapping_sub(seg.vmaddr); // may underflow at first page
        // Compute the file slice overlapping this page.
        let mut page = [0u8; PAGE_SIZE];
        let seg_file_end = seg.filesize; // file-backed size within the segment
        // For each byte offset within the page, map to segment offset.
        // segment offset of page start relative to seg.vmaddr:
        //   seg.vmaddr may not be page-aligned; use signed math.
        let page_va = va;
        let mut i = 0usize;
        while i < PAGE_SIZE {
            let this_va = page_va + i as u64;
            if this_va >= seg.vmaddr && this_va < seg.vmaddr + seg_file_end {
                let soff = (this_va - seg.vmaddr) as usize;
                if soff < file_data.len() {
                    page[i] = file_data[soff];
                }
            }
            i += 1;
        }
        let _ = page_off_in_seg;
        if map_user_page(va, attrs, Some(&page)).is_none() {
            return Err(LoadError::OutOfMemory);
        }
        *mapped += 1;
        va += PAGE_SIZE as u64;
    }
    Ok(())
}

/// Load a Mach-O image into user space and build its initial stack.
///
/// # Safety
/// Must run at EL1 after `mm::init_mmu` with TTBR0 active.
pub unsafe fn load(image: &[u8], argv: &[&str], envp: &[&str]) -> Result<LoadedImage, LoadError> {
    let macho = MachOImage::parse(image)?;
    if macho.header.filetype != crate::abi::constants::MH_EXECUTE {
        return Err(LoadError::NotExecute);
    }

    // 1. Map every segment.
    let mut mapped = 0usize;
    let mut saw_text = false;
    for (seg, data) in macho.iter_segments() {
        if seg.name() == "__TEXT" {
            saw_text = true;
        }
        map_segment(&seg, data, &mut mapped)?;
    }
    if !saw_text {
        return Err(LoadError::NoText);
    }

    // 2. Resolve the entry point from LC_MAIN.
    let entry = macho.entry_vmaddr().ok_or(LoadError::NoEntry)?;
    if entry < USER_BASE || entry >= USER_END {
        return Err(LoadError::BadAddr);
    }

    // 3. Build the initial stack just below the top of the user window.
    let (user_sp, argc, argv_ptr, envp_ptr) =
        build_initial_stack(argv, envp, "kitsune-test")?;

    crate::mm::paging::flush_tlb();
    println!(
        "> exec: mapped {} user pages, entry={:#x}, sp={:#x}",
        mapped, entry, user_sp
    );
    Ok(LoadedImage {
        entry,
        user_sp,
        argc,
        argv: argv_ptr,
        envp: envp_ptr,
        mapped_pages: mapped,
    })
}

/// Lay out the initial process stack in the user window and return
/// `(sp, argc, argv_ptr, envp_ptr)`.
///
/// Layout (low address -> high address, matching the task requirement
/// "argc, argv[]+NULL, envp[]+NULL, apple[]+NULL, string area"):
///
///     [ argc ][ argv[0..argc] ][ NULL ][ envp[0..envc] ][ NULL ]
///     [ apple[0] ][ NULL ][ exec_path string ][ argv/env strings ... ]
///
/// SP points at the argc slot; both argc and the pointer arrays are 16/8-byte
/// aligned per `initial_process_stack` (`SP 16-byte aligned at entry`).
unsafe fn build_initial_stack(
    argv: &[&str],
    envp: &[&str],
    exec_path: &str,
) -> Result<(u64, u64, u64, u64), LoadError> {
    const STACK_PAGES: usize = 4; // 16 KiB
    let stack_top = USER_END; // exclusive upper bound of the user window
    let stack_base = stack_top - (STACK_PAGES * PAGE_SIZE) as u64;

    // 1. Map zeroed, EL0 read/write stack pages.
    for i in 0..STACK_PAGES {
        let va = stack_base + (i * PAGE_SIZE) as u64;
        if map_user_page(va, Attributes::USER_RW, None).is_none() {
            return Err(LoadError::OutOfMemory);
        }
    }

    // Write helpers that go through the translation tables (no kernel stack
    // scratch buffer: the boot stack is only 16 KiB).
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

/// The minimal arm64 Mach-O test binary, generated by `build.rs`.
///
/// It prints `"Hello from Kitsune EL0!\n"` via `write(1, …)` and then calls
/// `exit(42)`.
pub static TEST_PROG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/test_prog.bin"));

/// The exit status the embedded test program passes to `exit(2)`.
pub const TEST_EXIT_CODE: i32 = 42;

/// Load and run the embedded test Mach-O program at EL0.
///
/// Returns the user exit status once the program calls `exit`.
///
/// The `enter_user` trampoline saves the kernel stack/PC; when `exit` fires the
/// exception vector unwinds back to `user_return_resume`, which sets
/// `RESUMED` and returns to this function.
///
/// # Safety
/// Must run at EL1 after MMU init; no other user context may be active.
pub unsafe fn run_test_program() -> i32 {
    let argv = ["test-prog\0"];
    let envp = ["KITSUNE=1\0"];
    // Strip the trailing NUL we embedded for clarity when passing to the loader.
    let argv = [argv[0].trim_end_matches('\0')];
    let envp = [envp[0].trim_end_matches('\0')];

    let img = match load(TEST_PROG, &argv, &envp) {
        Ok(i) => i,
        Err(e) => {
            println!("> exec: load FAILED: {:?}", e);
            crate::drivers::uart::flush();
            return -1;
        }
    };

    println!(
        "> exec: launching EL0 program (entry={:#x}, sp={:#x}, argc={}, argv={:#x}, envp={:#x})",
        img.entry, img.user_sp, img.argc, img.argv, img.envp
    );
    println!("---------------------------------------------");
    crate::drivers::uart::flush();

    // Clear any stale exit request, then drop to EL0. Control returns here
    // (via the vector longjmp) once the program calls exit().
    crate::arch::clear_exit_request();
    crate::arch::run_user(img.entry, img.user_sp, img.argc, img.argv, img.envp);

    unsafe {
        core::ptr::read_volatile(
            core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32,
        ) as i32
    }
}

