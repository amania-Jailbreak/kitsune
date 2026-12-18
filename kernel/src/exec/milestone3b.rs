//! Milestone 3B: the full 64-bit user address space, the commpage and the
//! runtime surface a dynamic linker initialises through.
//!
//! The run proves four things, in the order `specs/` allows them to be proved:
//!
//! 1. **Layout.** The main executable at `0x1_0000_0000`, the dynamic linker at
//!    `0x1_1000_0000`, the syscall stub page, the initial stack at
//!    `USRSTACK64` and the anonymous region at `0x1_8000_0000` are mapped at the
//!    same time, are pairwise disjoint, and the linker runs at EL0 with that
//!    stack. The commpage sits at its fixed address `0xf_ffff_c000`, which is
//!    above 4 GiB — only the 48-bit TTBR0 window can express it.
//! 2. **Comm page.** The EL0 program reads `_COMM_PAGE_SIGNATURE`,
//!    `_COMM_PAGE_VERSION`, `_COMM_PAGE_NCPUS`, `_COMM_PAGE_USER_PAGE_SHIFT_64`
//!    and `_COMM_PAGE_MEMORY_SIZE` at the specification's offsets, plus the
//!    `apple[1]` (`pfz=`) pointer, and stores what it saw; the kernel verifies
//!    the observed values afterwards. No data abort may occur on that path.
//! 2b. **Second fixed page.** The same program reads the four published offsets
//!    of `commpage_ro_base` and of `commpage_base`, so the two pages can be
//!    compared byte for byte, then stores into the second page: that store must
//!    be a permission fault at level 3 — a translation fault would mean the page
//!    is missing, which `commpage_ro_rules/second_page_contract` rules out. A
//!    separate run then fetches from the page and checks the instruction abort
//!    the same way.
//! 3. **`__PAGEZERO`.** The same program loads from `0x1000`. The kernel records
//!    the resulting EL0 data abort (`DABORT_EL0`, `FAR` inside
//!    `[0, 0x1_0000_0000)`), resumes at the following instruction, and checks the
//!    marker the program stores afterwards — a guard range that costs no frame.
//! 4. **No leak.** Releasing the address space returns every user frame *and*
//!    every page table to the pool: the counters come back to the baseline that
//!    was taken before the first mapping of this milestone.
//!
//! Licence: MIT OR Apache-2.0.

use crate::exec::dyld::{
    DYLD_BASE, DYLD_IMAGE, DYLD_PATH, MAIN_IMAGE, MAIN_PATH,
};
use crate::exec::stack::{self, StackRequest, StrBuf};
use crate::exec::{self, MappedImage, MAIN_BASE};
use crate::mm::desc::PAGE_SIZE;
use crate::mm::paging;
use crate::mm::vma::{self, VmaKind, USER_ANON_BASE};
use crate::mm::{commpage, vm};
use crate::syscall::mach_vm;

/// Where the linker program leaves its observations: the unused bottom of the
/// initial stack, `USRSTACK64 - 0x400`. The layout keeps its data at the top of
/// the region and the program's own scratch area is `SP-0xa0 .. SP`.
const OBS_BASE_FROM_SP: u64 = 0x400;

/// Observation offsets inside that area (must match `build.rs`).
const OBS_CAPS64: u64 = 0x00;
const OBS_VERSION: u64 = 0x08;
const OBS_NCPUS: u64 = 0x0C;
const OBS_PAGE_SHIFT: u64 = 0x10;
const OBS_MEMSIZE: u64 = 0x20;
const OBS_PFZ_PTR: u64 = 0x28;
const OBS_SIG_LO: u64 = 0x30;
const OBS_SIG_HI: u64 = 0x38;
const OBS_PROBE_PRE: u64 = 0x40;
const OBS_PROBE_POST: u64 = 0x48;
/// The four published offsets of `commpage_ro_base`, as EL0 read them.
const OBS_RO_SHIFT32: u64 = 0x50;
const OBS_RO_SHIFT64: u64 = 0x58;
const OBS_RO_KSHIFT: u64 = 0x60;
const OBS_RO_DEVF: u64 = 0x68;
/// The same four offsets of `commpage_base`, for the comparison.
const OBS_FIRST_SHIFT32: u64 = 0x70;
const OBS_FIRST_SHIFT64: u64 = 0x78;
const OBS_FIRST_KSHIFT: u64 = 0x80;
const OBS_FIRST_DEVF: u64 = 0x88;
/// Marker the program stores after the write probe resumed.
const OBS_RO_WRITE_POST: u64 = 0x90;
/// What that marker must hold.
const RO_WRITE_POST_MARKER: u64 = 0x5a5a;
/// `data/permission fault, level 3` in the ISS of a data or instruction abort.
const FSC_PERMISSION_LEVEL3: u64 = 0b00_1111;

/// Marker the program stores after the faulting load, proving that the kernel
/// resumed at the instruction after it.
const PROBE_POST_MARKER: u64 = 0x5150;

/// `__PAGEZERO` size of a 64-bit process (`macho_loader.jsonl`,
/// `segment_mapping`).
const PAGEZERO_SIZE: u64 = 0x1_0000_0000;

/// Read a pointer-size word from a mapped user address.
unsafe fn peek_u64(va: u64) -> Option<u64> {
    let pa = paging::translate(va)?;
    Some(core::ptr::read_volatile(pa as *const u64))
}

/// Read a NUL-terminated user string into `out`.
unsafe fn peek_str<'a>(va: u64, out: &'a mut [u8]) -> Option<&'a str> {
    for (i, slot) in out.iter_mut().enumerate() {
        let pa = paging::translate(va + i as u64)?;
        let b = core::ptr::read_volatile(pa as *const u8);
        if b == 0 {
            return core::str::from_utf8(&out[..i]).ok();
        }
        *slot = b;
    }
    None
}

/// Render `write!(buf, ...)` and return the written prefix.
macro_rules! render {
    ($buf:expr, $($arg:tt)*) => {{
        use core::fmt::Write;
        let n = {
            let mut w = StrBuf::new(&mut $buf);
            let _ = write!(w, $($arg)*);
            w.len()
        };
        crate::exec::stack::written(&$buf[..n])
    }};
}

/// Run the Milestone 3B bootstrap and report `PASS`/`FAIL`.
///
/// # Safety
/// Must run at EL1 after MMU init and after the 3A run released its user
/// context.
pub unsafe fn run() -> bool {
    crate::println!("---------------------------------------------");
    crate::println!("[exec] Milestone 3B: 64-bit user space, commpage, dyld bootstrap surface");
    crate::drivers::uart::flush();

    let mut ok = true;

    // ---- 1. tear the previous address space down, then take the baseline ----
    let (freed_frames, freed_tables) = exec::release_address_space();
    let base_frames = paging::frames_in_use();
    let base_tables = paging::tables_in_use();
    crate::println!(
        "> 3b: released the previous address space: {} frame(s), {} page table(s)",
        freed_frames,
        freed_tables
    );
    crate::println!(
        "> 3b: leak baseline {}/{} frame(s), {}/{} page table(s) in use (kernel RAM, UART, module/heap windows, two page-table roots)",
        base_frames,
        paging::frames_total(),
        base_tables,
        paging::tables_total()
    );
    // Nothing of the previous user context may survive the release: no region that
    // carries a page, and no leaf descriptor where the four slots of the previous
    // address space were. The page-zero guard is the one record the release puts
    // back on purpose — it belongs to the address space that follows
    // (`page_zero_contract/address_zero_inaccessible`, duty "the guard is present
    // before the program's first instruction") — and it carries no page, so it is
    // counted apart: "the guard is reserved" and "no page of the old program is
    // left" have to hold in the same run, and a single count of every record would
    // make each of them deny the other.
    let guard_kept = matches!(
        vma::find(crate::abi::contract::guard::BASE),
        Some(v) if v.kind == vma::VmaKind::Guard && v.prot == 0 && v.end > v.start
    );
    let user_space_empty = vma::count_placed() == 0
        && guard_kept
        && paging::translate(MAIN_BASE).is_none()
        && paging::translate(DYLD_BASE).is_none()
        && paging::translate(commpage::BASE).is_none()
        && paging::translate(stack::USRSTACK64 - PAGE_SIZE as u64).is_none();
    crate::println!(
        "> 3b: previous user space fully released: {} ({} region(s) carrying a page, {} reservation(s) without one, the page-zero guard kept {})",
        user_space_empty,
        vma::count_placed(),
        vma::count_reserved(),
        guard_kept
    );
    ok &= user_space_empty;

    // ---- 2. map the main executable and the linker at 64-bit slots ----
    crate::println!();
    crate::println!("[exec] mapping {} at {:#x}", MAIN_PATH, MAIN_BASE);
    let main: MappedImage = match exec::map_image_only(MAIN_IMAGE, MAIN_BASE) {
        Ok(m) => m,
        Err(e) => {
            crate::println!("[exec] main executable load failed: {:?}", e);
            crate::println!("[exec] MILESTONE 3B: FAIL");
            return false;
        }
    };
    crate::println!("[exec] mapping {} at {:#x}", DYLD_PATH, DYLD_BASE);
    let linker: MappedImage = match exec::map_image_only(DYLD_IMAGE, DYLD_BASE) {
        Ok(m) => m,
        Err(e) => {
            crate::println!("[exec] linker load failed: {:?}", e);
            crate::println!("[exec] MILESTONE 3B: FAIL");
            return false;
        }
    };
    crate::println!(
        "> 3b: main   [0x{:012x}..0x{:012x}) {} page(s) entry={:#x}",
        main.image_base,
        main.image_base + main.span,
        main.pages,
        main.entry
    );
    crate::println!(
        "> 3b: linker [0x{:012x}..0x{:012x}) {} page(s) entry={:#x}",
        linker.image_base,
        linker.image_base + linker.span,
        linker.pages,
        linker.entry
    );

    // ---- 3. commpage at its specified address ----
    let comm = match commpage::install() {
        Some(base) => base,
        None => {
            crate::println!("[exec] commpage mapping failed");
            crate::println!("[exec] MILESTONE 3B: FAIL");
            return false;
        }
    };
    commpage::describe();
    let leaf = paging::user_page_bits(commpage::BASE);
    // AP=0b11 and UXN=1 are the read-only data-page attributes.
    let comm_ro = (0..commpage::SIZE / PAGE_SIZE as u64).all(|i| {
        paging::user_page_bits(commpage::BASE + i * PAGE_SIZE as u64)
            .map(|(_, ap, xn)| ap == 0b11 && xn).unwrap_or(false)
    });
    crate::println!(
        "> 3b: commpage [{:#x}..{:#x}) present={} ap={} uxn={} (EL0 read-only, execute-never): {}",
        commpage::BASE,
        commpage::BASE + commpage::SIZE,
        leaf.is_some(),
        leaf.map(|l| l.1).unwrap_or(0),
        leaf.map(|l| l.2).unwrap_or(true),
        comm_ro
    );
    ok &= comm == commpage::BASE;
    ok &= comm_ro;

    // ---- 3b. the reserved window refuses every request class ----
    //
    // The checks run here, before the EL0 program of this milestone reads
    // either page: everything below (the published-field comparison, the
    // permission fault of a store, the instruction abort of a fetch) is then
    // evidence that a refused request left both pages mapped and readable
    // (`commpage_ro_rules/second_page_contract.requirements`: the read at a
    // published offset completes normally and never faults).
    let window_ok = window_refusal_checks();
    ok &= window_ok;

    // ---- 4. the whole layout at once: nothing may overlap ----
    let images_top = core::cmp::max(main.image_base + main.span, linker.image_base + linker.span);
    let stack_base = stack::USRSTACK64 - (stack::DEFAULT_STACK_PAGES * PAGE_SIZE) as u64;
    let layout_disjoint = main.image_base + main.span <= linker.image_base
        && images_top <= exec::stubs::STUB_BASE
        && exec::stubs::STUB_BASE + exec::stubs::STUB_SIZE <= stack_base
        && stack::USRSTACK64 <= USER_ANON_BASE
        && commpage::BASE >= USER_ANON_BASE;
    crate::println!(
        "> 3b: layout main<{:#x} .. linker<{:#x} .. stubs<{:#x} .. stack<{:#x} .. anon<{:#x}, commpage at {:#x}",
        main.image_base + main.span,
        linker.image_base,
        exec::stubs::STUB_BASE,
        stack::USRSTACK64,
        USER_ANON_BASE,
        commpage::BASE
    );
    crate::println!(
        "> 3b: regions disjoint and non-overlapping: {}",
        layout_disjoint
    );
    ok &= layout_disjoint;
    ok &= main.image_base == 0x1_0000_0000 && linker.image_base == 0x1_1000_0000;

    // ---- 5. __PAGEZERO: reserved address space, no frame ----
    let guard = vma::iter()
        .find(|v| v.kind == VmaKind::Guard && v.start == 0 && v.end == PAGEZERO_SIZE);
    let guard_untranslated = paging::translate(0x1000).is_none()
        && paging::translate(PAGEZERO_SIZE - PAGE_SIZE as u64).is_none();
    crate::println!(
        "> 3b: __PAGEZERO [0x0..{:#x}) reserved={} (kind={}), translated={} (no frame)",
        PAGEZERO_SIZE,
        guard.is_some(),
        guard.map(|v| v.kind.name()).unwrap_or("absent"),
        !guard_untranslated
    );
    ok &= guard.is_some() && guard_untranslated;

    // ---- 6. the dynamic memory path across the 48-bit space ----
    // The cell of this request lives in kernel memory: the milestone drives the
    // operation directly, so the value is carried inline and there is no user
    // page to read at step (2) or to check at step (5) of a request.
    let mut anon_cell = vm::Cell::inline(0);
    let kr_alloc = mach_vm::mach_vm_allocate(
        &mut anon_cell,
        4 * PAGE_SIZE as u64,
        crate::abi::contract::flags::ANYWHERE,
    );
    let anon_addr = anon_cell.value();
    let kr_prot = if kr_alloc == 0 {
        mach_vm::mach_vm_protect(anon_addr, 2 * PAGE_SIZE as u64, false, vm::PROT_READ)
    } else {
        u32::MAX
    };
    let anon_bits = paging::user_page_bits(anon_addr);
    let kr_free = if kr_alloc == 0 {
        mach_vm::mach_vm_deallocate(anon_addr, 4 * PAGE_SIZE as u64)
    } else {
        u32::MAX
    };
    let anon_ok = kr_alloc == 0
        && anon_addr >= USER_ANON_BASE
        && kr_prot == 0
        && anon_bits.map(|b| b.1 == 0b11).unwrap_or(false)
        && kr_free == 0;
    crate::println!(
        "> 3b: mach_vm_allocate(4 pages, anywhere) -> kr={} at {:#x} (anon base {:#x}), protect(RO) kr={}, deallocate kr={} {}",
        kr_alloc,
        anon_addr,
        USER_ANON_BASE,
        kr_prot,
        kr_free,
        if anon_ok { "ok" } else { "MISMATCH" }
    );
    ok &= anon_ok;

    // ---- 7. initial stack at USRSTACK64, with the absent text address ----
    let seed = crate::arch::cpu::cntpct_el0();
    let (stack_base_now, stack_top_now) = stack::geometry(0);
    let stack_pages = (stack_top_now - stack_base_now) / PAGE_SIZE as u64;
    let mut b_guard = [0u8; 96];
    let mut b_entropy = [0u8; 96];
    let mut b_munge = [0u8; 96];
    let mut b_mainstack = [0u8; 160];
    let mut b_thport = [0u8; 96];
    let mut b_security = [0u8; 96];
    let pfz = commpage::PFZ;
    let guard_s = render!(b_guard, "stack_guard=0x{:x}", seed & !0xff00u64);
    let entropy_s = render!(
        b_entropy,
        "malloc_entropy=0x{:x},0x{:x}",
        seed.rotate_left(17),
        0xa5a5_5a5a_c3c3_3c3c ^ seed
    );
    let munge_s = render!(b_munge, "ptr_munge=0x{:x}", seed.rotate_right(7));
    let mainstack_s = render!(
        b_mainstack,
        "main_stack=0x{:x},0x{:x},0x{:x},0x{:x}",
        stack_top_now - stack::RESERVED_TOP_BYTES,
        stack_top_now - stack::RESERVED_TOP_BYTES - stack_base_now,
        stack_base_now,
        stack_pages * PAGE_SIZE as u64
    );
    let thport_s = render!(
        b_thport,
        "th_port=0x{:x}",
        crate::abi::constants::mach_port_name(0x20, 1)
    );
    let security_s = render!(b_security, "security_config=0x{:x}", 0u32);
    let apple = [
        pfz,
        guard_s,
        entropy_s,
        munge_s,
        mainstack_s,
        thport_s,
        security_s,
    ];
    let argv = [MAIN_PATH];
    let envp = ["KITSUNE=1"];
    let layout = match stack::build(&StackRequest {
        argv: &argv,
        envp: &envp,
        apple: &apple,
        exec_path: MAIN_PATH,
        main_mach_header: Some(main.image_base),
        stack_pages: 0,
    }) {
        Ok(l) => l,
        Err(e) => {
            crate::println!("[exec] stack build failed: {:?}", e);
            crate::println!("[exec] MILESTONE 3B: FAIL");
            return false;
        }
    };
    crate::println!(
        "> 3b: stack [0x{:x}..0x{:x}) {} page(s) top={:#x} (= USRSTACK64), sp={:#x} argc={}",
        layout.base,
        layout.top,
        layout.pages,
        layout.top,
        layout.sp,
        layout.argc
    );
    // The observation area must sit inside the stack region and below the
    // program's own scratch area (`SP-0xa0 .. SP`).
    let obs_in_stack = layout.top == stack::USRSTACK64
        && layout.sp - OBS_BASE_FROM_SP >= layout.base
        && layout.sp - OBS_BASE_FROM_SP + 0x100 <= layout.sp - 0x100;
    crate::println!(
        "> 3b: observation area [0x{:x}..0x{:x}) inside the stack and below the scratch area: {}",
        layout.sp - OBS_BASE_FROM_SP,
        layout.sp - OBS_BASE_FROM_SP + 0x100,
        obs_in_stack
    );
    ok &= obs_in_stack;

    let obs_base = layout.sp - OBS_BASE_FROM_SP;

    // ---- 8. run the linker at EL0 and trace it ----
    crate::println!(
        "[exec] eret to linker entry {:#x} (sp={:#x}, x0={} x1={:#x} x2={:#x} x3={:#x})",
        linker.entry,
        layout.sp,
        layout.argc,
        layout.argv,
        layout.envp,
        layout.apple
    );
    crate::println!(
        "> 3b: frames in use before the EL0 run: {} (baseline {} + mapped {})",
        paging::frames_in_use(),
        base_frames,
        paging::frames_in_use() - base_frames
    );
    crate::println!("---------------------------------------------");
    crate::drivers::uart::flush();

    crate::syscall::trace::begin();
    crate::exception::set_user_fault_recovery(true);
    crate::exception::set_probe_recovery(true);
    crate::arch::clear_exit_request();
    crate::arch::run_user(
        linker.entry,
        layout.sp,
        layout.argc,
        layout.argv,
        layout.envp,
        layout.apple,
    );
    crate::exception::set_probe_recovery(false);
    crate::exception::set_user_fault_recovery(false);
    crate::syscall::trace::end();

    let status = core::ptr::read_volatile(
        core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32,
    ) as i32;
    crate::syscall::trace::summary();
    let calls = crate::syscall::trace::counters();
    crate::println!(
        "[exec] linker returned: user status {}, traced faults {}, frames {}/{}",
        status,
        calls.faults,
        paging::frames_in_use(),
        paging::frames_total()
    );
    ok &= status == 0;

    // ---- 9. verify what EL0 observed (commpage + pfz pointer) ----
    let obs = |off: u64| -> Option<u64> { peek_u64(obs_base + off) };
    let mut sig = [0u8; 16];
    let sig_lo = obs(OBS_SIG_LO).unwrap_or(0).to_le_bytes();
    let sig_hi = obs(OBS_SIG_HI).unwrap_or(0).to_le_bytes();
    sig[..8].copy_from_slice(&sig_lo);
    sig[8..].copy_from_slice(&sig_hi);
    let caps = obs(OBS_CAPS64);
    let version = obs(OBS_VERSION).map(|v| v as u16);
    let ncpus = obs(OBS_NCPUS).map(|v| v as u8);
    let page_shift = obs(OBS_PAGE_SHIFT).map(|v| v as u8);
    let memsize = obs(OBS_MEMSIZE);
    let pfz_ptr = obs(OBS_PFZ_PTR);
    let probe_pre = obs(OBS_PROBE_PRE);
    let probe_post = obs(OBS_PROBE_POST);
    let mut pbuf = [0u8; 96];
    let pfz_string = pfz_ptr.and_then(|p| peek_str(p, &mut pbuf)).unwrap_or("<unreadable>");

    let commpage_ok = sig == commpage::SIGNATURE
        && caps == Some(0)
        && version == Some(commpage::VERSION)
        && ncpus == Some(1)
        && page_shift == Some(commpage::RO_USER_PAGE_SHIFT_64 as u8)
        && memsize == Some(commpage::PHYS_MEM_BYTES);
    crate::println!(
        "> 3b: EL0 read commpage: signature={:?} caps64={:#x} version={} ncpus={} page_shift={} memory_size={:#x}",
        core::str::from_utf8(&sig).unwrap_or("?"),
        caps.unwrap_or(u64::MAX),
        version.unwrap_or(0),
        ncpus.unwrap_or(0),
        page_shift.unwrap_or(0),
        memsize.unwrap_or(u64::MAX)
    );
    crate::println!(
        "> 3b: commpage values match the specification layout: {}",
        commpage_ok
    );
    ok &= commpage_ok;

    // The kernel's own view of `apple[1]` must be the pointer EL0 read, and the
    // string behind it must be the `pfz=` value the kernel generated.
    let kernel_apple1 = peek_u64(layout.apple + 8);
    let no_text = vma::iter().filter(|v| v.kind == VmaKind::Comm).count() == 2
        && vma::iter().filter(|v| v.kind == VmaKind::Comm).all(|v|
            v.start == commpage::BASE || v.start == commpage::RO_BASE
        );
    if !no_text {
        crate::println!("[exec] FAIL premise 'no optional commpage text mapping'");
    }
    let pfz_ok = no_text && pfz_ptr.is_some() && pfz_ptr == kernel_apple1
        && pfz_string == commpage::spec::ABSENT_TEXT_PFZ;
    crate::println!("[exec] CPX-3: {}", if pfz_ok { "PASS" } else { "FAIL" });
    crate::println!(
        "> 3b: EL0 read apple[1] -> {:#x} = \"{}\" (expects \"{}\") {}",
        pfz_ptr.unwrap_or(0),
        pfz_string,
        pfz,
        if pfz_ok { "ok" } else { "MISMATCH" }
    );
    ok &= pfz_ok;

    // ---- 10. __PAGEZERO was caught as an EL0 data abort ----
    let probes = crate::exception::probes();
    let probe = probes.iter().find(|p| p.far < PAGEZERO_SIZE);
    // Two aborts are expected in this run: the `__PAGEZERO` load (a translation
    // fault) and the store into the second fixed page (a permission fault).
    let probe_ok = probes.len() == 2
        && probe.map(|p| p.ec == 36).unwrap_or(false)
        && probe.map(|p| p.far < PAGEZERO_SIZE).unwrap_or(false)
        && probe_pre == Some(0)
        && probe_post == Some(PROBE_POST_MARKER);
    if let Some(p) = probe {
        crate::println!(
            "> 3b: __PAGEZERO access -> EL0 DABORT_EL0 (EC={}) FAR={:#x} ELR={:#x} (linker+{:#x}), resumed and continued",
            p.ec,
            p.far,
            p.elr,
            p.elr.wrapping_sub(linker.image_base)
        );
    } else {
        crate::println!("> 3b: __PAGEZERO access was NOT caught");
    }
    crate::println!(
        "> 3b: probe markers pre={:#x} post={:#x} (expect 0 and {:#x}) {}",
        probe_pre.unwrap_or(u64::MAX),
        probe_post.unwrap_or(u64::MAX),
        PROBE_POST_MARKER,
        if probe_ok { "ok" } else { "MISMATCH" }
    );
    ok &= probe_ok;
    crate::println!(
        "> 3b: syscall surface: bsd {} call(s) ({} unimplemented), mach {} call(s) ({} unimplemented), EL0 faults {}",
        calls.bsd_calls,
        calls.bsd_missing,
        calls.mach_calls,
        calls.mach_missing,
        calls.faults
    );

    // ---- 10b. the second fixed page (commpage_ro_base) ----
    //
    // `commpage_ro_rules/second_page_contract` requires the address to be
    // mapped, readable, equal to the first page at the published offsets where a
    // consumer reads it, unwritable and non-executable, with the values written
    // once at boot.
    crate::println!();
    let mut ro_ok = true;

    // (a) the leaf: present (not a translation fault), EL0 read-only, no execute.
    let mut leaf_ok = true;
    let ro_pages = (commpage::RO_SIZE / PAGE_SIZE as u64) as u64;
    for i in 0..ro_pages {
        let va = commpage::RO_BASE + i * PAGE_SIZE as u64;
        match paging::user_page_bits(va) {
            Some((_, ap, uxn)) => {
                let good = ap == 0b11 && uxn;
                leaf_ok &= good;
            }
            None => leaf_ok = false,
        }
    }
    crate::println!(
        "> 3b: commpage_ro_base [{:#x}..{:#x}) mapped as {} EL0 read-only page(s), ap=0b11 uxn=1 (permission fault for a write or a fetch, not a translation fault): {}",
        commpage::RO_BASE,
        commpage::RO_BASE + commpage::RO_SIZE,
        ro_pages,
        leaf_ok
    );
    ro_ok &= leaf_ok;

    // (b) the four published offsets, read by EL0 from both addresses.
    let pairs = [
        (OBS_FIRST_SHIFT32, OBS_RO_SHIFT32, "user page shift, 32-bit"),
        (OBS_FIRST_SHIFT64, OBS_RO_SHIFT64, "user page shift, 64-bit"),
        (OBS_FIRST_KSHIFT, OBS_RO_KSHIFT, "kernel page shift"),
        (OBS_FIRST_DEVF, OBS_RO_DEVF, "developer-mode firmware"),
    ];
    for (first_slot, ro_slot, what) in pairs {
        let a = obs(first_slot).unwrap_or(u64::MAX);
        let b = obs(ro_slot).unwrap_or(u64::MAX);
        let pass = a == b && a != u64::MAX;
        crate::println!(
            "> 3b: EL0 read {}: commpage_base={:#x} commpage_ro_base={:#x} {}",
            what,
            a,
            b,
            if pass { "equal" } else { "DIFFER" }
        );
        ro_ok &= pass;
    }
    // `commpage_ro_field/_COMM_PAGE_USER_PAGE_SHIFT_64.value` is 14.
    let shift64 = commpage::ro_user_page_shift_64();
    let shift_ok = shift64 == Some(commpage::RO_USER_PAGE_SHIFT_64 as u8)
        && commpage::RO_USER_PAGE_SHIFT_64 == 14
        && obs(OBS_RO_SHIFT64) == Some(commpage::RO_USER_PAGE_SHIFT_64);
    crate::println!(
        "> 3b: +0x025 (user page shift, 64-bit) = {:?} (the record fixes {}): {}",
        shift64,
        commpage::RO_USER_PAGE_SHIFT_64,
        shift_ok
    );
    ro_ok &= shift_ok;

    // (c) the kernel's own byte-for-byte comparison of the published offsets.
    let (compared, differing) = commpage::compare_published();
    crate::println!(
        "> 3b: published bytes compared through both user mappings: {} equal, {} differing",
        compared - differing,
        differing
    );
    ro_ok &= differing == 0 && compared > 0;

    // (d) the EL0 store that was expected to fault.
    let ro_write = probes
        .iter()
        .find(|p| p.far == commpage::RO_BASE);
    let ro_write_ok = ro_write
        .map(|p| p.ec == 36 && (p.esr & 0x3f) == FSC_PERMISSION_LEVEL3)
        .unwrap_or(false)
        && obs(OBS_RO_WRITE_POST) == Some(RO_WRITE_POST_MARKER);
    crate::println!(
        "> 3b: EL0 store to {:#x} -> {} , marker after it {:#x} (expect {:#x}): {}",
        commpage::RO_BASE,
        match ro_write {
            Some(p) => {
                if p.ec == 36 && (p.esr & 0x3f) == FSC_PERMISSION_LEVEL3 {
                    "permission fault, level 3"
                } else {
                    "wrong fault class"
                }
            }
            None => "no fault",
        },
        obs(OBS_RO_WRITE_POST).unwrap_or(u64::MAX),
        RO_WRITE_POST_MARKER,
        if ro_write_ok { "ok" } else { "MISMATCH" }
    );
    ro_ok &= ro_write_ok;

    let readable = commpage_ok && pairs.iter().all(|(a, b, _)| {
        obs(*a).is_some() && obs(*a) == obs(*b)
    }) && compared > 0 && differing == 0;
    if !readable {
        crate::println!("[exec] FAIL premise 'both fixed data pages are readable and equal'");
    }
    // (e) an EL0 instruction fetch from each data page. The fetch faults on every
    // retry because the probe convention resumes at `ELR + 4`, which is inside
    // the same non-executable page, so the context is expected to end; what the
    // kernel checks is the first recorded abort.
    for (base, size, row, mapping_ok) in [
        (commpage::BASE, commpage::SIZE, "CPX-1", comm_ro),
        (commpage::RO_BASE, commpage::RO_SIZE, "CPX-2", ro_ok),
    ] {
        let mut fetch_ok = false;
        let page = match vm::map_anon(0, PAGE_SIZE as u64, vm::PROT_ALL, false, VmaKind::Anon, "ro-fetch") {
            Ok(p) => p,
            Err(e) => {
                crate::println!("> 3b: mapping the fetch-probe page failed (errno {})", e);
                ro_ok = false;
                0
            }
        };
        if page != 0 {
            // `movz` + one `movk` per non-zero halfword of `RO_BASE`, then
            // `br x9` and a `brk #0` in case the fetch ever returns.
            let half = |shift: u32| ((base >> (16 * shift)) & 0xffff) as u32;
            let mut prog: [u32; 8] = [0; 8];
            let mut n = 0usize;
            prog[n] = 0xd280_0000 | (half(0) << 5) | 9; // movz x9, #bits[15:0]
            n += 1;
            for shift in 1..4u32 {
                if half(shift) != 0 {
                    prog[n] = 0xf280_0000 | (shift << 21) | (half(shift) << 5) | 9;
                    n += 1;
                }
            }
            prog[n] = 0xd61f_0000 | (9 << 5); // br x9
            n += 1;
            prog[n] = 0xd420_0000; // brk #0
            n += 1;
            let words = &prog[..n];
            let mut bytes = [0u8; PAGE_SIZE];
            for (i, w) in words.iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            vm::write_user(page, &bytes);
            vm::protect(page, PAGE_SIZE as u64, vm::PROT_READ | vm::PROT_EXEC)
                .unwrap_or_else(|_| ());
            crate::arch::cpu::clean_dcache_range(page, PAGE_SIZE as u64);
            crate::arch::cpu::invalidate_icache_all();
            crate::exception::set_probe_recovery(true);
            crate::exception::set_user_fault_recovery(true);
            crate::arch::clear_exit_request();
            crate::arch::run_user(page, layout.sp, 0, 0, 0, 0);
            crate::exception::set_probe_recovery(false);
            crate::exception::set_user_fault_recovery(false);
            let status = core::ptr::read_volatile(
                core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32,
            ) as i32;
            let fp = crate::exception::probes();
            let first = fp.first();
            let ec_iabort = first.map(|p| p.ec == 32).unwrap_or(false);
            let fsc = first.map(|p| p.esr & 0x3f).unwrap_or(u64::MAX);
            let inside = fp
                .iter()
                .all(|p| p.far >= base && p.far < base + size);
            fetch_ok = ec_iabort
                && fsc == FSC_PERMISSION_LEVEL3
                && inside
                && first.map(|p| p.far == base).unwrap_or(false)
                && status == crate::exception::USER_FAULT_STATUS;
            crate::println!(
                "> 3b: EL0 fetch from {:#x} -> IABORT_EL0={} FSC={:#x} (permission level 3 = {:#x}), {} retry(ies) inside the page, context ended with status {}: {}",
                base,
                ec_iabort,
                fsc,
                FSC_PERMISSION_LEVEL3,
                fp.len(),
                status,
                if fetch_ok { "ok" } else { "MISMATCH" }
            );
            if let Err(e) = vm::unmap(page, PAGE_SIZE as u64) {
                crate::println!("> 3b: releasing the fetch-probe page failed (errno {})", e);
                ro_ok = false;
            }
        }
        let passed = readable && mapping_ok && fetch_ok;
        crate::println!("[exec] {}: {}", row, if passed { "PASS" } else { "FAIL" });
        ro_ok &= passed;
    }

    // (f) the fixed address and the reserved region around it are not handed out
    // to a user mapping: a fixed request that names either page is refused, and
    // the ranges are recorded as reserved.
    let fixed_refused = vm::map_anon(
        commpage::RO_BASE,
        PAGE_SIZE as u64,
        vm::PROT_READ,
        true,
        VmaKind::Anon,
        "commpage-probe",
    )
    .is_err()
        && vm::map_anon(
            commpage::BASE,
            PAGE_SIZE as u64,
            vm::PROT_READ,
            true,
            VmaKind::Anon,
            "commpage-probe",
        )
        .is_err();
    let reserved = !vma::is_free(commpage::RO_BASE, commpage::RO_BASE + PAGE_SIZE as u64)
        && !vma::is_free(commpage::BASE, commpage::BASE + PAGE_SIZE as u64)
        && paging::translate(commpage::RO_BASE).is_some();
    crate::println!(
        "> 3b: fixed addresses refused by MAP_FIXED={} and reserved in the VMA table={}: {}",
        fixed_refused,
        reserved,
        if fixed_refused && reserved { "ok" } else { "MISMATCH" }
    );
    ro_ok &= fixed_refused && reserved;

    // (g) the refusals of step 3b are still in force after the EL0 program ran:
    // both pages are mapped, both VMA records are present, the published bytes
    // are unchanged and equal, and a second release request is refused the same
    // way. A consumer that cached a field at the first address and compares it
    // with the second therefore still sees one value.
    let release_again = matches!(
        unsafe { vm::unmap(commpage::RO_BASE, PAGE_SIZE as u64) },
        Err(e) if e.refusal == Some(commpage::Refusal::Release)
    );
    let (compared, differing) = commpage::compare_published();
    let window_intact = release_again
        && paging::translate(commpage::BASE).is_some()
        && paging::translate(commpage::RO_BASE).is_some()
        && vma::find(commpage::BASE).is_some()
        && vma::find(commpage::RO_BASE).is_some()
        && compared == 7
        && differing == 0;
    crate::println!(
        "> 3b: reserved window still refused after the EL0 run, pages intact and equal ({} byte(s), {} differing): {}",
        compared,
        differing,
        if window_intact { "ok" } else { "MISMATCH" }
    );
    ro_ok &= window_intact;
    crate::println!(
        "> 3b: second fixed page contract (mapped, equal, read-only, non-executable, written once): {}",
        if ro_ok { "ok" } else { "MISMATCH" }
    );
    ok &= ro_ok;

    // ---- 11. release the address space: no frame and no table may leak ----
    let (frames, tables) = exec::release_address_space();
    let end_frames = paging::frames_in_use();
    let end_tables = paging::tables_in_use();
    let leak_free = end_frames == base_frames && end_tables == base_tables;
    crate::println!(
        "> 3b: teardown released {} frame(s), {} page table(s) -> {}/{} frames, {}/{} tables (baseline {}/{})",
        frames,
        tables,
        end_frames,
        paging::frames_total(),
        end_tables,
        paging::tables_total(),
        base_frames,
        base_tables
    );
    crate::println!(
        "> 3b: frame and page-table leak: {}",
        if leak_free { "none" } else { "LEAKED" }
    );
    ok &= leak_free;

    // ---- 12. verdict ----
    crate::println!(
        "[exec] 3b checks: layout={}, commpage={}, second-page={}, pagezero={}, leak-free={}, exit={}",
        layout_disjoint,
        commpage_ok && pfz_ok,
        ro_ok,
        probe_ok,
        leak_free,
        status == 0
    );
    if ok {
        crate::println!("[exec] MILESTONE 3B: PASS");
    } else {
        crate::println!("[exec] MILESTONE 3B: FAIL");
    }
    crate::drivers::uart::flush();
    ok
}

/// The bytes the four published offsets of one fixed page hold, read through the
/// user mapping — i.e. exactly what an EL0 consumer reads.
fn published_bytes(base: u64) -> Option<[u8; 7]> {
    let mut out = [0u8; 7];
    let mut n = 0usize;
    for (off, width) in commpage::RO_PUBLISHED {
        for i in 0..width as u64 {
            let pa = paging::translate(base + off + i)?;
            out[n] = unsafe { core::ptr::read_volatile(pa as *const u8) };
            n += 1;
        }
    }
    Some(out)
}

/// Call one BSD VM syscall on a synthetic frame and require the errno the
/// specification's `bsd_interfaces` list expects, reported as x0 = errno with the
/// carry flag set.
fn bsd_call(number: u32, args: [u64; 8], want_errno: i32) -> bool {
    use crate::arch::saved_state::PSR_C;
    use crate::syscall::{dispatch_from_frame, Route};
    let mut frame = crate::arch::saved_state::ArmSavedState64::zeroed();
    frame.x[16] = number as u64;
    for (i, a) in args.iter().enumerate() {
        frame.x[i] = *a;
    }
    dispatch_from_frame(&mut frame, Route::Bsd { number, arg_base: 0 });
    let carry = (frame.cpsr & PSR_C as u32) != 0;
    let got = frame.x[0] as i32;
    let pass = carry && got == want_errno;
    crate::println!(
        "> 3b:   {} bsd #{} refused -> x0={} carry={} (want errno {} with carry): {}",
        if pass { "ok  " } else { "FAIL" },
        number,
        got,
        carry,
        want_errno,
        if pass { "refused" } else { "MISMATCH" }
    );
    pass
}

/// Check one refusal: the class it reports in both conventions, and that it left
/// the address space alone.
fn refusal_is(name: &str, got: Result<(), vm::VmError>, want: commpage::Refusal) -> bool {
    let pass = match got {
        Err(e) => e.refusal == Some(want) && e.errno == want.errno(),
        Ok(()) => false,
    };
    crate::println!(
        "> 3b:   {} {} -> errno {} / status {} (want {} / {}): {}",
        if pass { "ok  " } else { "FAIL" },
        name,
        match got {
            Err(e) => e.errno,
            Ok(()) => 0,
        },
        match got {
            Err(e) => e.refusal.map(|r| r.kern_return()).unwrap_or(0),
            Ok(()) => 0,
        },
        want.errno(),
        want.kern_return(),
        if pass { "refused" } else { "MISMATCH" }
    );
    pass
}

/// `commpage_ro_rules/second_page_contract.fixed_address_request_rule`, checked
/// request class by request class.
///
/// Nothing here is allowed to succeed except the one request the record calls
/// allowed, and nothing here may leave a published page unmapped, downgraded or
/// different from the other page. A failure of this function is a real defect:
/// after an accepted release or downgrade the read at a fixed address faults,
/// and the consumer has no fallback.
fn window_refusal_checks() -> bool {
    use crate::mm::vm::{PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};
    let page = PAGE_SIZE as u64;
    let before_ro = published_bytes(commpage::RO_BASE);
    let before_base = published_bytes(commpage::BASE);
    let mut ok = true;

    // ---- release: a range that names any byte of either page ----
    ok &= refusal_is(
        "munmap(commpage_ro_base, 4K)",
        unsafe { vm::unmap(commpage::RO_BASE, page) },
        commpage::Refusal::Release,
    );
    ok &= refusal_is(
        "vm_deallocate(commpage_base, 16K)",
        unsafe { vm::unmap(commpage::BASE, commpage::SIZE) },
        commpage::Refusal::Release,
    );
    // A partial overlap: the refusal covers the whole request, never the part
    // that lies outside the window.
    ok &= refusal_is(
        "munmap(window - 4K, 8K) (partial overlap)",
        unsafe { vm::unmap(commpage::RO_BASE - page, 2 * page) },
        commpage::Refusal::Release,
    );
    // The guard page below the first published page is part of the window too.
    ok &= refusal_is(
        "munmap(first guard page)",
        unsafe { vm::unmap(commpage::WINDOW_BASE, page) },
        commpage::Refusal::Release,
    );

    // ---- protection: adding write or execute, removing read, widening max ----
    ok &= refusal_is(
        "mprotect(commpage_ro_base, rw)",
        unsafe { vm::protect(commpage::RO_BASE, page, PROT_READ | PROT_WRITE) },
        commpage::Refusal::Protection,
    );
    ok &= refusal_is(
        "mprotect(commpage_ro_base, rx)",
        unsafe { vm::protect(commpage::RO_BASE, page, PROT_READ | PROT_EXEC) },
        commpage::Refusal::Protection,
    );
    ok &= refusal_is(
        "mprotect(commpage_base, rw) (widen the maximum)",
        unsafe { vm::protect(commpage::BASE, commpage::SIZE, PROT_READ | PROT_WRITE) },
        commpage::Refusal::Protection,
    );
    ok &= refusal_is(
        "mprotect(commpage_ro_base, none)",
        unsafe { vm::protect(commpage::RO_BASE, page, PROT_NONE) },
        commpage::Refusal::Protection,
    );

    // ---- the one allowed request: the protection the page already has ----
    let kept = unsafe { vm::protect(commpage::RO_BASE, page, PROT_READ) };
    let leaf_after = paging::user_page_bits(commpage::RO_BASE);
    let kept_ok = kept.is_ok()
        && leaf_after.map(|l| l.1 == 0b11 && l.2).unwrap_or(false);
    crate::println!(
        "> 3b:   {} mprotect(commpage_ro_base, r) -> {}, leaf still ap=0b11 uxn=1: {}",
        if kept_ok { "ok  " } else { "FAIL" },
        match kept {
            Ok(()) => "ok",
            Err(_) => "refused",
        },
        kept_ok
    );
    ok &= kept_ok;

    // ---- allocation at a fixed address inside the window ----
    let mut fixed_ok = true;
    for (name, addr, len) in [
        ("MAP_FIXED(commpage_ro_base)", commpage::RO_BASE, page),
        ("MAP_FIXED(commpage_base)", commpage::BASE, commpage::SIZE),
        ("MAP_FIXED(window, 64K)", commpage::WINDOW_BASE, commpage::WINDOW_END - commpage::WINDOW_BASE),
        ("MAP_FIXED(second guard page)", commpage::BASE - page, page),
    ] {
        let got = unsafe {
            vm::map_anon(addr, len, PROT_READ, true, VmaKind::Anon, "commpage-probe")
        };
        let pass = match got {
            Err(e) => {
                e.refusal == Some(commpage::Refusal::FixedMap) && e.errno == commpage::Refusal::FixedMap.errno()
            }
            Ok(_) => false,
        };
        crate::println!(
            "> 3b:   {} {} -> errno 12 / status 3: {}",
            if pass { "ok  " } else { "FAIL" },
            name,
            if pass { "refused" } else { "MISMATCH" }
        );
        fixed_ok &= pass;
    }
    ok &= fixed_ok;

    // ---- automatic allocation never lands in the window ----
    let mut auto_ok = vma::find_free(commpage::WINDOW_BASE, page)
        .map(|a| a >= commpage::WINDOW_END)
        .unwrap_or(true);
    for len in [page, 4 * page, 16 * page, 64 * page] {
        if let Some(a) = vma::find_free(commpage::WINDOW_BASE - len, len) {
            auto_ok &= !commpage::names_window(a, a + len);
        }
        if let Ok(a) = unsafe { vm::map_anon(0, len, PROT_READ | PROT_WRITE, false, VmaKind::Anon, "auto") } {
            auto_ok &= !commpage::names_window(a, a + len);
            let _ = unsafe { vm::unmap(a, len) };
        } else {
            auto_ok = false;
        }
    }
    crate::println!(
        "> 3b:   {} automatic allocation stays out of the window: {}",
        if auto_ok { "ok  " } else { "FAIL" },
        auto_ok
    );
    ok &= auto_ok;

    // ---- the same three classes through the BSD interface ----
    //
    // `fixed_address_request_rule.error_convention.bsd_interfaces`: the kernel
    // boundary reports the errno in x0 with the carry flag set (the user stub
    // turns that into `-1` and a global errno, per `10_syscall_abi`),
    // so the numbers a caller sees are 22, 13 and 12.
    let bsd_munmap = bsd_call(73, [commpage::RO_BASE, page, 0, 0, 0, 0, 0, 0], 22);
    ok &= bsd_munmap;
    let bsd_protect = bsd_call(
        74,
        [commpage::RO_BASE, page, (PROT_READ | PROT_WRITE) as u64, 0, 0, 0, 0, 0],
        13,
    );
    ok &= bsd_protect;
    let bsd_mmap = bsd_call(
        197,
        [
            commpage::RO_BASE,
            page,
            PROT_READ as u64,
            0x1012, // MAP_ANON | MAP_PRIVATE | MAP_FIXED
            0,
            0,
            0,
            0,
        ],
        12,
    );
    ok &= bsd_mmap;

    // ---- a refusal changes nothing ----
    let after_ro = published_bytes(commpage::RO_BASE);
    let after_base = published_bytes(commpage::BASE);
    let (compared, differing) = commpage::compare_published();
    let intact = paging::translate(commpage::RO_BASE).is_some()
        && paging::translate(commpage::BASE).is_some()
        && vma::find(commpage::RO_BASE).is_some()
        && vma::find(commpage::BASE).is_some()
        && before_ro == after_ro
        && before_base == after_base
        && after_ro == after_base
        && differing == 0
        && compared == 7;
    crate::println!(
        "> 3b:   both pages still mapped, both VMA records present, published bytes unchanged and equal ({} byte(s) compared, {} differing): {}",
        compared,
        differing,
        if intact { "ok" } else { "MISMATCH" }
    );
    ok &= intact;

    crate::println!(
        "> 3b: refused request classes leave the two fixed pages intact: {}",
        if ok { "ok" } else { "MISMATCH" }
    );
    ok
}
