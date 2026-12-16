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
    // Nothing of the previous user context may survive the release.
    let user_space_empty = vma::count() == 0
        && paging::translate(MAIN_BASE).is_none()
        && paging::translate(DYLD_BASE).is_none()
        && paging::translate(commpage::BASE).is_none()
        && paging::translate(stack::USRSTACK64 - PAGE_SIZE as u64).is_none();
    crate::println!(
        "> 3b: previous user space fully released: {} ({} region(s) recorded)",
        user_space_empty,
        vma::count()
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
    // `user_page_bits` reports the descriptor's `UXN` bit, so an executable page
    // has it clear; `AP = 0b11` is the EL1-RO/EL0-RO encoding (`Attributes::USER_RX`).
    let comm_rx = leaf.map(|(_, ap, xn)| ap == 0b11 && !xn).unwrap_or(false);
    crate::println!(
        "> 3b: commpage [{:#x}..{:#x}) present={} ap={} uxn={} (EL0 read+execute, write-protected): {}",
        commpage::BASE,
        commpage::BASE + commpage::SIZE,
        leaf.is_some(),
        leaf.map(|l| l.1).unwrap_or(0),
        leaf.map(|l| l.2).unwrap_or(true),
        comm_rx
    );
    ok &= comm == commpage::BASE;
    ok &= comm_rx;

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
    let mut anon_addr = 0u64;
    let kr_alloc = mach_vm::mach_vm_allocate(&mut anon_addr, 4 * PAGE_SIZE as u64, true);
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

    // ---- 7. initial stack at USRSTACK64, with pfz= at the commpage ----
    let seed = crate::arch::cpu::cntpct_el0();
    let (stack_base_now, stack_top_now) = stack::geometry(0);
    let stack_pages = (stack_top_now - stack_base_now) / PAGE_SIZE as u64;
    let mut b_pfz = [0u8; 96];
    let mut b_guard = [0u8; 96];
    let mut b_entropy = [0u8; 96];
    let mut b_munge = [0u8; 96];
    let mut b_mainstack = [0u8; 160];
    let mut b_thport = [0u8; 96];
    let mut b_security = [0u8; 96];
    let pfz = render!(b_pfz, "pfz=0x{:x}", commpage::BASE);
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
        && page_shift == Some(commpage::PAGE_SHIFT)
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
    let pfz_ok = pfz_ptr == kernel_apple1 && pfz_string == pfz;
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
    let probe_ok = probes.len() == 1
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
        "[exec] 3b checks: layout={}, commpage={}, pagezero={}, leak-free={}, exit={}",
        layout_disjoint,
        commpage_ok && pfz_ok,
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
