//! Loadable kernel module lifecycle (`init_module` / `cleanup_module`).
//!
//! A module is an AArch64 ELF64 `ET_REL` object. [`load`] runs it through
//! [`loader`], registers it in the module table, calls its `init_module` entry
//! in EL1 and rolls the whole image back when that entry reports failure.
//! [`unload`] calls `cleanup_module` and returns every frame to the pool.
//!
//! The shipped demo objects are generated at build time (see `build.rs`) and
//! embedded with `include_bytes!`, so the milestone can be exercised without a
//! filesystem:
//!
//! ```text
//! kmod_demo.ko    init_module + cleanup_module, .text/.rodata/.data/.bss/.modinfo
//! kmod_fail.ko    no init_module symbol -> loader uses the .init.text head,
//!                 which returns -EINVAL so the rollback path is exercised
//! kmod_unsym.ko   calls a KPI symbol that does not exist -> load is refused
//! ```
//!
//! Licence: MIT OR Apache-2.0.

pub mod elf;
pub mod kpi;
pub mod loader;
pub mod linux_preflight;

use core::arch::global_asm;
use core::ptr::addr_of_mut;

use loader::LoadError;

// Variadic `printk` trampoline for the KPI bridge.
global_asm!(include_str!("kpi_printk.S"));

/// Longest accepted module name.
pub const NAME_MAX: usize = 24;
/// Number of module table slots.
pub const MAX_MODULES: usize = 8;

/// Lifecycle state of a table entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ModuleState {
    Empty,
    Loading,
    Live,
    Unloading,
}

impl ModuleState {
    const fn label(self) -> &'static str {
        match self {
            ModuleState::Empty => "empty",
            ModuleState::Loading => "loading",
            ModuleState::Live => "live",
            ModuleState::Unloading => "unloading",
        }
    }
}

/// One row of the module table.
#[derive(Clone, Copy)]
pub struct ModuleRecord {
    name: [u8; NAME_MAX],
    name_len: usize,
    pub base: u64,
    pub size: u64,
    pub init: u64,
    pub cleanup: u64,
    pub pages: usize,
    pub state: ModuleState,
    pub init_result: i64,
}

impl ModuleRecord {
    const EMPTY: ModuleRecord = ModuleRecord {
        name: [0; NAME_MAX],
        name_len: 0,
        base: 0,
        size: 0,
        init: 0,
        cleanup: 0,
        pages: 0,
        state: ModuleState::Empty,
        init_result: 0,
    };

    /// Module name as a string slice.
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("?")
    }

    fn set_name(&mut self, name: &str) {
        let bytes = name.as_bytes();
        let n = bytes.len().min(NAME_MAX);
        self.name[..n].copy_from_slice(&bytes[..n]);
        self.name_len = n;
    }
}

static mut MODULES: [ModuleRecord; MAX_MODULES] = [ModuleRecord::EMPTY; MAX_MODULES];

fn table() -> &'static mut [ModuleRecord; MAX_MODULES] {
    unsafe { &mut *addr_of_mut!(MODULES) }
}

fn free_slot() -> Option<usize> {
    let t = table();
    (0..MAX_MODULES).find(|&i| t[i].state == ModuleState::Empty)
}

fn find(name: &str) -> Option<usize> {
    let t = table();
    (0..MAX_MODULES).find(|&i| t[i].state != ModuleState::Empty && t[i].name() == name)
}

/// Number of live modules.
pub fn live_count() -> usize {
    let t = table();
    (0..MAX_MODULES)
        .filter(|&i| t[i].state == ModuleState::Live)
        .count()
}

/// Print the module table.
pub fn describe() {
    crate::println!("[kmod] module table ({} slot(s)):", MAX_MODULES);
    let t = table();
    for i in 0..MAX_MODULES {
        let rec = &t[i];
        if rec.state == ModuleState::Empty {
            crate::println!("[kmod]   [{}] <empty>", i);
            continue;
        }
        crate::println!(
            "[kmod]   [{}] {:<12} {:<10} base={:#x} size={:#x} pages={} init={:#x} cleanup={:#x} ret={}",
            i,
            rec.name(),
            rec.state.label(),
            rec.base,
            rec.size,
            rec.pages,
            rec.init,
            rec.cleanup,
            rec.init_result
        );
    }
}

/// Load a module image, run its `init_module`, and register it.
///
/// Returns the table slot on success. Any failure — a rejected image, a missing
/// KPI symbol, an exhausted window, or a non-zero `init_module` result — leaves
/// no trace: the frames are back in the pool and the slot is empty.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe fn load(data: &[u8], name: &str) -> Result<usize, LoadError> {
    let slot = free_slot().ok_or(LoadError::NoFreeSlot)?;

    crate::println!("[kmod] loading \"{}\" ({} bytes)", name, data.len());
    let image = loader::load(data, name)?;

    crate::println!(
        "> kmod: image {:#x}..{:#x} {} section(s), {} page(s), {} reloc(s), {} symbol(s), {} import(s)",
        image.base,
        image.base + image.size,
        image.sections,
        image.pages,
        image.relocations,
        image.symbols,
        image.imports
    );
    crate::println!(
        "> kmod: init {} {:#x} ({}), cleanup {} {:#x} ({})",
        if image.init_from_symbol { "init_module" } else { ".init.text head" },
        image.init,
        if image.init_from_symbol { "symbol" } else { "fallback" },
        if image.cleanup_from_symbol { "cleanup_module" } else { ".exit.text head" },
        image.cleanup,
        if image.cleanup == 0 { "none" } else { "symbol" }
    );

    {
        let rec = &mut table()[slot];
        rec.set_name(name);
        rec.base = image.base;
        rec.size = image.size;
        rec.init = image.init;
        rec.cleanup = image.cleanup;
        rec.pages = image.pages;
        rec.state = ModuleState::Loading;
    }

    // Call the module entry point in EL1.
    let entry: extern "C" fn() -> i64 = core::mem::transmute(image.init);
    let status = entry();
    table()[slot].init_result = status;

    if status != 0 {
        crate::println!(
            "[kmod] init_module(\"{}\") returned {} (errno {}), rolling back",
            name,
            status,
            -(status)
        );
        let freed = crate::mm::module::module_free(image.base, image.size);
        table()[slot] = ModuleRecord::EMPTY;
        crate::println!(
            "[kmod] rollback: {} page(s) returned, {} page(s) in the module window",
            freed,
            crate::mm::module::module_pages_in_use()
        );
        return Err(LoadError::InitFailed(status));
    }

    table()[slot].state = ModuleState::Live;
    crate::println!(
        "[kmod] \"{}\" is live in slot {} ({} module(s) loaded)",
        name,
        slot,
        live_count()
    );
    Ok(slot)
}

/// Unload a module by name: call `cleanup_module`, then release its frames.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe fn unload(name: &str) -> bool {
    let slot = match find(name) {
        Some(s) => s,
        None => {
            crate::println!("[kmod] unload: no module called \"{}\"", name);
            return false;
        }
    };
    unload_slot(slot)
}

unsafe fn unload_slot(slot: usize) -> bool {
    let (cleanup, base, size, pages) = {
        let rec = &mut table()[slot];
        rec.state = ModuleState::Unloading;
        (rec.cleanup, rec.base, rec.size, rec.pages)
    };
    crate::println!(
        "[kmod] unloading \"{}\" ({} page(s))",
        table()[slot].name(),
        pages
    );
    if cleanup != 0 {
        let entry: extern "C" fn() -> i64 = core::mem::transmute(cleanup);
        let status = entry();
        crate::println!("[kmod] cleanup_module -> {}", status);
    } else {
        crate::println!("[kmod] no cleanup entry, releasing the image directly");
    }
    let freed = crate::mm::module::module_free(base, size);
    table()[slot] = ModuleRecord::EMPTY;
    crate::println!(
        "[kmod] released {} page(s), {} page(s) still mapped in the module window",
        freed,
        crate::mm::module::module_pages_in_use()
    );
    freed == pages
}

// ---------------------------------------------------------------------------
// Embedded test objects (generated by build.rs)
// ---------------------------------------------------------------------------

/// Five-section demo module: `init_module` + `cleanup_module`, rodata strings,
/// an ABS64 pointer, PREL32/PREL64 deltas and calls into `_printk`, `kmalloc`,
/// `kfree`, `memset`, `strlen`.
pub static DEMO_KO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kmod_demo.ko"));
/// Module without an `init_module` symbol whose `.init.text` head returns
/// `-EINVAL`.
pub static FAIL_KO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kmod_fail.ko"));
/// Module that imports a KPI symbol which does not exist.
pub static UNSYM_KO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kmod_unsym.ko"));

// ---------------------------------------------------------------------------
// Milestone 2B self-test
// ---------------------------------------------------------------------------

/// Drive the whole 2B path and report `[kmod] MILESTONE 2B: PASS|FAIL`.
///
/// # Safety
/// Must run at EL1 with the MMU up, after `mm::init_mmu`.
pub unsafe fn selftest() -> bool {
    use crate::mm::paging::{frames_in_use, frames_total};

    println!();
    println!("[kmod] ELF64 ET_REL loadable-module loader + Linux KPI bridge");
    println!(
        "[kmod] supported relocations: NONE ABS64 ABS32 PREL64 PREL32 MOVW_UABS_G0..G3 \
         ADR_PREL_PG_HI21 ADD_ABS_LO12_NC LDST8/16/32/64/128_ABS_LO12_NC JUMP26 CALL26"
    );
    println!(
        "[kmod] KPI table: {} symbol(s) (printk/_printk, kmalloc/__kmalloc, kzalloc, kcalloc, \
         kfree, ioremap, iounmap, memset, memcpy, memmove, strlen, strcmp, __stack_chk_fail)",
        kpi::KPI_SYMBOLS.len()
    );
    crate::mm::module::describe();

    let mut ok = true;

    // 1. ELF header validation and the name resolver, with no module involved.
    let elf_ok = elf::selftest();
    let kpi_ok = kpi::selftest();
    println!(
        "[kmod] unit checks: ELF header validation {}, KPI bridge {}",
        if elf_ok { "OK" } else { "NOT OK" },
        if kpi_ok { "OK" } else { "NOT OK" }
    );
    ok &= elf_ok && kpi_ok;

    // 2. Load -> init_module -> table -> cleanup_module -> unload.
    let frames_before = frames_in_use();
    println!();
    match load(DEMO_KO, "2b-demo") {
        Ok(slot) => {
            let rec = table()[slot];
            let good = rec.state == ModuleState::Live
                && rec.init_result == 0
                && rec.base != 0
                && rec.pages > 0
                && rec.init != 0
                && rec.cleanup != 0;
            println!(
                "[kmod] init_module returned 0 and the image is live: {}",
                if good { "OK" } else { "NOT OK" }
            );
            ok &= good;
            describe();

            let unloaded = unload("2b-demo");
            let frames_after = frames_in_use();
            let balanced = frames_after == frames_before;
            println!(
                "[kmod] frames {} -> {} (module window released {}), {} live",
                frames_before,
                frames_after,
                if unloaded { "OK" } else { "NOT OK" },
                live_count()
            );
            ok &= unloaded && balanced;
        }
        Err(e) => {
            println!("[kmod] demo module load FAILED: {:?} ({})", e, e.describe());
            ok = false;
        }
    }

    // 3. Negative return: init fails, loader rolls the image back.
    println!();
    let frames_before = frames_in_use();
    match load(FAIL_KO, "2b-fail") {
        Err(LoadError::InitFailed(code)) => {
            let frames_after = frames_in_use();
            let rolled_back = frames_after == frames_before
                && crate::mm::module::module_pages_in_use() == 0
                && find("2b-fail").is_none();
            println!(
                "[kmod] negative-return test: init returned {} (EINVAL), rollback {}, frames {} -> {}",
                code,
                if rolled_back { "clean" } else { "LEAKED" },
                frames_before,
                frames_after
            );
            ok &= rolled_back && code == -(crate::abi::errno::EINVAL as i64);
        }
        other => {
            println!("[kmod] negative-return test FAILED: unexpected result {:?}", other.map(|_| ()));
            ok = false;
        }
    }

    // 4. Unresolved import: the load must stop before execution.
    println!();
    match load(UNSYM_KO, "2b-unsym") {
        Err(LoadError::Unresolved) => {
            let clean = crate::mm::module::module_pages_in_use() == 0 && live_count() == 0;
            println!(
                "[kmod] unresolved-symbol test: load refused, frames released: {}",
                if clean { "OK" } else { "NOT OK" }
            );
            ok &= clean;
        }
        other => {
            println!("[kmod] unresolved-symbol test FAILED: unexpected result {:?}", other.map(|_| ()));
            ok = false;
        }
    }

    crate::mm::module::describe();
    println!(
        "[kmod] frame pool: {}/{} in use, {} live module(s)",
        frames_in_use(),
        frames_total(),
        live_count()
    );
    if ok {
        println!("[kmod] MILESTONE 2B: PASS");
    } else {
        println!("[kmod] MILESTONE 2B: FAIL");
    }
    ok
}
