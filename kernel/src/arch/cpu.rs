//! Low-level CPU control: system-register access, barriers, and helpers used by
//! the bootstrap and the exception layer.
//!
//! Register / encoding names follow `arm64_mmu_exceptions.jsonl`.

use core::arch::asm;

// ---- Named system-register accessors (typed, so `asm!` accepts them) ----

/// Read VBAR_EL1 (exception vector base address register).
#[inline(always)]
pub fn read_vbar_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, vbar_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Write VBAR_EL1.
#[inline(always)]
pub unsafe fn write_vbar_el1(v: u64) {
    asm!("msr vbar_el1, {}", in(reg) v, options(nomem, nostack));
    asm!("isb", options(nomem, nostack));
}

/// Read the current exception level (EL0..EL3) encoded in CurrentEL[3:2].
#[inline(always)]
pub fn current_el() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, CurrentEL", out(reg) v, options(nomem, nostack)) };
    (v >> 2) & 0x3
}

#[inline(always)]
pub fn read_esr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, esr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_far_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, far_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_elr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, elr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_spsr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, spsr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_sp_el0() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, sp_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn read_current_sp() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, sp", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read MAIR_EL1 (memory attribute indirection).
#[inline(always)]
pub fn read_mair_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, mair_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read TCR_EL1 (translation control).
#[inline(always)]
pub fn read_tcr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, tcr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read TTBR0_EL1 (low-VA translation base).
#[inline(always)]
pub fn read_ttbr0_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read TTBR1_EL1 (high-VA translation base).
#[inline(always)]
pub fn read_ttbr1_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, ttbr1_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read SCTLR_EL1 (system control); bit0 is the MMU enable (M).
#[inline(always)]
pub fn read_sctlr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, sctlr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read CPACR_EL1 (architectural feature access control).
#[inline(always)]
pub fn read_cpacr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cpacr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read CNTKCTL_EL1 (counter-timer kernel control).
#[inline(always)]
pub fn read_cntkctl_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cntkctl_el1", out(reg) v, options(nomem, nostack)) };
    v
}

// ---- EL0-facing architectural control bits -------------------------------
//
// A user program is allowed to use these registers only when the kernel opts
// in; otherwise the access traps to EL1 as a synchronous exception even though
// the instruction itself is perfectly ordinary.

/// `CPACR_EL1.FPEN`, bits [21:20] = `0b11`: no FP/SIMD trap at EL0 or EL1.
pub const CPACR_FPEN_EL0_EL1: u64 = 0b11 << 20;

/// `CNTKCTL_EL1.EL0PCTEN`, bit 0: EL0 may read `CNTPCT_EL0`.
pub const CNTKCTL_EL0PCTEN: u64 = 1 << 0;

/// `CNTKCTL_EL1.EL0VCTEN`, bit 1: EL0 may read `CNTVCT_EL0` (and `CNTFRQ_EL0`).
pub const CNTKCTL_EL0VCTEN: u64 = 1 << 1;

/// `SCTLR_EL1.DZE`, bit 14: EL0 may execute `DC ZVA`.
pub const SCTLR_DZE: u64 = 1 << 14;

/// `SCTLR_EL1.UCT`, bit 15: EL0 may read `CTR_EL0`.
pub const SCTLR_UCT: u64 = 1 << 15;

/// Enable the architectural controls an EL0 user program needs.
///
/// * `CPACR_EL1.FPEN` — FP/SIMD (NEON) is not trapped from EL0 or EL1. The
///   compiler emits NEON for bulk copies and formatting, so this must also be
///   set before any Rust code runs (see `boot/start.S`).
/// * `CNTKCTL_EL1.EL0PCTEN|EL0VCTEN` — EL0 reads of `CNTPCT_EL0`,
///   `CNTVCT_EL0` and `CNTFRQ_EL0` are permitted. Without them the read traps
///   to EL1 as an unallocated synchronous exception.
/// * `SCTLR_EL1.DZE|UCT` — EL0 may use `DC ZVA` and read `CTR_EL0` (cache-line
///   geometry), which memset-style helpers check at startup.
///
/// All three registers are read-modify-written, so bits the kernel already
/// relies on (MMU enable, cache enable, …) are preserved.
///
/// # Safety
/// Writes system registers that change what EL0 may do; call once during boot
/// before any user context is entered.
pub unsafe fn enable_el0_controls() {
    let cpacr = read_cpacr_el1() | CPACR_FPEN_EL0_EL1;
    asm!("msr cpacr_el1, {}", in(reg) cpacr, options(nomem, nostack));

    let cntkctl = read_cntkctl_el1() | CNTKCTL_EL0PCTEN | CNTKCTL_EL0VCTEN;
    asm!("msr cntkctl_el1, {}", in(reg) cntkctl, options(nomem, nostack));

    let sctlr = read_sctlr_el1() | SCTLR_DZE | SCTLR_UCT;
    asm!("msr sctlr_el1, {}", in(reg) sctlr, options(nomem, nostack));

    asm!("isb", options(nomem, nostack));
}

#[inline(always)]
pub fn read_midr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, midr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

/// Read MPIDR_EL1 (affinity of the current PE).
#[inline(always)]
pub fn read_mpidr_el1() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub fn dsb_sy() {
    unsafe { asm!("dsb sy", options(nomem, nostack)) };
}

#[inline(always)]
pub fn isb() {
    unsafe { asm!("isb", options(nomem, nostack)) };
}

/// Wait for event.
#[inline(always)]
pub fn wfe() {
    unsafe { asm!("wfe", options(nomem, nostack)) };
}

/// Enable the MMU by setting SCTLR_EL1.M (bit 0) and flushing I-cache.
#[inline(always)]
pub unsafe fn enable_mmu() {
    let mut sctlr: u64;
    asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
    sctlr |= 1 << 0; // M: MMU enable
    sctlr |= 1 << 2; // C: data cache enable
    sctlr |= 1 << 12; // I: instruction cache enable
    asm!("tlbi vmalle1is", "dsb ish", options(nomem, nostack));
    asm!("msr sctlr_el1, {}", in(reg) sctlr, options(nomem, nostack));
    asm!("isb", options(nomem, nostack));
}

/// Read CTR_EL0 (cache type register). `DminLine` is bits [19:16].
#[inline(always)]
pub fn read_ctr_el0() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Size of the smallest data-cache line, in bytes (`4 << DminLine`).
#[inline(always)]
pub fn dcache_line_size() -> u64 {
    let dminline = (read_ctr_el0() >> 16) & 0xf;
    4u64 << dminline
}

/// Clean and invalidate the data cache for `[va, va+len)` out to the point of
/// coherency.
///
/// Code written through a normal (cacheable) mapping must reach memory before
/// the instruction cache is invalidated, otherwise the core may fetch stale
/// instructions.
///
/// # Safety
/// `va`/`len` must cover mapped, readable memory.
pub unsafe fn clean_dcache_range(va: u64, len: u64) {
    let line = dcache_line_size();
    if line == 0 || len == 0 {
        return;
    }
    let mut line_va = va & !(line - 1);
    let end = va.wrapping_add(len);
    while line_va < end {
        asm!("dc civac, {}", in(reg) line_va, options(nostack));
        line_va = line_va.wrapping_add(line);
    }
    asm!("dsb ish", options(nomem, nostack));
}

/// Invalidate the entire instruction cache and serialise the pipeline.
///
/// The sequence is `dsb ish` + `ic iallu` + `dsb ish` + `isb`: wait for prior
/// stores, drop every cached instruction line, wait again, then resynchronise.
#[inline(always)]
pub unsafe fn invalidate_icache_all() {
    asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nomem, nostack));
}

/// Read CNTPCT_EL0 (monotonic counter).
#[inline(always)]
pub fn cntpct_el0() -> u64 {
    let v: u64;
    unsafe {
        asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack));
    }
    v
}
