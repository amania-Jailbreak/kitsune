//! Single-CPU QEMU virt GICv2 and the EL1 physical one-shot timer.
//!
//! The exception vector preserves the interrupted frame. The handler only
//! services devices; no scheduler or syscall state is changed here.
//! Licence: MIT OR Apache-2.0.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::arch::cpu::{cntpct_el0, read_cntfrq_el0};

mod spec {
    include!(concat!(env!("OUT_DIR"), "/virt_irq_spec.rs"));
}
use spec::*;

pub const MMIO_PAGES: [u64; 2] = [GICD_BASE as u64, GICC_BASE as u64];

static READY: AtomicBool = AtomicBool::new(false);
static VERIFIED: AtomicBool = AtomicBool::new(false);
static DELIVERIES: AtomicU32 = AtomicU32::new(0);
static UNEXPECTED: AtomicU32 = AtomicU32::new(0);
static LAST_ID: AtomicU32 = AtomicU32::new(0);
static LAST_ORIGIN: AtomicU32 = AtomicU32::new(0);
static LAST_CTL: AtomicU32 = AtomicU32::new(0);
static LAST_TICK: AtomicU64 = AtomicU64::new(0);
// QEMU virt's UART0 is SPI 1; SPI interrupt IDs start at 32.
const UART_IRQ: u32 = 33;
const GICD_ITARGETSR: u32 = 0x800;
static UART_EVENT: AtomicBool = AtomicBool::new(false);

fn read(base: u32, off: u32) -> u32 {
    // SAFETY: callers name an aligned register on a mapped EL1-only MMIO page.
    unsafe { read_volatile((base + off) as *const u32) }
}

fn write(base: u32, off: u32, value: u32) {
    // SAFETY: callers address registers supporting 32-bit device writes.
    unsafe { write_volatile((base + off) as *mut u32, value) };
}

fn gic_sync() {
    // SAFETY: serialize writes to the non-shareable board device mappings.
    unsafe { asm!("dsb sy", "isb", options(nostack, preserves_flags)) };
}

fn timer_control() -> u32 {
    let value: u64;
    // SAFETY: this driver and its vector execute at EL1.
    unsafe { asm!("mrs {}, cntp_ctl_el0", out(reg) value, options(nostack, preserves_flags)) };
    value as u32
}

fn set_timer_control(value: u32) {
    // SAFETY: writes only defined ENABLE/IMASK inputs of the EL1 physical timer.
    unsafe {
        asm!("msr cntp_ctl_el0, {}", "isb", in(reg) value as u64,
            options(nostack, preserves_flags));
    }
}

fn irq_masked() -> bool {
    let value: u64;
    // SAFETY: DAIF is read by the running EL1 context.
    unsafe { asm!("mrs {}, daif", out(reg) value, options(nostack, preserves_flags)) };
    value & DAIF_IRQ_MASK as u64 != 0
}

fn mask_irq() {
    // SAFETY: mask the local CPU IRQ class without touching the other masks.
    unsafe { asm!("msr daifset, #2", "isb", options(nostack, preserves_flags)) };
}

fn unmask_irq() {
    // SAFETY: only called after installing the vector and initializing the GIC.
    unsafe { asm!("msr daifclr, #2", "isb", options(nostack, preserves_flags)) };
}

fn int_bank(reg0: u32, id: u32) -> u32 {
    reg0 + 4 * (id / FIRST_SPI)
}

fn int_bit(id: u32) -> u32 {
    1 << (id % FIRST_SPI)
}

fn disable_ppi() {
    set_timer_control(TIMER_MASK);
    gic_sync();
    write(GICD_BASE, int_bank(D_ICENABLER, PHYS_TIMER_IRQ), int_bit(PHYS_TIMER_IRQ));
    write(GICD_BASE, int_bank(D_ICPENDR, PHYS_TIMER_IRQ), int_bit(PHYS_TIMER_IRQ));
    gic_sync();
}

/// Enable forwarding only on the explicitly supported board profile.
fn init() -> bool {
    let revision = (read(GICD_BASE, D_PIDR2) >> ARCH_REV_SHIFT) & ARCH_REV_MASK;
    let typer = read(GICD_BASE, D_TYPER);
    if revision != ARCH_GICV2 || typer & SECURITY_EXT != 0 {
        crate::println!("[irq] unsupported distributor: revision {} typer {:#x}", revision, typer);
        return false;
    }
    write(GICC_BASE, C_CTLR, 0);
    write(GICD_BASE, D_CTLR, 0);
    disable_ppi();
    // SAFETY: the priority field supports a byte write; do not change neighbors.
    unsafe {
        write_volatile((GICD_BASE + D_IPRIORITYR + PHYS_TIMER_IRQ) as *mut u8, TIMER_PRIORITY as u8);
    }
    write(GICC_BASE, C_PMR, CPU_PRIORITY_MASK);
    write(GICD_BASE, D_CTLR, ENABLE_FORWARDING);
    write(GICC_BASE, C_CTLR, ENABLE_FORWARDING);
    gic_sync();
    READY.store(true, Relaxed);
    true
}

fn arm(deadline: u64) {
    disable_ppi();
    // SAFETY: the comparator takes absolute physical counter ticks at EL1.
    unsafe { asm!("msr cntp_cval_el0, {}", "isb", in(reg) deadline, options(nostack, preserves_flags)) };
    write(GICD_BASE, int_bank(D_ISENABLER, PHYS_TIMER_IRQ), int_bit(PHYS_TIMER_IRQ));
    gic_sync();
    set_timer_control(TIMER_ENABLE);
}

/// Service one acknowledged hardware IRQ, without touching the saved frame.
pub fn dispatch(origin: u32) {
    if !READY.load(Relaxed) {
        return;
    }
    let raw = read(GICC_BASE, C_IAR);
    let id = raw & INTID_MASK;
    if id >= SPURIOUS_FIRST {
        return;
    }
    if id == PHYS_TIMER_IRQ {
        let ctl = timer_control();
        // The source is level-sensitive. Make it inactive before ending the IRQ.
        set_timer_control(TIMER_MASK);
        if ctl & (TIMER_ENABLE | TIMER_STATUS) == TIMER_ENABLE | TIMER_STATUS {
            LAST_ID.store(id, Relaxed);
            LAST_ORIGIN.store(origin, Relaxed);
            LAST_CTL.store(ctl, Relaxed);
            LAST_TICK.store(cntpct_el0(), Relaxed);
            DELIVERIES.fetch_add(1, Relaxed);
        } else {
            UNEXPECTED.fetch_add(1, Relaxed);
        }
    } else if id == UART_IRQ {
        crate::drivers::uart::rx_irq(false);
        UART_EVENT.store(true, Relaxed);
    } else {
        if id >= FIRST_PPI {
            write(GICD_BASE, int_bank(D_ICENABLER, id), int_bit(id));
        }
        UNEXPECTED.fetch_add(1, Relaxed);
    }
    gic_sync();
    write(GICC_BASE, C_EOIR, raw);
    gic_sync();
    if id == PHYS_TIMER_IRQ || id == UART_IRQ {
        // SAFETY: publish the event only after the latch and device are updated.
        unsafe { asm!("sev", options(nostack, preserves_flags)) };
    }
}

/// Same physical timer wait as wait_until, with the verified QEMU board's UART
/// as an optional wake source. Returns true for either latched event.
pub(crate) fn wait_until_or_uart(deadline: u64) -> bool {
    if !crate::drivers::uart::rx_room() { return wait_until(deadline); }
    if deadline <= cntpct_el0() { return true; }
    if !available() || !irq_masked() { return false; }
    let before = deliveries();
    UART_EVENT.store(false, Relaxed);
    arm(deadline);
    // Board profile is single CPU/GICv2/security extensions off.
    unsafe {
        write_volatile((GICD_BASE + GICD_ITARGETSR + UART_IRQ) as *mut u8, 1);
        write_volatile((GICD_BASE + D_IPRIORITYR + UART_IRQ) as *mut u8, TIMER_PRIORITY as u8);
    }
    write(GICD_BASE, int_bank(D_ICPENDR, UART_IRQ), int_bit(UART_IRQ));
    write(GICD_BASE, int_bank(D_ISENABLER, UART_IRQ), int_bit(UART_IRQ));
    crate::drivers::uart::rx_irq(true);
    gic_sync();
    unmask_irq();
    while deliveries() == before && !UART_EVENT.load(Relaxed) {
        unsafe { asm!("wfe", options(nostack, preserves_flags)); }
    }
    mask_irq();
    crate::drivers::uart::rx_irq(false);
    write(GICD_BASE, int_bank(D_ICENABLER, UART_IRQ), int_bit(UART_IRQ));
    write(GICD_BASE, int_bank(D_ICPENDR, UART_IRQ), int_bit(UART_IRQ));
    disable_ppi();
    UART_EVENT.load(Relaxed) || LAST_TICK.load(Relaxed) >= deadline
}

/// True only after this boot observed actual delivery and successful rearm.
pub fn available() -> bool {
    VERIFIED.load(Relaxed)
}

pub fn deliveries() -> u32 {
    DELIVERIES.load(Relaxed)
}

/// Borrow the comparator while the ordinary single task executes at EL0.
/// Its owner must disarm before processing any lower-EL synchronous exception.
pub(crate) fn arm_el0_timer(deadline: u64) -> bool {
    if !available() || !irq_masked() { return false; }
    arm(deadline);
    true
}

pub(crate) fn disarm_el0_timer() {
    disable_ppi();
}

/// Wait for a local one-shot, without repeatedly sampling the clock in the
/// wait loop. The IRQ sends an event after EOI, closing the check/WFE race.
/// Called only from masked, single-core scheduler or syscall context.
pub fn wait_until(deadline: u64) -> bool {
    if deadline <= cntpct_el0() {
        return true;
    }
    if !available() || !irq_masked() {
        return false;
    }
    let before = deliveries();
    arm(deadline);
    unmask_irq();
    while deliveries() == before {
        // SAFETY: the sole armed interrupt signals an event on completion. The
        // event register latches a notification that precedes this instruction.
        unsafe { asm!("wfe", options(nostack, preserves_flags)) };
    }
    mask_irq();
    disable_ppi();
    LAST_TICK.load(Relaxed) >= deadline
}

/// Counter wait independent of the interrupt being tested. The iteration cap
/// also prevents a broken/stalled counter from hanging the boot probe.
fn observe(budget: u64, mut condition: impl FnMut() -> bool) -> bool {
    let start = cntpct_el0();
    for _ in 0..1_000_000 {
        if condition() {
            return true;
        }
        if cntpct_el0().wrapping_sub(start) >= budget {
            break;
        }
        core::hint::spin_loop();
    }
    condition()
}

fn wait_ticks(ticks: u64, budget: u64) -> bool {
    let start = cntpct_el0();
    observe(budget, || cntpct_el0().wrapping_sub(start) >= ticks)
}

fn arrived(count: u32, started: u64, delay: u64) -> bool {
    DELIVERIES.load(Relaxed) == count && LAST_ID.load(Relaxed) == PHYS_TIMER_IRQ
        && LAST_ORIGIN.load(Relaxed) == EL1_SPX_ORIGIN
        && LAST_CTL.load(Relaxed) & (TIMER_ENABLE | TIMER_STATUS) == TIMER_ENABLE | TIMER_STATUS
        && LAST_TICK.load(Relaxed).wrapping_sub(started) >= delay
}

fn verdict(ok: bool) -> &'static str {
    if ok { "PASS" } else { "FAIL" }
}

/// Boot-time proof of delivery and rearming, without permanently enabling IRQs.
pub fn selftest() {
    let was_masked = irq_masked();
    mask_irq();
    let freq = read_cntfrq_el0();
    if !was_masked || freq == 0 {
        crate::println!("[irq] FAIL premise: expected a masked CPU IRQ and a live counter; freq={}", freq);
        if !was_masked { unmask_irq(); }
        crate::println!("[irq] GICv2 physical timer: FAIL");
        return;
    }
    if !init() {
        // Unsupported boards continue booting with IRQs masked, as before.
        crate::println!("[irq] GICv2 physical timer: not run on unsupported board");
        return;
    }

    let delay = (freq / 1000).max(1);
    let budget = delay.saturating_mul(100);
    let initial = DELIVERIES.load(Relaxed);
    let unexpected = UNEXPECTED.load(Relaxed);
    let start = cntpct_el0();
    arm(start.wrapping_add(delay));
    let pending = observe(budget, || timer_control() & TIMER_STATUS != 0);
    let masked = pending && irq_masked() && DELIVERIES.load(Relaxed) == initial;
    crate::println!("[irq] IRQ-1: {} pending={} count={}", verdict(masked), pending, DELIVERIES.load(Relaxed));

    unmask_irq();
    let first = observe(budget, || DELIVERIES.load(Relaxed) != initial)
        && arrived(initial.wrapping_add(1), start, delay)
        && UNEXPECTED.load(Relaxed) == unexpected;
    let first_id = LAST_ID.load(Relaxed);
    let first_origin = LAST_ORIGIN.load(Relaxed);
    let first_ctl = LAST_CTL.load(Relaxed);
    let quiet = wait_ticks(delay.saturating_mul(2), budget)
        && DELIVERIES.load(Relaxed) == initial.wrapping_add(1)
        && timer_control() & (TIMER_ENABLE | TIMER_MASK) == TIMER_MASK
        && UNEXPECTED.load(Relaxed) == unexpected;

    mask_irq();
    let restart = cntpct_el0();
    arm(restart.wrapping_add(delay));
    unmask_irq();
    let second = observe(budget, || DELIVERIES.load(Relaxed) == initial.wrapping_add(2))
        && arrived(initial.wrapping_add(2), restart, delay)
        && UNEXPECTED.load(Relaxed) == unexpected;
    mask_irq();
    disable_ppi();
    // Entry premise was masked. Keep the mask and timer disabled for normal boot.
    crate::println!("[irq] IRQ-2: {} id={} origin={} ctl={:#x}", verdict(first), first_id, first_origin, first_ctl);
    crate::println!("[irq] IRQ-3: {} quiet={} rearm={} count={}", verdict(quiet && second), quiet, second, DELIVERIES.load(Relaxed));
    let verified = masked && first && quiet && second;
    VERIFIED.store(verified, Relaxed);
    crate::println!("[irq] GICv2 physical timer: {}", verdict(verified));
}
