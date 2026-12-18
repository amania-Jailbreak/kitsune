//! Read-only QEMU virt UTC RTC. See specs/rtc_wall_clock.md.
//! Licence: MIT OR Apache-2.0.

pub const BASE: u64 = 0x0901_0000;
/// Device-mapped single sample. A missing device cannot produce a time.
pub fn seconds() -> Option<u32> {
    use crate::mm::paging;
    if paging::translate(BASE) != Some(BASE) {
        return None;
    }
    let read = |offset: u64| unsafe { core::ptr::read_volatile((BASE + offset) as *const u32) };
    // PrimeCell part number 0x031, ARM designer ID 0x41.
    if read(0xfe0) & 0xff != 0x31 || read(0xfe4) & 0xff != 0x10
        || read(0xfe8) & 0xf != 0x4 {
        return None;
    }
    Some(read(0))
}

static BOOT_SAMPLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Preserve the RTC time of kernel initialization, not the later query time.
pub(crate) fn capture_boot() {
    if let Some(sample) = seconds() {
        let _ = BOOT_SAMPLE.compare_exchange(0, u64::from(sample) + 1,
            core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed);
    }
}

pub fn boot_seconds() -> Option<u32> {
    let encoded = BOOT_SAMPLE.load(core::sync::atomic::Ordering::Relaxed);
    encoded.checked_sub(1).and_then(|s| u32::try_from(s).ok())
}
