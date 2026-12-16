//! The commpage: one read-execute EL0 page at a fixed virtual address.
//!
//! The base address, the page size and every field offset come from
//! `specs/dyld_runtime_abi.jsonl` (`commpage_base`, `commpage_field`) — they are
//! generated into [`spec`] by `build.rs`, so the kernel carries no transcribed
//! copy of them. `pfz=` in the `apple[]` vector points at this page: the record
//! defines that key as "virtual address of the commpage text area", and the
//! commpage is exactly that area, mapped `r-x` for EL0.
//!
//! The page is mapped writable for the kernel only (the loader fills it through
//! the identity map, then the leaf descriptor is `USER_RX`: EL0 may read and
//! execute it, never write it).
//!
//! Values the specification does not pin down (the signature bytes, the layout
//! revision, and the feature flags) are the kernel's own; each one is documented
//! next to its definition below. Fields the kernel has no source for
//! (time-of-day, boot time, memory pressure, dyld flags) are published as zero.
//!
//! Licence: MIT OR Apache-2.0.

/// Constants generated from `specs/dyld_runtime_abi.jsonl` by `build.rs`.
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/commpage_spec.rs"));
}

use super::desc::{Attributes, PAGE_SIZE};
use super::paging::{alloc_pages, map_user_page_at, translate};
use super::vma::{self, Vma, VmaKind};

/// Base virtual address of the commpage (`commpage_base.base_address`).
pub use spec::COMMPAGE_BASE as BASE;
/// Size of the commpage mapping (`commpage_base.page_size`).
pub use spec::COMMPAGE_SIZE as SIZE;

/// `_COMM_PAGE_SIGNATURE`: the kernel's 16-byte page signature. The record fixes
/// the offset and the length only.
pub const SIGNATURE: [u8; 16] = spec::SIGNATURE;

/// `_COMM_PAGE_VERSION`: layout revision of this page. The record fixes the
/// field (uint16) but not its value, so the kernel publishes its own.
pub const VERSION: u16 = 1;

/// Page shift the kernel uses for both user and kernel mappings (`4 KiB`).
pub const PAGE_SHIFT: u8 = 12;

/// Cache line size of the emulated CPU (Cortex-A72: 64 bytes).
pub const CACHE_LINESIZE: u16 = 64;

/// Physical memory this kernel manages: its frame pool plus the mapping
/// windows. Reported by `hw.memsize` and `_COMM_PAGE_MEMORY_SIZE`.
pub const PHYS_MEM_BYTES: u64 = 64 * 1024 * 1024;

/// One published field: `(offset from base, width in bytes, value)`.
struct Field(u64, u8, u64);

/// Every field the specified layout defines, in ascending offset order.
///
/// The signature (offset 0, 16 bytes) is written separately from [`SIGNATURE`].
const FIELDS: &[Field] = &[
    // No CPU feature bit is defined by the specification, so both capability
    // words are zero: a consumer must treat them as "no optional feature".
    Field(spec::OFF_CPU_CAPABILITIES64, 8, 0),
    Field(spec::OFF_VERSION, 2, VERSION as u64),
    Field(spec::OFF_CPU_CAPABILITIES, 4, 0),
    // One CPU, 4 KiB pages, one cluster: the kernel's own configuration.
    Field(spec::OFF_NCPUS, 1, 1),
    Field(spec::OFF_USER_PAGE_SHIFT_64, 1, PAGE_SHIFT as u64),
    Field(spec::OFF_CACHE_LINESIZE, 2, CACHE_LINESIZE as u64),
    Field(spec::OFF_CPU_CLUSTERS, 1, 1),
    Field(spec::OFF_MEMORY_PRESSURE, 4, 0),
    Field(spec::OFF_PHYSICAL_CPUS, 1, 1),
    Field(spec::OFF_LOGICAL_CPUS, 1, 1),
    Field(spec::OFF_KERNEL_PAGE_SHIFT, 1, PAGE_SHIFT as u64),
    Field(spec::OFF_MEMORY_SIZE, 8, PHYS_MEM_BYTES),
    // No wall clock, no boot-time offset and no dyld flags exist in this kernel.
    Field(spec::OFF_TIMEOFDAY_DATA, 40, 0),
    Field(spec::OFF_CPUFAMILY, 4, 0),
    Field(spec::OFF_TIMEBASE_OFFSET, 8, 0),
    Field(spec::OFF_USER_TIMEBASE, 1, 0),
    Field(spec::OFF_CONT_TIMEBASE, 8, 0),
    Field(spec::OFF_BOOTTIME_USEC, 8, 0),
    Field(spec::OFF_APPROX_TIME, 8, 0),
    Field(spec::OFF_APPROX_TIME_SUPPORTED, 1, 0),
    Field(spec::OFF_MULTIUSER_CONFIG, 4, 0),
    Field(spec::OFF_DYLD_FLAGS, 8, 0),
];

/// Fill one frame with the specified field layout.
///
/// # Safety
/// `pa` must be a 4 KiB frame owned by the caller.
unsafe fn fill(pa: u64) {
    core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE);
    for &Field(off, width, value) in FIELDS {
        for i in 0..width as u64 {
            core::ptr::write_volatile((pa + off + i) as *mut u8, (value >> (8 * i)) as u8);
        }
    }
    for (i, b) in SIGNATURE.iter().enumerate() {
        core::ptr::write_volatile((pa + spec::OFF_SIGNATURE + i as u64) as *mut u8, *b);
    }
}

/// Allocate, fill and map the commpage at its specified base address.
///
/// Returns the base address on success. The mapping is `r-x` for EL0
/// (`Attributes::USER_RX`: EL0 read + execute, write-protected) and is recorded
/// in the VMA table so the VM layer cannot hand the address out again.
///
/// # Safety
/// Requires the MMU to be up and the base address to be free.
pub unsafe fn install() -> Option<u64> {
    let pa = alloc_pages(1)?;
    fill(pa);
    if !map_user_page_at(BASE, pa, Attributes::USER_RX) {
        return None;
    }
    if !vma::insert(Vma::new(BASE, BASE + SIZE, 1 | 4, VmaKind::Comm, "commpage")) {
        return None;
    }
    Some(BASE)
}

/// Read a field back through the user mapping — i.e. exactly the bytes an EL0
/// reader sees, not the kernel's copy of the value.
pub fn read_u64(off: u64) -> Option<u64> {
    let pa = translate(BASE + off)?;
    Some(unsafe { core::ptr::read_volatile(pa as *const u64) })
}

/// Read a `u16` field through the user mapping.
pub fn read_u16(off: u64) -> Option<u16> {
    let pa = translate(BASE + off)?;
    Some(unsafe { core::ptr::read_volatile(pa as *const u16) })
}

/// Read a `u8` field through the user mapping.
pub fn read_u8(off: u64) -> Option<u8> {
    let pa = translate(BASE + off)?;
    Some(unsafe { core::ptr::read_volatile(pa as *const u8) })
}

/// Copy bytes out of the user mapping.
pub fn read_bytes(off: u64, out: &mut [u8]) -> bool {
    for (i, slot) in out.iter_mut().enumerate() {
        match translate(BASE + off + i as u64) {
            Some(pa) => *slot = unsafe { core::ptr::read_volatile(pa as *const u8) },
            None => return false,
        }
    }
    true
}

/// Print the mapped layout for the boot transcript.
pub fn describe() {
    crate::println!(
        "> comm: base={:#x} size={:#x} r-x (EL0 read/execute, write-protected)",
        BASE,
        SIZE
    );
    for &Field(off, width, value) in FIELDS {
        crate::println!(
            "> comm:   +{:#05x} {:>2} byte(s) = {:#x}",
            off,
            width,
            value
        );
    }
    crate::println!(
        "> comm:   +{:#05x} 16 byte(s) = {:?}",
        spec::OFF_SIGNATURE,
        core::str::from_utf8(&SIGNATURE).unwrap_or("?")
    );
}
