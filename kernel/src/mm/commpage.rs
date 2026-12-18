//! The two fixed commpage pages at their specified virtual addresses.
//!
//! The addresses, the page sizes and every field offset come from
//! `specs/dyld_runtime_abi.jsonl` (`commpage_base`, `commpage_field`,
//! `commpage_ro_base`, `commpage_ro_field`) — they are generated into [`spec`]
//! by `build.rs`, so the kernel carries no transcribed copy of them. `pfz=` in
//! the `apple[]` vector gives the address of optional executable text.
//! This kernel installs only data pages, so that address is zero.
//!
//! * **First page** (`commpage_base`, `0xf_ffff_c000`): mapped read-only and execute-never for EL0.
//!   The kernel fills it once at install time through the identity map; EL0 may
//!   read it and never write or execute it.
//! * **Second page** (`commpage_ro_base`, `0xf_ffff_4000`, 32 KiB below the
//!   first): the page that carries the fields a consumer must be able to read but
//!   the kernel must not be able to modify after boot
//!   (`commpage_ro_rules/second_page_contract`). It is mapped for `RO_SIZE`
//!   bytes, readable from EL0, **not** writable and **not** executable: the leaf
//!   is present with `AP = 0b11` (EL1/EL0 read-only) and `UXN = 1`, so an EL0
//!   write or fetch is a *permission* fault at level 3 rather than a translation
//!   fault, which is what the record's `fault_expectations` require. Leaving the
//!   address unmapped is explicitly not a permitted degradation.
//!
//! The contract is that at every published offset the two pages return equal
//! bytes; `second_page_contract.allowed_implementations` permits one physical
//! page mapped twice or two pages populated identically. This implementation
//! takes the second variant: the second page's first frame is a *copy* of the
//! first page's frame, byte for byte, taken at the moment both are filled. One
//! physical page mapped at both addresses would be indistinguishable to a
//! consumer, but this build's frame accounting releases a leaf's frame by its
//! output address (`release_user_space`), so an alias would be freed twice; the
//! copy keeps the addresses independent and the bytes equal.
//!
//! The values are written once during [`install`] and never again, and the fixed
//! addresses plus the reserved region around them are recorded as guard regions
//! so the general mapping paths cannot hand them out
//! (`second_page_contract.requirements`).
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
use super::paging::{alloc_pages, free_pages, map_user_page_at, translate};
use super::vma::{self, Vma, VmaKind};

/// Base virtual address of the commpage (`commpage_base.base_address`).
pub use spec::COMMPAGE_BASE as BASE;
/// Size of the commpage mapping (`commpage_base.page_size`).
pub use spec::COMMPAGE_SIZE as SIZE;
/// Base virtual address of the second fixed page (`commpage_ro_base`).
pub use spec::COMMPAGE_RO_BASE as RO_BASE;
/// Size of the second fixed page's mapping (`commpage_ro_base.page_size`).
pub use spec::COMMPAGE_RO_SIZE as RO_SIZE;
/// `commpage_ro_field/_COMM_PAGE_USER_PAGE_SHIFT_64.value`.
pub const RO_USER_PAGE_SHIFT_64: u64 = spec::RO_USER_PAGE_SHIFT_64;

/// `_COMM_PAGE_SIGNATURE`: the kernel's 16-byte page signature. The record fixes
/// the offset and the length only.
pub const SIGNATURE: [u8; 16] = spec::SIGNATURE;

// ---------------------------------------------------------------------------
// The reserved window and the requests that may not touch it
// ---------------------------------------------------------------------------
//
// `commpage_ro_rules/second_page_contract.guard_region` makes the two published
// pages and the two guard pages between and below them one window of four 16 KiB
// pages, and `fixed_address_request_rule` says which user requests must be
// refused at the point of the request. Both pages are the last 64 KiB below
// `0x1_0000_0000`, so the window is that 64 KiB block: its base is the second
// page's address rounded down, and everything the rules below need is derived
// from the two published addresses the specification fixes.
//
// A refusal is a property of the *request*, never a fault: nothing inside the
// window changes, both pages keep their bytes, their protection and their
// mapping, and the caller is told through the status of its own interface.

/// First byte of the reserved window (`guard_region.window`).
pub const WINDOW_BASE: u64 = spec::COMMPAGE_RO_BASE & !0xffff;
/// First byte above the reserved window (`guard_region.window`, end exclusive).
pub const WINDOW_END: u64 = WINDOW_BASE + 0x1_0000;

/// True when `[start, end)` names any byte of the reserved window.
///
/// The endpoints are page-aligned by every caller, and a 16 KiB page cannot be
/// split, so "names one byte" and "names the page" are the same request.
#[inline]
pub fn names_window(start: u64, end: u64) -> bool {
    start < WINDOW_END && WINDOW_BASE < end
}

/// The request classes `fixed_address_request_rule.covered_requests` names.
///
/// The status of a refusal is a property of the class, not of the call site:
/// each interface reads it through [`Refusal::kern_return`] (the VM layer) or
/// [`Refusal::errno`] (the BSD layer).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// A release or an unmap, or the replacement of the mapping: status 1
    /// (`INVALID_ADDRESS`), error 22.
    Release,
    /// A protection change that would add write or execute access, remove read
    /// access or widen the maximum protection: status 2
    /// (`PROTECTION_FAILURE`), error 13.
    Protection,
    /// An allocation or mapping at a fixed address inside the window: status 3
    /// (`NO_SPACE`), error 12.
    FixedMap,
}

impl Refusal {
    /// `error_convention.vm_interfaces` — the `kern_return_t` value.
    #[inline]
    pub const fn kern_return(self) -> u32 {
        match self {
            Refusal::Release => 1,     // INVALID_ADDRESS
            Refusal::Protection => 2,  // PROTECTION_FAILURE
            Refusal::FixedMap => 3,    // NO_SPACE
        }
    }

    /// `error_convention.bsd_interfaces` — the errno value.
    #[inline]
    pub const fn errno(self) -> i32 {
        match self {
            Refusal::Release => crate::abi::errno::EINVAL,  // 22
            Refusal::Protection => crate::abi::errno::EACCES, // 13
            Refusal::FixedMap => crate::abi::errno::ENOMEM, // 12
        }
    }

    /// A short name for the transcript.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::Release => "release",
            Refusal::Protection => "protection",
            Refusal::FixedMap => "fixed-address mapping",
        }
    }
}

/// What the window rule says about one request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Window {
    /// The request names no byte of the window: the rule says nothing about it.
    Unnamed,
    /// The request names the window and is refused in full.
    Refused(Refusal),
    /// The request names the window and asks for exactly the protection the
    /// published pages already have: it succeeds and changes nothing
    /// (`fixed_address_request_rule.allowed_requests`).
    Noop,
}

/// The rule for a release or an unmap of `[start, end)`.
///
/// A partial overlap is refused in full — never trimmed to the part outside the
/// window and never applied to the part inside it.
#[inline]
pub fn release(start: u64, end: u64) -> Window {
    if names_window(start, end) {
        Window::Refused(Refusal::Release)
    } else {
        Window::Unnamed
    }
}

/// The rule for a protection change of `[start, end)` to `prot`.
///
/// The request is accepted — and changes nothing — only when it takes nothing
/// away from any page of the window it names: no access it does not already
/// have is added, and the read access it has is not removed. Everything else is
/// refused, which covers all three refused classes of the rule: adding write,
/// adding execute, removing read, and widening the maximum protection (an added
/// access is exactly what a widened maximum would later permit).
///
/// The comparison is against the protection each page carries at this moment, so
/// "asks for the existing protection" is the accepted case the record names
/// (`fixed_address_request_rule.allowed_requests`), and a subset that still keeps
/// read is accepted the same way.
pub fn protection(start: u64, end: u64, prot: i32) -> Window {
    if !names_window(start, end) {
        return Window::Unnamed;
    }
    let read = super::vm::PROT_READ;
    let mut va = start & !(PAGE_SIZE as u64 - 1);
    while va < end {
        if names_window(va, va + 1) {
            // The protection of the page now: a guard page of the window holds
            // no mapping and therefore no access at all.
            let current = match super::vma::find(va) {
                Some(v) if v.kind == VmaKind::Comm => v.prot,
                _ => 0,
            };
            let adds = prot & !current != 0;
            let removes_read = current & read != 0 && prot & read == 0;
            let adds_read = current & read == 0 && prot & read != 0;
            if adds || removes_read || adds_read {
                return Window::Refused(Refusal::Protection);
            }
        }
        va = va.saturating_add(PAGE_SIZE as u64);
    }
    Window::Noop
}

/// The rule for an allocation or a mapping at a fixed address.
#[inline]
pub fn fixed_map(start: u64, end: u64) -> Window {
    if names_window(start, end) {
        Window::Refused(Refusal::FixedMap)
    } else {
        Window::Unnamed
    }
}

/// `_COMM_PAGE_VERSION`: layout revision of this page. The record fixes the
/// field (uint16) but not its value, so the kernel publishes its own.
pub const VERSION: u16 = 1;

/// The protection the second fixed page carries: read only, no write, no execute
/// (`commpage_ro_base.access`). It is also its maximum protection, so no later
/// request can widen it.
pub const PROT_READ_ONLY: i32 = 1;

/// The first fixed page has the same read-only data protection as its sibling.
pub const COMMPAGE_PROT: i32 = PROT_READ_ONLY;

/// No optional executable text area is installed.
pub const PFZ: &str = spec::ABSENT_TEXT_PFZ;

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
    // `commpage_ro_field/_COMM_PAGE_USER_PAGE_SHIFT_64.value` is 14 for every
    // arm64 configuration and does not follow the hardware page size, so the
    // first page publishes the same byte the second page must carry.
    Field(spec::OFF_USER_PAGE_SHIFT_64, 1, RO_USER_PAGE_SHIFT_64),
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
/// Returns the base address on success. The mapping is read-only and
/// execute-never for EL0 and is recorded
/// in the VMA table so the VM layer cannot hand the address out again.
///
/// # Safety
/// Requires the MMU to be up and the base address to be free.
pub unsafe fn install() -> Option<u64> {
    let pages = (SIZE / PAGE_SIZE as u64) as usize;
    let pa = alloc_pages(pages)?;
    // One computation per field, into the first page's frame. `fill` is the only
    // writer of a published byte in the whole kernel; everything the second page
    // publishes is taken from the result of this call and from nothing else.
    fill(pa);

    // ---- the second fixed page (`commpage_ro_base`) ----
    //
    // `RO_SIZE` bytes, EL0 read-only and execute-never. The first frame receives
    // a byte-for-byte copy of the first page's frame, taken here, before either
    // page is mapped for EL0 and long before any user context exists, so the two
    // addresses publish equal bytes from the first moment a reader can observe
    // them (`two_page_content_contract.write_model`: one write per field, into
    // both pages, completed before the write permission goes away; no copy or
    // refresh afterwards). The copy covers the whole 4 KiB frame because every
    // published offset lies inside it; the bytes of the rest of the page are
    // explicitly not constrained by the record.
    let ro_pages = (RO_SIZE / PAGE_SIZE as u64) as usize;
    if ro_pages == 0 {
        free_pages(pa, pages);
        return None;
    }
    let ro = match alloc_pages(ro_pages) {
        Some(ro) => ro,
        None => {
            free_pages(pa, pages);
            return None;
        }
    };
    core::ptr::copy_nonoverlapping(pa as *const u8, ro as *mut u8, PAGE_SIZE);

    for i in 0..pages {
        if !map_user_page_at(BASE + (i * PAGE_SIZE) as u64, pa + (i * PAGE_SIZE) as u64,
                             Attributes::USER_RO)
        {
            free_pages(pa + (i * PAGE_SIZE) as u64, pages - i);
            free_pages(ro, ro_pages);
            return None;
        }
    }
    // The published protection and the maximum protection are both read-only:
    // nothing may widen them later (`fixed_address_request_rule`).
    let mut page = Vma::new(BASE, BASE + SIZE, COMMPAGE_PROT, VmaKind::Comm, "commpage");
    page.max_prot = COMMPAGE_PROT;
    if !vma::insert(page) {
        free_pages(ro, ro_pages);
        return None;
    }

    for i in 0..ro_pages {
        if !map_user_page_at(RO_BASE + (i * PAGE_SIZE) as u64, ro + (i * PAGE_SIZE) as u64,
                             Attributes::USER_RO)
        {
            free_pages(ro + (i * PAGE_SIZE) as u64, ro_pages - i);
            return None;
        }
    }
    let mut ro_page = Vma::new(RO_BASE, RO_BASE + RO_SIZE, PROT_READ_ONLY, VmaKind::Comm, "commpage-ro");
    ro_page.max_prot = PROT_READ_ONLY;
    if !vma::insert(ro_page) {
        return None;
    }
    // The reserved region around both fixed addresses: the last 64 KiB below
    // `0x1_0000_0000` (`commpage_ro_base.distance_from_commpage_base`). Reserving
    // the gaps keeps the general mapping paths from placing a user page at, or
    // next to, a fixed address (`second_page_contract.requirements`).
    // The two fixed pages are the last 64 KiB below `0x1_0000_0000`
    // (`commpage_ro_base.distance_from_commpage_base`).
    let reserved = RO_BASE & !0xffff;
    for (start, end, tag) in [
        (reserved, RO_BASE, "commpage-rsv-lo"),
        (RO_BASE + RO_SIZE, BASE, "commpage-rsv-mid"),
    ] {
        if start < end && !vma::insert(Vma::new(start, end, 0, VmaKind::Guard, tag)) {
            return None;
        }
    }
    // The last step of the write model: read the published offsets back through
    // both user mappings and require that they agree. From here on no path in the
    // kernel writes either page (the guard in [`crate::mm::vm::write_user`] makes
    // that a rule and not a convention), so a value checked once at install stays
    // the value a consumer reads for the life of the address space.
    let (compared, differing) = compare_published();
    if compared == 0 || differing != 0 {
        return None;
    }
    Some(BASE)
}

/// The four published offsets of the second page
/// (`commpage_ro_field`), with the width the record gives.
pub const RO_PUBLISHED: [(u64, u8); 4] = [
    (spec::RO_OFF_USER_PAGE_SHIFT_32, 1),
    (spec::RO_OFF_USER_PAGE_SHIFT_64, 1),
    (spec::RO_OFF_KERNEL_PAGE_SHIFT, 1),
    (spec::RO_OFF_DEV_FIRM, 4),
];

/// Read one byte through a fixed page's user mapping.
fn read_byte(base: u64, off: u64) -> Option<u8> {
    let pa = translate(base + off)?;
    Some(unsafe { core::ptr::read_volatile(pa as *const u8) })
}

/// Compare the published offsets of the two fixed pages byte for byte.
///
/// Returns the offsets that disagree, and the count of published bytes compared.
pub fn compare_published() -> (usize, usize) {
    let mut compared = 0usize;
    let mut differing = 0usize;
    for (off, width) in RO_PUBLISHED {
        for i in 0..width as u64 {
            let a = read_byte(BASE, off + i);
            let b = read_byte(RO_BASE, off + i);
            compared += 1;
            if a.is_none() || b.is_none() || a != b {
                differing += 1;
                crate::println!(
                    "> comm: +{:#05x} differs between the two fixed pages: {:?} vs {:?}",
                    off + i,
                    a,
                    b
                );
            }
        }
    }
    (compared, differing)
}

/// The value the second page publishes at `+0x025`.
pub fn ro_user_page_shift_64() -> Option<u8> {
    read_byte(RO_BASE, spec::RO_OFF_USER_PAGE_SHIFT_64)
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
        "> comm: base={:#x} size={:#x} r-- (EL0 read-only, execute-never)",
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
