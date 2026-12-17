//! Per-process virtual-memory-area (VMA) table.
//!
//! The table records which ranges of the user window are occupied, with what
//! protection and what they belong to (loaded image segment, initial stack,
//! syscall stub page, anonymous `mmap`, …). It is the bookkeeping the VM layer
//! uses to:
//!
//!   * pick a free page-aligned range for `mmap`/`mach_vm_allocate`,
//!   * reject mappings that would overlap a live region,
//!   * find the protection to apply on `mprotect`,
//!   * split/trim regions on `munmap`/`mach_vm_deallocate`.
//!
//! Entries are kept sorted by start address so the first-fit search and the
//! overlap checks are simple linear scans over a small array.
//!
//! Licence: MIT OR Apache-2.0.

use super::desc::PAGE_SIZE;
use super::paging::{USER_BASE, USER_END};

/// First address the anonymous allocator hands out. Image slots, the linker,
/// the syscall stubs and the initial stack all live below it, so a `mmap` can
/// never collide with them.
pub const USER_ANON_BASE: u64 = 0x0000_0001_8000_0000;

/// Maximum number of simultaneously tracked regions.
pub const MAX_VMAS: usize = 48;

/// What a region backs.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VmaKind {
    /// A `LC_SEGMENT_64` mapped by the Mach-O loader.
    Segment = 0,
    /// The initial process stack.
    Stack = 1,
    /// The kernel-provided syscall stub page.
    Stubs = 2,
    /// Anonymous memory from `mmap` / `mach_vm_allocate`.
    Anon = 3,
    /// A `__PAGEZERO`-style guard region (no pages, never translated).
    Guard = 4,
    /// The commpage (`mm::commpage`).
    Comm = 5,
}

impl VmaKind {
    pub fn name(self) -> &'static str {
        match self {
            VmaKind::Segment => "segment",
            VmaKind::Stack => "stack",
            VmaKind::Stubs => "stubs",
            VmaKind::Anon => "anon",
            VmaKind::Guard => "guard",
            VmaKind::Comm => "commpage",
        }
    }
}

/// One contiguous virtual range.
#[derive(Clone, Copy)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    /// Current `VM_PROT_*` bits.
    pub prot: i32,
    /// Maximum protection the region may ever be given.
    pub max_prot: i32,
    pub kind: VmaKind,
    /// Diagnostic tag (segment name, "mmap", …). Fixed-size to avoid allocation.
    pub tag: [u8; 16],
}

impl Vma {
    pub const EMPTY: Self = Self {
        start: 0,
        end: 0,
        prot: 0,
        max_prot: 0,
        kind: VmaKind::Anon,
        tag: [0; 16],
    };

    pub fn new(start: u64, end: u64, prot: i32, kind: VmaKind, tag: &str) -> Self {
        let mut t = [0u8; 16];
        let n = tag.len().min(15);
        t[..n].copy_from_slice(&tag.as_bytes()[..n]);
        Self {
            start,
            end,
            prot,
            max_prot: prot | 0x7,
            kind,
            tag: t,
        }
    }

    #[inline]
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn tag_str(&self) -> &str {
        let end = self.tag.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.tag[..end]).unwrap_or("?")
    }

    #[inline]
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }
}

/// The VMA table (single user address space in this milestone).
struct Table {
    slots: [Vma; MAX_VMAS],
    /// Number of slots in use.
    used: usize,
}

static mut TABLE: Table = Table {
    slots: [Vma::EMPTY; MAX_VMAS],
    used: 0,
};

#[inline]
fn table() -> &'static mut Table {
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

fn ceil_page(v: u64) -> u64 {
    (v + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1)
}
fn floor_page(v: u64) -> u64 {
    v & !(PAGE_SIZE as u64 - 1)
}

/// Forget every recorded region (called when a new image is loaded).
pub fn reset() {
    let t = table();
    for s in t.slots.iter_mut() {
        *s = Vma::EMPTY;
    }
    t.used = 0;
}

/// Number of live regions.
pub fn count() -> usize {
    table().used
}

/// Iterate live regions in ascending address order.
pub fn iter() -> impl Iterator<Item = Vma> {
    let t = table();
    t.slots[..t.used].iter().copied()
}

/// Insert a region, keeping the table sorted. Fails on overlap or when full.
pub fn insert(v: Vma) -> bool {
    let v = Vma {
        start: floor_page(v.start),
        end: ceil_page(v.end),
        ..v
    };
    // A guard region reserves address space without a frame, so it may cover
    // the `__PAGEZERO` range below the first user address; everything else has
    // to live inside the user window.
    let in_user_window = v.start >= USER_BASE && v.end <= USER_END;
    let guard = v.kind == VmaKind::Guard && v.end <= USER_END;
    if v.start >= v.end || !(in_user_window || guard) {
        return false;
    }
    let t = table();
    if t.used >= MAX_VMAS {
        return false;
    }
    // Reject overlap.
    if t.slots[..t.used].iter().any(|s| v.start < s.end && s.start < v.end) {
        return false;
    }
    // Find the insertion point (ascending start).
    let mut at = t.used;
    for i in 0..t.used {
        if t.slots[i].start > v.start {
            at = i;
            break;
        }
    }
    let mut i = t.used;
    while i > at {
        t.slots[i] = t.slots[i - 1];
        i -= 1;
    }
    t.slots[at] = v;
    t.used += 1;
    true
}

/// Find the region containing `addr`.
pub fn find(addr: u64) -> Option<Vma> {
    iter().find(|v| v.contains(addr))
}

/// True if `[start, end)` does not intersect any live region.
pub fn is_free(start: u64, end: u64) -> bool {
    !iter().any(|v| start < v.end && v.start < end)
}

/// Find the lowest page-aligned gap of at least `len` bytes, at or above
/// `min_addr`. Returns the base address of the gap.
///
/// A gap that names any byte of the reserved commpage window is never returned
/// (`commpage_ro_rules/second_page_contract.guard_region.automatic_allocation`),
/// whatever the VMA table happens to hold: the window is skipped explicitly
/// instead of relying on its own regions being recorded.
pub fn find_free(min_addr: u64, len: u64) -> Option<u64> {
    let size = ceil_page(len);
    let mut from = min_addr;
    loop {
        let a = find_free_from(from, len)?;
        if !super::commpage::names_window(a, a + size) {
            return Some(a);
        }
        // The gap reaches into the window: continue above it. One iteration is
        // enough, because a gap that starts at or above `WINDOW_END` cannot
        // overlap the window.
        if a >= super::commpage::WINDOW_END {
            return None;
        }
        from = super::commpage::WINDOW_END;
    }
}

/// [`find_free`] without the window exclusion, on an aligned `len`.
fn find_free_from(min_addr: u64, len: u64) -> Option<u64> {
    let len = ceil_page(len);
    if len == 0 {
        return None;
    }
    let mut cursor = floor_page(min_addr.max(USER_BASE));
    for v in iter() {
        if v.end <= cursor {
            continue;
        }
        if v.start >= cursor + len {
            return Some(cursor);
        }
        // Region overlaps the candidate window: slide past it.
        cursor = ceil_page(v.end);
    }
    if cursor + len <= USER_END {
        Some(cursor)
    } else {
        None
    }
}

/// Remove `[start, end)`, trimming or splitting the regions it covers.
/// Also drops guard regions when the whole guard range is gone.
pub fn remove_range(start: u64, end: u64) {
    let start = floor_page(start);
    let end = ceil_page(end);
    if start >= end {
        return;
    }
    let t = table();
    let mut i = 0usize;
    while i < t.used {
        let s = t.slots[i];
        if s.end <= start || s.start >= end {
            i += 1;
            continue;
        }
        // Full cover: drop the slot.
        if s.start >= start && s.end <= end {
            let mut k = i;
            while k + 1 < t.used {
                t.slots[k] = t.slots[k + 1];
                k += 1;
            }
            t.used -= 1;
            t.slots[t.used] = Vma::EMPTY;
            continue;
        }
        if s.start < start && s.end > end {
            // Split into a head and a tail.
            if t.used >= MAX_VMAS {
                i += 1;
                continue;
            }
            let tail = Vma {
                start: end,
                end: s.end,
                ..s
            };
            t.slots[i] = Vma { end: start, ..s };
            // Insert the tail right after the head.
            let mut k = t.used;
            while k > i + 1 {
                t.slots[k] = t.slots[k - 1];
                k -= 1;
            }
            t.slots[i + 1] = tail;
            t.used += 1;
            i += 2;
            continue;
        }
        // Trim one side.
        if s.start < start {
            t.slots[i] = Vma { end: start, ..s };
        } else {
            t.slots[i] = Vma { start: end, ..s };
        }
        i += 1;
    }
}

/// Update the recorded protection of every region overlapping `[start, end)`.
/// Returns the number of regions touched.
pub fn set_prot(start: u64, end: u64, prot: i32) -> usize {
    let t = table();
    let mut n = 0usize;
    for i in 0..t.used {
        let s = t.slots[i];
        if s.end <= start || s.start >= end {
            continue;
        }
        t.slots[i].prot = prot & t.slots[i].max_prot;
        n += 1;
    }
    n
}

/// Lower the recorded `max_prot` of every region overlapping `[start, end)`.
/// A maximum protection can only be narrowed, never widened.
pub fn narrow_max_prot(start: u64, end: u64, prot: i32) {
    let t = table();
    for i in 0..t.used {
        let s = t.slots[i];
        if s.end <= start || s.start >= end {
            continue;
        }
        t.slots[i].max_prot &= prot;
        t.slots[i].prot &= t.slots[i].max_prot;
    }
}

/// Print the region table (diagnostics).
pub fn describe() {
    crate::println!("> vma: {} region(s) resident", count());
    for v in iter() {
        crate::println!(
            "> vma:   [0x{:012x}..0x{:012x}) {:<8} prot={}{}{} ({})",
            v.start,
            v.end,
            v.kind.name(),
            if v.prot & 1 != 0 { 'r' } else { '-' },
            if v.prot & 2 != 0 { 'w' } else { '-' },
            if v.prot & 4 != 0 { 'x' } else { '-' },
            v.tag_str()
        );
    }
}
