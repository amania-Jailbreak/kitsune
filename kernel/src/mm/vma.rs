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

/// The VMA table of one user address space.
struct Table {
    slots: [Vma; MAX_VMAS],
    /// Number of slots in use.
    used: usize,
}

const EMPTY_TABLE: Table = Table {
    slots: [Vma::EMPTY; MAX_VMAS],
    used: 0,
};

static mut TABLES: [Table; crate::exec::space::COUNT] =
    [EMPTY_TABLE; crate::exec::space::COUNT];

#[inline]
fn table() -> &'static mut Table {
    unsafe { &mut (*core::ptr::addr_of_mut!(TABLES))[crate::exec::space::current()] }
}

/// Snapshot the metadata accompanying a cloned or committed page-table root.
pub(crate) unsafe fn copy_slot(from: usize, into: usize) {
    let tables = &mut *core::ptr::addr_of_mut!(TABLES);
    tables[into].slots = tables[from].slots;
    tables[into].used = tables[from].used;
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
///
/// This is every record of the table, including a reservation that carries no page
/// ([`count_placed`] is the count of the regions that do).
pub fn count() -> usize {
    table().used
}

/// Number of live regions that carry pages.
///
/// A [`VmaKind::Guard`] record reserves a range and takes no frame
/// (`page_zero_contract/address_zero_inaccessible`, duty "reserve, do not map"), so
/// it is not a region of the address space in the sense a check like "the previous
/// user space was fully released" asks about: after a release that reserves the
/// guard again, the guard is *expected* to be there and no page of a former program
/// is. Counting the two together would make the same run report both "the guard is
/// present" and "the space is not empty", which are not the same statement.
pub fn count_placed() -> usize {
    iter().filter(|v| v.kind != VmaKind::Guard).count()
}

/// Number of live regions that carry no page (the reservations).
pub fn count_reserved() -> usize {
    iter().filter(|v| v.kind == VmaKind::Guard).count()
}

/// Iterate live regions in ascending address order.
pub fn iter() -> impl Iterator<Item = Vma> {
    let t = table();
    t.slots[..t.used].iter().copied()
}

/// Insert a region, keeping the table sorted. Fails on overlap or when full.
pub fn insert(v: Vma) -> bool {
    if v.start >= v.end || v.end > USER_END {
        return false;
    }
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
    // A guard may be stated more than once, and the two statements describe one
    // property — reserved, not mapped. The address space reserves the page that
    // contains address 0 before any image is loaded
    // (`page_zero_contract/address_zero_inaccessible`, duty "reserve, do not
    // map"), and the loader then restates the guard over the range the image's
    // leading segment declares (duty "restate the guard of a loaded image"). The
    // second statement must therefore neither fail nor narrow the first:
    //
    //   * a guard already covered by a recorded guard adds nothing;
    //   * a guard that covers recorded guards absorbs them, so the range the
    //     image declares is the range that is reserved.
    //
    // A guard that overlaps a *non-guard* region is still a conflict and is
    // rejected by the overlap test below.
    if v.kind == VmaKind::Guard {
        if t.slots[..t.used]
            .iter()
            .any(|s| s.kind == VmaKind::Guard && s.start <= v.start && v.end <= s.end)
        {
            return true;
        }
    }
    let absorbs = |s: &Vma| {
        v.kind == VmaKind::Guard && s.kind == VmaKind::Guard
            && v.start <= s.start && s.end <= v.end
    };
    // Check all conflicts and capacity before removing any existing guard.
    // A rejected insertion must leave the previous reservations intact.
    let mut absorbed = 0;
    for s in &t.slots[..t.used] {
        if absorbs(s) {
            absorbed += 1;
        } else if v.start < s.end && s.start < v.end {
            return false;
        }
    }
    if t.used - absorbed >= MAX_VMAS {
        return false;
    }
    if absorbed != 0 {
        let mut i = 0usize;
        while i < t.used {
            if absorbs(&t.slots[i]) {
                let mut k = i;
                while k + 1 < t.used {
                    t.slots[k] = t.slots[k + 1];
                    k += 1;
                }
                t.used -= 1;
                t.slots[t.used] = Vma::EMPTY;
                continue;
            }
            i += 1;
        }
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
    find_free_aligned(min_addr, len, PAGE_SIZE as u64)
}

/// [`find_free`] with a stronger alignment: the base is also a multiple of
/// `align`, which is what the alignment mask of the map entry asks for
/// (`vm_op_arguments/mach_vm_map`).
///
/// The search starts at `min_addr` and moves upward; it never wraps to the
/// bottom, which is what `allocation_request_kind.search_order` describes. A
/// caller that wants the whole range asks for a second search from the lowest
/// usable address, which the same record calls the safe choice.
pub fn find_free_aligned(min_addr: u64, len: u64, align: u64) -> Option<u64> {
    let size = ceil_page(len);
    if size == 0 {
        return None;
    }
    let align = align.max(PAGE_SIZE as u64);
    let mut cursor = floor_page(min_addr.max(USER_BASE));
    loop {
        // The candidate is `cursor` raised to the required alignment.
        let cand = align_up(cursor, align)?;
        if cand.checked_add(size)? > USER_END {
            return None;
        }
        // The first recorded region that overlaps the candidate pushes the
        // search past it. Regions are kept in ascending order, so one pass is
        // enough per candidate.
        let mut blocker: Option<u64> = None;
        for v in iter() {
            if v.end <= cand || v.start >= cand + size {
                continue;
            }
            blocker = Some(ceil_page(v.end).max(cursor));
            break;
        }
        match blocker {
            Some(next) => cursor = next,
            None => {
                if super::commpage::names_window(cand, cand + size) {
                    // The gap reaches into the reserved window: continue above
                    // it. The window is a fixed 64 KiB block, so this terminates.
                    if cand >= super::commpage::WINDOW_END {
                        return None;
                    }
                    cursor = super::commpage::WINDOW_END;
                    continue;
                }
                return Some(cand);
            }
        }
    }
}

/// `v` rounded up to a multiple of `align`, or `None` when that overflows.
fn align_up(v: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        return Some(v);
    }
    let mask = align - 1;
    v.checked_add(mask).map(|x| x & !mask)
}

/// True when the table can still take `n` more regions.
///
/// A caller that is about to replace mappings asks before it removes anything:
/// the removal of a partly covered region can leave a head and a tail, so the
/// replacement request needs room for the pieces it creates as well.
pub fn has_slots(n: usize) -> bool {
    table().used + n <= MAX_VMAS
}

/// Free slots left in the table.
pub fn free_slots() -> usize {
    MAX_VMAS - table().used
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
