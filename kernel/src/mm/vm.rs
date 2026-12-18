//! Virtual-memory operations shared by the BSD syscall layer (`mmap`, `munmap`,
//! `mprotect`) and the Mach VM layer (`mach_vm_allocate`, `mach_vm_deallocate`,
//! `mach_vm_protect`).
//!
//! The operations work on the user window of TTBR0:
//!
//!   * `map_anon`   – reserve frames, install L3 descriptors, record a VMA
//!   * `unmap`      – drop descriptors, release frames, trim/split VMAs
//!   * `protect`    – rewrite AP/UXN in place, keep the frame, record the VMA
//!
//! Protection bits are the `vm_prot_t` values from `mach_ipc_vm.jsonl`
//! (`VM_PROT_READ` 0x1, `VM_PROT_WRITE` 0x2, `VM_PROT_EXECUTE` 0x4), which the
//! BSD `PROT_*` constants in `bsd_syscalls_extended.jsonl` also use.
//!
//! Licence: MIT OR Apache-2.0.

use super::commpage::{self, Window};
use super::desc::{Attributes, Ap, MemAttr, PAGE_SIZE, SH_INNER_SHAREABLE};
use super::paging::{
    alloc_pages, free_pages, map_user_page_at, reserve_user_tables, translate,
    update_user_page_attrs, unmap_user_page, unmap_user_page_and_free,
};
use super::paging::{USER_BASE, USER_END};
use super::vma::{self, Vma, VmaKind};

/// `vm_prot_t` / `PROT_*` bits.
pub const PROT_NONE: i32 = 0;
pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;
pub const PROT_ALL: i32 = PROT_READ | PROT_WRITE | PROT_EXEC;

/// `kern_return_t` values used by the Mach VM helpers.
///
/// The numbers are the ones `build.rs` reads out of
/// `specs/mach_ipc_vm.jsonl` (`constant/kern_return_t`), so this module carries
/// no transcribed copy of the table.
pub mod kern_return {
    pub use crate::abi::contract::status::*;
}

/// Why one virtual-memory operation failed.
///
/// The two interfaces that call into this module report a failure in their own
/// convention, so the reason is carried instead of a bare errno: `errno` is what
/// the BSD layer returns (`11_errno_convention.jsonl`) and
/// [`VmError::kern_return`] is what the Mach layer returns
/// (`mach_ipc_vm.jsonl/kern_return_t`). A refusal of a request that names the
/// reserved commpage window keeps its own class, because the specification fixes
/// a different status for each class of request
/// (`commpage_ro_rules/second_page_contract.fixed_address_request_rule`).
///
/// The status is not always the one the errno converts to:
/// `vm_status_selection/allocation_status` gives a fixed request that leaves the
/// usable address range status 1 while the BSD interface reports the same
/// failure as errno 12, and a shortage of frames is status 6 while the BSD
/// interface again reports 12. The status is therefore carried explicitly and
/// `errno_to_kern_return` is only the default for a plain failure.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VmError {
    /// The errno value the BSD layer reports.
    pub errno: i32,
    /// The `kern_return_t` value the Mach interface reports.
    pub status: u32,
    /// `Some` when the request was refused because it names the reserved window.
    pub refusal: Option<commpage::Refusal>,
}

impl VmError {
    /// A failure that is not a refusal of the window rule, with the status its
    /// errno converts to.
    #[inline]
    pub const fn new(errno: i32) -> Self {
        Self {
            errno,
            status: errno_to_kern_return(errno),
            refusal: None,
        }
    }

    /// A failure whose two conventions differ: the BSD layer reports `errno`
    /// while the Mach interface reports `status`
    /// (`allocation_status.distinguish_fixed_from_anywhere`).
    #[inline]
    pub const fn with_status(errno: i32, status: u32) -> Self {
        Self {
            errno,
            status,
            refusal: None,
        }
    }

    /// A refused request, with the status its class carries.
    #[inline]
    pub const fn refused(r: commpage::Refusal) -> Self {
        Self {
            errno: r.errno(),
            status: r.kern_return(),
            refusal: Some(r),
        }
    }

    /// The `kern_return_t` value of this failure.
    #[inline]
    pub fn kern_return(self) -> u32 {
        self.status
    }
}

impl core::fmt::Display for VmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.refusal {
            Some(r) => write!(
                f,
                "{} ({} refused inside the reserved commpage window, status {})",
                self.errno,
                r.name(),
                r.kern_return()
            ),
            None => write!(f, "{}", self.errno),
        }
    }
}

#[inline]
fn ceil_page(v: u64) -> u64 {
    (v + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1)
}

/// Translate BSD/Mach protection bits into page descriptor attributes.
///
/// `PROT_NONE` maps to AP=0b10 (EL1 read-only, EL0 no access), which makes the
/// page a trapping guard for EL0 without unmapping it.
pub fn attrs_from_prot(prot: i32) -> Attributes {
    let r = prot & PROT_READ != 0;
    let w = prot & PROT_WRITE != 0;
    let x = prot & PROT_EXEC != 0;
    let ap = if !r && !w {
        Ap::KernelRo // EL0 no access
    } else if w {
        Ap::UserRw
    } else {
        Ap::UserRo
    };
    Attributes {
        ap,
        mem: MemAttr::Normal,
        pxn: true,   // the kernel never executes user pages
        uxn: !x,     // EL0 execute only when requested
        sh: SH_INNER_SHAREABLE,
    }
}

/// The in/out address cell of a request of the allocation family.
///
/// `vm_op_arguments/mach_vm_allocate.arguments[1]` and
/// `vm_op_arguments/mach_vm_map.arguments[1]` call the address argument "a user
/// pointer": the cell is read from user memory before the operation and written
/// back only after a success. `vm_failure_inspectability/memory_error_discrimination`
/// fixes the five steps of a request and the two conditions that end in status 10
/// (MEMORY_ERROR):
///
/// 1. the target name is decided (in `syscall::dyld_init`);
/// 2. the cell is read — [`Cell::open`], which requires the caller's **read**
///    permission, so a page that is present and not readable is the same failure
///    as one that is absent (`why_one_value`);
/// 3. the rest of the request is judged and the operation's own status chosen;
/// 4. the range is placed;
/// 5. the cell is written — [`Cell::store`], which requires the caller's
///    **write** permission. A failure there is a failure of the whole operation,
///    so the range placed in step 4 is removed again
///    (`no_residue.requirements[3]`).
///
/// The type exists so that step 2 and step 5 cannot be confused with a plain
/// kernel load and store, and so that the write-back failure has an observable
/// cause: the cell was readable and not writable.
#[derive(Clone, Copy)]
pub struct Cell {
    backing: CellBacking,
    value: u64,
}

/// Where the cell of a request lives.
#[derive(Clone, Copy)]
enum CellBacking {
    /// A user address: the caller's own cell, steps 2 and 5 apply.
    User(u64),
    /// A value the request carried inside the message itself (the kernel-private
    /// `mach_msg` framing of `syscall::mach_vm`). No user address is involved, so
    /// the two permission steps do not apply and the value is written directly.
    Inline,
}

impl Cell {
    /// Step (2): read the cell at `addr`, requiring the caller's read permission.
    ///
    /// `None` is the "the address cell cannot be read" condition of
    /// `memory_error_discrimination.two_conditions[0]`: nothing of the request
    /// has run, so no range exists and none can be left behind.
    ///
    /// # Safety
    /// `addr` is validated to be a readable user address before it is read.
    pub unsafe fn open(addr: u64) -> Option<Self> {
        match crate::mm::uaccess::load_u64(addr) {
            Some(value) => Some(Self {
                backing: CellBacking::User(addr),
                value,
            }),
            None => None,
        }
    }

    /// A cell the request carried inline (the kernel-private message framing).
    pub fn inline(value: u64) -> Self {
        Self {
            backing: CellBacking::Inline,
            value,
        }
    }

    /// The value the cell held when it was read.
    pub fn value(&self) -> u64 {
        self.value
    }

    /// True when step (5) can succeed: the caller may write the cell.
    ///
    /// This is a *read* of the permission, never a write of the cell: the record
    /// forbids a probe write, because one would hide the operation's own status
    /// and make the two conditions behind status 10 indistinguishable
    /// (`ordering_requirement.consequences`).
    pub fn writable(&self) -> bool {
        match self.backing {
            CellBacking::Inline => true,
            CellBacking::User(addr) => {
                crate::mm::uaccess::range_has(addr, 8, crate::mm::uaccess::Access::ReadWrite)
                    && !commpage::names_window(addr, addr + 8)
            }
        }
    }

    /// Step (5): write `v` into the cell, requiring the caller's write permission.
    ///
    /// `false` is the "the range exists but the address cell cannot be written"
    /// condition: the caller must then remove the range before the call returns
    /// and answer status 10.
    ///
    /// # Safety
    /// `addr` is validated to be a writable user address before it is written.
    pub unsafe fn store(&mut self, v: u64) -> bool {
        match self.backing {
            CellBacking::Inline => {
                self.value = v;
                true
            }
            CellBacking::User(addr) => match crate::mm::uaccess::store_u64(addr, v) {
                Some(()) => {
                    self.value = v;
                    true
                }
                None => false,
            },
        }
    }
}

/// How the caller asked for the base address of a new range.
///
/// `vm_address_selection/allocation_request_kind` makes the choice a decision on
/// one flag bit of the request and on nothing else: the value of the address
/// argument is never a decision input. This type is where a caller states the
/// kind it decided, so the placement code below never looks at a value again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// The system chooses. `hint` only starts the search: an occupied hint is not
    /// a failure, a hint of 0 means no preference, and the search may cover the
    /// whole usable range (the hint is not binding).
    Anywhere { hint: u64 },
    /// The caller names the base. It is rounded up to a page boundary before the
    /// request is judged, so a request that is not page aligned is not refused
    /// for that reason alone. `replace` is the overwrite attribute: the mappings
    /// inside the range are replaced instead of the request being refused.
    Fixed { base: u64, replace: bool },
}

/// The alignment a mask of the map entry asks for.
///
/// `vm_op_arguments/mach_vm_map`: a value of the form `(2^n - 1)` requires the
/// base to be a multiple of `2^n`; 0 means the page size; a value whose
/// increment is not a power of two leaves only page alignment required, and the
/// request is not refused for that reason. An increment at or below the page
/// size adds nothing to page alignment.
#[inline]
fn alignment_from_mask(mask: u64) -> u64 {
    let inc = mask.wrapping_add(1);
    if mask != 0 && inc.is_power_of_two() && inc > PAGE_SIZE as u64 {
        inc
    } else {
        PAGE_SIZE as u64
    }
}

/// `v` rounded up to a multiple of `align`, or `None` when that overflows.
#[inline]
fn align_up(v: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        return Some(v);
    }
    let mask = align - 1;
    v.checked_add(mask).map(|x| x & !mask)
}

/// Map `len` bytes of freshly allocated, zeroed anonymous memory anywhere.
///
/// `hint` is a hint and nothing more: an occupied hint yields the next suitable
/// gap above it, and when nothing above the hint fits the search is repeated from
/// the base of the anonymous window — the record allows searching the whole range
/// because the hint is not binding (`allocation_request_kind.search_order`).
/// `fixed` keeps the `mmap` `MAP_FIXED` reading — the caller names the base and
/// the mappings inside the range are replaced.
///
/// Returns the base address, or the failure with both of its conventions.
pub unsafe fn map_anon(
    hint: u64,
    len: u64,
    prot: i32,
    fixed: bool,
    kind: VmaKind,
    tag: &str,
) -> Result<u64, VmError> {
    let placement = if fixed {
        Placement::Fixed {
            base: hint,
            replace: true,
        }
    } else {
        Placement::Anywhere { hint }
    };
    map_region(placement, len, prot, 0, kind, tag)
}

/// Map `len` bytes of zeroed anonymous memory at the placement `placement`
/// asks for.
///
/// The order of the steps is the failure contract of
/// `vm_failure_contract/no_residue`:
///
/// 1. every check that can fail runs first, and nothing is placed or removed
///    while they run;
/// 2. the frames and the page tables the new range needs are reserved next, so a
///    shortage is reported before anything the caller had is touched;
/// 3. only then are the mappings the overwrite attribute covers removed, and the
///    steps after that cannot fail.
///
/// A call that reports a non-zero status therefore leaves no range placed, no
/// frame taken, no earlier mapping replaced and no address in the caller's cell.
///
/// See [`map_region_guarded`] for the same entry with the write-back decision of
/// a request of the Mach family.
pub unsafe fn map_region(
    placement: Placement,
    len: u64,
    prot: i32,
    alignment: u64,
    kind: VmaKind,
    tag: &str,
) -> Result<u64, VmError> {
    map_region_guarded(placement, len, prot, alignment, kind, tag, None)
}

/// [`map_region`] with the cell of a request of the Mach family, for the one
/// decision the ordering rule of `vm_failure_inspectability/memory_error_discrimination`
/// forces before step 3.
///
/// Step (5) of a request — the write-back of the cell — happens after the range
/// was placed, and a request that carries the overwrite attribute has by then
/// already released the frames of the mappings it replaced. Those frames cannot
/// be handed back (`no_residue.requirements[2]` asks for exactly that), so a
/// request that would replace earlier mappings decides here whether its
/// write-back can succeed at all, **after** the request has been judged (so a
/// refused request still answers its own status, not 10) and **before** the
/// replacement (so nothing of the caller's is lost).
///
/// The decision is a read of the permission of the cell, never a write:
/// `ordering_requirement.consequences` forbids a probe write, because one would
/// hide the operation's own status in step (3).
///
/// `guard` is `None` for every request that does not write a user cell (the BSD
/// mapping call, the loader, the self-tests' own mappings).
pub unsafe fn map_region_guarded(
    placement: Placement,
    len: u64,
    prot: i32,
    alignment: u64,
    kind: VmaKind,
    tag: &str,
    guard: Option<&Cell>,
) -> Result<u64, VmError> {
    use crate::abi::errno;
    if len == 0 {
        return Err(VmError::new(errno::EINVAL));
    }
    if prot & !PROT_ALL != 0 {
        return Err(VmError::new(errno::EINVAL));
    }
    let len = ceil_page(len);
    let pages = (len / PAGE_SIZE as u64) as usize;
    if pages == 0 {
        return Err(VmError::new(errno::EINVAL));
    }

    // ---- 1. the checks of the request kind, and nothing else ----
    let (base, replace) = match placement {
        Placement::Fixed { base, replace } => {
            // `allocation_request_kind.fixed.address_argument`: the value is
            // rounded **up** to a page boundary and is not refused for being
            // unaligned.
            let base = ceil_page(base);
            let end = match base.checked_add(len) {
                Some(e) => e,
                // base + size wraps: the range leaves the space.
                None => {
                    return Err(VmError::with_status(
                        errno::ENOMEM,
                        kern_return::INVALID_ADDRESS,
                    ))
                }
            };
            // "the range leaves the usable address range" is status 1 with the
            // BSD error 12; an occupied range is status 3 with the same error,
            // so the two must stay distinguishable on the trap path only.
            if base < USER_BASE || end > USER_END {
                return Err(VmError::with_status(
                    errno::ENOMEM,
                    kern_return::INVALID_ADDRESS,
                ));
            }
            // A request that names the reserved window is refused at the point
            // of the request, before any mapping work
            // (`commpage_ro_rules/second_page_contract.fixed_address_request_rule`,
            // class 3: status `NO_SPACE`, error 12). Replacing the mapping at
            // the same address is one of the covered requests, so this test
            // comes before the replacement below.
            if let Window::Refused(r) = commpage::fixed_map(base, end) {
                return Err(VmError::refused(r));
            }
            // The guard that contains address 0 is refused by the same rule: "a
            // request of the program that would place a mapping over any byte of
            // the guard does not succeed and creates no mapping"
            // (`page_zero_contract/address_zero_inaccessible`,
            // `a_program_that_maps_there`). The guard lies below `USER_BASE`, so
            // such a request is already the "leaves the usable address range"
            // case above; this test is the belt for a guard whose range ever
            // reaches into the user window, and it names the guard's own status
            // rather than the address rule's.
            if crate::mm::page_zero::names(base, end) {
                return Err(VmError::with_status(
                    errno::ENOMEM,
                    crate::mm::page_zero::refusal_status(),
                ));
            }
            // The outer reserved region around the window is the kernel's own; a
            // fixed request that lands on one of its recorded ranges is refused
            // with the argument error, which is outside the window rule.
            let reserved = vma::iter().any(|v| {
                matches!(v.kind, VmaKind::Comm | VmaKind::Guard) && base < v.end && v.start < end
            });
            if reserved {
                return Err(VmError::new(errno::EINVAL));
            }
            // Without the overwrite attribute every byte must be free; with it,
            // the mappings inside the range may be replaced instead.
            if !replace && !vma::is_free(base, end) {
                return Err(VmError::with_status(errno::ENOMEM, kern_return::NO_SPACE));
            }
            (base, replace)
        }
        Placement::Anywhere { hint } => {
            // The hint is truncated **down** to a page boundary and only starts
            // the search. A hint of 0 (or one below the user window) means no
            // preference, and a hint above the usable range is not an error
            // either: the second search covers the whole range, which
            // `search_order.requirement` calls the safe choice.
            let align = alignment_from_mask(alignment);
            let start = hint & !(PAGE_SIZE as u64 - 1);
            // A hint of 0 means "no preference". This kernel's no-preference
            // start is the base of the anonymous window (`USER_ANON_BASE`), so a
            // request without a hint never lands next to an image; the record
            // marks the bias of a zero hint as unobserved, and any placement that
            // satisfies the conditions above is conforming.
            let from = if start == 0 {
                vma::USER_ANON_BASE
            } else {
                start.max(USER_BASE)
            };
            let found = vma::find_free_aligned(from, len, align)
                .or_else(|| vma::find_free_aligned(vma::USER_ANON_BASE, len, align));
            match found {
                Some(a) => (a, false),
                // "no gap of the requested size is left in the usable address
                // range" — the only failure an anywhere request has.
                None => return Err(VmError::with_status(errno::ENOMEM, kern_return::NO_SPACE)),
            }
        }
    };
    let end = base + len;

    // `guard_region.automatic_allocation`: an allocation that lets the system
    // choose the address must never return one inside the window. The search
    // above skips it; this is the belt for a placement that was named.
    if commpage::names_window(base, end) {
        return Err(VmError::with_status(errno::ENOMEM, kern_return::NO_SPACE));
    }

    // ---- 2. everything that can still fail, before anything is touched ----
    // The bookkeeping needs a slot for the new region and, when earlier mappings
    // are replaced, up to two more for the pieces a split leaves behind.
    let slots_needed = if replace { 3 } else { 1 };
    if !vma::has_slots(slots_needed) {
        return Err(VmError::with_status(errno::ENOMEM, kern_return::RESOURCE_SHORTAGE));
    }
    // The allocator returns one physically contiguous run, so a single
    // `alloc_pages`/`free_pages` pair covers the whole mapping. A shortage here
    // is `RESOURCE_SHORTAGE` and not `NO_SPACE`: "a shortage of memory is not the
    // same condition as a shortage of address space"
    // (`allocation_status.table`).
    let first = match alloc_pages(pages) {
        Some(pa) => pa,
        None => return Err(VmError::with_status(errno::ENOMEM, kern_return::RESOURCE_SHORTAGE)),
    };
    if !reserve_user_tables(base, len) {
        free_pages(first, pages);
        return Err(VmError::with_status(errno::ENOMEM, kern_return::RESOURCE_SHORTAGE));
    }

    // ---- 3. the point of no return: replace what the request covers ----
    //
    // A request that replaces earlier mappings checks the write-back of its cell
    // first, and does so *after* the request has been judged and *before* the
    // replacement: the replacement releases the frames of the pages it covers and
    // they cannot be restored, so a write-back that must fail has to be
    // discovered while the caller's mappings are still in place
    // (`no_residue.requirements[2]`, `memory_error_discrimination`). The decision
    // reads the permission of the cell; it never writes the cell.
    if replace {
        if let Some(cell) = guard {
            if !cell.writable() {
                free_pages(first, pages);
                return Err(VmError::with_status(errno::EFAULT, kern_return::MEMORY_ERROR));
            }
        }
        release_pages_in(base, len);
        vma::remove_range(base, end);
    }

    // ---- 4. install; nothing below can fail ----
    let attrs = attrs_from_prot(prot);
    for i in 0..pages {
        let va = base + (i * PAGE_SIZE) as u64;
        let pa = first + (i * PAGE_SIZE) as u64;
        if !map_user_page_at(va, pa, attrs) {
            // Unreachable: the tables were reserved above. Kept because a wrong
            // answer here must not leave a mapping behind: drop what was
            // installed (without freeing it twice) and hand the run back once.
            for j in 0..i {
                unmap_user_page(base + (j * PAGE_SIZE) as u64);
            }
            free_pages(first, pages);
            return Err(VmError::with_status(errno::ENOMEM, kern_return::RESOURCE_SHORTAGE));
        }
    }
    if !vma::insert(Vma::new(base, end, prot, kind, tag)) {
        for i in 0..pages {
            unmap_user_page(base + (i * PAGE_SIZE) as u64);
        }
        free_pages(first, pages);
        return Err(VmError::with_status(errno::ENOMEM, kern_return::RESOURCE_SHORTAGE));
    }
    Ok(base)
}

/// Drop the mappings and frames inside `[addr, addr+len)`, keeping the recorded
/// regions for the caller to remove. Cannot fail.
unsafe fn release_pages_in(addr: u64, len: u64) {
    let mut va = addr;
    let end = addr + len;
    while va < end {
        unmap_user_page_and_free(va);
        va += PAGE_SIZE as u64;
    }
}

/// Unmap `[addr, addr+len)`: drop descriptors, release frames, trim the VMAs.
pub unsafe fn unmap(addr: u64, len: u64) -> Result<(), VmError> {
    if len == 0 {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    if addr % PAGE_SIZE as u64 != 0 {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    if addr < USER_BASE || addr >= USER_END {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    let end = core::cmp::min(ceil_page(addr + len), USER_END);
    // A release that contains any byte of the window is refused in full, before
    // a single descriptor is dropped: accepting it would remove a published page
    // and the read at its fixed address would fault afterwards
    // (`fixed_address_request_rule.insufficient`). Status `INVALID_ADDRESS` /
    // error 22.
    if let Window::Refused(r) = commpage::release(addr, end) {
        return Err(VmError::refused(r));
    }
    let mut released = 0usize;
    let mut va = addr;
    while va < end {
        if unmap_user_page_and_free(va) {
            released += 1;
        }
        va += PAGE_SIZE as u64;
    }
    // Guard regions (e.g. the image's __PAGEZERO) have no pages; drop them when
    // the request covers them entirely.
    vma::remove_range(addr, end);
    if released == 0 {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    Ok(())
}

/// Change the protection of an existing mapping.
///
/// Every page in the range must already be mapped and the new protection must
/// stay within the region's `max_prot`, mirroring `mach_vm_protect`'s rule that
/// a request "cannot exceed max_prot".
pub unsafe fn protect(addr: u64, len: u64, prot: i32) -> Result<(), VmError> {
    if len == 0 {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    if addr % PAGE_SIZE as u64 != 0 {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    if prot & !PROT_ALL != 0 {
        return Err(VmError::new(crate::abi::errno::EINVAL));
    }
    if addr < USER_BASE || addr >= USER_END {
        return Err(VmError::new(crate::abi::errno::ENOMEM));
    }
    let end = core::cmp::min(ceil_page(addr + len), USER_END);

    // The published pages are read-only and execute-never, and nothing may take
    // that away: a protection change that names the window and asks for anything
    // but read is refused with `PROTECTION_FAILURE` / error 13, and one that asks
    // for read alone succeeds and changes nothing
    // (`fixed_address_request_rule.covered_requests` and `allowed_requests`).
    // The decision is taken here, before a descriptor or a VMA is touched.
    match commpage::protection(addr, end, prot) {
        Window::Refused(r) => return Err(VmError::refused(r)),
        Window::Noop => return Ok(()),
        Window::Unnamed => {}
    }

    // Check coverage and max_prot first so a failure leaves nothing half-done.
    let mut va = addr;
    while va < end {
        match vma::find(va) {
            Some(v) => {
                if prot & !v.max_prot != 0 {
                    return Err(VmError::new(crate::abi::errno::EACCES));
                }
            }
            None => return Err(VmError::new(crate::abi::errno::ENOMEM)),
        }
        if translate(va).is_none() {
            return Err(VmError::new(crate::abi::errno::ENOMEM));
        }
        va += PAGE_SIZE as u64;
    }

    let attrs = attrs_from_prot(prot);
    let executable = prot & PROT_EXEC != 0;
    let mut va = addr;
    while va < end {
        if executable {
            // A loader may have just copied RX code into a writable anonymous
            // staging mapping. Clean through the kernel's physical alias
            // before granting execution and invalidate instruction lines
            // before resuming EL0.
            let pa = translate(va).ok_or_else(|| VmError::new(crate::abi::errno::ENOMEM))?;
            crate::arch::cpu::clean_dcache_range(pa, PAGE_SIZE as u64);
        }
        if !update_user_page_attrs(va, attrs) {
            return Err(VmError::new(crate::abi::errno::ENOMEM));
        }
        va += PAGE_SIZE as u64;
    }
    if executable {
        crate::arch::cpu::invalidate_icache_all();
    }
    vma::set_prot(addr, end, prot);
    Ok(())
}

/// Read `len` bytes of user memory into a kernel slice through the page tables.
pub unsafe fn read_user(addr: u64, out: &mut [u8]) -> Option<usize> {
    let mut done = 0usize;
    while done < out.len() {
        let pa = translate(addr + done as u64)?;
        out[done] = core::ptr::read_volatile(pa as *const u8);
        done += 1;
    }
    Some(done)
}

/// Write a kernel slice into user memory through the page tables.
///
/// A kernel write into the reserved commpage window is refused: the published
/// bytes are written once during boot and no kernel path changes them afterwards
/// (`commpage_ro_rules/two_page_content_contract.write_model`), and this is the
/// only path through which the kernel can write a user page after the copy.
pub unsafe fn write_user(addr: u64, data: &[u8]) -> Option<usize> {
    if commpage::names_window(addr, addr + data.len() as u64) {
        return None;
    }
    let mut done = 0usize;
    while done < data.len() {
        let pa = translate(addr + done as u64)?;
        core::ptr::write_volatile(pa as *mut u8, data[done]);
        done += 1;
    }
    Some(done)
}

/// Write a `u64` into user memory through the page tables.
///
/// Refused for the reserved commpage window, for the reason given on
/// [`write_user`].
pub unsafe fn write_user_u64(addr: u64, v: u64) -> Option<()> {
    if commpage::names_window(addr, addr + 8) {
        return None;
    }
    let pa = translate(addr)?;
    core::ptr::write_volatile(pa as *mut u64, v);
    Some(())
}

/// Read a `u64` from user memory through the page tables.
pub unsafe fn read_user_u64(addr: u64) -> Option<u64> {
    let pa = translate(addr)?;
    Some(core::ptr::read_volatile(pa as *const u64))
}

/// The default status of a failure, from its errno.
///
/// `allocation_status.bsd_exposure` fixes the conversion in the other
/// direction (1 and 3 become 12, 2 becomes 13, anything else becomes 22); this
/// is the inverse for the classes this module produces, and every class whose
/// two conventions differ states its status explicitly with
/// [`VmError::with_status`].
pub const fn errno_to_kern_return(e: i32) -> u32 {
    use crate::abi::errno;
    match e {
        errno::EINVAL => kern_return::INVALID_ARGUMENT,
        errno::ENOMEM => kern_return::NO_SPACE,
        errno::EACCES => kern_return::PROTECTION_FAILURE,
        errno::EFAULT => kern_return::INVALID_ADDRESS,
        _ => kern_return::FAILURE,
    }
}
