//! The shared region of the target artifact: a base reported by a query, and a
//! range that translates only where an image is committed.
//!
//! `specs/12_page_zero_and_shared_region.jsonl`,
//! `shared_region_contract/base_and_unmapped_access` states four things this
//! module owns:
//!
//! * **the base is not a constant of the interface.** "a program obtains the base
//!   from the bootstrap query of the shared region … A program that assumes
//!   0x180000000 instead of asking contradicts this record even when the value it
//!   assumed happens to be right". This module never hands the base to anyone but
//!   [`query`], which writes it to the caller's own 64-bit cell.
//! * **before the query the region is not mapped.** "a reservation of the range in
//!   the system's own bookkeeping. It carries no page content, it translates
//!   nothing, and it gives no protection to anything" — that is a
//!   [`VmaKind::Guard`] region ([`configure`]), and it takes no frame.
//! * **an access while the region is not committed** is a translation fault for
//!   the accessed address; it must not answer zero bytes, stale bytes, a value the
//!   system produced, or the content of a different image, and it must not be
//!   turned into a lazy commit.
//! * **a system that never provides a region** answers 22 to the query and maps
//!   nothing at any base it could report ([`State::NotConfigured`], the default of
//!   this build: it carries no shared cache).
//!
//! The three answers of the query are the bootstrap record's:
//! `dyld_runtime_abi.jsonl`, `shared_region_bootstrap.returns` — 0 with the base in
//! the caller's cell, 22 when no region exists, 12 when it exists but is empty or
//! its set-up is incomplete, and 14 when the cell is not a valid user address.
//!
//! Licence: MIT OR Apache-2.0.

use super::desc::PAGE_SIZE;
use super::paging;
use super::uaccess;
use super::vm::{self, Placement};
use super::vma::{self, Vma, VmaKind};
use crate::abi::contract::shared as spec;

/// Print one case and fold it into `ok`.
macro_rules! check {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[shared-region]   {} {}: {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        $ok &= pass;
    }};
}

/// Print a premise that did not hold, and say what was not carried out because of
/// it.
///
/// `vm_failure_inspectability/memory_error_discrimination.premise_independence`:
/// "a premise that does not hold says nothing about the behaviour under test, so
/// the check reports the premise and not the operation. It is reported as FAIL and
/// never as a pass, a skip, or an inconclusive result that a summary counts as
/// green."
macro_rules! premise {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[shared-region]   {} premise: {}: {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        if !pass {
            crate::println!(
                "[shared-region]   FAIL premise: {} did not hold: the case that needs it is reported as FAIL and not carried out",
                $name
            );
        }
        $ok &= pass;
        pass
    }};
}

/// The base of the region of the target artifact.
pub const BASE: u64 = spec::BASE;
/// First address above it.
pub const END: u64 = spec::END;
/// The granule page both bounds are multiples of.
pub const PAGE: u64 = spec::PAGE;

/// `shared_region_bootstrap.returns.EINVAL`: no region is configured.
pub const ERRNO_NOT_CONFIGURED: i32 = spec::NOT_CONFIGURED;
/// `shared_region_bootstrap.returns.ENOMEM`: the region exists but is empty.
pub const ERRNO_EMPTY: i32 = spec::EMPTY;
/// `shared_region_bootstrap.returns.EFAULT`: the caller's cell is not a valid
/// user address.
pub const ERRNO_BAD_ADDRESS: i32 = spec::BAD_ADDRESS;

// The range has to be inside the user window (a placeholder outside it could not be
// reserved for a program), it has to be whole pages, and the query's cell has to be
// an address a program can name.
const _: () = assert!(END > BASE);
const _: () = assert!(BASE % PAGE == 0 && END % PAGE == 0);
const _: () = assert!(END <= paging::USER_END);
const _: () = assert!(spec::PAGE % (PAGE_SIZE as u64) == 0);
// The check's own page has to have somewhere to go outside the range it tests, so
// the window below `BASE` must hold at least one page. The rule is
// `shared_region_contract/base_and_unmapped_access.where_a_check_places_its_own_pages`:
// "a check whose premise is that a part of the range is uncommitted places every page
// it needs for itself … outside the range it is testing".
const _: () = assert!(paging::USER_BASE + PAGE_SIZE as u64 <= BASE);
const _: () = assert!(BASE > paging::USER_BASE);

/// What the region is, as the two records desribe it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// No region: the query answers 22 and nothing is mapped at any base.
    NotConfigured,
    /// The range is reserved and translates nothing (`state_before_the_query`).
    Reserved { base: u64, end: u64 },
    /// The range is reserved and `images` of it are mapped.
    Committed {
        base: u64,
        end: u64,
        images: u32,
    },
}

static mut STATES: [State; crate::exec::space::COUNT] =
    [State::NotConfigured; crate::exec::space::COUNT];

pub(crate) unsafe fn copy_slot(from: usize, into: usize) {
    let states = &mut *core::ptr::addr_of_mut!(STATES);
    states[into] = states[from];
}

/// The state the query answers from.
pub fn state() -> State {
    unsafe { (*core::ptr::addr_of!(STATES))[crate::exec::space::current()] }
}

fn set_state(s: State) {
    unsafe { (*core::ptr::addr_of_mut!(STATES))[crate::exec::space::current()] = s }
}

/// The reported base, when there is one.
pub fn base() -> Option<u64> {
    match state() {
        State::NotConfigured => None,
        State::Reserved { base, .. } | State::Committed { base, .. } => Some(base),
    }
}

/// The range the region covers, when there is a region.
pub fn range() -> Option<(u64, u64)> {
    match state() {
        State::NotConfigured => None,
        State::Reserved { base, end } | State::Committed { base, end, .. } => Some((base, end)),
    }
}

/// True when the range is reserved and nothing of it is committed.
pub fn is_reserved() -> bool {
    matches!(state(), State::Reserved { .. })
}

/// Forget the region and its reservation.
///
/// The placeholder is removed from the bookkeeping; no leaf descriptor was ever
/// installed over it, so there is no frame to release.
pub fn reset() {
    if let Some((base, end)) = range() {
        vma::remove_range(base, end);
    }
    set_state(State::NotConfigured);
}

/// Reserve `[base, end)` as the placeholder of the region.
///
/// The reservation carries no page content, no protection and no leaf descriptor:
/// it exists so that the placement search cannot hand the range out, and so that the
/// address-space query reports it as unmapped (`presence_must_be_answerable`).
pub fn configure(base: u64, end: u64) -> bool {
    if base % PAGE != 0 || end % PAGE != 0 || end <= base {
        return false;
    }
    if base < paging::USER_BASE || end > paging::USER_END {
        return false;
    }
    // The range has to be free: a region configured over a live mapping would be
    // neither a placeholder nor a commit.
    if !vma::is_free(base, end) {
        return false;
    }
    if !vma::insert(Vma::new(base, end, 0, VmaKind::Guard, "shared-region")) {
        return false;
    }
    set_state(State::Reserved { base, end });
    true
}

/// The answer of the bootstrap query for the caller's cell at `cell`.
///
/// * a successful answer returns 0 and writes the base to the cell;
/// * 22 when no region exists, 12 when it exists but is empty, 14 when the cell is
///   not an address the caller may write;
/// * the two sentinel arguments are answered first, as the bootstrap record states.
///
/// The region is **not** committed here: the commit is the work of the images the
/// system maps into it ([`commit_image`]), and a query never creates a mapping.
///
/// # Safety
/// `cell` is a user address; it is validated before it is written.
pub unsafe fn query(cell: u64) -> Result<u64, i32> {
    match cell {
        // "forbids any further map_with_linking use in that process (returns 0)"
        spec::SPECIAL_ARGUMENT => return Ok(0),
        // "drops the task's shared region reference … Returns 0"
        spec::NULL_ARGUMENT => return Ok(0),
        _ => {}
    }
    match state() {
        // "no shared region exists (not configured)"
        State::NotConfigured => Err(spec::NOT_CONFIGURED),
        // "the shared region exists but is empty, or its setup is incomplete"
        State::Reserved { .. } => Err(spec::EMPTY),
        State::Committed { base, .. } => {
            // The base is written to the caller's cell and returned only if the
            // write succeeded: a system must not report a success with a base the
            // caller never received.
            if uaccess::store_u64(cell, base).is_none() {
                return Err(spec::BAD_ADDRESS);
            }
            Ok(base)
        }
    }
}

/// Map one image of the cache inside the reserved range.
///
/// `data` is the content of the image's first pages and `prot` its protection
/// (`20_macho_segments.jsonl`, `init_prot`). The placeholder over the same range is
/// released first, so the range translates with exactly the protection of the image
/// and the rest of the region stays reserved.
///
/// Returns the base of the committed image, or `None` when the state is not
/// [`State::Reserved`], the range leaves the region, or the mapping fails — in
/// which case the placeholder is put back.
///
/// # Safety
/// Requires the MMU to be up; `data` must be readable.
pub unsafe fn commit_image(
    base: u64,
    data: &[u8],
    prot: i32,
    tag: &'static str,
) -> Option<u64> {
    let (region_base, region_end) = match state() {
        State::Reserved { base, end } => (base, end),
        _ => return None,
    };
    let len = ((data.len() as u64) + PAGE - 1) & !(PAGE - 1);
    if len == 0 || base < region_base || base + len > region_end {
        return None;
    }
    if base % PAGE != 0 {
        return None;
    }
    // The placeholder must cover the range, and the range must not translate yet:
    // a commit over a live mapping would be a replacement, which this record does
    // not describe.
    if paging::translate(base).is_some() {
        return None;
    }
    // Give the range up first: the placeholder covers it, and a fixed mapping over
    // a reserved range is refused by the placement code (which is what keeps the
    // range out of every other request).
    vma::remove_range(base, base + len);
    let mapped = vm::map_region(
        Placement::Fixed {
            base,
            replace: false,
        },
        len,
        prot,
        0,
        VmaKind::Segment,
        tag,
    );
    let at = match mapped {
        Ok(a) => a,
        Err(_) => {
            // Put the reservation back over the range that was given up: a failed
            // commit leaves the region translating nothing, as it was.
            let _ = vma::insert(Vma::new(base, base + len, 0, VmaKind::Guard, "shared-region"));
            return None;
        }
    };
    if vm::write_user(at, data).is_none() {
        let _ = vm::unmap(at, len);
        let _ = vma::insert(Vma::new(base, base + len, 0, VmaKind::Guard, "shared-region"));
        return None;
    }
    let images = match state() {
        State::Committed { images, .. } => images + 1,
        _ => 1,
    };
    set_state(State::Committed {
        base: region_base,
        end: region_end,
        images,
    });
    Some(at)
}

/// A page for this check's own cell, chosen **outside** the range the record states.
///
/// `base_and_unmapped_access.where_a_check_places_its_own_pages`: "a page placed at a
/// system-chosen address may land inside that range, and the premise then fails for a
/// reason the check itself created". The search therefore starts at the bottom of the
/// user window and stops below `BASE`, so no page it can return lies in
/// `[BASE, END)` — the premise of the cases below cannot be broken by the check's own
/// placement, whatever the allocator would have chosen.
fn own_page() -> Option<u64> {
    let size = PAGE_SIZE as u64;
    let mut cand = paging::USER_BASE;
    while cand + size <= BASE {
        if !names(cand) && vma::is_free(cand, cand + size) && paging::translate(cand).is_none() {
            return Some(cand);
        }
        cand += size;
    }
    None
}

/// True when `addr` lies inside the range the region covers.
#[inline]
pub fn names(addr: u64) -> bool {
    match range() {
        Some((base, end)) => addr >= base && addr < end,
        None => false,
    }
}

/// The answer a query of the caller's address space gives for `addr`: `true` when
/// a leaf descriptor covers it.
///
/// This is the observation `presence_must_be_answerable` asks for, and it is what
/// makes the fault kind predictable without running a program: an address with no
/// leaf descriptor is a translation fault, an address with one is not.
pub fn address_translates(addr: u64) -> bool {
    paging::translate(addr).is_some()
}

/// Run every case of the region and print the transcript.
///
/// The address space must be free (the caller has just released it), because the
/// first case asks whether the range is unmapped while no region exists and the
/// second reserves it.
///
/// # Safety
/// Requires the MMU to be up and no user context running.
pub unsafe fn selftest() -> bool {
    crate::println!("---------------------------------------------");
    crate::println!(
        "[shared-region] the shared region of the target artifact (12_page_zero_and_shared_region.jsonl)"
    );
    let mut ok = true;
    let baseline = (paging::frames_in_use(), vma::count());

    reset();
    // The cell this check writes to is placed by this check, at an address it chose:
    // below the recorded range and never inside it (`own_page`). A page the system
    // placed for it could land inside the range, and every case below rests on that
    // range being uncommitted
    // (`base_and_unmapped_access.where_a_check_places_its_own_pages`).
    let cell_base = match own_page() {
        Some(a) => a,
        None => {
            crate::println!(
                "[shared-region]   FAIL premise: a page outside the recorded range is free: no page of {:#x}..{:#x} is, so the cell cannot be placed where the check needs it and no case is carried out",
                paging::USER_BASE,
                BASE
            );
            crate::println!("[shared-region] the shared region of the target artifact: FAIL");
            return false;
        }
    };
    let cell = match vm::map_region(
        Placement::Fixed {
            base: cell_base,
            replace: false,
        },
        PAGE_SIZE as u64,
        vm::PROT_READ | vm::PROT_WRITE,
        0,
        VmaKind::Anon,
        "shared-region-cell",
    ) {
        Ok(c) => c,
        Err(_) => {
            crate::println!("[shared-region]   FAIL no cell page: the map at {:#x} was refused", cell_base);
            crate::println!("[shared-region] the shared region of the target artifact: FAIL");
            return false;
        }
    };
    const SENTINEL: u64 = 0x5a5a_1234_5678_9abc;
    let _ = vm::write_user_u64(cell, SENTINEL);
    // The placement is an observation and not an assumption: the page is named, and
    // the range of the record is free of it.
    check!(
        ok,
        "the page this check uses lies outside the range the record states",
        !names(cell) && cell + (PAGE_SIZE as u64) <= BASE,
        "the cell is at {:#x}, the recorded range is {:#x}..{:#x}, and the range names the cell {}",
        cell,
        BASE,
        END,
        names(cell)
    );

    // ---- 1. no region: the query answers 22 and nothing is mapped ----
    //
    // `degradation.rule`: "a system that never provides a shared region answers 22
    // to the query and maps nothing at any base it could report." The base is not
    // reported, so the observation is made over the range the record's `bounds`
    // state: not one page of it translates while no region exists.
    let unconfigured = query(cell);
    let untouched = vm::read_user_u64(cell) == Some(SENTINEL);
    let none_mapped = !address_translates(BASE)
        && !address_translates(BASE + PAGE)
        && !address_translates(END - PAGE);
    check!(
        ok,
        "no region: the query answers 22 and nothing is mapped",
        unconfigured == Err(spec::NOT_CONFIGURED)
            && untouched
            && none_mapped
            && vma::find(BASE).is_none(),
        "query -> {:?} (want {}), the cell kept its value {}, the range translates nowhere {}",
        unconfigured,
        spec::NOT_CONFIGURED,
        untouched,
        none_mapped
    );

    // ---- the premise of the two cases that follow: the range is free ----
    let free = premise!(
        ok,
        "the range the record states is free in this address space",
        vma::is_free(BASE, END),
        "the range {:#x}..{:#x} is free {} (a region configured over a live mapping would be neither a placeholder nor a commit)",
        BASE,
        END,
        vma::is_free(BASE, END)
    );

    if free {
        // ---- 2. the placeholder: a reservation that translates nothing ----
        let frames_before = paging::frames_in_use();
        let configured = configure(BASE, END);
        let frames_after = paging::frames_in_use();
        let reserved = matches!(vma::find(BASE), Some(v) if v.kind == VmaKind::Guard && v.prot == 0 && v.start <= BASE && v.end >= END);
        let empty_answer = query(cell);
        let still_sentinel = vm::read_user_u64(cell) == Some(SENTINEL);
        check!(
            ok,
            "the placeholder is a reservation that translates nothing",
            configured
                && reserved
                && frames_after == frames_before
                && empty_answer == Err(spec::EMPTY)
                && still_sentinel
                && !address_translates(BASE)
                && !address_translates(BASE + PAGE)
                && !address_translates(END - PAGE),
            "configured {}, the region recorded as a reservation {}, frames {} -> {} (none taken), query -> {:?} (want {}) and the cell kept its value {}, the range translates nowhere {}",
            configured,
            reserved,
            frames_before,
            frames_after,
            empty_answer,
            spec::EMPTY,
            still_sentinel,
            !address_translates(BASE)
                && !address_translates(BASE + PAGE)
                && !address_translates(END - PAGE)
        );

        // ---- 3. an access inside the uncommitted range cannot be satisfied ----
        //
        // The range has no leaf descriptor, so an EL0 access is a *translation*
        // fault (`fault_classification/unmapped_user_access`, `must_be_translation`),
        // and the kernel's own read path answers nothing rather than zero bytes. A
        // kernel read must also not commit anything: the state and the mapping are
        // the same afterwards.
        let mut probe = [0x3cu8; 8];
        let read_bytes = vm::read_user(BASE + PAGE, &mut probe);
        let load = uaccess::load_u64(BASE + PAGE);
        let leaf_free = paging::user_page_bits(BASE + PAGE).is_none()
            && paging::user_page_bits(BASE) .is_none()
            && paging::user_page_bits(END - PAGE).is_none();
        check!(
            ok,
            "an access inside the uncommitted range answers no bytes and commits nothing",
            read_bytes.is_none()
                && load.is_none()
                && probe == [0x3cu8; 8]
                && leaf_free
                && is_reserved()
                && range() == Some((BASE, END))
                && vma::find(BASE + PAGE)
                    .map(|v| v.kind == VmaKind::Guard && v.prot == 0)
                    .unwrap_or(false),
            "a copy answered {}, a kernel load answered {}, the buffer untouched {}, no leaf descriptor over the range {} (so the fault kind is a translation fault), the reservation unchanged {}",
            read_bytes.is_some(),
            load.is_some(),
            probe == [0x3cu8; 8],
            leaf_free,
            is_reserved() && range() == Some((BASE, END))
        );

        // ---- 4. a committed image translates with its own protection, and the
        //         rest of the range still faults ----
        //
        // The content is deliberately not zeros: what a reader obtains must be the
        // image's bytes, so a system that answered with a zero-filled page would be
        // separated from this one.
        const IMAGE: [u8; 16] = *b"kitsune-image-01";
        let image_base = BASE + 2 * PAGE;
        let committed = commit_image(image_base, &IMAGE, vm::PROT_READ, "shared-region-image");
        let mut got = [0u8; 16];
        let read_back = vm::read_user(image_base, &mut got).is_some() && got == IMAGE;
        let answered = query(cell);
        let cell_base = vm::read_user_u64(cell);
        let protects = matches!(uaccess::page_access(image_base), Some(uaccess::Access::Read));
        check!(
            ok,
            "a committed image translates with its own protection and reports the base",
            committed == Some(image_base)
                && read_back
                && protects
                && answered == Ok(BASE)
                && cell_base == Some(BASE)
                && address_translates(image_base)
                && !address_translates(BASE)
                && !address_translates(END - PAGE),
            "committed at {:?}, the image's bytes read back {}, leaf access {:?} (want read-only), query -> {:?} (want {}), the cell holds {:?} (want {:#x}), the rest of the range still unmapped {}",
            committed,
            read_back,
            uaccess::page_access(image_base),
            answered,
            BASE,
            cell_base,
            BASE,
            !address_translates(BASE) && !address_translates(END - PAGE)
        );

        // ---- 5. the base is the one the query wrote, never one the caller
        //         assumed ----
        //
        // `the_base_is_not_a_constant_of_the_interface`: the base belongs to the
        // artifact and to the system's choice, and a program that assumes
        // 0x180000000 instead of asking contradicts the record.
        let reported = base();
        check!(
            ok,
            "the base the query reports is the base it wrote to the caller's cell",
            reported == Some(spec::BASE)
                && vm::read_user_u64(cell) == reported
                && reported == Some(BASE),
            "the region reports {:#x}, the cell holds {:?}, the artifact's base is {:#x}",
            reported.unwrap_or(0),
            vm::read_user_u64(cell),
            spec::BASE
        );

        // ---- 6. the query is never answered 78, and a cell that cannot be
        //         written is an error rather than a success ----
        //
        // `must_not`: "must not answer the query with 78: the entry is required".
        // The unreadable cell uses an address below the user window, which no page
        // of this kernel can map, and the premise that it does not translate is
        // observed before the call.
        // An address well below the user window: no page of this kernel can be
        // mapped there, so a write to it is refused before it is attempted and the
        // premise below is a query and not an assumption.
        let unreadable = paging::USER_BASE / 2;
        let unreadable_premise = premise!(
            ok,
            "the cell of the error case does not translate",
            !address_translates(unreadable) && paging::USER_BASE > unreadable,
            "the address {:#x} lies below the user window, has no leaf descriptor {}, and the query confirms it {} (so a write to it is refused before it is attempted)",
            unreadable,
            !address_translates(unreadable),
            vma::find(unreadable).is_none()
        );
        if unreadable_premise {
            let bad = query(unreadable);
            check!(
                ok,
                "the query is answered 22, 12, 14 or a base, and never 78",
                bad == Err(spec::BAD_ADDRESS)
                    && bad != Err(crate::abi::errno::ENOSYS)
                    && spec::NOT_CONFIGURED != crate::abi::errno::ENOSYS,
                "query -> {:?} (want {}), 78 is {}",
                bad,
                spec::BAD_ADDRESS,
                crate::abi::errno::ENOSYS
            );
        } else {
            crate::println!(
                "[shared-region]   FAIL the query is answered 22, 12, 14 or a base, and never 78: not carried out, the premise above did not hold"
            );
            ok = false;
        }

        // ---- clean up ----
        let _ = vm::unmap(image_base, PAGE);
        reset();
    }

    let _ = vm::unmap(cell, PAGE_SIZE as u64);
    paging::prune_tables(paging::ttbr0_root_pa());
    let after = (paging::frames_in_use(), vma::count());
    check!(
        ok,
        "the region's cases left nothing behind",
        state() == State::NotConfigured
            && vma::find(BASE).is_none()
            && after.0 == baseline.0
            && after.1 == baseline.1,
        "state {:?}, the range released {}, frames {} -> {} and regions {} -> {} (baseline {} / {})",
        state(),
        vma::find(BASE).is_none(),
        baseline.0,
        after.0,
        baseline.1,
        after.1,
        baseline.0,
        baseline.1
    );

    crate::println!(
        "[shared-region] the shared region of the target artifact: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}
