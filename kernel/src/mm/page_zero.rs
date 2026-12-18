//! The guard that contains address 0: reserved, never mapped.
//!
//! `specs/12_page_zero_and_shared_region.jsonl`,
//! `page_zero_contract/address_zero_inaccessible` states the property this module
//! owns:
//!
//! > *minimum* — "independently of any image, the page that contains address 0 is
//! > never readable, writable or executable by a user program";
//! > *handing_out* — "an allocation whose address the system chooses never
//! > returns an address inside the range the guard covers, and a request that
//! > names an address inside it does not succeed";
//! > *no_silent_value* — "no read inside the guard answers with zero bytes, with a
//! > page of zeros shared among programs, … The only outcome a read inside the
//! > guard has is a fault".
//!
//! and the duties that follow from it:
//!
//! | duty | where it is carried out here |
//! |---|---|
//! | reserve, do not map | [`reserve`] records the range as a [`VmaKind::Guard`] region and allocates no frame; no leaf descriptor is ever installed over it |
//! | keep it out of every allocation | the range lies below [`crate::mm::paging::USER_BASE`], so the placement search never starts inside it, and a fixed request that names it is refused (`crate::mm::vm::map_region_guarded`) |
//! | restate the guard of a loaded image | `exec::map_segments_at` inserts the leading segment's range as a guard as well; `mm::vma::insert` absorbs one guard into the other, so the range the image declares is the range that is reserved |
//! | report the fault | the EL0 fault path records the address, the kind, the direction and the width (`syscall::trace::FaultRecord`); `exec::page_zero_run` is the EL0 program that produces it |
//! | keep the event a fault | nothing here answers a read: no value is produced, and no call error value replaces the fault |
//! | no removal of the guard | a release that names the range is refused (it lies below the user window), and nothing weakens the record |
//!
//! The size of the guard is not fixed by the record ("this specification does not
//! fix a size for it"), so this build takes the safe side: the largest L3 leaf of
//! the two table geometries the MMU record states ([`crate::abi::contract::guard`]),
//! which contains the page of address 0 under either reading.
//!
//! Licence: MIT OR Apache-2.0.

use super::desc::PAGE_SIZE;
use super::paging;
use super::uaccess::{self, Access};
use super::vm::{self, Placement};
use super::vma::{self, Vma, VmaKind};
use crate::abi::contract::guard as spec;

/// Print one case and fold it into `ok`.
macro_rules! check {
    ($ok:ident, $name:literal, $pass:expr, $($arg:tt)*) => {{
        let pass = $pass;
        crate::println!(
            "[page-zero]   {} {}: {}",
            if pass { "ok  " } else { "FAIL" },
            $name,
            format_args!($($arg)*)
        );
        $ok &= pass;
    }};
}

/// Diagnostic tag of the guard region.
pub const TAG: &str = "page-zero";

/// First address of the guard. Address 0 is its base.
pub const BASE: u64 = spec::BASE;

/// First address above the guard.
pub const END: u64 = spec::END;

// The guard has to hold the page of address 0, it has to be a whole number of
// pages of this kernel's granule, it has to be a multiple of the L3 leaf of every
// geometry the MMU record states (so it contains the page of address 0 whatever
// granule a reader assumes), and it has to lie below the lowest address a user
// program can be given — that is what keeps it out of every allocation.
const _: () = assert!(END > BASE);
const _: () = assert!(END % (PAGE_SIZE as u64) == 0);
const _: () = assert!(
    END % spec::LEAVES[0] == 0 && END % spec::LEAVES[1] == 0,
    "the guard must contain the page of address 0 under either table geometry"
);
const _: () = assert!(
    END >= spec::LEAVES[0] && END >= spec::LEAVES[1],
    "the guard must be at least one leaf of every geometry"
);
const _: () = assert!(
    END <= paging::USER_BASE,
    "the guard must lie below the user window: that is what keeps it out of every allocation"
);

/// The status a request that would map over any byte of the guard answers.
///
/// `page_zero_contract/a_program_that_maps_there` states the family's default for
/// a request that cannot be placed, and says a check "must not depend on the value
/// beyond 'the request did not succeed and nothing was mapped there'". The checks
/// in this module compare `!= 0` for that reason and print the value they saw.
pub const fn refusal_status() -> u32 {
    spec::REFUSED_STATUS
}

/// True when `[start, end)` names any byte of the guard.
#[inline]
pub fn names(start: u64, end: u64) -> bool {
    start < END && BASE < end
}

/// Reserve the guard in the system's own bookkeeping.
///
/// One [`VmaKind::Guard`] region and no frame: the range is accounted for so the
/// placement search cannot use it, and nothing translates it.
///
/// Idempotent: a second call is a no-op, and so is the loader's restatement of the
/// range its leading segment declares (`mm::vma::insert` absorbs one guard into
/// the other).
pub fn reserve() -> bool {
    vma::insert(Vma::new(BASE, END, 0, VmaKind::Guard, TAG))
}

/// True when the guard is recorded and covers at least the page of address 0.
pub fn reserved() -> bool {
    match vma::find(BASE) {
        Some(v) => {
            v.kind == VmaKind::Guard
                && v.start <= BASE
                && v.end >= BASE + PAGE_SIZE as u64
                && v.prot == 0
        }
        None => false,
    }
}

/// True when some page of the guard has a valid leaf descriptor.
///
/// This is the observation the address-space query gives: a guard that translates
/// would answer a query as mapped and would produce a *permission* fault instead of
/// a translation fault (`unmapped_user_access`, `must_be_translation`).
pub fn any_page_translates() -> bool {
    let mut va = BASE;
    while va < END {
        if paging::translate(va).is_some() || paging::user_page_bits(va).is_some() {
            return true;
        }
        va += PAGE_SIZE as u64;
    }
    false
}

/// The guard case of the classification table, as a value a check compares.
///
/// `stop_point_classification/address_zero_read` row 0: "fault address 0,
/// translation fault, a read, no call in progress".
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GuardObservation {
    /// The fault address the record requires.
    pub address: u64,
    /// True when the recorded fault was a translation fault.
    pub translation: bool,
    /// True when the recorded access was a read.
    pub read: bool,
    /// True when no call was in progress.
    pub no_call: bool,
}

impl GuardObservation {
    /// True when the observation is the record's first row.
    pub fn conforming(&self) -> bool {
        self.address == spec::BASE && self.translation && self.read && self.no_call
    }
}

/// Run every case of the guard and print the transcript.
///
/// # Safety
/// Requires the MMU to be up and no user context running. Every mapping it makes
/// is released again.
pub unsafe fn selftest() -> bool {
    crate::println!("---------------------------------------------");
    crate::println!("[page-zero] the guard that contains address 0 (12_page_zero_and_shared_region.jsonl)");
    let mut ok = true;
    let baseline_frames = paging::frames_in_use();
    let baseline_regions = vma::count();
    let _ = baseline_regions;

    // ---- 1. reserved, not mapped ----
    //
    // The region is recorded with no protection, it covers the page of address 0,
    // and reserving it takes no frame: "The range may be accounted for in the
    // system's own bookkeeping; it must not translate".
    let reserved_ok = reserve() && reserved();
    let no_frames = paging::frames_in_use() == baseline_frames;
    let leaf_absent = paging::user_page_bits(BASE).is_none()
        && paging::translate(BASE).is_none()
        && !any_page_translates();
    let found = vma::find(BASE);
    check!(
        ok,
        "the guard is reserved over the page that contains address 0",
        reserved_ok && no_frames && leaf_absent,
        "range {:#x}..{:#x} recorded as {} with protection {}{}{}, frames {} -> {} (none taken), leaf descriptor absent {}",
        found.map(|v| v.start).unwrap_or(u64::MAX),
        found.map(|v| v.end).unwrap_or(0),
        found.map(|v| v.kind.name()).unwrap_or("absent"),
        if found.map(|v| v.prot & 1 != 0).unwrap_or(false) { 'r' } else { '-' },
        if found.map(|v| v.prot & 2 != 0).unwrap_or(false) { 'w' } else { '-' },
        if found.map(|v| v.prot & 4 != 0).unwrap_or(false) { 'x' } else { '-' },
        baseline_frames,
        paging::frames_in_use(),
        leaf_absent
    );

    // ---- 2. an allocation the system chooses never returns an address inside
    //         the guard ----
    let before_alloc = (paging::frames_in_use(), vma::count());
    let chosen = vm::map_region(
        Placement::Anywhere { hint: 0 },
        PAGE_SIZE as u64,
        vm::PROT_READ | vm::PROT_WRITE,
        0,
        VmaKind::Anon,
        "page-zero-check",
    );
    let chosen_base = chosen.ok();
    check!(
        ok,
        "an allocation the system chooses is never inside the guard",
        chosen_base.map(|b| b >= END).unwrap_or(false),
        "the system chose {:#x} (want an address at or above {:#x}), guard still reserved {}",
        chosen_base.unwrap_or(0),
        END,
        reserved()
    );
    if let Some(b) = chosen_base {
        let _ = vm::unmap(b, PAGE_SIZE as u64);
    }
    let _ = before_alloc;

    // ---- 3. a request that names the guard does not succeed and creates
    //         nothing ----
    //
    // The value of the status is the family's default and a check "must not depend
    // on the value beyond 'the request did not succeed and nothing was mapped
    // there'", so the line prints what it saw and requires both of those facts.
    let before_refusal = (paging::frames_in_use(), vma::count());
    let at_zero = vm::map_region(
        Placement::Fixed {
            base: BASE,
            replace: false,
        },
        PAGE_SIZE as u64,
        vm::PROT_READ,
        0,
        VmaKind::Anon,
        "page-zero-refused",
    );
    let refused_status = match at_zero {
        Ok(_) => 0u32,
        Err(e) => e.kern_return(),
    };
    check!(
        ok,
        "a request that names the guard does not succeed and creates nothing",
        at_zero.is_err()
            && refused_status != 0
            && paging::translate(BASE).is_none()
            && reserved()
            && paging::frames_in_use() == before_refusal.0
            && vma::count() == before_refusal.1,
        "status {} (want a non-zero status, the record's own choice is {}), the range still reserved {} and still untranslated {}, frames and regions unchanged {}",
        refused_status,
        refusal_status(),
        reserved(),
        paging::translate(BASE).is_none(),
        paging::frames_in_use() == before_refusal.0 && vma::count() == before_refusal.1
    );

    // ---- 4. no request removes the guard ----
    //
    // A release that names the range is refused, so the guard is still there
    // afterwards: "no request of the program weakens, removes or re-maps it".
    let released = vm::unmap(BASE, PAGE_SIZE as u64);
    check!(
        ok,
        "a release that names the guard is refused and leaves it reserved",
        released.is_err() && reserved(),
        "release -> {} (want an error), the guard still reserved {}",
        match released {
            Ok(()) => 0u32,
            Err(e) => e.kern_return(),
        },
        reserved()
    );

    // ---- 5. a read inside the guard answers no value ----
    //
    // `no_silent_value`: no zero bytes, no shared page of zeros, no value the
    // system produced. Every kernel-side read path is asked, and every one of them
    // refuses because no leaf descriptor covers the address.
    let load = uaccess::load_u64(BASE);
    let mut probe = [0xa5u8; 8];
    let copied = vm::read_user(BASE, &mut probe);
    let readable = uaccess::range_has(BASE, 8, Access::Read);
    let stored = uaccess::store_u64(BASE, 0);
    check!(
        ok,
        "a read inside the guard answers no value and no page of zeros",
        load.is_none()
            && copied.is_none()
            && !readable
            && stored.is_none()
            && probe == [0xa5u8; 8]
            && reserved(),
        "a kernel load answered {}, a copy answered {}, the range reports readable {}, a store answered {} (all want 'nothing'), the destination buffer untouched {}, the guard still reserved {}",
        load.is_some(),
        copied.is_some(),
        readable,
        stored.is_some(),
        probe == [0xa5u8; 8],
        reserved()
    );

    // ---- 6. the guard of a loaded image is restated over the range the image
    //         declares ----
    //
    // The loader inserts the leading segment's range; `vma::insert` absorbs the
    // smaller guard into the larger one, so the range the image declares is the
    // range that is reserved and no frame is taken for it.
    let widened = END * 2;
    let absorbed = vma::insert(Vma::new(BASE, widened, 0, VmaKind::Guard, "__PAGEZERO"));
    let after = vma::find(BASE);
    check!(
        ok,
        "a restated guard widens the range and still translates nothing",
        absorbed
            && after.map(|v| v.start == BASE && v.end >= widened).unwrap_or(false)
            && paging::translate(BASE).is_none()
            && paging::frames_in_use() == baseline_frames,
        "the record is now {:#x}..{:#x}, still untranslated {}, frames {} -> {}",
        after.map(|v| v.start).unwrap_or(u64::MAX),
        after.map(|v| v.end).unwrap_or(0),
        paging::translate(BASE).is_none(),
        baseline_frames,
        paging::frames_in_use()
    );

    crate::println!(
        "[page-zero] the guard that contains address 0: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}
