//! User-space memory access helpers.
//!
//! When the kernel runs at EL1 with the user's TTBR0, a user pointer can be
//! dereferenced directly (kernel can read user pages, subject to PAN). We
//! validate that the pointer lies inside the 48-bit user window and that the
//! target range is mapped, then copy byte-by-byte. This prevents the kernel from
//! faulting on a bad user pointer and lets `write` return EFAULT.
//!
//! Two families of helper live here. The *presence* helpers
//! ([`user_range_is_mapped`], [`copy_from_user`], [`validate_user_buffer`]) ask
//! only whether a page is mapped. The *permission* helpers ([`page_access`],
//! [`range_has`], [`load_u64`], [`store_u64`]) also read what the leaf descriptor
//! grants to EL0, because `vm_failure_inspectability/memory_error_discrimination`
//! has to tell a cell the caller unmapped from one it left mapped read-only.
//!
//! Licence: MIT OR Apache-2.0.

use super::desc::{index_at, is_valid, is_table_or_block, PAGE_SIZE, table_target};
use super::paging::{ttbr0_root_pa, USER_BASE, USER_END};
use core::ptr;

/// Return true if `[addr, addr+len)` is fully within the user window and every
/// touched page is present in TTBR0.
pub fn user_range_is_mapped(addr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let end = match addr.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    if addr < USER_BASE || end > USER_END {
        return false;
    }
    if ttbr0_root_pa() == 0 {
        return false;
    }
    // Check each page in the range.
    let mut page = addr & !(PAGE_SIZE as u64 - 1);
    let last = (end - 1) & !(PAGE_SIZE as u64 - 1);
    while page <= last {
        if !is_user_page_present(page) {
            return false;
        }
        page = match page.checked_add(PAGE_SIZE as u64) {
            Some(p) => p,
            None => break,
        };
    }
    true
}

/// Walk TTBR0 and report whether `va` resolves to a valid leaf descriptor.
fn is_user_page_present(va: u64) -> bool {
    let root = ttbr0_root_pa();
    if root == 0 {
        return false;
    }
    let mut pa = root;
    for level in 0..3 {
        let idx = index_at(level, va);
        let tbl = unsafe { &*(pa as *const [u64; 512]) };
        let desc = tbl[idx];
        if !is_valid(desc) || !is_table_or_block(desc) {
            return false;
        }
        pa = table_target(desc);
    }
    let idx = index_at(3, va);
    let tbl = unsafe { &*(pa as *const [u64; 512]) };
    is_valid(tbl[idx])
}

/// Validate a user string/buffer and copy it into `out` (up to `out.len()`).
/// Returns the number of bytes actually copied, or `None` on a bad pointer.
///
/// # Safety
/// `addr` is *validated* to be a mapped user address before dereferencing.
pub unsafe fn copy_from_user(addr: u64, out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return Some(0);
    }
    // Validate page-by-page as we go so a partially-mapped buffer reports the
    // valid prefix rather than faulting.
    let mut copied = 0usize;
    while copied < out.len() {
        let cur = addr + copied as u64;
        // Confirm the page containing `cur` is mapped before the read.
        if !is_user_page_present(cur & !(PAGE_SIZE as u64 - 1)) {
            break;
        }
        let b = ptr::read_volatile(cur as *const u8);
        out[copied] = b;
        copied += 1;
    }
    Some(copied)
}

/// Validate that a whole buffer is a mapped user range (for `write`).
pub fn validate_user_buffer(addr: u64, len: u64) -> bool {
    user_range_is_mapped(addr, len)
}

// ---------------------------------------------------------------------------
// The permission of a mapping, for the copies the specification asks about
// ---------------------------------------------------------------------------
//
// `vm_failure_inspectability/memory_error_discrimination` separates the two
// conditions behind status 10 by *what the caller did to the cell*: it removed
// the mapping, or it kept the mapping and removed write access. A copy path that
// only asks whether the page is present cannot tell those two apart, so the
// helpers below also read the access the leaf descriptor grants to EL0.
//
// The access maps onto the two permission bits of a leaf descriptor
// (`arm64_mmu_exceptions.jsonl`, `page_descriptor_bits`, AP[6:8]):
//
// | AP  | EL0 | this module |
// |---|---|---|
// | 0b00 | no access | [`Access::None`] |
// | 0b01 | read/write | [`Access::ReadWrite`] |
// | 0b10 | no access | [`Access::None`] |
// | 0b11 | read only | [`Access::Read`] |

/// The access a user mapping grants to the code that runs at EL0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    /// EL0 may neither read nor write the page.
    None,
    /// EL0 may read the page and may not write it.
    Read,
    /// EL0 may read and write the page.
    ReadWrite,
}

impl Access {
    /// True when the access permits a read.
    pub fn read(self) -> bool {
        matches!(self, Access::Read | Access::ReadWrite)
    }

    /// True when the access permits a write.
    pub fn write(self) -> bool {
        matches!(self, Access::ReadWrite)
    }
}

/// The access the leaf descriptor of `va` grants to EL0, or `None` when the page
/// is not mapped in TTBR0.
pub fn page_access(va: u64) -> Option<Access> {
    let (_, ap, _) = super::paging::user_page_bits(va & !(PAGE_SIZE as u64 - 1))?;
    Some(match ap {
        0b01 => Access::ReadWrite,
        0b11 => Access::Read,
        _ => Access::None,
    })
}

/// True when every page of `[addr, addr+len)` is mapped and grants `need`.
///
/// A zero length asks for nothing and is granted.
pub fn range_has(addr: u64, len: u64, need: Access) -> bool {
    if len == 0 {
        return true;
    }
    let end = match addr.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    if addr < USER_BASE || end > USER_END {
        return false;
    }
    let mut page = addr & !(PAGE_SIZE as u64 - 1);
    let last = (end - 1) & !(PAGE_SIZE as u64 - 1);
    while page <= last {
        match page_access(page) {
            Some(a) if (a.read() || !need.read()) && (a.write() || !need.write()) => {}
            _ => return false,
        }
        page = match page.checked_add(PAGE_SIZE as u64) {
            Some(p) => p,
            None => break,
        };
    }
    true
}

/// Load a `u64` from user memory, requiring the caller's read permission.
///
/// Returns `None` both when the page is absent and when it is present but not
/// readable by EL0 — the two conditions the record says must end in the same
/// status (`why_one_value`).
///
/// # Safety
/// `addr` is validated to be a readable user address before it is dereferenced.
pub unsafe fn load_u64(addr: u64) -> Option<u64> {
    if !range_has(addr, 8, Access::Read) {
        return None;
    }
    Some(ptr::read_volatile(addr as *const u64))
}

/// Store a `u64` into user memory, requiring the caller's write permission.
///
/// The reserved commpage window is refused as well: its published bytes are
/// written once during boot and no path changes them afterwards
/// (`commpage_ro_rules/two_page_content_contract.write_model`), so a cell there
/// is readable and not writable — the second of the two conditions behind status
/// 10 that `memory_error_discrimination` separates.
///
/// # Safety
/// `addr` is validated to be a writable user address before it is dereferenced.
pub unsafe fn store_u64(addr: u64, v: u64) -> Option<()> {
    if crate::mm::commpage::names_window(addr, addr + 8) {
        return None;
    }
    if !range_has(addr, 8, Access::ReadWrite) {
        return None;
    }
    ptr::write_volatile(addr as *mut u64, v);
    Some(())
}
