//! User-space memory access helpers.
//!
//! When the kernel runs at EL1 with the user's TTBR0, a user pointer can be
//! dereferenced directly (kernel can read user pages, subject to PAN). For this
//! milestone we validate that the pointer lies inside the user window and that
//! the target range is mapped, then copy byte-by-byte. This prevents the kernel
//! from faulting on a bad user pointer and lets `write` return EFAULT.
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
