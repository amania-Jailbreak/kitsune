//! Bounded owned copies for immutable HFS+ file backing.
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::mm::{desc::PAGE_SIZE, paging};

pub(crate) const LIMIT: usize = 512 * 1024;

/// Kernel-owned frames. The caller only borrows a slice until it finishes
/// copying the contents; the source is never mapped into EL0.
pub(crate) struct FileBytes { pa: u64, pages: usize, len: usize }

impl FileBytes {
    pub(crate) fn read(fd: i32, off: u64, len: usize) -> Result<Self, i32> {
        if len == 0 || len > LIMIT { return Err(errno::EFBIG); }
        let pages = len.div_ceil(PAGE_SIZE);
        // Boot CPU at EL1; the frame pool is identity-mapped.
        let pa = unsafe { paging::alloc_pages(pages) }.ok_or(errno::ENOMEM)?;
        let this = Self { pa, pages, len };
        let bytes = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, len) };
        let mut pos = off;
        for chunk in bytes.chunks_mut(16 * 1024) {
            if super::read_at(fd, pos, chunk)? != chunk.len() { return Err(errno::EIO); }
            pos = pos.checked_add(chunk.len() as u64).ok_or(errno::EFBIG)?;
        }
        Ok(this)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // These pages belong to self, and no mutable borrow survives.
        unsafe { core::slice::from_raw_parts(self.pa as *const u8, self.len) }
    }

    pub(crate) fn page_count(&self) -> usize { self.pages }
}

impl Drop for FileBytes {
    fn drop(&mut self) {
        // This run of frames was never installed in a user page table.
        unsafe { paging::free_pages(self.pa, self.pages) };
    }
}
