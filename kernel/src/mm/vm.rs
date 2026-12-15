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

use super::desc::{Attributes, Ap, MemAttr, PAGE_SIZE, SH_INNER_SHAREABLE};
use super::paging::{
    alloc_pages, free_pages, map_user_page_at, translate, update_user_page_attrs,
    unmap_user_page_and_free, USER_END,
};
use super::vma::{self, Vma, VmaKind};

/// `vm_prot_t` / `PROT_*` bits.
pub const PROT_NONE: i32 = 0;
pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;
pub const PROT_ALL: i32 = PROT_READ | PROT_WRITE | PROT_EXEC;

/// `kern_return_t` values used by the Mach VM helpers.
pub mod kern_return {
    pub const SUCCESS: u32 = 0;
    pub const INVALID_ADDRESS: u32 = 1;
    pub const PROTECTION_FAILURE: u32 = 2;
    pub const NO_SPACE: u32 = 3;
    pub const INVALID_ARGUMENT: u32 = 4;
    pub const FAILURE: u32 = 5;
    pub const RESOURCE_SHORTAGE: u32 = 6;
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

/// Map `len` bytes of freshly allocated, zeroed anonymous memory.
///
/// * `hint` – requested address (0 = anywhere)
/// * `fixed` – `MAP_FIXED` semantics: `hint` is mandatory, existing mappings in
///   the range are replaced
///
/// Returns the base address, or an errno on failure.
pub unsafe fn map_anon(
    hint: u64,
    len: u64,
    prot: i32,
    fixed: bool,
    kind: VmaKind,
    tag: &str,
) -> Result<u64, i32> {
    if len == 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    if prot & !PROT_ALL != 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    let len = ceil_page(len);
    let pages = (len / PAGE_SIZE as u64) as usize;
    if pages == 0 {
        return Err(crate::abi::errno::EINVAL);
    }

    // ---- pick the base address ----
    let base = if fixed {
        if hint == 0 || hint % PAGE_SIZE as u64 != 0 {
            return Err(crate::abi::errno::EINVAL);
        }
        if hint < crate::mm::paging::USER_BASE || hint + len > USER_END {
            return Err(crate::abi::errno::ENOMEM);
        }
        // MAP_FIXED replaces whatever was there.
        if !vma::is_free(hint, hint + len) {
            unmap(hint, len)?;
        }
        hint
    } else if hint != 0 {
        let h = hint & !(PAGE_SIZE as u64 - 1);
        if h >= crate::mm::paging::USER_BASE
            && h + len <= USER_END
            && vma::is_free(h, h + len)
        {
            h
        } else {
            match vma::find_free(crate::mm::paging::USER_BASE, len) {
                Some(a) => a,
                None => return Err(crate::abi::errno::ENOMEM),
            }
        }
    } else {
        match vma::find_free(crate::mm::paging::USER_BASE, len) {
            Some(a) => a,
            None => return Err(crate::abi::errno::ENOMEM),
        }
    };

    // ---- reserve frames and install descriptors ----
    // The allocator returns one physically contiguous run, so a single
    // `alloc_pages`/`free_pages` pair covers the whole mapping.
    let first = match alloc_pages(pages) {
        Some(pa) => pa,
        None => return Err(crate::abi::errno::ENOMEM),
    };
    let attrs = attrs_from_prot(prot);
    for i in 0..pages {
        let va = base + (i * PAGE_SIZE) as u64;
        let pa = first + (i * PAGE_SIZE) as u64;
        if !map_user_page_at(va, pa, attrs) {
            // Roll back everything installed so far.
            for j in 0..i {
                unmap_user_page_and_free(base + (j * PAGE_SIZE) as u64);
            }
            free_pages(first, pages);
            return Err(crate::abi::errno::ENOMEM);
        }
    }

    if !vma::insert(Vma::new(base, base + len, prot, kind, tag)) {
        for i in 0..pages {
            unmap_user_page_and_free(base + (i * PAGE_SIZE) as u64);
        }
        free_pages(first, pages);
        return Err(crate::abi::errno::ENOMEM);
    }
    Ok(base)
}

/// Unmap `[addr, addr+len)`: drop descriptors, release frames, trim the VMAs.
pub unsafe fn unmap(addr: u64, len: u64) -> Result<(), i32> {
    if len == 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    if addr % PAGE_SIZE as u64 != 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    if addr < crate::mm::paging::USER_BASE || addr >= USER_END {
        return Err(crate::abi::errno::EINVAL);
    }
    let end = core::cmp::min(ceil_page(addr + len), USER_END);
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
        return Err(crate::abi::errno::EINVAL);
    }
    Ok(())
}

/// Change the protection of an existing mapping.
///
/// Every page in the range must already be mapped and the new protection must
/// stay within the region's `max_prot`, mirroring `mach_vm_protect`'s rule that
/// a request "cannot exceed max_prot".
pub unsafe fn protect(addr: u64, len: u64, prot: i32) -> Result<(), i32> {
    if len == 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    if addr % PAGE_SIZE as u64 != 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    if prot & !PROT_ALL != 0 {
        return Err(crate::abi::errno::EINVAL);
    }
    if addr < crate::mm::paging::USER_BASE || addr >= USER_END {
        return Err(crate::abi::errno::ENOMEM);
    }
    let end = core::cmp::min(ceil_page(addr + len), USER_END);

    // Check coverage and max_prot first so a failure leaves nothing half-done.
    let mut va = addr;
    while va < end {
        match vma::find(va) {
            Some(v) => {
                if prot & !v.max_prot != 0 {
                    return Err(crate::abi::errno::EACCES);
                }
            }
            None => return Err(crate::abi::errno::ENOMEM),
        }
        if translate(va).is_none() {
            return Err(crate::abi::errno::ENOMEM);
        }
        va += PAGE_SIZE as u64;
    }

    let attrs = attrs_from_prot(prot);
    let mut va = addr;
    while va < end {
        if !update_user_page_attrs(va, attrs) {
            return Err(crate::abi::errno::ENOMEM);
        }
        va += PAGE_SIZE as u64;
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
pub unsafe fn write_user(addr: u64, data: &[u8]) -> Option<usize> {
    let mut done = 0usize;
    while done < data.len() {
        let pa = translate(addr + done as u64)?;
        core::ptr::write_volatile(pa as *mut u8, data[done]);
        done += 1;
    }
    Some(done)
}

/// Write a `u64` into user memory through the page tables.
pub unsafe fn write_user_u64(addr: u64, v: u64) -> Option<()> {
    let pa = translate(addr)?;
    core::ptr::write_volatile(pa as *mut u64, v);
    Some(())
}

/// Read a `u64` from user memory through the page tables.
pub unsafe fn read_user_u64(addr: u64) -> Option<u64> {
    let pa = translate(addr)?;
    Some(core::ptr::read_volatile(pa as *const u64))
}

/// Map errno values onto `kern_return_t` for the Mach VM helpers.
pub fn errno_to_kern_return(e: i32) -> u32 {
    use crate::abi::errno;
    match e {
        errno::EINVAL => kern_return::INVALID_ARGUMENT,
        errno::ENOMEM => kern_return::NO_SPACE,
        errno::EACCES => kern_return::PROTECTION_FAILURE,
        errno::EFAULT => kern_return::INVALID_ADDRESS,
        _ => kern_return::FAILURE,
    }
}
