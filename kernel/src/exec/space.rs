//! Address spaces for the resident init and one optional supervised child.
//! Task/exception-frame state lives in the lifecycle code, not in the MMU.
//! Licence: MIT OR Apache-2.0.

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use crate::mm::{page_zero, paging};
use crate::vfs;

pub(crate) const COUNT: usize = 3;
const PARENT: usize = 0;
const CHILD: usize = 1;
const STAGED_EXEC: usize = 2;

static CURRENT: AtomicUsize = AtomicUsize::new(PARENT);
// The root in slot 0 is assigned by MMU boot, not released by this module.
static mut ROOTS: [u64; COUNT] = [0; COUNT];

/// Which translation space owns the active user addresses and bookkeeping.
pub fn current() -> usize {
    CURRENT.load(Relaxed)
}

/// Create a clean second space and select it. On failure slot 0 stays active.
/// The current process may then map the new image and switch back to slot 0.
///
/// # Safety
/// EL1, with IRQ masked, no live references into either user space across the
/// call, and no concurrent mutation of kernel mappings.
pub unsafe fn init_second() -> bool {
    if current() != PARENT || (*core::ptr::addr_of!(ROOTS))[CHILD] != 0 {
        return false;
    }
    let parent_root = paging::ttbr0_root_pa();
    let parent_cwd = vfs::cwd();
    let Some(child_root) = paging::clone_kernel_root() else {
        return false;
    };
    (*core::ptr::addr_of_mut!(ROOTS))[PARENT] = parent_root;
    (*core::ptr::addr_of_mut!(ROOTS))[CHILD] = child_root;
    assert!(switch_to(CHILD));
    // A child starts with a fresh descriptor table. The supported profile
    // uses only the console and the inherited current working directory.
    vfs::close_all();
    vfs::set_cwd(parent_cwd);
    if !page_zero::reserve() {
        retire_second();
        return false;
    }
    true
}

/// Duplicate the current parent space without changing the active TTBR0.
/// The process layer supplies the child's saved registers and PID separately.
pub unsafe fn fork_second() -> bool {
    if current() != PARENT
        || (*core::ptr::addr_of!(ROOTS))[CHILD] != 0
        || vfs::has_extra_descriptors()
    {
        return false;
    }
    let parent_root = paging::ttbr0_root_pa();
    let Some(child_root) = paging::clone_private_root() else {
        return false;
    };
    copy_memory_metadata(PARENT, CHILD);
    vfs::copy_cwd(PARENT, CHILD);
    (*core::ptr::addr_of_mut!(ROOTS))[PARENT] = parent_root;
    (*core::ptr::addr_of_mut!(ROOTS))[CHILD] = child_root;
    true
}

/// Stage a replacement for the running child without modifying its old root.
/// The replacement is active on success, but no EL0 frame may enter it yet.
pub unsafe fn begin_child_exec() -> bool {
    if current() != CHILD || (*core::ptr::addr_of!(ROOTS))[STAGED_EXEC] != 0 {
        return false;
    }
    let Some(root) = paging::clone_kernel_root() else {
        return false;
    };
    (*core::ptr::addr_of_mut!(ROOTS))[STAGED_EXEC] = root;
    assert!(switch_to(STAGED_EXEC));
    crate::mm::vma::reset();
    crate::mm::shared_region::reset();
    super::images::reset();
    if !page_zero::reserve() {
        assert!(abort_child_exec());
        return false;
    }
    true
}

/// Roll back the replacement and return to the unchanged running child.
pub unsafe fn abort_child_exec() -> bool {
    if current() != STAGED_EXEC {
        return false;
    }
    let root = paging::ttbr0_root_pa();
    release_exec_slot();
    assert!(switch_to(CHILD));
    (*core::ptr::addr_of_mut!(ROOTS))[STAGED_EXEC] = 0;
    paging::destroy_kernel_root(root);
    true
}

/// Commit the active replacement and drop the old image. The logical child
/// keeps its slot, descriptor table and cwd, but now owns the staged root.
pub unsafe fn commit_child_exec() -> bool {
    if current() != STAGED_EXEC {
        return false;
    }
    let staged = paging::ttbr0_root_pa();
    assert!(switch_to(CHILD));
    let previous = paging::ttbr0_root_pa();
    release_exec_slot();
    copy_memory_metadata(STAGED_EXEC, CHILD);
    (*core::ptr::addr_of_mut!(ROOTS))[CHILD] = staged;
    (*core::ptr::addr_of_mut!(ROOTS))[STAGED_EXEC] = 0;
    paging::activate_root(staged);
    paging::destroy_kernel_root(previous);
    true
}

unsafe fn copy_memory_metadata(from: usize, into: usize) {
    crate::mm::vma::copy_slot(from, into);
    crate::mm::shared_region::copy_slot(from, into);
    super::images::copy_slot(from, into);
}

unsafe fn release_exec_slot() {
    super::release_address_space();
    crate::mm::vma::reset();
}

/// Select an allocated space, or return false without changing it.
///
/// # Safety
/// EL1 with IRQ masked; do not hold live user references across this call.
pub unsafe fn switch_to(slot: usize) -> bool {
    if slot >= COUNT {
        return false;
    }
    if current() == slot {
        return paging::ttbr0_root_pa() != 0;
    }
    let target = (*core::ptr::addr_of!(ROOTS))[slot];
    if target == 0 {
        return false;
    }
    paging::activate_root(target);
    CURRENT.store(slot, Relaxed);
    true
}

/// Free all child mappings and its root; leaves slot 0 active.
///
/// # Safety
/// EL1 with IRQ masked. Neither EL0 slots nor orphaned user references may
/// run while the child address space is being retired.
pub unsafe fn retire_second() -> bool {
    let child = (*core::ptr::addr_of!(ROOTS))[CHILD];
    if child == 0 || !switch_to(CHILD) {
        return false;
    }
    vfs::close_all();
    super::release_address_space();
    // release_address_space renews the guard for an ordinary reuse; the
    // retired slot instead needs to start with blank metadata on its next use.
    crate::mm::vma::reset();
    assert!(switch_to(PARENT));
    (*core::ptr::addr_of_mut!(ROOTS))[CHILD] = 0;
    paging::destroy_kernel_root(child);
    true
}
