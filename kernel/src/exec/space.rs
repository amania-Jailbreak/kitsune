//! Address spaces for resident init and up to two supervised children.
//! Task/exception-frame state lives in the lifecycle code, not in the MMU.
//! Licence: MIT OR Apache-2.0.

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use crate::mm::{page_zero, paging};
use crate::vfs;

pub(crate) const COUNT: usize = 4;
const PARENT: usize = 0;
pub const FIRST_CHILD: usize = 1;
pub const LAST_CHILD: usize = 2;
const STAGED_EXEC: usize = 3;

pub const fn is_child_slot(slot: usize) -> bool {
    slot >= FIRST_CHILD && slot <= LAST_CHILD
}

static CURRENT: AtomicUsize = AtomicUsize::new(PARENT);
// Slot 0 is not an exec owner in this profile. Only the boot CPU, in one
// masked section, can prepare/commit/abort a replacement for a child.
static EXEC_OWNER: AtomicUsize = AtomicUsize::new(PARENT);
// The root in slot 0 is assigned by MMU boot, not released by this module.
static mut ROOTS: [u64; COUNT] = [0; COUNT];

/// Which translation space owns the active user addresses and bookkeeping.
pub fn current() -> usize {
    CURRENT.load(Relaxed)
}

/// Create a clean child space and select it. On failure slot 0 stays active.
/// The current process may then map the new image and switch back to slot 0.
///
/// # Safety
/// EL1, with IRQ masked, no live references into either user space across the
/// call, and no concurrent mutation of kernel mappings.
pub unsafe fn init_child(slot: usize) -> bool {
    if !is_child_slot(slot) || current() != PARENT
        || (*core::ptr::addr_of!(ROOTS))[slot] != 0 {
        return false;
    }
    let parent_root = paging::ttbr0_root_pa();
    let parent_cwd = vfs::cwd();
    let Some(child_root) = paging::clone_kernel_root() else {
        return false;
    };
    (*core::ptr::addr_of_mut!(ROOTS))[PARENT] = parent_root;
    (*core::ptr::addr_of_mut!(ROOTS))[slot] = child_root;
    assert!(switch_to(slot));
    // A child starts with a fresh descriptor table. The supported profile
    // uses only the console and the inherited current working directory.
    vfs::close_all();
    vfs::set_cwd(parent_cwd);
    if !page_zero::reserve() {
        assert!(retire_child(slot));
        return false;
    }
    true
}

/// Duplicate the current parent space without changing the active TTBR0.
/// The process layer supplies the child's saved registers and PID separately.
pub unsafe fn fork_child(slot: usize) -> bool {
    if !is_child_slot(slot) || current() != PARENT
        || (*core::ptr::addr_of!(ROOTS))[slot] != 0
        || !vfs::descriptor_slot_empty(slot)
    {
        return false;
    }
    let parent_root = paging::ttbr0_root_pa();
    let Some(child_root) = paging::clone_private_root() else {
        return false;
    };
    copy_memory_metadata(PARENT, slot);
    vfs::copy_cwd(PARENT, slot);
    vfs::inherit_descriptors(PARENT, slot);
    (*core::ptr::addr_of_mut!(ROOTS))[PARENT] = parent_root;
    (*core::ptr::addr_of_mut!(ROOTS))[slot] = child_root;
    true
}

/// Stage a replacement for the running child without modifying its old root.
/// The replacement is active on success, but no EL0 frame may enter it yet.
pub unsafe fn begin_child_exec() -> bool {
    let owner = current();
    if !is_child_slot(owner) || (*core::ptr::addr_of!(ROOTS))[STAGED_EXEC] != 0 {
        return false;
    }
    let Some(root) = paging::clone_kernel_root() else {
        return false;
    };
    (*core::ptr::addr_of_mut!(ROOTS))[STAGED_EXEC] = root;
    EXEC_OWNER.store(owner, Relaxed);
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
    let owner = EXEC_OWNER.load(Relaxed);
    if current() != STAGED_EXEC || !is_child_slot(owner) {
        return false;
    }
    let root = paging::ttbr0_root_pa();
    release_exec_slot();
    assert!(switch_to(owner));
    (*core::ptr::addr_of_mut!(ROOTS))[STAGED_EXEC] = 0;
    EXEC_OWNER.store(PARENT, Relaxed);
    paging::destroy_kernel_root(root);
    true
}

/// Commit the active replacement and drop the old image. The logical child
/// keeps its slot, descriptor table and cwd, but now owns the staged root.
pub unsafe fn commit_child_exec() -> bool {
    let owner = EXEC_OWNER.load(Relaxed);
    if current() != STAGED_EXEC || !is_child_slot(owner) {
        return false;
    }
    let staged = paging::ttbr0_root_pa();
    assert!(switch_to(owner));
    let previous = paging::ttbr0_root_pa();
    release_exec_slot();
    copy_memory_metadata(STAGED_EXEC, owner);
    (*core::ptr::addr_of_mut!(ROOTS))[owner] = staged;
    (*core::ptr::addr_of_mut!(ROOTS))[STAGED_EXEC] = 0;
    EXEC_OWNER.store(PARENT, Relaxed);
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

/// Free one child's mappings and root. If it was active restore the parent;
/// otherwise restore the previously active root, including another child.
///
/// # Safety
/// EL1 with IRQs masked, outside an exec transaction. No code may keep
/// references to mappings or descriptors owned by the retired slot.
pub unsafe fn retire_child(slot: usize) -> bool {
    if !is_child_slot(slot) || EXEC_OWNER.load(Relaxed) != PARENT {
        return false;
    }
    let former = current();
    let child = (*core::ptr::addr_of!(ROOTS))[slot];
    if child == 0 || !switch_to(slot) {
        return false;
    }
    vfs::close_all();
    release_exec_slot();
    assert!(switch_to(if former == slot { PARENT } else { former }));
    (*core::ptr::addr_of_mut!(ROOTS))[slot] = 0;
    paging::destroy_kernel_root(child);
    true
}

// Single-child callers are migrated to the explicit-slot API by the
// process layer. These wrappers preserve the current build in isolation.
pub unsafe fn init_second() -> bool { init_child(FIRST_CHILD) }
pub unsafe fn fork_second() -> bool { fork_child(FIRST_CHILD) }
pub unsafe fn retire_second() -> bool { retire_child(FIRST_CHILD) }
