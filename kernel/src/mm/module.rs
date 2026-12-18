//! EL1 virtual-memory windows for loadable modules and the small kernel heap
//! that backs the Linux KPI bridge (`vmalloc` / `module_alloc` equivalents).
//!
//! The MMU keeps one set of page tables: kernel RAM is identity mapped, the
//! user window starts at `0x0000_0001_0000_0000`. Loadable modules need executable kernel
//! memory that is outside the image, so this module reserves two further
//! windows in the same tables:
//!
//! ```text
//! 0x4100_0000 .. 0x4200_0000   module window (16 MiB)
//! 0x4200_0000 .. 0x4300_0000   heap / ioremap window (16 MiB)
//! ```
//!
//! Both windows sit immediately above the 16 MiB kernel-RAM identity map, so a
//! `R_AARCH64_CALL26` from module code to a kernel function stays inside the
//! +/-128 MiB branch range.
//!
//! [`module_alloc`] returns a page-aligned run of physically contiguous frames
//! mapped read/write while the ELF relocations run. Once the image is final,
//! [`module_protect`] rewrites the leaf descriptors to `r-x` for code and `r--`
//! for read-only data, and finishes with the instruction-cache sequence
//! (`dc civac` for the range, then `ic iallu`, `dsb ish`, `isb`).
//!
//! Both windows are bump-allocated; freed space is returned to the frame pool
//! but not reused for a different virtual address. That keeps a module's
//! address space mapping simple to audit and is enough for a single-core
//! kernel that loads a handful of modules.
//!
//! Licence: MIT OR Apache-2.0.

use core::ptr::{addr_of_mut, read_volatile, write_volatile};

use super::desc::{Ap, Attributes, MemAttr, PAGE_SIZE, SH_INNER_SHAREABLE};
use super::paging::{
    alloc_pages, free_pages, map_kernel_page_at, translate, unmap_kernel_page,
    update_kernel_page_attrs,
};

/// Page size as a `u64` (address arithmetic).
const PAGE: u64 = PAGE_SIZE as u64;

/// Window that holds relocated loadable-module images.
pub const MODULE_BASE: u64 = 0x4100_0000;
pub const MODULE_SIZE: u64 = 0x0100_0000; // 16 MiB
pub const MODULE_END: u64 = MODULE_BASE + MODULE_SIZE;

/// Window used by `kmalloc` and `ioremap`.
pub const HEAP_BASE: u64 = 0x4200_0000;
pub const HEAP_SIZE: u64 = 0x0100_0000; // 16 MiB
pub const HEAP_END: u64 = HEAP_BASE + HEAP_SIZE;

/// Protection applied to a kernel-space mapping.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MapProt {
    /// EL1 read/write, execute never (relocation + data sections).
    Rw,
    /// EL1 read-only, execute never (`rodata`).
    Ro,
    /// EL1 read-only, executable (`text`).
    Rx,
}

impl MapProt {
    /// Page-descriptor attributes for this protection.
    ///
    /// `Ap::KernelRw` is AP=0b00 (EL1 read/write, EL0 no access) and
    /// `Ap::KernelRo` is AP=0b10 (EL1 read-only, EL0 no access), so an `Rx`
    /// page is EL1 read-only *and* executable (`PXN=0`, `UXN=1`).
    pub const fn attrs(self) -> Attributes {
        match self {
            MapProt::Rw => Attributes {
                ap: Ap::KernelRw,
                mem: MemAttr::Normal,
                pxn: true,
                uxn: true,
                sh: SH_INNER_SHAREABLE,
            },
            MapProt::Ro => Attributes {
                ap: Ap::KernelRo,
                mem: MemAttr::Normal,
                pxn: true,
                uxn: true,
                sh: SH_INNER_SHAREABLE,
            },
            MapProt::Rx => Attributes {
                ap: Ap::KernelRo,
                mem: MemAttr::Normal,
                pxn: false,
                uxn: true,
                sh: SH_INNER_SHAREABLE,
            },
        }
    }

    /// `rwx`-style label used in the boot transcript.
    pub const fn label(self) -> &'static str {
        match self {
            MapProt::Rw => "rw-",
            MapProt::Ro => "r--",
            MapProt::Rx => "r-x",
        }
    }

}

/// Simple bump arena.
struct Arena {
    next: u64,
    pages: usize,
}

impl Arena {
    const fn new(base: u64) -> Self {
        Self { next: base, pages: 0 }
    }
}

static mut MODULE_ARENA: Arena = Arena::new(MODULE_BASE);
static mut HEAP_ARENA: Arena = Arena::new(HEAP_BASE);

#[inline]
fn page_align_up(v: u64) -> u64 {
    (v.wrapping_add(PAGE - 1)) & !(PAGE - 1)
}

#[inline]
fn page_of(v: u64) -> u64 {
    v & !(PAGE - 1)
}

/// Reserve plus map `pages` frames at `va` with `prot`.
unsafe fn map_run(va: u64, pages: usize, prot: MapProt) -> Option<u64> {
    let pa = alloc_pages(pages)?;
    let attrs = prot.attrs();
    for i in 0..pages {
        let page_va = va + i as u64 * PAGE;
        if !map_kernel_page_at(page_va, pa + i as u64 * PAGE, attrs) {
            for j in 0..i {
                unmap_kernel_page(va + j as u64 * PAGE);
            }
            free_pages(pa, pages);
            return None;
        }
    }
    Some(pa)
}

// ---------------------------------------------------------------------------
// Module window
// ---------------------------------------------------------------------------

/// Allocate `size` bytes of page-aligned, physically contiguous kernel virtual
/// memory, mapped EL1 read/write (the `module_alloc` / `vmalloc` equivalent).
///
/// The returned address is usable immediately: the kernel writes the section
/// images and relocation results through it.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe fn module_alloc(size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let len = page_align_up(size);
    let pages = (len / PAGE) as usize;
    let arena = &mut *addr_of_mut!(MODULE_ARENA);
    if arena.next + len > MODULE_END {
        return None;
    }
    let va = arena.next;
    map_run(va, pages, MapProt::Rw)?;
    arena.next = va + len;
    arena.pages += pages;
    Some(va)
}

/// Rewrite the permissions of an existing module mapping.
///
/// Every page in `[va, va+len)` must already be mapped. When the new protection
/// is executable the range is cleaned to the point of coherency first, then the
/// whole instruction cache is invalidated, so the core never executes stale
/// instructions from a previous occupant of those frames.
///
/// # Safety
/// `va`/`len` must describe a mapping created by [`module_alloc`].
pub unsafe fn module_protect(va: u64, len: u64, prot: MapProt) -> bool {
    let len = page_align_up(len);
    let pages = (len / PAGE) as usize;
    if pages == 0 {
        // An empty section occupies no page; nothing to rewrite.
        return true;
    }
    let attrs = prot.attrs();
    for i in 0..pages {
        let page_va = va + i as u64 * PAGE;
        if !update_kernel_page_attrs(page_va, attrs) {
            return false;
        }
    }
    if prot != MapProt::Rw {
        crate::arch::cpu::clean_dcache_range(va, len);
    }
    if prot == MapProt::Rx {
        crate::arch::cpu::invalidate_icache_all();
    }
    true
}

/// Release a module mapping and return its frames to the pool.
///
/// Returns the number of pages released (0 when `va` was not mapped).
///
/// # Safety
/// `va`/`len` must describe a mapping created by [`module_alloc`].
pub unsafe fn module_free(va: u64, len: u64) -> usize {
    let len = page_align_up(len);
    let pages = (len / PAGE) as usize;
    if pages == 0 {
        return 0;
    }
    let first_pa = match translate(va) {
        Some(pa) => page_of(pa),
        None => return 0,
    };
    for i in 0..pages {
        unmap_kernel_page(va + i as u64 * PAGE);
    }
    free_pages(first_pa, pages);
    let arena = &mut *addr_of_mut!(MODULE_ARENA);
    arena.pages = arena.pages.saturating_sub(pages);
    pages
}

/// Number of module-window pages currently mapped.
pub fn module_pages_in_use() -> usize {
    unsafe { (*core::ptr::addr_of!(MODULE_ARENA)).pages }
}

/// Highest address the module bump allocator has reached (diagnostics).
pub fn module_next_address() -> u64 {
    unsafe { (*core::ptr::addr_of!(MODULE_ARENA)).next }
}

// ---------------------------------------------------------------------------
// Kernel heap (kmalloc / kfree) + ioremap
// ---------------------------------------------------------------------------

/// `"KMOHEAP"` — guards `kfree` against foreign pointers.
const HEAP_MAGIC: u64 = 0x4b4d_4f48_4541_5001;
/// Header kept in front of every heap block: magic, pages, base VA, base PA.
const HEAP_HEADER: u64 = 32;
/// Alignment of the pointer handed to the caller (`kmalloc` guarantees 16).
const HEAP_USER_ALIGN: u64 = 16;

struct HeapHeader {
    magic: u64,
    pages: u64,
    base_va: u64,
    base_pa: u64,
}

/// Allocate `size` bytes from the kernel heap (`kmalloc`).
///
/// The block is page-backed and zeroed; the returned pointer is 16-byte aligned
/// and carries a 32-byte header so [`heap_free`] can release the frames.
///
/// # Safety
/// Must run at EL1 with the MMU up.
pub unsafe fn heap_alloc(size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let need = size.checked_add(HEAP_HEADER + HEAP_USER_ALIGN)?;
    let len = page_align_up(need);
    let pages = (len / PAGE) as usize;
    let arena = &mut *addr_of_mut!(HEAP_ARENA);
    if arena.next + len > HEAP_END {
        return None;
    }
    let va = arena.next;
    let pa = map_run(va, pages, MapProt::Rw)?;
    let header = HeapHeader {
        magic: HEAP_MAGIC,
        pages: pages as u64,
        base_va: va,
        base_pa: pa,
    };
    write_volatile(va as *mut u64, header.magic);
    write_volatile((va + 8) as *mut u64, header.pages);
    write_volatile((va + 16) as *mut u64, header.base_va);
    write_volatile((va + 24) as *mut u64, header.base_pa);
    arena.next = va + len;
    arena.pages += pages;
    Some(va + HEAP_HEADER)
}

/// Release a block obtained from [`heap_alloc`].
///
/// Returns `false` for pointers that are outside the heap window or whose
/// header magic does not match, so a bogus `kfree` cannot corrupt the pool.
///
/// # Safety
/// `ptr` must be null or a pointer returned by [`heap_alloc`].
pub unsafe fn heap_free(ptr: u64) -> bool {
    if ptr == 0 || ptr < HEAP_BASE + HEAP_HEADER || ptr >= HEAP_END {
        return false;
    }
    let base = ptr - HEAP_HEADER;
    if read_volatile(base as *const u64) != HEAP_MAGIC {
        return false;
    }
    let pages = read_volatile((base + 8) as *const u64) as usize;
    let va = read_volatile((base + 16) as *const u64);
    let pa = read_volatile((base + 24) as *const u64);
    if pages == 0 || va != base {
        return false;
    }
    for i in 0..pages {
        unmap_kernel_page(va + i as u64 * PAGE);
    }
    free_pages(pa, pages);
    let arena = &mut *addr_of_mut!(HEAP_ARENA);
    arena.pages = arena.pages.saturating_sub(pages);
    true
}

/// Number of heap-window pages currently mapped.
pub fn heap_pages_in_use() -> usize {
    unsafe { (*core::ptr::addr_of!(HEAP_ARENA)).pages }
}

/// Map `size` bytes of physical address `pa` as EL1 device memory (`ioremap`).
///
/// Returns the virtual base, or `None` when the heap window or the frame pool
/// cannot cover the request.
///
/// # Safety
/// `pa` must be a valid MMIO region.
pub unsafe fn ioremap(pa: u64, size: u64) -> Option<u64> {
    ioremap_attributed(pa, size, Attributes::KERNEL_DEVICE)
}

#[cfg(feature = "pci-discovery")]
pub unsafe fn ioremap_readonly(pa: u64, size: u64) -> Option<u64> {
    let attrs = Attributes { ap: crate::mm::desc::Ap::KernelRo, ..Attributes::KERNEL_DEVICE };
    ioremap_attributed(pa, size, attrs)
}

unsafe fn ioremap_attributed(pa: u64, size: u64, attrs: Attributes) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let len = page_align_up(size);
    let pages = (len / PAGE) as usize;
    let arena = &mut *addr_of_mut!(HEAP_ARENA);
    if arena.next + len > HEAP_END {
        return None;
    }
    let va = arena.next;
    for i in 0..pages {
        let page_va = va + i as u64 * PAGE;
        if !map_kernel_page_at(page_va, page_of(pa) + i as u64 * PAGE, attrs) {
            for j in 0..i {
                unmap_kernel_page(va + j as u64 * PAGE);
            }
            return None;
        }
    }
    arena.next = va + len;
    Some(va + (pa & (PAGE - 1)))
}

/// Drop a mapping created by [`ioremap`].
///
/// # Safety
/// `va` must come from [`ioremap`] and `size` must match the request.
pub unsafe fn iounmap(va: u64, size: u64) -> bool {
    let base = page_of(va);
    if base < HEAP_BASE || base >= HEAP_END {
        return false;
    }
    let pages = (page_align_up(size) / PAGE) as usize;
    if pages == 0 {
        return false;
    }
    for i in 0..pages {
        unmap_kernel_page(base + i as u64 * PAGE);
    }
    true
}

// ---------------------------------------------------------------------------
// Diagnostic helpers
// ---------------------------------------------------------------------------

/// Describe both windows for the boot transcript.
pub fn describe() {
    crate::println!(
        "> kmod: windows module [0x{:x}..0x{:x}) heap [0x{:x}..0x{:x}) mapped {}p/{}p",
        MODULE_BASE,
        MODULE_END,
        HEAP_BASE,
        HEAP_END,
        module_pages_in_use(),
        heap_pages_in_use()
    );
}
