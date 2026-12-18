//! Page tables, static physical-frame allocator, and MMU bring-up.
//!
//! Strategy for QEMU `virt`:
//!   * The image is linked low (0x4008_0000). VA[55:48]==0, so all kernel and
//!     user addresses fall in the **TTBR0** range (with T0SZ covering 48 bits).
//!   * Kernel RAM  0x4000_0000 plus selected window: Normal, EL1-only (AP=00), UXN=1.
//!   * PL011 UART  0x0900_0000             : Device, EL1-only, PXN/UXN=1.
//!   * User space  `USER_BASE..USER_END`   : the whole TTBR0 48-bit range above
//!     the kernel windows, i.e. 0x0000_0001_0000_0000..0x0001_0000_0000_0000.
//!     Intermediate tables (L1/L2/L3) are allocated on demand, so any address in
//!     that range is reachable: the main image, the dynamic linker, the commpage
//!     at its fixed address, `mmap` regions and the initial stack.
//!   * TTBR1 is programmed (T1SZ + a valid empty top table) so TCR_EL1 is fully
//!     specified; the kernel does not place anything there.
//!
//! All page-table tables and physical frames come from static pools inside the
//! kernel image's `.bss`, which is identity-mapped as part of kernel RAM.
//!
//! Frame allocation is a bitmap allocator over the pool so that contiguous
//! multi-page runs can be reserved (`alloc_pages`) and released again
//! (`free_pages`) when a user mapping is torn down. Page tables use their own
//! bitmap so a teardown can hand the intermediate tables back as well
//! (`release_user_space`), which is what makes an image switch leak-free.
//!
//! Licence: MIT OR Apache-2.0.

use core::arch::asm;

use super::desc::*;

/// Lowest user virtual address: the first address above the kernel windows and
/// above the `__PAGEZERO` guard range of a 64-bit process.
pub const USER_BASE: u64 = 0x0000_0001_0000_0000;
/// First address beyond the TTBR0 window (`T0SZ = 16` => VA[47:0]).
pub const USER_END: u64 = 0x0001_0000_0000_0000;

/// Kernel RAM window that we identity-map (covers image, pools, boot stack).
pub const KERNEL_RAM_BASE: u64 = 0x4000_0000;
pub const KERNEL_RAM_SIZE: u64 = if cfg!(kitsune_large_payload_ram) { 0x0400_0000 } else { 0x0100_0000 };

/// PL011 UART MMIO page.
pub const UART_BASE: u64 = 0x0900_0000;

// ---------------------------------------------------------------------------
// Static physical-frame / page-table pools
// ---------------------------------------------------------------------------

/// The opt-in supervisor needs to hold a genuine CLI image, its full private
/// clone, and the next child image during transactional exec. Other boot
/// profiles retain the original 4 MiB pool. The linker verifies that the
/// selected pool and staged user payload both fit in the mapped RAM window.
pub const POOL_PAGES: usize = if cfg!(kitsune_large_payload_ram) {
    8192
} else if crate::exec::payload::ORDINARY_SUPERVISOR {
    2560
} else {
    1024
};
/// Number of dedicated page-table pages. Each is 4 KiB (512 entries).
const TABLE_PAGES: usize = 128;

/// Backing store for mapped physical frames.
#[repr(C, align(4096))]
struct PagePool([u8; PAGE_SIZE * POOL_PAGES]);

/// Backing store for page tables (L0/L1/L2/L3).
#[repr(C, align(4096))]
struct TablePool([[u64; ENTRIES_PER_TABLE]; TABLE_PAGES]);

static mut PAGE_POOL: PagePool = PagePool([0; PAGE_SIZE * POOL_PAGES]);
static mut TABLE_POOL: TablePool = TablePool([[0; ENTRIES_PER_TABLE]; TABLE_PAGES]);

/// One bit per pool frame: 1 = allocated.
const BITMAP_WORDS: usize = POOL_PAGES / 64;
static mut PAGE_BITMAP: [u64; BITMAP_WORDS] = [0; BITMAP_WORDS];

/// One bit per table page: 1 = allocated. Two of them (the TTBR0 and TTBR1
/// roots) are handed out by `init_mmu` and never released.
const TABLE_BITMAP_WORDS: usize = TABLE_PAGES / 64;
static mut TABLE_BITMAP: [u64; TABLE_BITMAP_WORDS] = [0; TABLE_BITMAP_WORDS];

/// Allocator state: the TTBR0 root pointer and the frame counter.
struct Alloc {
    /// TTBR0 root table physical address (0 = not initialised)
    ttbr0_root_pa: u64,
    /// Frames currently handed out (diagnostics).
    frames_in_use: usize,
}

static mut ALLOC: Alloc = Alloc {
    ttbr0_root_pa: 0,
    frames_in_use: 0,
};

/// Physical address of a table slot at index `i`.
#[inline]
fn table_phys(i: usize) -> u64 {
    let base = unsafe { core::ptr::addr_of!(TABLE_POOL.0) as u64 };
    base + (i * TABLE_SIZE) as u64
}

/// Physical address of a frame slot at index `i`.
#[inline]
fn frame_phys(i: usize) -> u64 {
    let base = unsafe { core::ptr::addr_of!(PAGE_POOL.0) as u64 };
    base + (i * PAGE_SIZE) as u64
}

#[inline]
fn bitmap_get(i: usize) -> bool {
    unsafe {
        let bm = &*core::ptr::addr_of!(PAGE_BITMAP);
        bm[i / 64] & (1u64 << (i % 64)) != 0
    }
}

#[inline]
fn bitmap_put(i: usize, used: bool) {
    unsafe {
        let bm = &mut *core::ptr::addr_of_mut!(PAGE_BITMAP);
        if used {
            bm[i / 64] |= 1u64 << (i % 64);
        } else {
            bm[i / 64] &= !(1u64 << (i % 64));
        }
    }
}

/// Allocate a zeroed page-table (returns its physical address).
unsafe fn alloc_table() -> Option<u64> {
    let bm = &mut *core::ptr::addr_of_mut!(TABLE_BITMAP);
    for (word_index, word) in bm.iter_mut().enumerate() {
        if *word == u64::MAX {
            continue;
        }
        for bit in 0..64usize {
            if *word & (1u64 << bit) == 0 {
                *word |= 1u64 << bit;
                let idx = word_index * 64 + bit;
                let pa = table_phys(idx);
                core::ptr::write_bytes(pa as *mut u8, 0, TABLE_SIZE);
                return Some(pa);
            }
        }
    }
    None
}

/// Return a page-table page to the pool.
unsafe fn free_table(pa: u64) -> bool {
    let base = core::ptr::addr_of!(TABLE_POOL.0) as u64;
    if pa < base {
        return false;
    }
    let off = (pa - base) as usize;
    if off % TABLE_SIZE != 0 {
        return false;
    }
    let idx = off / TABLE_SIZE;
    if idx >= TABLE_PAGES {
        return false;
    }
    let bm = &mut *core::ptr::addr_of_mut!(TABLE_BITMAP);
    if bm[idx / 64] & (1u64 << (idx % 64)) == 0 {
        return false;
    }
    bm[idx / 64] &= !(1u64 << (idx % 64));
    core::ptr::write_bytes(pa as *mut u8, 0, TABLE_SIZE);
    true
}

/// Number of page-table pages currently allocated (both roots included).
pub fn tables_in_use() -> usize {
    let bm = unsafe { &*core::ptr::addr_of!(TABLE_BITMAP) };
    bm.iter().map(|w| w.count_ones() as usize).sum()
}

/// Allocate `n` physically contiguous, zeroed 4 KiB frames.
///
/// Returns the physical address of the first frame, or `None` when the pool has
/// no run that long left.
pub unsafe fn alloc_pages(n: usize) -> Option<u64> {
    if n == 0 || n > POOL_PAGES {
        return None;
    }
    // First-fit scan for `n` consecutive free bits.
    let mut start = 0usize;
    'outer: while start + n <= POOL_PAGES {
        for k in 0..n {
            if bitmap_get(start + k) {
                start += k + 1;
                continue 'outer;
            }
        }
        // Reserve the run.
        for k in 0..n {
            bitmap_put(start + k, true);
        }
        let pa = frame_phys(start);
        core::ptr::write_bytes(pa as *mut u8, 0, n * PAGE_SIZE);
        let a = &mut *core::ptr::addr_of_mut!(ALLOC);
        a.frames_in_use += n;
        return Some(pa);
    }
    None
}

/// Release `n` frames starting at physical address `pa`.
pub unsafe fn free_pages(pa: u64, n: usize) {
    if n == 0 || n > POOL_PAGES {
        return;
    }
    let base = core::ptr::addr_of!(PAGE_POOL.0) as u64;
    if pa < base {
        return;
    }
    let off = (pa - base) as usize;
    if off % PAGE_SIZE != 0 {
        return;
    }
    let first = off / PAGE_SIZE;
    if first + n > POOL_PAGES {
        return;
    }
    for k in 0..n {
        bitmap_put(first + k, false);
    }
    core::ptr::write_bytes(pa as *mut u8, 0, n * PAGE_SIZE);
    let a = &mut *core::ptr::addr_of_mut!(ALLOC);
    a.frames_in_use = a.frames_in_use.saturating_sub(n);
}

/// Allocate a single zeroed 4 KiB frame.
pub unsafe fn alloc_page() -> Option<u64> {
    alloc_pages(1)
}

/// Number of pool frames currently allocated.
pub fn frames_in_use() -> usize {
    unsafe { (*core::ptr::addr_of!(ALLOC)).frames_in_use }
}

/// Total frames in the pool.
pub const fn frames_total() -> usize {
    POOL_PAGES
}

/// Total page-table pages in the pool.
pub const fn tables_total() -> usize {
    TABLE_PAGES
}

// ---------------------------------------------------------------------------
// Page-table walking helpers
// ---------------------------------------------------------------------------

/// Return the mutable table slice for a physical address (identity mapped).
#[inline]
unsafe fn table_at(pa: u64) -> &'static mut [u64; ENTRIES_PER_TABLE] {
    &mut *(pa as *mut [u64; ENTRIES_PER_TABLE])
}

/// Walk/create tables down to the given level for `va`, returning the table at
/// `level` and its index.
///
/// For a 4-level (L0..L3) map with T0SZ=16 (48-bit):
///   L0 idx = VA[47:39], L1 = VA[38:30], L2 = VA[29:21], L3 = VA[20:12].
unsafe fn ensure_table(
    root_pa: u64,
    va: u64,
    target_level: usize,
) -> Option<(u64, usize)> {
    let mut pa = root_pa;
    let mut level = 0usize;
    while level < target_level {
        let idx = index_at(level, va);
        let tbl = table_at(pa);
        let desc = tbl[idx];
        if is_valid(desc) && is_table_or_block(desc) {
            pa = table_target(desc);
        } else {
            let next = alloc_table()?;
            tbl[idx] = encode_table(next);
            pa = next; // descend into the newly created table
        }
        level += 1;
    }
    Some((pa, index_at(level, va)))
}

/// Map a single 4 KiB page `va -> pa` with attributes `a` into the given root.
pub unsafe fn map_page(root_pa: u64, va: u64, pa: u64, a: Attributes) -> bool {
    let (leaf_pa, idx) = match ensure_table(root_pa, va, 3) {
        Some(v) => v,
        None => return false,
    };
    let tbl = table_at(leaf_pa);
    tbl[idx] = encode_page(pa, a);
    true
}

/// Remove a mapping (zero the leaf descriptor). Does not free pages.
pub unsafe fn unmap_page(root_pa: u64, va: u64) -> bool {
    let mut pa = root_pa;
    for level in 0..3 {
        let idx = index_at(level, va);
        let tbl = table_at(pa);
        let desc = tbl[idx];
        if !is_valid(desc) || !is_table_or_block(desc) {
            return false;
        }
        pa = table_target(desc);
    }
    let idx = index_at(3, va);
    let tbl = table_at(pa);
    if is_valid(tbl[idx]) {
        tbl[idx] = 0;
        true
    } else {
        false
    }
}

/// Return the leaf descriptor for `va` (None when unmapped).
pub unsafe fn leaf_descriptor(root_pa: u64, va: u64) -> Option<u64> {
    let mut pa = root_pa;
    for level in 0..3 {
        let idx = index_at(level, va);
        let desc = *((pa as *const u64).add(idx));
        if !is_valid(desc) || !is_table_or_block(desc) {
            return None;
        }
        pa = table_target(desc);
    }
    let idx = index_at(3, va);
    let desc = *((pa as *const u64).add(idx));
    if is_valid(desc) {
        Some(desc)
    } else {
        None
    }
}

/// Bytes one table entry covers at `level` (`tt_geometry`: L0 512 GiB,
/// L1 1 GiB, L2 2 MiB, L3 4 KiB).
fn region_bytes(level: usize) -> u64 {
    match level {
        0 => 1u64 << 39,
        1 => 1u64 << 30,
        2 => 1u64 << 21,
        _ => PAGE_SIZE as u64,
    }
}

/// True when `[va, va+len)` lies inside the TTBR0 user window.
pub fn user_range_ok(va: u64, len: u64) -> bool {
    match va.checked_add(len) {
        Some(end) => va >= USER_BASE && end <= USER_END,
        None => false,
    }
}

#[inline]
unsafe fn table_is_empty(pa: u64) -> bool {
    table_at(pa).iter().all(|d| !is_valid(*d))
}

/// Release every page table below `root_pa` that no longer holds a mapping.
///
/// A table shared with the kernel windows is never empty (its kernel entries
/// stay), so this can walk the whole TTBR0 tree without touching kernel state.
/// The root itself is permanent.
pub unsafe fn prune_tables(root_pa: u64) -> usize {
    prune_level(root_pa, 0)
}

unsafe fn prune_level(pa: u64, level: usize) -> usize {
    if level >= 3 {
        return 0;
    }
    let mut freed = 0usize;
    for i in 0..ENTRIES_PER_TABLE {
        let d = table_at(pa)[i];
        if !is_valid(d) || !is_table_or_block(d) {
            continue;
        }
        let child = table_target(d);
        freed += prune_level(child, level + 1);
        if table_is_empty(child) && free_table(child) {
            table_at(pa)[i] = 0;
            freed += 1;
        }
    }
    freed
}

/// Release every user leaf in `[USER_BASE, USER_END)` and then every page table
/// that became empty. Returns `(frames released, tables released)`.
///
/// Leaves outside the user window (kernel RAM, the UART, the loadable-module and
/// heap windows) keep their mappings and their frames.
pub unsafe fn release_user_space() -> (usize, usize) {
    let root = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root == 0 {
        return (0, 0);
    }
    let frames = release_level(root, 0, 0);
    let tables = prune_tables(root);
    flush_tlb();
    (frames, tables)
}

unsafe fn release_level(pa: u64, level: usize, base: u64) -> usize {
    let mut freed = 0usize;
    let span = region_bytes(level);
    for i in 0..ENTRIES_PER_TABLE {
        let va = base + (i as u64) * span;
        if va + span <= USER_BASE || va >= USER_END {
            continue;
        }
        let d = table_at(pa)[i];
        if !is_valid(d) {
            continue;
        }
        if level == 3 {
            free_pages(d & OA_MASK_4K, 1);
            table_at(pa)[i] = 0;
            freed += 1;
        } else if is_table_or_block(d) {
            freed += release_level(table_target(d), level + 1, va);
        }
    }
    freed
}

/// Clone the kernel portion of the current root, sharing only existing
/// EL1 kernel/MMIO leaves. All destination tables are independently owned.
pub(crate) unsafe fn clone_kernel_root() -> Option<u64> {
    clone_active_root(None)
}

/// Duplicate the current address space for the single-process `fork` profile.
/// Current user pages are privately backed: each destination leaf gets a new
/// frame and retains the source leaf's permission and memory-attribute bits.
/// Unmanaged, aliased and block-backed user mappings are outside this profile.
pub(crate) unsafe fn clone_private_root() -> Option<u64> {
    let mut seen = [0; BITMAP_WORDS];
    let root = clone_active_root(Some(&mut seen))?;
    crate::arch::cpu::invalidate_icache_all();
    Some(root)
}

unsafe fn clone_active_root(seen: Option<&mut [u64; BITMAP_WORDS]>) -> Option<u64> {
    let source = ttbr0_root_pa();
    if source == 0 {
        return None;
    }
    let target = alloc_table()?;
    if !copy_root_entries(source, target, 0, 0, seen) {
        // The partial tree has never been selected. Published user leaves
        // below it are only the new frames and can all be reclaimed.
        release_level(target, 0, 0);
        destroy_table_tree(target, 0);
        return None;
    }
    Some(target)
}

unsafe fn copy_root_entries(
    source: u64, target: u64, level: usize, base: u64,
    mut seen: Option<&mut [u64; BITMAP_WORDS]>,
) -> bool {
    let span = region_bytes(level);
    for i in 0..ENTRIES_PER_TABLE {
        let va = base + i as u64 * span;
        let user = va >= USER_BASE;
        if user && seen.is_none() {
            break;
        }
        let d = core::ptr::read_volatile((source as *const u64).add(i));
        if !is_valid(d) {
            continue;
        }
        let entry = (target as *mut u64).add(i);
        if level < 3 && is_table_or_block(d) {
            let Some(child) = alloc_table() else { return false };
            // Publish into the inactive tree so rollback can find it.
            core::ptr::write_volatile(entry, (d & !OA_MASK_4K) | child);
            if !copy_root_entries(table_target(d), child, level + 1, va, seen.as_deref_mut()) {
                return false;
            }
        } else if user {
            if level != 3 {
                return false;
            }
            let page = d & OA_MASK_4K;
            let Some(offset) = page.checked_sub(frame_phys(0)) else { return false };
            let index = (offset / PAGE_SIZE as u64) as usize;
            if index >= POOL_PAGES || !bitmap_get(index) {
                return false;
            }
            let seen = seen.as_deref_mut().expect("mode was checked");
            let bit = 1 << (index % 64);
            if seen[index / 64] & bit != 0 {
                return false;
            }
            seen[index / 64] |= bit;
            let Some(private) = alloc_page() else { return false };
            core::ptr::copy_nonoverlapping(page as *const u8, private as *mut u8, PAGE_SIZE);
            if d & PTE_XN_UXN == 0 {
                crate::arch::cpu::clean_dcache_range(private, PAGE_SIZE as u64);
            }
            core::ptr::write_volatile(entry, (d & !OA_MASK_4K) | private);
        } else {
            // A kernel block straddling the user boundary cannot be shared.
            if va + span > USER_BASE {
                return false;
            }
            core::ptr::write_volatile(entry, d);
        }
    }
    true
}

/// Destroy an inactive root after its user frames have been released, or an
/// incomplete kernel-only clone. The EL1 identity/MMIO leaves are never freed.
pub(crate) unsafe fn destroy_kernel_root(root: u64) {
    assert!(root != 0 && root != ttbr0_root_pa());
    destroy_table_tree(root, 0);
}

unsafe fn destroy_table_tree(pa: u64, level: usize) {
    if level < 3 {
        for i in 0..ENTRIES_PER_TABLE {
            let d = core::ptr::read_volatile((pa as *const u64).add(i));
            if is_valid(d) && is_table_or_block(d) {
                destroy_table_tree(table_target(d), level + 1);
            }
        }
    }
    assert!(free_table(pa));
}

/// Change the active TTBR0 root while EL1 executes under identical low kernel
/// mappings. No retained translation is safe when reusing ASID zero.
pub(crate) unsafe fn activate_root(root: u64) {
    assert_ne!(root, 0);
    asm!(
        "dsb ishst",
        "msr ttbr0_el1, {root}",
        "isb",
        "tlbi vmalle1is",
        "dsb ish",
        "isb",
        root = in(reg) root,
        options(nostack, preserves_flags)
    );
    (*core::ptr::addr_of_mut!(ALLOC)).ttbr0_root_pa = root;
}

// ---------------------------------------------------------------------------
// System-register programming
// ---------------------------------------------------------------------------

/// TCR_EL1 bits from the spec.
const TCR_T0SZ_48: u64 = 16; // T0SZ = 16 => 48-bit VA in TTBR0
const TCR_T1SZ_48: u64 = 16; // T1SZ = 16 => 48-bit VA in TTBR1
const TCR_TG0_4K: u64 = 0;   // TG0 = 0b00 => 4 KB granule
const TCR_TG1_4K: u64 = 2;   // TG1 = 0b10 => 4 KB granule
const TCR_IRGN0_WBWA: u64 = 1; // inner write-back write-allocate
const TCR_ORGN0_WBWA: u64 = 1; // outer write-back write-allocate
const TCR_SH0_INNER: u64 = 3;  // inner shareable
const TCR_IPS_40BIT: u64 = 2;  // 1 TB PA space

fn build_tcr() -> u64 {
    let mut tcr = 0u64;
    tcr |= TCR_T0SZ_48 << 0;   // T0SZ[0:6]
    tcr |= TCR_IRGN0_WBWA << 8; // IRGN0[8:10]
    tcr |= TCR_ORGN0_WBWA << 10; // ORGN0[10:12]
    tcr |= TCR_SH0_INNER << 12; // SH0[12:14]
    tcr |= TCR_TG0_4K << 14;    // TG0[14:16]
    tcr |= TCR_T1SZ_48 << 16;   // T1SZ[16:22]
    // A1 (bit22) = 0 (use TTBR0 ASID for TTBR0)
    // EPD1 (bit23) = 0 (walk TTBR1)
    tcr |= TCR_TG1_4K << 30;    // TG1[30:32] (reserved bit pattern: TG1 4KB = 0b10)
    tcr |= TCR_IPS_40BIT << 32; // IPS[32:35]
    tcr
}

fn build_mair() -> u64 {
    // Attr0 = Device-nGnRnE (0x00), Attr1 = Normal WB cacheable (0x44).
    (MAIR_DEVICE_NGNRNE & 0xFF) | ((MAIR_NORMAL_WB & 0xFF) << 8)
}

/// Set up page tables + system registers and enable the MMU (identity for the
/// kernel). Must be called from EL1 with a valid stack in identity-mapped RAM.
pub unsafe fn init_mmu() {
    // 1. Allocate the TTBR0 root (L0) and TTBR1 root (L0) tables.
    let ttbr0_root = match alloc_table() {
        Some(p) => p,
        None => return,
    };
    let ttbr1_root = match alloc_table() {
        Some(p) => p,
        None => return,
    };
    {
        let a = &mut *core::ptr::addr_of_mut!(ALLOC);
        a.ttbr0_root_pa = ttbr0_root;
    }

    // 2. Identity-map kernel RAM (Normal RW, EL1-only, non-executable by user).
    let kernel_attr = Attributes {
        ap: Ap::KernelRw,
        mem: MemAttr::Normal,
        pxn: false, // allow EL1 execute
        uxn: true,  // deny EL0 execute
        sh: SH_INNER_SHAREABLE,
    };
    map_region(ttbr0_root, KERNEL_RAM_BASE, KERNEL_RAM_BASE, KERNEL_RAM_SIZE, kernel_attr);

    // 3. Identity-map the UART as device memory, EL1-only.
    map_region(ttbr0_root, UART_BASE, UART_BASE, PAGE_SIZE as u64, Attributes::KERNEL_DEVICE);

    for base in crate::drivers::virt_irq::MMIO_PAGES {
        map_region(ttbr0_root, base, base, PAGE_SIZE as u64, Attributes::KERNEL_DEVICE);
    }

    // Fixed address for this Kitsune QEMU virt board profile. PL031 checks
    // its peripheral ID before any use of the data register.
    let rtc = crate::drivers::pl031::BASE;
    map_region(ttbr0_root, rtc, rtc, PAGE_SIZE as u64, Attributes::KERNEL_DEVICE);

    use crate::drivers::virtio_blk::{MMIO_BASE, MMIO_SIZE};
    map_region(ttbr0_root, MMIO_BASE, MMIO_BASE, MMIO_SIZE, Attributes::KERNEL_DEVICE);

    // 4. Program MAIR/TCR/TTBR.
    let mair = build_mair();
    asm!("msr mair_el1, {}", in(reg) mair, options(nomem, nostack));
    let tcr = build_tcr();
    asm!("msr tcr_el1, {}", in(reg) tcr, options(nomem, nostack));

    // TTBR0_EL1 = root (ASID 0)
    asm!("msr ttbr0_el1, {}", in(reg) ttbr0_root, options(nomem, nostack));
    // TTBR1_EL1 = empty root (ASID 0)
    asm!("msr ttbr1_el1, {}", in(reg) ttbr1_root, options(nomem, nostack));

    // 5. Ensure all prior table writes are visible before the walk starts.
    asm!("dsb ish", "isb", options(nomem, nostack));

    // 6. Enable MMU + caches in SCTLR_EL1.
    crate::arch::cpu::enable_mmu();
    crate::drivers::pl031::capture_boot();

    // 7. Report the programmed translation control state.
    use crate::arch::cpu;
    crate::println!(
        "> mm: MAIR_EL1={:#x} (Attr0=Device-nGnRnE, Attr1=Normal-WB)",
        cpu::read_mair_el1()
    );
    crate::println!(
        "> mm: TCR_EL1={:#x} (T0SZ={} T1SZ={} TG0={} TG1={} IPS={})",
        cpu::read_tcr_el1(),
        cpu::read_tcr_el1() & 0x3f,
        (cpu::read_tcr_el1() >> 16) & 0x3f,
        (cpu::read_tcr_el1() >> 14) & 0x3,
        (cpu::read_tcr_el1() >> 30) & 0x3,
        (cpu::read_tcr_el1() >> 32) & 0x7
    );
    crate::println!(
        "> mm: TTBR0_EL1={:#x} TTBR1_EL1={:#x} SCTLR_EL1.M={}",
        cpu::read_ttbr0_el1(),
        cpu::read_ttbr1_el1(),
        cpu::read_sctlr_el1() & 1
    );
    crate::println!(
        "> mm: kernel [0x{:x}..0x{:x}) EL1-only, UART [0x{:x}) device",
        KERNEL_RAM_BASE,
        KERNEL_RAM_BASE + KERNEL_RAM_SIZE,
        UART_BASE
    );
    crate::println!(
        "> mm: user window [0x{:x}..0x{:x}) (TTBR0, 48-bit VA, L1/L2/L3 on demand)",
        USER_BASE,
        USER_END
    );
    crate::println!(
        "> mm: frame pool {} pages ({} MiB), {} free",
        frames_total(),
        frames_total() * PAGE_SIZE / (1024 * 1024),
        frames_total() - frames_in_use()
    );
}

/// Map `size` bytes of `pa` at `va` using 4 KiB pages with attributes `a`.
unsafe fn map_region(root: u64, va: u64, pa: u64, size: u64, a: Attributes) {
    let mut off = 0u64;
    while off < size {
        map_page(root, va + off, pa + off, a);
        off += PAGE_SIZE as u64;
    }
}

/// Convenience: map the documented kernel regions (used by `init_mmu`). Exposed
/// separately so callers can re-map if desired.
pub unsafe fn map_kernel_regions() {
    // No-op placeholder: init_mmu performs the identity mapping.
}

// ---------------------------------------------------------------------------
// TLB maintenance
// ---------------------------------------------------------------------------

/// Invalidate one VA in the inner-shareable TLB and serialise.
///
/// Per the requirement: `tlbi vaae1is` + `dsb ish` + `isb`.
pub unsafe fn tlbi_vaae1is(va: u64) {
    let arg = (va >> 12) & 0x0000_ffff_ffff_ffff;
    asm!(
        "dsb ishst",
        "tlbi vaae1is, {}",
        "dsb ish",
        "isb",
        in(reg) arg,
        options(nomem, nostack)
    );
}

/// Invalidate the whole EL1/EL0 TLB.
pub unsafe fn flush_tlb() {
    asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nomem, nostack));
}

// ---------------------------------------------------------------------------
// User-space mapping API
// ---------------------------------------------------------------------------

/// Translate a virtual address mapped through TTBR0 into its physical address.
/// The kernel identity map makes the returned physical address directly usable.
pub fn translate(va: u64) -> Option<u64> {
    let mut pa = unsafe { (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa };
    if pa == 0 {
        return None;
    }
    for level in 0..3 {
        let idx = index_at(level, va);
        let d = unsafe { *(pa as *const u64).add(idx) };
        if !is_valid(d) || !is_table_or_block(d) {
            return None;
        }
        pa = table_target(d);
    }
    let idx = index_at(3, va);
    let d = unsafe { *(pa as *const u64).add(idx) };
    if !is_valid(d) {
        return None;
    }
    Some((d & OA_MASK_4K) | (va & (PAGE_SIZE as u64 - 1)))
}

/// Reserve the intermediate tables a mapping of `[va, va+len)` needs.
///
/// A caller that must not fail after a certain point (the mapping family, whose
/// failure contract leaves nothing behind) reserves the tables first: the walk
/// from the root allocates every missing L1/L2/L3 table for the range, after
/// which [`map_user_page_at`] only writes leaf descriptors and cannot fail for
/// want of a table.
///
/// Returns `false` when the table pool is exhausted or the range leaves the user
/// window; nothing is mapped either way.
pub unsafe fn reserve_user_tables(va: u64, len: u64) -> bool {
    let root_pa = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root_pa == 0 || len == 0 || !user_range_ok(va, len) {
        return false;
    }
    let first = va & !(PAGE_SIZE as u64 - 1);
    let end = match va.checked_add(len) {
        Some(e) => (e + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1),
        None => return false,
    };
    // One entry per L3 table: every 2 MiB block the range touches needs its
    // table, and `ensure_table` also creates the levels above it.
    let mut at = first;
    while at < end {
        if ensure_table(root_pa, at, 3).is_none() {
            return false;
        }
        at = (at & !0x001f_ffff) + 0x0020_0000;
    }
    true
}

/// Map one already-allocated frame at user virtual address `va`.
pub unsafe fn map_user_page_at(va: u64, pa: u64, a: Attributes) -> bool {
    if !user_range_ok(va, PAGE_SIZE as u64) {
        return false;
    }
    let root_pa = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root_pa == 0 {
        return false;
    }
    if !map_page(root_pa, va, pa, a) {
        return false;
    }
    tlbi_vaae1is(va);
    true
}

/// Map one user page at virtual address `va` (must lie in the user window) with
/// the given attributes. Allocates a physical frame and copies `data` into it
/// (if `data` is Some). Returns the mapped VA on success.
pub unsafe fn map_user_page(va: u64, a: Attributes, data: Option<&[u8]>) -> Option<u64> {
    if !user_range_ok(va, PAGE_SIZE as u64) {
        return None;
    }
    let pa = alloc_page()?;
    if let Some(src) = data {
        let n = src.len().min(PAGE_SIZE);
        core::ptr::copy_nonoverlapping(src.as_ptr(), pa as *mut u8, n);
    }
    if !map_user_page_at(va, pa, a) {
        free_pages(pa, 1);
        return None;
    }
    Some(va)
}

/// Remove a user mapping (does not free the frame).
pub unsafe fn unmap_user_page(va: u64) -> bool {
    let root = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root == 0 {
        return false;
    }
    let ok = unmap_page(root, va);
    if ok {
        tlbi_vaae1is(va);
    }
    ok
}

/// Remove a user mapping and release the frame that backed it.
pub unsafe fn unmap_user_page_and_free(va: u64) -> bool {
    let root = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root == 0 {
        return false;
    }
    let pa = match leaf_descriptor(root, va) {
        Some(d) => d & OA_MASK_4K,
        None => return false,
    };
    if !unmap_page(root, va) {
        return false;
    }
    tlbi_vaae1is(va);
    free_pages(pa, 1);
    true
}

/// Re-program the permission bits of an existing user page.
///
/// The output address and memory-attribute index are preserved; only AP, PXN
/// and UXN change. The TLB entry for `va` is invalidated afterwards.
pub unsafe fn update_user_page_attrs(va: u64, a: Attributes) -> bool {
    let root = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root == 0 {
        return false;
    }
    let old = match leaf_descriptor(root, va) {
        Some(d) => d,
        None => return false,
    };
    let pa = old & OA_MASK_4K;
    if !map_page(root, va, pa, a) {
        return false;
    }
    tlbi_vaae1is(va);
    true
}

// ---------------------------------------------------------------------------
// Kernel-space mapping API (module / heap windows)
// ---------------------------------------------------------------------------

/// Map one page `va -> pa` at an arbitrary EL1 virtual address.
///
/// Unlike [`map_user_page_at`] this accepts any address the TTBR0 tables can
/// reach, which is what the loadable-module and kernel-heap windows need. The
/// page is mapped with the EL1 permissions carried by `a`; EL0 never sees it.
pub unsafe fn map_kernel_page_at(va: u64, pa: u64, a: Attributes) -> bool {
    let root_pa = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root_pa == 0 {
        return false;
    }
    if !map_page(root_pa, va, pa, a) {
        return false;
    }
    tlbi_vaae1is(va);
    true
}

/// Remove an EL1 mapping without releasing the backing frame.
pub unsafe fn unmap_kernel_page(va: u64) -> bool {
    let root = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root == 0 {
        return false;
    }
    let ok = unmap_page(root, va);
    if ok {
        tlbi_vaae1is(va);
    }
    ok
}

/// Re-program the permission bits of an already-mapped page at any EL1
/// virtual address (same operation as [`update_user_page_attrs`], named for the
/// kernel windows).
pub unsafe fn update_kernel_page_attrs(va: u64, a: Attributes) -> bool {
    update_user_page_attrs(va, a)
}

/// Decode an existing user leaf descriptor into `(pa, ap, uxn)` for diagnostics.
pub fn user_page_bits(va: u64) -> Option<(u64, u64, bool)> {
    let root = ttbr0_root_pa();
    if root == 0 {
        return None;
    }
    let d = unsafe { leaf_descriptor(root, va)? };
    Some((d & OA_MASK_4K, (d >> PTE_AP_SHIFT) & 0x3, d & PTE_XN_UXN != 0))
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

pub fn user_base() -> u64 {
    USER_BASE
}

/// Return the TTBR0 root physical address (0 if not initialised).
pub fn ttbr0_root_pa() -> u64 {
    unsafe { (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa }
}
