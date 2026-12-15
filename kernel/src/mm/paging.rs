//! Page tables, static physical-page allocator, and MMU bring-up.
//!
//! Strategy for QEMU `virt`:
//!   * The image is linked low (0x4008_0000). VA[55:48]==0, so all kernel and
//!     user addresses fall in the **TTBR0** range (with T0SZ covering 48 bits).
//!   * Kernel RAM  0x4000_0000..0x4100_0000 : Normal, EL1-only (AP=00), UXN=1.
//!   * PL011 UART  0x0900_0000             : Device, EL1-only, PXN/UXN=1.
//!   * User window 0x1000_0000..0x1400_0000: EL0 pages, permissions chosen by
//!     the loader (USER_RX / USER_RW / USER_RO).
//!   * TTBR1 is programmed (T1SZ + a valid empty top table) so TCR_EL1 is fully
//!     specified; the kernel does not place anything there.
//!
//! All page-table tables and physical pages come from a static pool inside the
//! kernel image's `.bss`, which is identity-mapped as part of kernel RAM.
//!
//! Licence: MIT OR Apache-2.0.

use core::arch::asm;

use super::desc::*;

/// User virtual window (TTBR0, low VA).
pub const USER_BASE: u64 = 0x1000_0000;
pub const USER_SIZE: u64 = 0x0400_0000; // 64 MiB
pub const USER_END: u64 = USER_BASE + USER_SIZE;

/// Kernel RAM window that we identity-map (covers image, pool, boot stack).
pub const KERNEL_RAM_BASE: u64 = 0x4000_0000;
pub const KERNEL_RAM_SIZE: u64 = 0x0100_0000; // 16 MiB (QEMU virt has 128MiB)

/// PL011 UART MMIO page.
pub const UART_BASE: u64 = 0x0900_0000;

// ---------------------------------------------------------------------------
// Static physical-page / page-table allocator
// ---------------------------------------------------------------------------

/// Number of 4 KiB pages in the static pool. 256 pages = 1 MiB.
const POOL_PAGES: usize = 256;
/// Number of dedicated page-table pages. Each is 4 KiB.
const TABLE_PAGES: usize = 64;

/// Backing store for mapped physical pages.
#[repr(C, align(4096))]
struct PagePool([u8; PAGE_SIZE * POOL_PAGES]);

/// Backing store for page tables (L0/L1/L2/L3).
#[repr(C, align(4096))]
struct TablePool([[u64; ENTRIES_PER_TABLE]; TABLE_PAGES]);

static mut PAGE_POOL: PagePool = PagePool([0; PAGE_SIZE * POOL_PAGES]);
static mut TABLE_POOL: TablePool = TablePool([[0; ENTRIES_PER_TABLE]; TABLE_PAGES]);

/// Bump-allocator state.
struct Alloc {
    /// next free physical page (index into PAGE_POOL)
    page_next: usize,
    /// next free table (index into TABLE_POOL)
    table_next: usize,
    /// TTBR0 root table physical address (0 = not initialised)
    ttbr0_root_pa: u64,
}

static mut ALLOC: Alloc = Alloc {
    page_next: 0,
    table_next: 0,
    ttbr0_root_pa: 0,
};

/// Physical address of a table slot at index `i`.
#[inline]
fn table_phys(i: usize) -> u64 {
    let base = unsafe { core::ptr::addr_of!(TABLE_POOL.0) as u64 };
    base + (i * TABLE_SIZE) as u64
}

/// Physical address of a page slot at index `i`.
#[inline]
fn page_phys(i: usize) -> u64 {
    let base = unsafe { core::ptr::addr_of!(PAGE_POOL.0) as u64 };
    base + (i * PAGE_SIZE) as u64
}

/// Allocate a zeroed page-table (returns its physical address).
unsafe fn alloc_table() -> Option<u64> {
    let a = &mut *core::ptr::addr_of_mut!(ALLOC);
    if a.table_next >= TABLE_PAGES {
        return None;
    }
    let idx = a.table_next;
    a.table_next += 1;
    let pa = table_phys(idx);
    // Zero it via the identity mapping.
    core::ptr::write_bytes(pa as *mut u8, 0, TABLE_SIZE);
    Some(pa)
}

/// Allocate a zeroed 4 KiB data page (returns its physical address).
pub unsafe fn alloc_page() -> Option<u64> {
    let a = &mut *core::ptr::addr_of_mut!(ALLOC);
    if a.page_next >= POOL_PAGES {
        return None;
    }
    let idx = a.page_next;
    a.page_next += 1;
    let pa = page_phys(idx);
    core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE);
    Some(pa)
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
/// `level` and its index. `levels_to_walk` indicates how many intermediate
/// tables to create (0 = root already at level 0).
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

/// Map a single 4 KiB page `va -> pa` with attributes `a` into TTBR0.
pub unsafe fn map_page(root_pa: u64, va: u64, pa: u64, a: Attributes) -> bool {
    let (leaf_pa, idx) = match ensure_table(root_pa, va, 3) {
        Some(v) => v,
        None => return false,
    };
    let tbl = table_at(leaf_pa);
    tbl[idx] = encode_page(pa, a);
    true
}

/// Remove a user mapping (zero the leaf descriptor). Does not free pages.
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
    //    Use KERNEL_RX-like attributes that also permit EL1 execute so the
    //    kernel's own code keeps running.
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
        "> mm: kernel [0x{:x}..0x{:x}) EL1-only, UART [0x{:x}) device, user window [0x{:x}..0x{:x})",
        KERNEL_RAM_BASE,
        KERNEL_RAM_BASE + KERNEL_RAM_SIZE,
        UART_BASE,
        USER_BASE,
        USER_END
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

/// Map one user page at virtual address `va` (must lie in the user window) with
/// the given attributes. Allocates a physical page and copies `data` into it
/// (if `data` is Some). Returns the mapped VA on success.
pub unsafe fn map_user_page(va: u64, a: Attributes, data: Option<&[u8]>) -> Option<u64> {
    if va < USER_BASE || va + PAGE_SIZE as u64 > USER_END {
        return None;
    }
    let root_pa = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root_pa == 0 {
        return None;
    }
    let pa = alloc_page()?;
    if let Some(src) = data {
        let n = src.len().min(PAGE_SIZE);
        core::ptr::copy_nonoverlapping(src.as_ptr(), pa as *mut u8, n);
    }
    if !map_page(root_pa, va, pa, a) {
        return None;
    }
    Some(va)
}

pub unsafe fn unmap_user_page(va: u64) -> bool {
    let root = (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa;
    if root == 0 {
        return false;
    }
    unmap_page(root, va)
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

pub fn user_base() -> u64 {
    USER_BASE
}
pub fn user_size() -> u64 {
    USER_SIZE
}

/// Return the TTBR0 root physical address (0 if not initialised).
pub fn ttbr0_root_pa() -> u64 {
    unsafe { (*core::ptr::addr_of!(ALLOC)).ttbr0_root_pa }
}

/// Flush the TLB (all, inner shareable) after page-table changes.
pub unsafe fn flush_tlb() {
    asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nomem, nostack));
}
