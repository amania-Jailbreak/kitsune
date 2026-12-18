//! ARM64 MMU: 4 KB granule page tables (L0..L3), static frame allocator,
//! virtual-memory-area bookkeeping and the VM operations shared by the BSD and
//! Mach system-call families.
//!
//! All descriptor bit definitions and the TCR/MAIR/TTBR layouts come from
//! `specs/arm64_mmu_exceptions.jsonl`:
//!
//! * `tt_geometry` (4 KB): L0 shift 39, L1 shift 30, L2 shift 21, L3 shift 12,
//!   512 entries per table, 8-byte entries, 4096-byte tables.
//! * `page_descriptor_bits` (L3 leaf): V[0], type[1:2], AttrIndx[2:5], NS[5:6],
//!   AP[6:8], SH[8:10], AF[10:11], NG[11:12], PXN[53:54], XN/UXN[54:55].
//!   Output address mask (4 KB) = 0x0000fffffffff000.
//! * `table_descriptor_bits` (L0/L1/L2): V[0], type[1:2], NS[5:6],
//!   table address[12:48], AP[61:63], PXN[59:60], XN[60:61].
//! * `TCR_EL1`: T0SZ[0:6], IRGN0[8:10], ORGN0[10:12], SH0[12:14], TG0[14:16],
//!   T1SZ[16:22], A1[22], EPD1[23], IPS[32:35].
//! * `MAIR_EL1`: Attr0..Attr7 (8-bit each). Attr0 = Device-nGnRnE (0x00),
//!   Attr1 = Normal Write-Back cacheable (we use 0x44).
//! * `TTBR0_EL1`/`TTBR1_EL1`: ASID[0:16], BADDR[16:64].
//!
//! Licence: MIT OR Apache-2.0.

pub mod commpage;
pub mod desc;
pub mod module;
pub mod page_zero;
pub mod paging;
pub mod shared_region;
pub mod uaccess;
pub mod vm;
pub mod vma;

pub use desc::PAGE_SIZE;
pub use desc::{Attributes, MemAttr, PageEncoder};
pub use paging::{
    init_mmu, map_kernel_regions, map_user_page, translate, unmap_user_page, user_base, USER_BASE,
    USER_END,
};
pub use vma::VmaKind;
