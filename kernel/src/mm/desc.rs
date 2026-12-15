//! Page-table descriptor encoding for the 4 KB granule.
//!
//! Bit positions reference `page_descriptor_bits` and `table_descriptor_bits`
//! in `arm64_mmu_exceptions.jsonl`.
//!
//! Licence: MIT OR Apache-2.0.

/// 4 KB page / table size.
pub const PAGE_SIZE: usize = 4096;
/// Entries per table (512) and entry size (8 bytes).
pub const ENTRIES_PER_TABLE: usize = 512;
pub const TABLE_SIZE: usize = ENTRIES_PER_TABLE * 8;
/// Output address mask for a 4 KB leaf descriptor.
pub const OA_MASK_4K: u64 = 0x0000_ffff_ffff_f000;

// ---- Common descriptor bits ----
// bit[0] = Valid. bit[1] = type: 0 => Block (L1/L2) or reserved (L3),
//                              1 => Table (L0-L2) or Page (L3).
pub const DESC_VALID: u64 = 1 << 0;
pub const DESC_TYPE_BIT: u64 = 1 << 1;
/// A leaf (L3 page) descriptor has bits[1:0] == 0b11.
pub const DESC_LEAF: u64 = DESC_VALID | DESC_TYPE_BIT;
/// A table descriptor (L0/L1/L2) has bits[1:0] == 0b11.
pub const DESC_TABLE: u64 = DESC_VALID | DESC_TYPE_BIT;

// Leaf (L3 page) bits
pub const PTE_ATTR_IDX_SHIFT: u64 = 2;
pub const PTE_NS: u64 = 1 << 5;
pub const PTE_AP_SHIFT: u64 = 6; // AP[6:8]
pub const PTE_SH_SHIFT: u64 = 8; // SH[8:10]
pub const PTE_AF: u64 = 1 << 10; // access flag
pub const PTE_NG: u64 = 1 << 11;
pub const PTE_PXN: u64 = 1 << 53;
pub const PTE_XN_UXN: u64 = 1 << 54;


// MAIR attribute indices
pub const ATTR_IDX_DEVICE: u64 = 0; // MAIR Attr0
pub const ATTR_IDX_NORMAL: u64 = 1; // MAIR Attr1

// MAIR_EL1 byte encodings
pub const MAIR_DEVICE_NGNRNE: u64 = 0x00;
pub const MAIR_NORMAL_WB: u64 = 0x44; // Normal inner/outer write-back, read/write alloc

// Shareability (SH) encodings
pub const SH_NON_SHAREABLE: u64 = 0;
pub const SH_OUTER_SHAREABLE: u64 = 2;
pub const SH_INNER_SHAREABLE: u64 = 3;

/// Access permission (AP[6:8]) encodings.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Ap {
    /// 0b00: EL1 RW, EL0 no access (privileged).
    KernelRw = 0b00,
    /// 0b01: EL1 RW, EL0 RW (user read/write).
    UserRw = 0b01,
    /// 0b10: EL1 RO, EL0 no access.
    KernelRo = 0b10,
    /// 0b11: EL1 RO, EL0 RO (user read-only).
    UserRo = 0b11,
}

/// Memory attribute selection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MemAttr {
    Device,
    Normal,
}

/// High-level attribute set for a mapping.
#[derive(Clone, Copy)]
pub struct Attributes {
    pub ap: Ap,
    pub mem: MemAttr,
    /// Privileged execute never.
    pub pxn: bool,
    /// User execute never (UXN).
    pub uxn: bool,
    /// Shareability bits SH[8:10].
    pub sh: u64,
}

impl Attributes {
    /// Kernel read/write data, non-executable.
    pub const KERNEL_RW: Self = Self {
        ap: Ap::KernelRw,
        mem: MemAttr::Normal,
        pxn: true,
        uxn: true,
        sh: SH_INNER_SHAREABLE,
    };
    /// Kernel read-only executable (code).
    pub const KERNEL_RX: Self = Self {
        ap: Ap::KernelRo,
        mem: MemAttr::Normal,
        pxn: false,
        uxn: true,
        sh: SH_INNER_SHAREABLE,
    };
    /// Device memory (MMIO), kernel only.
    pub const KERNEL_DEVICE: Self = Self {
        ap: Ap::KernelRw,
        mem: MemAttr::Device,
        pxn: true,
        uxn: true,
        sh: SH_NON_SHAREABLE,
    };
    /// User read-only executable (user code).
    pub const USER_RX: Self = Self {
        ap: Ap::UserRo,   // EL1 RO / EL0 RO
        mem: MemAttr::Normal,
        pxn: true,        // kernel cannot execute user code
        uxn: false,       // EL0 CAN execute (user code)
        sh: SH_INNER_SHAREABLE,
    };
    /// User read/write data, non-executable.
    pub const USER_RW: Self = Self {
        ap: Ap::UserRw,
        mem: MemAttr::Normal,
        pxn: true,
        uxn: true,
        sh: SH_INNER_SHAREABLE,
    };
    /// User read-only data, non-executable.
    pub const USER_RO: Self = Self {
        ap: Ap::UserRo,
        mem: MemAttr::Normal,
        pxn: true,
        uxn: true,
        sh: SH_INNER_SHAREABLE,
    };

    #[inline]
    fn attr_idx(&self) -> u64 {
        match self.mem {
            MemAttr::Device => ATTR_IDX_DEVICE,
            MemAttr::Normal => ATTR_IDX_NORMAL,
        }
    }
}

/// Encode an L3 page descriptor for physical address `pa`.
#[inline]
pub fn encode_page(pa: u64, a: Attributes) -> u64 {
    let mut d = DESC_LEAF; // bits[1:0]=0b11 => page
    d |= (a.attr_idx() & 0x7) << PTE_ATTR_IDX_SHIFT;
    d |= (a.ap as u64) << PTE_AP_SHIFT;
    d |= (a.sh & 0x3) << PTE_SH_SHIFT;
    d |= PTE_AF;
    if a.pxn {
        d |= PTE_PXN;
    }
    if a.uxn {
        d |= PTE_XN_UXN;
    }
    d |= pa & OA_MASK_4K;
    d
}

/// Encode a table descriptor pointing at the next-level table `pa`.
#[inline]
pub fn encode_table(pa: u64) -> u64 {
    // Table descriptor: bit0=1, bit1=1 (0b11) is used for tables at L0..L2 in
    // the combined scheme; but per spec `type_table` is bit[1]. A valid table
    // descriptor is 0b11 (V=1,type=1) at L0..L2. We set V=1 and type bit=1.
    DESC_TABLE | (pa & OA_MASK_4K)
}

/// Helper used by the paging code to read back the next-table address.
#[inline]
pub fn table_target(desc: u64) -> u64 {
    desc & OA_MASK_4K
}

#[inline]
pub fn is_valid(desc: u64) -> bool {
    desc & DESC_VALID != 0
}

#[inline]
pub fn is_table_or_block(desc: u64) -> bool {
    // A valid, non-leaf descriptor (table) has bit0=1 and bit1=1.
    (desc & (DESC_VALID | DESC_TYPE_BIT)) == (DESC_VALID | DESC_TYPE_BIT)
}

/// Index the given virtual address at the given table level.
///
/// L0 uses VA[47:39], L1 VA[38:30], L2 VA[29:21], L3 VA[20:12].
#[inline]
pub fn index_at(level: usize, va: u64) -> usize {
    let shift = match level {
        0 => 39,
        1 => 30,
        2 => 21,
        3 => 12,
        _ => 12,
    };
    ((va >> shift) & 0x1FF) as usize
}

/// Convenience encoder facade (kept for API stability).
pub struct PageEncoder;

impl PageEncoder {
    #[inline]
    pub fn page(pa: u64, a: Attributes) -> u64 {
        encode_page(pa, a)
    }
    #[inline]
    pub fn table(pa: u64) -> u64 {
        encode_table(pa)
    }
    #[inline]
    pub fn index(level: usize, va: u64) -> usize {
        index_at(level, va)
    }
}
