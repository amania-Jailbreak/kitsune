//! Fat (universal) Mach-O container parsing and arm64 slice selection.
//!
//! A fat file starts with a big-endian magic followed by a table of
//! `fat_arch` (or `fat_arch_64`) entries. The nested images are ordinary thin
//! Mach-O files (`MH_MAGIC_64`) placed at the byte offsets the table records.
//!
//! | magic        | value        | table entry | entry size |
//! |--------------|--------------|-------------|------------|
//! | `FAT_MAGIC`  | `0xcafebabe` | `fat_arch`  | 20         |
//! | `FAT_CIGAM`  | `0xbebafeca` | `fat_arch`  | 20         |
//! | `FAT_MAGIC_64` | `0xcafebabf` | `fat_arch_64` | 32       |
//! | `FAT_CIGAM_64` | `0xbfbafeca` | `fat_arch_64` | 32       |
//!
//! The on-disk table is big-endian for `FAT_MAGIC`/`FAT_MAGIC_64`; the
//! `CIGAM` spellings mark the same structure stored little-endian. Both are
//! accepted here, and every field access is bounds-checked, so a truncated or
//! hostile container is rejected instead of read past its end.
//!
//! Slice selection: this kernel executes standard AArch64 (no pointer
//! authentication), so an `arm64` slice beats an `arm64e` one. The rule is
//!
//!   1. keep slices with `cputype == CPU_TYPE_ARM64`;
//!   2. prefer ones whose effective subtype (`cpusubtype & !CPU_SUBTYPE_MASK`,
//!      per `macho_loader.jsonl`) is *not* `CPU_SUBTYPE_ARM64E` (2),
//!      ordering `ARM64_ALL` (0) before `ARM64_V8` (1) before anything else;
//!   3. only if no such slice exists, fall back to the first `arm64e` slice.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::{
    CPU_SUBTYPE_ARM64_V8, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_MASK, CPU_TYPE_ARM, CPU_TYPE_ARM64,
    MH_MAGIC_64,
};

/// Fat container magic values (`fat_header.magic` read as a host `u32`).
pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_CIGAM: u32 = 0xbeba_feca;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

/// x86_64, listed only so diagnostics can name a slice we cannot run.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// 32-bit arm64 (watchOS); never runnable here.
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;

/// Maximum number of slices we accept in one container.
pub const MAX_FAT_ARCH: u32 = 32;

/// Byte order of the `fat_arch` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatEndian {
    Big,
    Little,
}

/// Size of one table entry (20 for 32-bit offsets, 32 for 64-bit offsets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatTable {
    Fat32,
    Fat64,
}

/// One entry of the `fat_arch`/`fat_arch_64` table.
#[derive(Debug, Clone, Copy)]
pub struct FatSlice {
    /// Position in the table (0-based).
    pub index: usize,
    pub cputype: u32,
    pub cpusubtype: u32,
    /// Byte offset of the thin image inside the container.
    pub offset: u64,
    /// Byte length of the thin image.
    pub size: u64,
    /// Power-of-two alignment of `offset`.
    pub align: u32,
}

impl FatSlice {
    /// `cpusubtype` with the capability bits removed.
    pub fn effective_subtype(&self) -> u32 {
        self.cpusubtype & !CPU_SUBTYPE_MASK
    }

    /// True for an `arm64e` slice (the subtype that expects pointer auth).
    pub fn is_arm64e(&self) -> bool {
        self.effective_subtype() == CPU_SUBTYPE_ARM64E
    }

    /// True when this slice targets the 64-bit arm64 ABI this kernel runs.
    pub fn is_arm64(&self) -> bool {
        self.cputype == CPU_TYPE_ARM64
    }

    /// Name of the architecture, for the boot transcript.
    pub fn arch_name(&self) -> &'static str {
        match self.cputype {
            CPU_TYPE_ARM64 if self.is_arm64e() => "arm64e",
            CPU_TYPE_ARM64 => "arm64",
            CPU_TYPE_ARM64_32 => "arm64_32",
            CPU_TYPE_ARM => "arm",
            CPU_TYPE_X86_64 => "x86_64",
            _ => "unknown",
        }
    }
}

/// Parsed view of a fat container (or the absence of one).
#[derive(Debug, Clone, Copy)]
pub struct FatImage<'a> {
    bytes: &'a [u8],
    endian: FatEndian,
    table: FatTable,
    count: u32,
}

/// Why a container could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatError {
    /// Not a fat container and not a thin `MH_MAGIC_64` image.
    NotMachO(u32),
    /// The magic is a fat one but the table does not fit.
    Truncated,
    /// `nfat_arch` is zero or unreasonably large.
    BadArchCount(u32),
    /// A table entry points outside the container.
    SliceOutOfBounds,
    /// No arm64 slice at all (e.g. an x86_64-only universal binary).
    NoArm64Slice,
    /// The selected slice is not a parseable thin `MH_MAGIC_64` image.
    BadSlice(u32),
}

/// A thin Mach-O image chosen from a container (or the whole buffer).
#[derive(Debug, Clone, Copy)]
pub struct SelectedSlice<'a> {
    /// Thin image bytes.
    pub bytes: &'a [u8],
    /// Container entry, or `None` when the input was already thin.
    pub slice: Option<FatSlice>,
    /// Total slice count of the container (1 for a thin image).
    pub count: u32,
}

fn read_u32(bytes: &[u8], off: usize, endian: FatEndian) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > bytes.len() {
        return None;
    }
    let raw = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
    Some(match endian {
        FatEndian::Big => u32::from_be_bytes(raw),
        FatEndian::Little => u32::from_le_bytes(raw),
    })
}

fn read_u64(bytes: &[u8], off: usize, endian: FatEndian) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > bytes.len() {
        return None;
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[off..end]);
    Some(match endian {
        FatEndian::Big => u64::from_be_bytes(raw),
        FatEndian::Little => u64::from_le_bytes(raw),
    })
}

/// Little-endian `u32` magic probe (thin Mach-O headers are little-endian).
pub fn thin_magic(bytes: &[u8]) -> Option<u32> {
    read_u32(bytes, 0, FatEndian::Little)
}

impl<'a> FatImage<'a> {
    /// Parse the container header. Returns `None` when the buffer is not a fat
    /// container at all, so callers can fall through to the thin path.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        // The container magic is stored big-endian: `CA FE BA BE` is the
        // big-endian spelling (`FAT_MAGIC`) whose table is big-endian, while the
        // byte-swapped `BE BA FE CA` (`FAT_CIGAM`) carries a little-endian table.
        if bytes.len() < 8 {
            return None;
        }
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let (endian, table) = match magic {
            FAT_MAGIC => (FatEndian::Big, FatTable::Fat32),
            FAT_CIGAM => (FatEndian::Little, FatTable::Fat32),
            FAT_MAGIC_64 => (FatEndian::Big, FatTable::Fat64),
            FAT_CIGAM_64 => (FatEndian::Little, FatTable::Fat64),
            _ => return None,
        };
        let count = read_u32(bytes, 4, endian)?;
        Some(Self {
            bytes,
            endian,
            table,
            count,
        })
    }

    pub fn endian(&self) -> FatEndian {
        self.endian
    }

    pub fn table(&self) -> FatTable {
        self.table
    }

    /// Number of slices declared by the header (unvalidated).
    pub fn count(&self) -> u32 {
        self.count
    }

    fn entry_size(&self) -> usize {
        match self.table {
            FatTable::Fat32 => 20,
            FatTable::Fat64 => 32,
        }
    }

    /// Read slice `index`, or `None` when it lies outside the container.
    pub fn slice(&self, index: u32) -> Option<FatSlice> {
        let base = 8usize.checked_add((index as usize).checked_mul(self.entry_size())?)?;
        let cputype = read_u32(self.bytes, base, self.endian)?;
        let cpusubtype = read_u32(self.bytes, base + 4, self.endian)?;
        let (offset, size, align) = match self.table {
            FatTable::Fat32 => (
                read_u32(self.bytes, base + 8, self.endian)? as u64,
                read_u32(self.bytes, base + 12, self.endian)? as u64,
                read_u32(self.bytes, base + 16, self.endian)?,
            ),
            FatTable::Fat64 => (
                read_u64(self.bytes, base + 8, self.endian)?,
                read_u64(self.bytes, base + 16, self.endian)?,
                read_u32(self.bytes, base + 24, self.endian)?,
            ),
        };
        Some(FatSlice {
            index: index as usize,
            cputype,
            cpusubtype,
            offset,
            size,
            align,
        })
    }

    /// Bytes of one slice, bounds-checked against the container length.
    pub fn slice_bytes(&self, slice: &FatSlice) -> Option<&'a [u8]> {
        let start = usize::try_from(slice.offset).ok()?;
        let len = usize::try_from(slice.size).ok()?;
        let end = start.checked_add(len)?;
        if len == 0 || end > self.bytes.len() {
            return None;
        }
        Some(&self.bytes[start..end])
    }

    /// Choose the arm64 slice this CPU can execute.
    ///
    /// See the module docs for the preference order; `arm64e` is only accepted
    /// when it is the sole arm64 flavour present.
    pub fn select_arm64(&self) -> Result<FatSlice, FatError> {
        if self.count == 0 || self.count > MAX_FAT_ARCH {
            return Err(FatError::BadArchCount(self.count));
        }
        // Track the best non-arm64e candidate by subtype rank, plus the first
        // arm64e slice as a fallback.
        let mut best: Option<(u8, FatSlice)> = None;
        let mut arm64e: Option<FatSlice> = None;
        for i in 0..self.count {
            let s = self.slice(i).ok_or(FatError::Truncated)?;
            if !s.is_arm64() {
                continue;
            }
            if s.is_arm64e() {
                if arm64e.is_none() {
                    arm64e = Some(s);
                }
                continue;
            }
            // Rank: ARM64_ALL (0) first, then ARM64_V8 (1), then the rest.
            let rank = match s.effective_subtype() {
                0 => 0u8,
                CPU_SUBTYPE_ARM64_V8 => 1,
                _ => 2,
            };
            match best {
                Some((r, _)) if r <= rank => {}
                _ => best = Some((rank, s)),
            }
        }
        match (best, arm64e) {
            (Some((_, s)), _) => Ok(s),
            (None, Some(s)) => Ok(s),
            (None, None) => Err(FatError::NoArm64Slice),
        }
    }

    /// Print the slice table (boot transcript).
    pub fn describe(&self, label: &str) {
        crate::println!(
            "> fat: {} {} container, {} slice(s), table={} endian={}",
            label,
            match self.table {
                FatTable::Fat32 => "FAT_MAGIC",
                FatTable::Fat64 => "FAT_MAGIC_64",
            },
            self.count,
            match self.table {
                FatTable::Fat32 => "fat_arch(20B)",
                FatTable::Fat64 => "fat_arch_64(32B)",
            },
            match self.endian {
                FatEndian::Big => "big",
                FatEndian::Little => "little",
            }
        );
        for i in 0..self.count.min(MAX_FAT_ARCH) {
            match self.slice(i) {
                Some(s) => crate::println!(
                    "> fat:   [{}] {:<8} cputype={:#x} cpusubtype={:#x} offset={:#x} size={:#x} align=2^{}{}",
                    i,
                    s.arch_name(),
                    s.cputype,
                    s.cpusubtype,
                    s.offset,
                    s.size,
                    s.align,
                    match self.slice_bytes(&s) {
                        Some(_) => "",
                        None => " (out of bounds)",
                    }
                ),
                None => crate::println!("> fat:   [{}] <truncated>", i),
            }
        }
    }
}

/// Open `bytes` as a thin Mach-O image or as a fat container, returning the
/// arm64 slice this kernel can execute.
///
/// A thin input is accepted as-is (there is nothing to choose); a fat input
/// goes through [`FatImage::select_arm64`] and the slice's `MH_MAGIC_64` is
/// verified before it is handed to the parser.
pub fn select_arm64_image(bytes: &[u8]) -> Result<SelectedSlice<'_>, FatError> {
    match FatImage::parse(bytes) {
        Some(fat) => {
            let slice = fat.select_arm64()?;
            let slice_bytes = fat.slice_bytes(&slice).ok_or(FatError::SliceOutOfBounds)?;
            let magic = thin_magic(slice_bytes).ok_or(FatError::Truncated)?;
            if magic != MH_MAGIC_64 {
                return Err(FatError::BadSlice(magic));
            }
            Ok(SelectedSlice {
                bytes: slice_bytes,
                slice: Some(slice),
                count: fat.count,
            })
        }
        None => {
            let magic = thin_magic(bytes).ok_or(FatError::Truncated)?;
            if magic != MH_MAGIC_64 {
                return Err(FatError::NotMachO(magic));
            }
            Ok(SelectedSlice {
                bytes,
                slice: None,
                count: 1,
            })
        }
    }
}

/// Build a fat container around `images` so the slice-selection path can be
/// exercised with synthetic payloads (used by the boot self-test).
///
/// `out` receives the container; returns the offset of each image inside it or
/// `None` when `out` is too small or more than three images are given. With
/// `little` unset the table is big-endian under `FAT_MAGIC`; with it set the
/// magic bytes are swapped (`FAT_CIGAM`) and every field is little-endian. Slice
/// offsets are 4-byte aligned, which is enough for the synthetic payloads.
pub fn build_container(
    out: &mut [u8],
    images: &[(&[u8], u32, u32)],
    little: bool,
) -> Option<[usize; 3]> {
    const ENTRY: usize = 20;
    const ALIGN: usize = 4;
    if images.is_empty() || images.len() > 3 {
        return None;
    }
    let table_end = 8 + images.len() * ENTRY;
    let needed: usize = table_end + images.iter().map(|(b, _, _)| b.len() + ALIGN).sum::<usize>();
    if out.len() < needed {
        return None;
    }
    let put_u32 = |out: &mut [u8], off: usize, v: u32| {
        let bytes = if little { v.to_le_bytes() } else { v.to_be_bytes() };
        out[off..off + 4].copy_from_slice(&bytes);
    };
    let magic = if little { FAT_CIGAM } else { FAT_MAGIC };
    out[..4].copy_from_slice(&magic.to_be_bytes());
    put_u32(out, 4, images.len() as u32);
    let mut cursor = (table_end + ALIGN - 1) & !(ALIGN - 1);
    let mut offsets = [0usize; 3];
    for (i, (bytes, cputype, cpusubtype)) in images.iter().enumerate() {
        offsets[i] = cursor;
        let base = 8 + i * ENTRY;
        put_u32(out, base, *cputype);
        put_u32(out, base + 4, *cpusubtype);
        put_u32(out, base + 8, cursor as u32);
        put_u32(out, base + 12, bytes.len() as u32);
        put_u32(out, base + 16, 1);
        let end = cursor.checked_add(bytes.len())?;
        if end > out.len() {
            return None;
        }
        out[cursor..end].copy_from_slice(bytes);
        cursor = (end + ALIGN - 1) & !(ALIGN - 1);
    }
    Some(offsets)
}

/// Self-test for the container parser: a synthetic three-slice container plus
/// the rule that `arm64` wins over `arm64e`.
///
/// Returns `true` when every assertion holds.
pub fn selftest() -> bool {
    // A minimal thin Mach-O: header only.
    let mut thin = [0u8; 32];
    thin[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    thin[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());

    let mut x86 = thin;
    x86[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    let mut e = thin;
    e[8..12].copy_from_slice(&(0x8000_0002u32).to_le_bytes()); // arm64e + PAC caps
    let mut plain = thin;
    plain[8..12].copy_from_slice(&0x8000_000cu32.to_le_bytes()); // arm64 subarch 12

    let mut buf = [0u8; 512];
    let offsets = match build_container(
        &mut buf,
        &[
            (&x86, CPU_TYPE_X86_64, 3),
            (&e, CPU_TYPE_ARM64, 0x8000_0002),
            (&plain, CPU_TYPE_ARM64, 0x8000_000c),
        ],
        false,
    ) {
        Some(o) => o,
        None => return false,
    };

    let fat = match FatImage::parse(&buf) {
        Some(f) => f,
        None => return false,
    };
    let mut ok = fat.count() == 3;
    ok &= fat.endian() == FatEndian::Big;
    ok &= fat.table() == FatTable::Fat32;
    ok &= fat.slice(0).map(|s| s.cputype) == Some(CPU_TYPE_X86_64);
    ok &= fat.slice(1).map(|s| s.is_arm64e()) == Some(true);
    ok &= fat.slice(2).map(|s| s.effective_subtype()) == Some(0x0c);
    ok &= fat.slice(2).map(|s| s.offset as usize) == Some(offsets[2]);

    // The arm64 (non-arm64e) slice must win even though arm64e comes first.
    let chosen = fat.select_arm64().ok();
    ok &= chosen.map(|s| s.index) == Some(2);
    ok &= chosen.map(|s| s.is_arm64e()) == Some(false);

    // A container with only an arm64e arm64 slice falls back to it.
    let mut only_e = [0u8; 256];
    if build_container(&mut only_e, &[(&e, CPU_TYPE_ARM64, 0x8000_0002)], false).is_some() {
        if let Some(f) = FatImage::parse(&only_e) {
            ok &= f.select_arm64().map(|s| s.is_arm64e()).ok() == Some(true);
        } else {
            ok = false;
        }
    } else {
        ok = false;
    }

    // An x86_64-only container must be rejected, not mis-selected.
    let mut only_x = [0u8; 256];
    if build_container(&mut only_x, &[(&x86, CPU_TYPE_X86_64, 3)], false).is_some() {
        if let Some(f) = FatImage::parse(&only_x) {
            ok &= matches!(f.select_arm64(), Err(FatError::NoArm64Slice));
        } else {
            ok = false;
        }
    } else {
        ok = false;
    }

    // The byte-swapped `FAT_CIGAM` spelling carries a little-endian table.
    let mut cigam = [0u8; 256];
    if build_container(&mut cigam, &[(&plain, CPU_TYPE_ARM64, 0x8000_000c)], true).is_some() {
        match FatImage::parse(&cigam) {
            Some(f) => {
                ok &= f.endian() == FatEndian::Little;
                ok &= f.select_arm64().map(|s| s.cputype).ok() == Some(CPU_TYPE_ARM64);
            }
            None => ok = false,
        }
    } else {
        ok = false;
    }

    // A thin image is accepted without a container.
    ok &= select_arm64_image(&thin).map(|s| s.slice.is_none()) == Ok(true);

    crate::println!(
        "> fat: selftest {} (3-slice container, indexes {}, arm64 preferred over arm64e)",
        if ok { "PASS" } else { "FAIL" },
        if offsets[2] != 0 { "ok" } else { "bad" }
    );
    ok
}
