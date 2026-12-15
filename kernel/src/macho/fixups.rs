//! `LC_DYLD_CHAINED_FIXUPS` relocator.
//!
//! Structures and bitfields come from `macho_loader.jsonl`:
//!
//!   * `dyld_chained_fixups_header` (28 B): `fixups_version`, `starts_offset`,
//!     `imports_offset`, `symbols_offset`, `imports_count`, `imports_format`,
//!     `symbols_format`. All offsets are relative to the start of the fixups
//!     blob.
//!   * `dyld_chained_starts_in_image`: `seg_count` + `seg_info_offset[seg_count]`
//!     (0 = that segment has no fixups).
//!   * `dyld_chained_starts_in_segment`: `size`, `page_size`, `pointer_format`,
//!     `segment_offset`, `max_valid_pointer`, `page_count`, `page_start[]`.
//!   * arm64e pointer bitfields (`dyld_chained_ptr_arm64e_rebase`,
//!     `..._bind`, `..._auth_rebase`, `..._auth_bind`), with `bind` at bit 62 and
//!     `auth` at bit 63 and the 11-bit `next` field at bit 51.
//!
//! The pointer formats this resolver walks:
//!
//!   | value | name                          | rebase target means            |
//!   |-------|-------------------------------|--------------------------------|
//!   | 1     | `DYLD_CHAINED_PTR_ARM64E`      | offset from the image base     |
//!   | 9     | `..._ARM64E_USERLAND`          | offset from the image base     |
//!   | 12    | `..._ARM64E_USERLAND24`        | offset from the image base     |
//!   | 13    | `..._ARM64E_SHARED_CACHE`      | offset from the image base     |
//!   | 2     | `DYLD_CHAINED_PTR_64`          | absolute vmaddr (+ slide)      |
//!   | 6     | `DYLD_CHAINED_PTR_64_OFFSET`   | offset from the image base     |
//!
//! The spec fixes the arm64e bitfields only; the two plain 64-bit formats use
//! the published non-PAC chained layout (`target:36 high8:8 reserved:7
//! next:12 bind:1`, and for binds `ordinal:24 addend:8 next:12 bind:1`). Where
//! the two disagree the spec wins, so the arm64e decode below follows
//! `macho_loader.jsonl` field for field.
//!
//! Rebase entries are rewritten to the runtime virtual address; bind entries are
//! rewritten to the address of a kernel-provided user-space stub symbol
//! (`_write`, `_exit`, `_strlen`, `___stack_chk_fail`, …). An import the stub
//! page does not know is bound to the page's `unresolved` handler so the fault
//! surfaces in the program, not in the kernel.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::structs::DyldChainedFixupsHeader;
use crate::macho::read_struct;
use crate::mm::vm;

/// `pointer_format` values (`dyld_chained_starts_in_segment`).
pub const PTR_ARM64E: u16 = 1;
pub const PTR_64: u16 = 2;
pub const PTR_64_OFFSET: u16 = 6;
pub const PTR_ARM64E_USERLAND: u16 = 9;
pub const PTR_ARM64E_USERLAND24: u16 = 12;
pub const PTR_ARM64E_SHARED_CACHE: u16 = 13;

/// `page_start` sentinels.
pub const PAGE_START_NONE: u16 = 0xFFFF;
pub const PAGE_START_MULTI: u16 = 0x8000;

/// `imports_format` values.
pub const IMPORT: u32 = 1;
pub const IMPORT_ADDEND: u32 = 2;
pub const IMPORT_ADDEND64: u32 = 3;

/// Largest number of chained entries we will follow in one page.
const MAX_CHAIN_STEPS: u32 = 1024;

/// A symbol lookup callback: import name -> user-space stub address.
pub type SymbolBinder = fn(&str) -> Option<u64>;

/// Errors reported by the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixupError {
    /// A structure or offset fell outside the image.
    OutOfBounds,
    /// `pointer_format` is not one this kernel implements.
    UnsupportedPointerFormat(u16),
    /// `imports_format` is not one this kernel implements.
    UnsupportedImportsFormat(u32),
    /// `symbols_format` is compressed (zlib) which we cannot inflate.
    CompressedSymbols,
    /// An import ordinal has no entry in the import table.
    BadImportOrdinal(u32),
    /// A chain pointer landed on a page that is not mapped.
    UnmappedPointer,
    /// A chain did not terminate inside its page.
    ChainTooLong,
}

/// Statistics from one relocation pass (printed at load time).
#[derive(Debug, Clone, Copy, Default)]
pub struct FixupStats {
    pub chains: u32,
    pub rebases: u32,
    pub binds: u32,
    pub unresolved: u32,
    pub skipped_pages: u32,
}

/// Resolve every chained fixup of an image that has already been mapped.
///
/// * `image`      – the Mach-O file bytes
/// * `blob_off`   – file offset of the fixups blob (i.e.
///   `__LINKEDIT.fileoff + dataoff`)
/// * `blob_size`  – `datasize` from `LC_DYLD_CHAINED_FIXUPS`
/// * `image_base` – runtime virtual address of the mach header
/// * `slide`      – ASLR slide applied to absolute `vmaddr` values
/// * `binder`     – import-name → stub-address lookup
///
/// # Safety
/// Writes through the page tables; the mapped image must be writable in the
/// segments that carry fixups (the loader maps `__DATA_CONST` RW until this
/// pass finishes).
pub unsafe fn apply(
    image: &[u8],
    blob_off: usize,
    blob_size: usize,
    image_base: u64,
    slide: u64,
    binder: SymbolBinder,
) -> Result<FixupStats, FixupError> {
    let mut stats = FixupStats::default();

    let end = blob_off.checked_add(blob_size).ok_or(FixupError::OutOfBounds)?;
    if end > image.len() {
        return Err(FixupError::OutOfBounds);
    }
    let blob = &image[blob_off..end];

    let header: DyldChainedFixupsHeader =
        read_struct(blob, 0).ok_or(FixupError::OutOfBounds)?;
    if header.symbols_format != 0 {
        return Err(FixupError::CompressedSymbols);
    }

    // ---- dyld_chained_starts_in_image ----
    let starts = header.starts_offset as usize;
    let seg_count = read_u32(blob, starts).ok_or(FixupError::OutOfBounds)?;
    if seg_count > 64 {
        return Err(FixupError::OutOfBounds);
    }

    for seg_index in 0..seg_count as usize {
        let info_rel = read_u32(blob, starts + 4 + seg_index * 4).ok_or(FixupError::OutOfBounds)?;
        if info_rel == 0 {
            continue; // no fixups in this segment
        }
        let info_off = starts + info_rel as usize;
        // dyld_chained_starts_in_segment (fixed part: 24 bytes)
        let page_size = read_u16(blob, info_off + 4).ok_or(FixupError::OutOfBounds)?;
        let pointer_format = read_u16(blob, info_off + 6).ok_or(FixupError::OutOfBounds)?;
        let segment_offset = read_u64(blob, info_off + 8).ok_or(FixupError::OutOfBounds)?;
        let page_count = read_u16(blob, info_off + 20).ok_or(FixupError::OutOfBounds)?;
        if page_count > 4096 {
            return Err(FixupError::OutOfBounds);
        }
        if !supported(pointer_format) {
            return Err(FixupError::UnsupportedPointerFormat(pointer_format));
        }

        for page in 0..page_count as usize {
            let page_start =
                read_u16(blob, info_off + 22 + page * 2).ok_or(FixupError::OutOfBounds)?;
            if page_start == PAGE_START_NONE {
                continue;
            }
            if page_start & PAGE_START_MULTI != 0 {
                // Multi-start pages belong to shared-cache images; this kernel
                // does not produce them and does not need to walk them yet.
                stats.skipped_pages += 1;
                continue;
            }

            let page_base =
                image_base + segment_offset + (page as u64) * (page_size as u64);
            let page_end = page_base + page_size as u64;
            let mut addr = page_base + page_start as u64;
            let mut steps = 0u32;

            loop {
                let raw = vm::read_user_u64(addr).ok_or(FixupError::UnmappedPointer)?;
                let (value, next) =
                    decode(raw, pointer_format, image_base, slide, blob, &header, binder, &mut stats)?;
                if vm::write_user_u64(addr, value).is_none() {
                    return Err(FixupError::UnmappedPointer);
                }
                if next == 0 {
                    break;
                }
                // `next` counts 4-byte units.
                addr += (next as u64) * 4;
                steps += 1;
                if steps > MAX_CHAIN_STEPS || addr + 8 > page_end {
                    return Err(FixupError::ChainTooLong);
                }
            }
            stats.chains += 1;
        }
    }

    Ok(stats)
}

/// True when the pointer format is implemented.
pub fn supported(fmt: u16) -> bool {
    matches!(
        fmt,
        PTR_ARM64E
            | PTR_ARM64E_USERLAND
            | PTR_ARM64E_USERLAND24
            | PTR_ARM64E_SHARED_CACHE
            | PTR_64
            | PTR_64_OFFSET
    )
}

/// Decode one chained pointer, returning `(value_to_store, next_stride_units)`.
#[allow(clippy::too_many_arguments)]
fn decode(
    raw: u64,
    fmt: u16,
    image_base: u64,
    slide: u64,
    blob: &[u8],
    header: &DyldChainedFixupsHeader,
    binder: SymbolBinder,
    stats: &mut FixupStats,
) -> Result<(u64, u32), FixupError> {
    match fmt {
        PTR_ARM64E | PTR_ARM64E_USERLAND | PTR_ARM64E_SHARED_CACHE => {
            decode_arm64e(raw, 16, image_base, blob, header, binder, stats)
        }
        PTR_ARM64E_USERLAND24 => {
            decode_arm64e(raw, 24, image_base, blob, header, binder, stats)
        }
        PTR_64 => decode_ptr64(raw, false, image_base, slide, blob, header, binder, stats),
        PTR_64_OFFSET => decode_ptr64(raw, true, image_base, slide, blob, header, binder, stats),
        other => Err(FixupError::UnsupportedPointerFormat(other)),
    }
}

/// arm64e family: `bind` at bit 62, `auth` at bit 63, `next` (11 bits) at bit 51.
#[allow(clippy::too_many_arguments)]
fn decode_arm64e(
    raw: u64,
    ordinal_bits: u32,
    image_base: u64,
    blob: &[u8],
    header: &DyldChainedFixupsHeader,
    binder: SymbolBinder,
    stats: &mut FixupStats,
) -> Result<(u64, u32), FixupError> {
    let auth = (raw >> 63) & 1 != 0;
    let bind = (raw >> 62) & 1 != 0;
    let next = ((raw >> 51) & 0x7FF) as u32;
    let ord_mask = if ordinal_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << ordinal_bits) - 1
    };

    let value = if auth {
        if bind {
            // dyld_chained_ptr_arm64e_auth_bind: ordinal | diversity | addrDiv |
            // key. PAC signing is not applied: the pointer is materialised as a
            // plain stub address (this CPU has no pointer authentication).
            let ordinal = (raw & ord_mask) as u32;
            stats.binds += 1;
            lookup_import(blob, header, ordinal, binder, stats)?
        } else {
            // dyld_chained_ptr_arm64e_auth_rebase: 32-bit target is an offset
            // from the image base.
            let target = raw & 0xFFFF_FFFF;
            stats.rebases += 1;
            image_base + target
        }
    } else if bind {
        // dyld_chained_ptr_arm64e_bind: ordinal:16 | zero:16 | addend:19.
        let ordinal = (raw & ord_mask) as u32;
        let addend = sign_extend((raw >> 32) & 0x7_FFFF, 19);
        stats.binds += 1;
        (lookup_import(blob, header, ordinal, binder, stats)? as i64 + addend) as u64
    } else {
        // dyld_chained_ptr_arm64e_rebase: target:43 | high8:8.
        let target = raw & ((1u64 << 43) - 1);
        let high8 = (raw >> 43) & 0xFF;
        stats.rebases += 1;
        (image_base + target) | (high8 << 56)
    };
    Ok((value, next))
}

/// Plain 64-bit formats: `bind` at bit 63, `next` (12 bits) at bit 51.
#[allow(clippy::too_many_arguments)]
fn decode_ptr64(
    raw: u64,
    offset_semantics: bool,
    image_base: u64,
    slide: u64,
    blob: &[u8],
    header: &DyldChainedFixupsHeader,
    binder: SymbolBinder,
    stats: &mut FixupStats,
) -> Result<(u64, u32), FixupError> {
    let bind = (raw >> 63) & 1 != 0;
    let next = ((raw >> 51) & 0xFFF) as u32;
    let value = if bind {
        // ordinal:24 | addend:8
        let ordinal = (raw & 0xFF_FFFF) as u32;
        let addend = sign_extend((raw >> 24) & 0xFF, 8);
        stats.binds += 1;
        (lookup_import(blob, header, ordinal, binder, stats)? as i64 + addend) as u64
    } else {
        // target:36 | high8:8
        let target = raw & ((1u64 << 36) - 1);
        let high8 = (raw >> 36) & 0xFF;
        stats.rebases += 1;
        let base = if offset_semantics {
            image_base + target
        } else {
            target.wrapping_add(slide)
        };
        base | (high8 << 56)
    };
    Ok((value, next))
}

/// Resolve `ordinal` through the import table and bind it to a stub symbol.
fn lookup_import(
    blob: &[u8],
    header: &DyldChainedFixupsHeader,
    ordinal: u32,
    binder: SymbolBinder,
    stats: &mut FixupStats,
) -> Result<u64, FixupError> {
    if ordinal >= header.imports_count {
        return Err(FixupError::BadImportOrdinal(ordinal));
    }
    let entry_size = match header.imports_format {
        IMPORT => 4usize,
        IMPORT_ADDEND => 8usize,
        IMPORT_ADDEND64 => 16usize,
        other => return Err(FixupError::UnsupportedImportsFormat(other)),
    };
    let entry_off = header.imports_offset as usize + ordinal as usize * entry_size;
    let name_offset = match header.imports_format {
        IMPORT | IMPORT_ADDEND => {
            let e = read_u32(blob, entry_off).ok_or(FixupError::OutOfBounds)?;
            ((e >> 9) & 0x7F_FFFF) as usize
        }
        IMPORT_ADDEND64 => {
            let e = read_u64(blob, entry_off).ok_or(FixupError::OutOfBounds)?;
            ((e >> 32) & 0xFFFF_FFFF) as usize
        }
        _ => unreachable!(),
    };
    let name = read_cstr(blob, header.symbols_offset as usize + name_offset)
        .ok_or(FixupError::OutOfBounds)?;
    match binder(name) {
        Some(addr) => Ok(addr),
        None => {
            stats.unresolved += 1;
            // Fall back to the stub page's unresolved-import handler.
            Ok(crate::exec::stubs::unresolved())
        }
    }
}

// ---------------------------------------------------------------------------
// Small little-endian readers (blobs are not guaranteed to be aligned)
// ---------------------------------------------------------------------------
fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    if end > b.len() {
        return None;
    }
    Some(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > b.len() {
        return None;
    }
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..end]);
    Some(u64::from_le_bytes(a))
}

fn read_cstr(b: &[u8], off: usize) -> Option<&str> {
    if off >= b.len() {
        return None;
    }
    let tail = &b[off..];
    let len = tail.iter().position(|&c| c == 0)?;
    core::str::from_utf8(&tail[..len]).ok()
}

/// Sign-extend the low `bits` of `v`.
#[inline]
fn sign_extend(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}
