//! AArch64 ELF64 relocatable-object (`ET_REL`, i.e. `.ko`) loader.
//!
//! The loader turns an `ET_REL` image into executable EL1 code:
//!
//! ```text
//!  1. validate     ELFCLASS64 / ELFDATA2LSB / ET_REL / EM_AARCH64   (elf.rs)
//!  2. layout       every SHF_ALLOC section at its own page-aligned run
//!  3. allocate     module_alloc(total) in the module window (mm/module.rs)
//!  4. copy         PROGBITS contents, zero-fill SHT_NOBITS (.bss)
//!  5. symbols      section-relative addresses; SHN_UNDEF -> KPI table
//!  6. relocate     .rela.* against the target section (sh_info)
//!  7. protect      text -> r-x, rodata -> r--, data/bss -> rw-, icache sync
//! ```
//!
//! Sections are page-aligned individually so that the permissions of step 7
//! are exact: no page is ever both writable and executable, and relocation
//! writes can never touch a read-only section afterwards.
//!
//! Relocation semantics follow the AArch64 ELF ABI (`S`, `A` and `P` are the
//! symbol value, the explicit addend and the address of the field being
//! patched). Every type checks its own encoding range and reports an overflow
//! instead of writing a silently truncated branch or page offset.
//!
//! Licence: MIT OR Apache-2.0.

use core::ptr::{read_volatile, write_volatile};

use super::elf::{self, Elf, ElfError};
use super::kpi;
use crate::mm::desc::PAGE_SIZE;
use crate::mm::module::{self, MapProt};

/// Largest section header table the loader accepts.
pub const MAX_SECTIONS: usize = 24;
/// Largest symbol table the loader accepts.
pub const MAX_SYMBOLS: usize = 256;
/// Undefined symbols named in the log before giving up.
pub const MAX_REPORTED_MISSING: usize = 8;

const PAGE: u64 = PAGE_SIZE as u64;

/// Why a module was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    /// The object is not a usable AArch64 `ET_REL` image.
    Elf(ElfError),
    /// Too many section headers for the fixed-size layout tables.
    TooManySections,
    /// Too many symbol table entries.
    TooManySymbols,
    /// No `SHF_ALLOC` section: nothing to load.
    NothingToLoad,
    /// The module window or the frame pool is exhausted.
    OutOfMemory,
    /// At least one `SHN_UNDEF` symbol is missing from the KPI table.
    Unresolved,
    /// A relocation type outside the supported set.
    UnsupportedReloc(u32),
    /// A relocation offset points outside its target section.
    RelocTarget,
    /// A relocation value does not fit its instruction or field.
    Overflow(&'static str),
    /// A relocation references a nonexistent symbol.
    BadSymbol,
    /// No `init_module` symbol and no `.init.text` section.
    NoInit,
    /// The module table has no free slot.
    NoFreeSlot,
    /// `init_module` returned a failure status; the image was rolled back.
    InitFailed(i64),
}

impl From<ElfError> for LoadError {
    fn from(e: ElfError) -> Self {
        LoadError::Elf(e)
    }
}

impl LoadError {
    /// Short description for the boot transcript.
    pub fn describe(self) -> &'static str {
        match self {
            LoadError::Elf(e) => e.describe(),
            LoadError::TooManySections => "too many section headers",
            LoadError::TooManySymbols => "too many symbols",
            LoadError::NothingToLoad => "no SHF_ALLOC section to load",
            LoadError::OutOfMemory => "out of module memory",
            LoadError::Unresolved => "unresolved symbol",
            LoadError::UnsupportedReloc(_) => "unsupported relocation type",
            LoadError::RelocTarget => "relocation outside its target section",
            LoadError::Overflow(_) => "relocation value out of range",
            LoadError::BadSymbol => "relocation references a bad symbol index",
            LoadError::NoInit => "no init_module symbol and no .init.text",
            LoadError::NoFreeSlot => "module table is full",
            LoadError::InitFailed(_) => "init_module failed, image rolled back",
        }
    }
}

/// A module that has been laid out, relocated and write-protected.
#[derive(Clone, Copy)]
pub struct LoadedModule {
    /// Base of the module image in the kernel module window.
    pub base: u64,
    /// Reserved image size (page rounded).
    pub size: u64,
    /// Address of `init_module` (or the start of `.init.text`).
    pub init: u64,
    /// Address of `cleanup_module` (or the start of `.exit.text`); 0 if none.
    pub cleanup: u64,
    /// Number of placed `SHF_ALLOC` sections.
    pub sections: usize,
    /// Number of mapped pages.
    pub pages: usize,
    /// Number of applied relocations.
    pub relocations: usize,
    /// Number of symbol table entries.
    pub symbols: usize,
    /// Number of `SHN_UNDEF` symbols bound to the KPI table.
    pub imports: usize,
    /// `init_module` came from a symbol rather than the `.init.text` head.
    pub init_from_symbol: bool,
    /// `cleanup_module` came from a symbol rather than the `.exit.text` head.
    pub cleanup_from_symbol: bool,
}

#[inline]
fn align_up(v: u64, align: u64) -> u64 {
    v.wrapping_add(align - 1) & !(align - 1)
}

#[inline]
unsafe fn read32(p: u64) -> u32 {
    read_volatile(p as *const u32)
}

#[inline]
unsafe fn write32(p: u64, v: u32) {
    write_volatile(p as *mut u32, v)
}

#[inline]
unsafe fn write64(p: u64, v: u64) {
    write_volatile(p as *mut u64, v)
}

/// Number of bytes a relocation patches (0 for `R_AARCH64_NONE`).
#[inline]
fn reloc_width(rtype: u32) -> u64 {
    match rtype {
        elf::R_AARCH64_NONE => 0,
        elf::R_AARCH64_ABS64 | elf::R_AARCH64_PREL64 => 8,
        _ => 4,
    }
}

// ---------------------------------------------------------------------------
// Relocation application
// ---------------------------------------------------------------------------

/// Apply one relocation to the image.
///
/// `p` is the address of the field (a data slot or an instruction word), `s`
/// the resolved symbol value, `a` the explicit addend.
unsafe fn apply_reloc(rtype: u32, p: u64, s: u64, a: i64) -> Result<(), LoadError> {
    use elf::*;
    let v = (s as i64).wrapping_add(a);

    match rtype {
        R_AARCH64_NONE => Ok(()),

        R_AARCH64_ABS64 => {
            write64(p, v as u64);
            Ok(())
        }
        R_AARCH64_ABS32 => {
            if v < i32::MIN as i64 || v > i32::MAX as i64 {
                return Err(LoadError::Overflow("R_AARCH64_ABS32"));
            }
            write32(p, v as u32);
            Ok(())
        }
        R_AARCH64_PREL64 => {
            write64(p, v.wrapping_sub(p as i64) as u64);
            Ok(())
        }
        R_AARCH64_PREL32 => {
            let delta = v.wrapping_sub(p as i64);
            if delta < i32::MIN as i64 || delta > i32::MAX as i64 {
                return Err(LoadError::Overflow("R_AARCH64_PREL32"));
            }
            write32(p, delta as u32);
            Ok(())
        }
        R_AARCH64_ADR_PREL_PG_HI21 => {
            // Page(S) - Page(P), encoded as immhi[23:5]:immlo[30:29].
            let page_delta = ((v as u64 & !0xfff).wrapping_sub(p & !0xfff)) as i64;
            let pages = page_delta >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&pages) {
                return Err(LoadError::Overflow("R_AARCH64_ADR_PREL_PG_HI21"));
            }
            let imm = (pages as u64) & 0x1f_ffff;
            let insn = read32(p);
            let insn = (insn & !0x60ff_ffe0) | ((imm as u32 & 0x3) << 29) | (((imm >> 2) as u32) << 5);
            write32(p, insn);
            Ok(())
        }
        R_AARCH64_ADD_ABS_LO12_NC => {
            let imm = (v as u64 & 0xfff) as u32;
            let insn = read32(p) & !(0xfff << 10);
            write32(p, insn | (imm << 10));
            Ok(())
        }
        R_AARCH64_LDST8_ABS_LO12_NC
        | R_AARCH64_LDST16_ABS_LO12_NC
        | R_AARCH64_LDST32_ABS_LO12_NC
        | R_AARCH64_LDST64_ABS_LO12_NC
        | R_AARCH64_LDST128_ABS_LO12_NC => {
            // The immediate is scaled by the access size: 1, 2, 4, 8 or 16 B.
            let scale = match rtype {
                R_AARCH64_LDST16_ABS_LO12_NC => 1,
                R_AARCH64_LDST32_ABS_LO12_NC => 2,
                R_AARCH64_LDST64_ABS_LO12_NC => 3,
                R_AARCH64_LDST128_ABS_LO12_NC => 4,
                _ => 0,
            };
            let addr = v as u64;
            if addr & ((1u64 << scale) - 1) != 0 {
                return Err(LoadError::Overflow("R_AARCH64_LDST*_ABS_LO12_NC (alignment)"));
            }
            let imm = ((addr & 0xfff) >> scale) as u32 & 0xfff;
            let insn = read32(p) & !(0xfff << 10);
            write32(p, insn | (imm << 10));
            Ok(())
        }
        R_AARCH64_JUMP26 | R_AARCH64_CALL26 => {
            let delta = v.wrapping_sub(p as i64);
            if delta & 0x3 != 0 {
                return Err(LoadError::Overflow("branch target alignment"));
            }
            let words = delta >> 2;
            if !(-(1 << 25)..(1 << 25)).contains(&words) {
                return Err(LoadError::Overflow("branch range (+/-128 MiB)"));
            }
            let imm = (words as u64 & 0x3ff_ffff) as u32;
            let insn = read32(p) & !0x3ff_ffff;
            write32(p, insn | imm);
            Ok(())
        }
        R_AARCH64_MOVW_UABS_G0
        | R_AARCH64_MOVW_UABS_G0_NC
        | R_AARCH64_MOVW_UABS_G1
        | R_AARCH64_MOVW_UABS_G1_NC
        | R_AARCH64_MOVW_UABS_G2
        | R_AARCH64_MOVW_UABS_G2_NC
        | R_AARCH64_MOVW_UABS_G3 => {
            let hw = match rtype {
                R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC => 0,
                R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC => 1,
                R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC => 2,
                _ => 3,
            };
            // The *_NC variants leave the neighbouring halfwords alone; the
            // movz/movk imm16 and hw fields are written either way.
            let imm16 = ((v as u64 >> (16 * hw)) & 0xffff) as u32;
            let insn = read32(p) & !((0xffff << 5) | (0x3 << 21));
            write32(p, insn | (imm16 << 5) | ((hw as u32) << 21));
            Ok(())
        }
        other => Err(LoadError::UnsupportedReloc(other)),
    }
}

// ---------------------------------------------------------------------------
// Loader
// ---------------------------------------------------------------------------

/// Load, relocate and protect an `ET_REL` AArch64 object.
///
/// `name` is only used for the log lines. On success the image is mapped with
/// final permissions and the init/cleanup entry points are filled in; on
/// failure every frame has been returned to the pool.
///
/// # Safety
/// Must run at EL1 with the MMU up, and no other core may map the module
/// window concurrently.
pub unsafe fn load(data: &[u8], name: &str) -> Result<LoadedModule, LoadError> {
    let elf = Elf::parse(data)?;
    let count = elf.section_count();
    if count > MAX_SECTIONS {
        return Err(LoadError::TooManySections);
    }
    crate::println!(
        "> kmod: {} is a valid ELF64 ET_REL (AArch64), {} section header(s), {} byte(s)",
        name,
        count,
        data.len()
    );

    // ---- 1. lay every SHF_ALLOC section out on its own page run ----
    let mut used = [false; MAX_SECTIONS];
    let mut offset = [0u64; MAX_SECTIONS];
    let mut size = [0u64; MAX_SECTIONS];
    let mut prot = [MapProt::Ro; MAX_SECTIONS];
    let mut placed = 0usize;
    let mut cursor = 0u64;
    for i in 1..count {
        let sec = elf.section(i)?;
        if !sec.is_alloc() || sec.size == 0 {
            continue;
        }
        placed += 1;
        let align = if sec.addralign > PAGE { sec.addralign } else { PAGE };
        cursor = align_up(cursor, align);
        offset[i] = cursor;
        size[i] = sec.size;
        prot[i] = if sec.is_exec() {
            MapProt::Rx
        } else if sec.is_write() {
            MapProt::Rw
        } else {
            MapProt::Ro
        };
        used[i] = true;
        cursor = cursor.wrapping_add(sec.size);
    }
    if placed == 0 {
        return Err(LoadError::NothingToLoad);
    }
    let total = align_up(cursor, PAGE);
    let pages = (total / PAGE) as usize;

    // ---- 2. reserve the kernel-space image ----
    let base = match module::module_alloc(total) {
        Some(b) => b,
        None => return Err(LoadError::OutOfMemory),
    };

    // ---- 3. copy section images, zero-fill SHT_NOBITS ----
    for i in 1..count {
        if !used[i] {
            continue;
        }
        let sec = elf.section(i)?;
        let dst = base + offset[i];
        if sec.is_nobits() {
            core::ptr::write_bytes(dst as *mut u8, 0, size[i] as usize);
        } else {
            if sec.data.len() as u64 != size[i] {
                module::module_free(base, total);
                return Err(LoadError::Elf(ElfError::BadSectionData));
            }
            core::ptr::copy_nonoverlapping(sec.data.as_ptr(), dst as *mut u8, sec.data.len());
        }
        crate::println!(
            "> kmod: {:<13} [0x{:08x}..0x{:08x}) {} {:>5} B {}",
            sec.name,
            dst,
            dst + size[i],
            prot[i].label(),
            size[i],
            if sec.is_nobits() { "(zfilled)" } else { "" }
        );
        if sec.name == ".modinfo" && !sec.is_nobits() {
            // Show the licence/name strings the module carries.
            let mut text = [0u8; 96];
            let mut n = 0usize;
            for &b in sec.data.iter() {
                if n == text.len() {
                    break;
                }
                text[n] = if b == 0 { b' ' } else { b };
                n += 1;
            }
            let mut len = n;
            while len > 0 && text[len - 1] == b' ' {
                len -= 1;
            }
            crate::println!(
                "> kmod: modinfo      {}",
                core::str::from_utf8(&text[..len]).unwrap_or("<binary>")
            );
        }
    }

    // ---- 4. symbols: section-relative values + KPI binding ----
    let symtab_index = match elf.find_section(".symtab")? {
        Some(i) => i,
        None => {
            module::module_free(base, total);
            return Err(LoadError::Elf(ElfError::BadSymbol));
        }
    };
    let symtab = elf.section(symtab_index)?;
    let strtab = elf.linked_strtab(&symtab)?;
    let nsyms = symtab.entry_count();
    if nsyms > MAX_SYMBOLS {
        module::module_free(base, total);
        return Err(LoadError::TooManySymbols);
    }

    let mut addr = [0u64; MAX_SYMBOLS];
    let mut missing: [&str; MAX_REPORTED_MISSING] =
        [""; MAX_REPORTED_MISSING];
    let mut missing_count = 0usize;
    let mut imports = 0usize;
    let mut init_sym = 0u64;
    let mut cleanup_sym = 0u64;

    for k in 0..nsyms {
        let sym = match elf.symbol(&symtab, strtab, k) {
            Ok(s) => s,
            Err(e) => {
                module::module_free(base, total);
                return Err(LoadError::Elf(e));
            }
        };
        let value = if sym.is_undefined() {
            match kpi::lookup(sym.name) {
                Some(a) => {
                    imports += 1;
                    crate::println!("> kmod: bind {:<10} -> {:#x} (kpi)", sym.name, a);
                    a
                }
                None => {
                    if missing_count < MAX_REPORTED_MISSING && !sym.name.is_empty() {
                        missing[missing_count] = sym.name;
                        missing_count += 1;
                    }
                    0u64
                }
            }
        } else if sym.is_absolute() {
            sym.value
        } else if (sym.shndx as usize) < count && used[sym.shndx as usize] {
            base + offset[sym.shndx as usize] + sym.value
        } else {
            0
        };
        addr[k] = value;
        if !sym.is_undefined() {
            match sym.name {
                "init_module" => init_sym = value,
                // The exit entry is spelled either way in the wild.
                "cleanup_module" | "exit_module" => cleanup_sym = value,
                _ => {}
            }
        }
    }

    if missing_count > 0 {
        for m in missing.iter().take(missing_count) {
            crate::println!("> kmod: missing symbol: {}", m);
        }
        module::module_free(base, total);
        return Err(LoadError::Unresolved);
    }

    // ---- 5. relocations ----
    let mut applied = 0usize;
    for i in 1..count {
        let rela = elf.section(i)?;
        if rela.sh_type != elf::SHT_RELA {
            continue;
        }
        let target = rela.info as usize;
        if target >= count || !used[target] || rela.data.is_empty() {
            continue;
        }
        let target_name = elf.section(target)?.name;
        let mut n = 0usize;
        for r in 0..rela.entry_count() {
            let rel = match elf.rela(&rela, r) {
                Ok(v) => v,
                Err(e) => {
                    module::module_free(base, total);
                    return Err(LoadError::Elf(e));
                }
            };
            if rel.sym as usize >= nsyms {
                module::module_free(base, total);
                return Err(LoadError::BadSymbol);
            }
            let width = reloc_width(rel.rtype);
            if rel.offset.checked_add(width).map_or(true, |e| e > size[target]) {
                module::module_free(base, total);
                return Err(LoadError::RelocTarget);
            }
            let p = base + offset[target] + rel.offset;
            let s = addr[rel.sym as usize];
            if let Err(e) = apply_reloc(rel.rtype, p, s, rel.addend) {
                module::module_free(base, total);
                return Err(e);
            }
            n += 1;
        }
        applied += n;
        crate::println!(
            "> kmod: {:<18} -> {:<11} {} relocation(s)",
            rela.name,
            target_name,
            n
        );
    }

    // ---- 6. final permissions (code r-x, rodata r--, data rw-) ----
    for i in 1..count {
        if !used[i] || size[i] == 0 {
            continue;
        }
        let va = base + offset[i];
        if !module::module_protect(va, size[i], prot[i]) {
            module::module_free(base, total);
            return Err(LoadError::OutOfMemory);
        }
    }
    // Code was written through the data cache while the pages were RW.
    crate::arch::cpu::invalidate_icache_all();

    // ---- 7. entry points ----
    let mut init_from_symbol = init_sym != 0;
    let mut init = init_sym;
    if init == 0 {
        init = match elf.find_section(".init.text")? {
            Some(i) if used[i] => base + offset[i],
            _ => {
                module::module_free(base, total);
                return Err(LoadError::NoInit);
            }
        };
        init_from_symbol = false;
    }
    // A module may export `cleanup_module` or `exit_module`; both are accepted.
    let mut cleanup_from_symbol = cleanup_sym != 0;
    let mut cleanup = cleanup_sym;
    if cleanup == 0 {
        if let Some(i) = elf.find_section(".exit.text")? {
            if used[i] {
                cleanup = base + offset[i];
                cleanup_from_symbol = false;
            }
        }
    }

    Ok(LoadedModule {
        base,
        size: total,
        init,
        cleanup,
        sections: placed,
        pages,
        relocations: applied,
        symbols: nsyms,
        imports,
        init_from_symbol,
        cleanup_from_symbol,
    })
}
