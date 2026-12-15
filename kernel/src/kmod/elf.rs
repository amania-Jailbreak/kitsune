//! Minimal ELF64 reader for AArch64 relocatable objects (`ET_REL`).
//!
//! This is the parser half of the loadable-module loader: it validates the
//! `ELFCLASS64` / `ELFDATA2LSB` / `ET_REL` / `EM_AARCH64` identity, then hands
//! out section headers, symbols and `SHT_RELA` entries with every access
//! bounds-checked against the image slice. Layout, relocation and protection
//! policy live in [`super::loader`].
//!
//! Only the parts of the ELF specification a kernel module needs are modelled:
//! no program headers, no dynamic linking, no compressed sections.
//!
//! Licence: MIT OR Apache-2.0.

#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Identification
// ---------------------------------------------------------------------------

/// `e_ident` length.
pub const EI_NIDENT: usize = 16;
/// `EI_CLASS`: 64-bit objects.
pub const ELFCLASS64: u8 = 2;
/// `EI_DATA`: little-endian.
pub const ELFDATA2LSB: u8 = 1;
/// `EI_VERSION` / `e_version`: the only defined value.
pub const EV_CURRENT: u8 = 1;

/// `e_type` of a relocatable object (what a `.ko` is).
pub const ET_REL: u16 = 1;
/// `e_machine` for AArch64.
pub const EM_AARCH64: u16 = 183;

// ---------------------------------------------------------------------------
// Section header types and flags
// ---------------------------------------------------------------------------

pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_NOBITS: u32 = 8;

/// Occupies memory in the loaded image.
pub const SHF_WRITE: u64 = 0x1;
/// Must be placed in the module image.
pub const SHF_ALLOC: u64 = 0x2;
/// Executable instructions.
pub const SHF_EXECINSTR: u64 = 0x4;

/// Symbol section indices with a special meaning.
pub const SHN_UNDEF: u16 = 0;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;

/// Symbol binding (`st_info >> 4`).
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;
/// Symbol type (`st_info & 0xf`).
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_FILE: u8 = 4;

// ---------------------------------------------------------------------------
// AArch64 relocation types (subset used by kernel modules)
// ---------------------------------------------------------------------------

pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ABS32: u32 = 258;
pub const R_AARCH64_PREL64: u32 = 260;
pub const R_AARCH64_PREL32: u32 = 261;
pub const R_AARCH64_MOVW_UABS_G0: u32 = 263;
pub const R_AARCH64_MOVW_UABS_G0_NC: u32 = 264;
pub const R_AARCH64_MOVW_UABS_G1: u32 = 265;
pub const R_AARCH64_MOVW_UABS_G1_NC: u32 = 266;
pub const R_AARCH64_MOVW_UABS_G2: u32 = 267;
pub const R_AARCH64_MOVW_UABS_G2_NC: u32 = 268;
pub const R_AARCH64_MOVW_UABS_G3: u32 = 269;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;
pub const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
pub const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
pub const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
pub const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;

/// Human-readable name of a relocation type (for the boot transcript).
pub fn reloc_name(t: u32) -> &'static str {
    match t {
        R_AARCH64_NONE => "R_AARCH64_NONE",
        R_AARCH64_ABS64 => "R_AARCH64_ABS64",
        R_AARCH64_ABS32 => "R_AARCH64_ABS32",
        R_AARCH64_PREL64 => "R_AARCH64_PREL64",
        R_AARCH64_PREL32 => "R_AARCH64_PREL32",
        R_AARCH64_MOVW_UABS_G0 => "R_AARCH64_MOVW_UABS_G0",
        R_AARCH64_MOVW_UABS_G0_NC => "R_AARCH64_MOVW_UABS_G0_NC",
        R_AARCH64_MOVW_UABS_G1 => "R_AARCH64_MOVW_UABS_G1",
        R_AARCH64_MOVW_UABS_G1_NC => "R_AARCH64_MOVW_UABS_G1_NC",
        R_AARCH64_MOVW_UABS_G2 => "R_AARCH64_MOVW_UABS_G2",
        R_AARCH64_MOVW_UABS_G2_NC => "R_AARCH64_MOVW_UABS_G2_NC",
        R_AARCH64_MOVW_UABS_G3 => "R_AARCH64_MOVW_UABS_G3",
        R_AARCH64_ADR_PREL_PG_HI21 => "R_AARCH64_ADR_PREL_PG_HI21",
        R_AARCH64_ADD_ABS_LO12_NC => "R_AARCH64_ADD_ABS_LO12_NC",
        R_AARCH64_LDST8_ABS_LO12_NC => "R_AARCH64_LDST8_ABS_LO12_NC",
        R_AARCH64_JUMP26 => "R_AARCH64_JUMP26",
        R_AARCH64_CALL26 => "R_AARCH64_CALL26",
        R_AARCH64_LDST16_ABS_LO12_NC => "R_AARCH64_LDST16_ABS_LO12_NC",
        R_AARCH64_LDST32_ABS_LO12_NC => "R_AARCH64_LDST32_ABS_LO12_NC",
        R_AARCH64_LDST64_ABS_LO12_NC => "R_AARCH64_LDST64_ABS_LO12_NC",
        R_AARCH64_LDST128_ABS_LO12_NC => "R_AARCH64_LDST128_ABS_LO12_NC",
        _ => "R_AARCH64_<unknown>",
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Reasons an image cannot be read as an AArch64 relocatable object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// Image shorter than the ELF header.
    TooSmall,
    /// `e_ident[EI_MAG*]` is not `\x7fELF`.
    BadMagic,
    /// Not ELFCLASS64 / ELFDATA2LSB / EV_CURRENT.
    BadClass,
    /// `e_type` is not `ET_REL`.
    NotRelocatable,
    /// `e_machine` is not `EM_AARCH64`.
    NotAarch64,
    /// Section header table is missing or out of bounds.
    BadSectionTable,
    /// A section's contents lie outside the image.
    BadSectionData,
    /// A symbol table entry is malformed.
    BadSymbol,
    /// A string table entry is not NUL-terminated inside the table.
    BadString,
    /// A relocation entry is malformed.
    BadRela,
}

impl ElfError {
    /// Short description for logs.
    pub fn describe(self) -> &'static str {
        match self {
            ElfError::TooSmall => "image shorter than an ELF64 header",
            ElfError::BadMagic => "not an ELF image (bad e_ident magic)",
            ElfError::BadClass => "not ELFCLASS64 / ELFDATA2LSB / EV_CURRENT",
            ElfError::NotRelocatable => "e_type is not ET_REL (1)",
            ElfError::NotAarch64 => "e_machine is not EM_AARCH64 (183)",
            ElfError::BadSectionTable => "section header table out of bounds",
            ElfError::BadSectionData => "section contents out of bounds",
            ElfError::BadSymbol => "malformed symbol table entry",
            ElfError::BadString => "unterminated string in a string table",
            ElfError::BadRela => "malformed relocation entry",
        }
    }
}

// ---------------------------------------------------------------------------
// Little-endian field readers (bounds-checked)
// ---------------------------------------------------------------------------

#[inline]
fn u8_at(d: &[u8], o: usize) -> Result<u8, ElfError> {
    d.get(o).copied().ok_or(ElfError::BadSectionData)
}

#[inline]
fn u16_at(d: &[u8], o: usize) -> Result<u16, ElfError> {
    let b = d.get(o..o + 2).ok_or(ElfError::BadSectionData)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn u32_at(d: &[u8], o: usize) -> Result<u32, ElfError> {
    let b = d.get(o..o + 4).ok_or(ElfError::BadSectionData)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn u64_at(d: &[u8], o: usize) -> Result<u64, ElfError> {
    let b = d.get(o..o + 8).ok_or(ElfError::BadSectionData)?;
    let mut w = [0u8; 8];
    w.copy_from_slice(b);
    Ok(u64::from_le_bytes(w))
}

#[inline]
fn i64_at(d: &[u8], o: usize) -> Result<i64, ElfError> {
    Ok(u64_at(d, o)? as i64)
}

/// Read a NUL-terminated string from a string table at `off`.
pub fn str_at(tab: &[u8], off: usize) -> Result<&str, ElfError> {
    if off >= tab.len() {
        if off == 0 && tab.is_empty() {
            return Ok("");
        }
        return Err(ElfError::BadString);
    }
    let end = tab[off..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| off + p)
        .ok_or(ElfError::BadString)?;
    core::str::from_utf8(&tab[off..end]).map_err(|_| ElfError::BadString)
}

// ---------------------------------------------------------------------------
// Header + sections
// ---------------------------------------------------------------------------

/// The ELF64 file header fields the loader cares about.
#[derive(Clone, Copy)]
pub struct Header {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_shoff: u64,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// One decoded section header plus its contents.
#[derive(Clone, Copy)]
pub struct Section<'a> {
    pub index: usize,
    pub name: &'a str,
    pub sh_type: u32,
    pub flags: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
    pub data: &'a [u8],
}

impl<'a> Section<'a> {
    /// `SHF_ALLOC`: the section occupies the loaded image.
    #[inline]
    pub fn is_alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }
    /// `SHF_EXECINSTR`: the section holds code.
    #[inline]
    pub fn is_exec(&self) -> bool {
        self.flags & SHF_EXECINSTR != 0
    }
    /// `SHF_WRITE`: the section is writable.
    #[inline]
    pub fn is_write(&self) -> bool {
        self.flags & SHF_WRITE != 0
    }
    /// `SHT_NOBITS`: occupies memory but has no file contents (`.bss`).
    #[inline]
    pub fn is_nobits(&self) -> bool {
        self.sh_type == SHT_NOBITS
    }
    /// Number of entries in a symbol or relocation table.
    #[inline]
    pub fn entry_count(&self) -> usize {
        let es = if self.entsize == 0 {
            match self.sh_type {
                SHT_SYMTAB => 24,
                SHT_RELA => 24,
                _ => 0,
            }
        } else {
            self.entsize
        };
        if es == 0 {
            0
        } else {
            (self.size / es) as usize
        }
    }
}

/// A parsed ELF64 relocatable image.
#[derive(Clone, Copy)]
pub struct Elf<'a> {
    data: &'a [u8],
    pub header: Header,
}

impl<'a> Elf<'a> {
    /// Validate the identification and locate the section header table.
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        if data.len() < 64 {
            return Err(ElfError::TooSmall);
        }
        if data[0] != 0x7f || data[1] != b'E' || data[2] != b'L' || data[3] != b'F' {
            return Err(ElfError::BadMagic);
        }
        if data[4] != ELFCLASS64 || data[5] != ELFDATA2LSB || data[6] != EV_CURRENT {
            return Err(ElfError::BadClass);
        }
        let e_type = u16_at(data, 16)?;
        if e_type != ET_REL {
            return Err(ElfError::NotRelocatable);
        }
        let e_machine = u16_at(data, 18)?;
        if e_machine != EM_AARCH64 {
            return Err(ElfError::NotAarch64);
        }
        let header = Header {
            e_type,
            e_machine,
            e_version: u32_at(data, 20)?,
            e_shoff: u64_at(data, 40)?,
            e_shentsize: u16_at(data, 58)?,
            e_shnum: u16_at(data, 60)?,
            e_shstrndx: u16_at(data, 62)?,
        };
        if header.e_shentsize as usize != 64 || header.e_shnum == 0 || header.e_shoff == 0 {
            return Err(ElfError::BadSectionTable);
        }
        let end = header
            .e_shoff
            .checked_add(header.e_shentsize as u64 * header.e_shnum as u64)
            .ok_or(ElfError::BadSectionTable)?;
        if end > data.len() as u64 {
            return Err(ElfError::BadSectionTable);
        }
        Ok(Self { data, header })
    }

    /// Raw image bytes.
    #[inline]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Number of section headers, including the reserved null entry.
    #[inline]
    pub fn section_count(&self) -> usize {
        self.header.e_shnum as usize
    }

    /// Raw section header at `index` (names unresolved).
    fn raw(&self, index: usize) -> Result<RawSection, ElfError> {
        if index >= self.section_count() {
            return Err(ElfError::BadSectionTable);
        }
        let base = self.header.e_shoff as usize + index * 64;
        Ok(RawSection {
            name_off: u32_at(self.data, base)?,
            sh_type: u32_at(self.data, base + 4)?,
            flags: u64_at(self.data, base + 8)?,
            offset: u64_at(self.data, base + 24)?,
            size: u64_at(self.data, base + 32)?,
            link: u32_at(self.data, base + 40)?,
            info: u32_at(self.data, base + 44)?,
            addralign: u64_at(self.data, base + 48)?,
            entsize: u64_at(self.data, base + 56)?,
        })
    }

    /// The `.shstrtab` contents.
    pub fn section_names(&self) -> Result<&'a [u8], ElfError> {
        let sh = self.raw(self.header.e_shstrndx as usize)?;
        self.slice(sh.offset, sh.size)
    }

    fn slice(&self, offset: u64, size: u64) -> Result<&'a [u8], ElfError> {
        let start = offset as usize;
        let end = start.checked_add(size as usize).ok_or(ElfError::BadSectionData)?;
        self.data
            .get(start..end)
            .ok_or(ElfError::BadSectionData)
    }

    /// Decode section header `index`, resolving its name through `.shstrtab`.
    pub fn section(&self, index: usize) -> Result<Section<'a>, ElfError> {
        let raw = self.raw(index)?;
        let names = if self.header.e_shstrndx == 0 {
            &self.data[0..0]
        } else {
            self.section_names()?
        };
        let name = if index == 0 {
            ""
        } else {
            str_at(names, raw.name_off as usize)?
        };
        // SHT_NOBITS occupies no file space, so its `offset` is not a slice.
        let data = if raw.sh_type == SHT_NOBITS || raw.size == 0 {
            &self.data[0..0]
        } else {
            self.slice(raw.offset, raw.size)?
        };
        Ok(Section {
            index,
            name,
            sh_type: raw.sh_type,
            flags: raw.flags,
            offset: raw.offset,
            size: raw.size,
            link: raw.link,
            info: raw.info,
            addralign: raw.addralign,
            entsize: raw.entsize,
            data,
        })
    }

    /// Index of the section called `name`, if any.
    pub fn find_section(&self, name: &str) -> Result<Option<usize>, ElfError> {
        for i in 1..self.section_count() {
            if self.section(i)?.name == name {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    /// Contents of the string table a section links to (`.strtab` of `.symtab`).
    pub fn linked_strtab(&self, section: &Section<'a>) -> Result<&'a [u8], ElfError> {
        let sh = self.raw(section.link as usize)?;
        if sh.sh_type != SHT_STRTAB {
            return Err(ElfError::BadString);
        }
        self.slice(sh.offset, sh.size)
    }

    /// Decode symbol `index` of `symtab` (`SHT_SYMTAB`).
    pub fn symbol(
        &self,
        symtab: &Section<'a>,
        strtab: &'a [u8],
        index: usize,
    ) -> Result<Symbol<'a>, ElfError> {
        if index >= symtab.entry_count() {
            return Err(ElfError::BadSymbol);
        }
        let base = index * 24;
        let name_off = u32_at(symtab.data, base)? as usize;
        let info = u8_at(symtab.data, base + 4)?;
        let shndx = u16_at(symtab.data, base + 6)?;
        let value = u64_at(symtab.data, base + 8)?;
        let size = u64_at(symtab.data, base + 16)?;
        Ok(Symbol {
            index,
            name: str_at(strtab, name_off)?,
            info,
            shndx,
            value,
            size,
        })
    }

    /// Decode relocation `index` of `rela` (`SHT_RELA`).
    pub fn rela(&self, rela: &Section<'a>, index: usize) -> Result<Rela, ElfError> {
        if index >= rela.entry_count() {
            return Err(ElfError::BadRela);
        }
        let base = index * 24;
        let offset = u64_at(rela.data, base)?;
        let info = u64_at(rela.data, base + 8)?;
        let addend = i64_at(rela.data, base + 16)?;
        Ok(Rela {
            offset,
            sym: (info >> 32) as u32,
            rtype: (info & 0xffff_ffff) as u32,
            addend,
        })
    }
}

struct RawSection {
    name_off: u32,
    sh_type: u32,
    flags: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

/// One symbol table entry.
#[derive(Clone, Copy)]
pub struct Symbol<'a> {
    pub index: usize,
    pub name: &'a str,
    pub info: u8,
    pub shndx: u16,
    pub value: u64,
    pub size: u64,
}

impl<'a> Symbol<'a> {
    /// `st_info >> 4`.
    #[inline]
    pub fn bind(&self) -> u8 {
        self.info >> 4
    }
    /// `st_info & 0xf`.
    #[inline]
    pub fn sym_type(&self) -> u8 {
        self.info & 0xf
    }
    /// `SHN_UNDEF`: defined in another object (a KPI import).
    #[inline]
    pub fn is_undefined(&self) -> bool {
        self.shndx == SHN_UNDEF
    }
    /// `SHN_ABS`: the value is an absolute address, not a section offset.
    #[inline]
    pub fn is_absolute(&self) -> bool {
        self.shndx == SHN_ABS
    }
}

/// One `SHT_RELA` entry (`r_info` split into symbol index and type).
#[derive(Clone, Copy)]
pub struct Rela {
    /// Offset of the location to patch, relative to the target section.
    pub offset: u64,
    /// Symbol table index.
    pub sym: u32,
    /// AArch64 relocation type.
    pub rtype: u32,
    /// Explicit addend.
    pub addend: i64,
}

// ---------------------------------------------------------------------------
// Self-test: the parser rejects each malformed header field
// ---------------------------------------------------------------------------

/// Check that header validation rejects the shapes it must reject.
///
/// A tiny, well-formed `ET_REL` image is built in a stack buffer and then
/// corrupted one field at a time; every violation must be reported.
pub fn selftest() -> bool {
    let mut image = [0u8; 128];
    image[0] = 0x7f;
    image[1] = b'E';
    image[2] = b'L';
    image[3] = b'F';
    image[4] = ELFCLASS64;
    image[5] = ELFDATA2LSB;
    image[6] = EV_CURRENT;
    image[16] = ET_REL as u8; // e_type
    image[18] = EM_AARCH64 as u8; // e_machine (183 = 0xb7)
    image[19] = 0;
    image[20] = 1; // e_version
    image[40] = 64; // e_shoff = 64
    image[58] = 64; // e_shentsize
    image[60] = 1; // e_shnum
    image[62] = 0; // e_shstrndx

    let mut ok = true;
    ok &= Elf::parse(&image).is_ok();

    let mut probe = image;
    probe[0] = 0;
    ok &= matches!(Elf::parse(&probe), Err(ElfError::BadMagic));

    let mut probe = image;
    probe[4] = 1; // ELFCLASS32
    ok &= matches!(Elf::parse(&probe), Err(ElfError::BadClass));

    let mut probe = image;
    probe[16] = 2; // ET_EXEC
    ok &= matches!(Elf::parse(&probe), Err(ElfError::NotRelocatable));

    let mut probe = image;
    probe[18] = 0x3e; // EM_X86_64
    ok &= matches!(Elf::parse(&probe), Err(ElfError::NotAarch64));

    let mut probe = image;
    probe[60] = 0; // e_shnum
    ok &= matches!(Elf::parse(&probe), Err(ElfError::BadSectionTable));

    ok &= matches!(Elf::parse(&image[..32]), Err(ElfError::TooSmall));

    ok
}
