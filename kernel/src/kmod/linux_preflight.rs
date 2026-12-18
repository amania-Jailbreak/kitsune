//! Static, non-authorizing inspection of pinned Debian arm64-16k .ko shape.
//! Does not allocate mappings, resolve addresses, patch, or call any entry.
//! SPDX-License-Identifier: MIT OR Apache-2.0

use super::elf::*;

pub const VERMAGIC: &str = "6.12.117+deb13-arm64-16k SMP mod_unload modversions aarch64";
const MODULE_LAYOUT: &str = "module_layout";
const THIS: &str = ".gnu.linkonce.this_module";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject { Elf(ElfError), Limits, Layout, Vermagic, VersionTable, Relocation }
impl From<ElfError> for Reject { fn from(e: ElfError) -> Self { Self::Elf(e) } }

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report<'a> {
    pub imports: usize,
    pub unresolved: usize,
    pub example_unresolved: Option<&'a str>,
    pub unsupported_versions: usize,
    pub wrong_versions: usize,
    pub altinstructions: bool,
    pub jump_labels: bool,
    pub tracing: bool,
    pub module_parameters: bool,
    pub relocations: usize,
}
impl Report<'_> {
    /// Diagnostic status only; even a clean report does not authorize execution,
    /// attest a module hash/signature, or establish an implementation ABI.
    pub fn has_blockers(&self) -> bool {
        self.unresolved != 0 || self.unsupported_versions != 0 || self.wrong_versions != 0
            || self.altinstructions || self.jump_labels || self.tracing || self.module_parameters
    }
}

fn entry<'a>(elf: &Elf<'a>, s: &Symbol<'a>) -> Result<(), Reject> {
    if s.bind() != STB_GLOBAL || s.sym_type() != STT_FUNC || s.size == 0 || s.value % 4 != 0 {
        return Err(Reject::Layout);
    }
    let sec = elf.section(s.shndx as usize)?;
    if !sec.is_alloc() || !sec.is_exec() || sec.is_write() || sec.is_nobits()
        || !s.value.checked_add(s.size).is_some_and(|end| end <= sec.size)
    { return Err(Reject::Layout); }
    Ok(())
}

fn version(row: &[u8]) -> Result<(&str, u32), Reject> {
    let crc = u64::from_le_bytes(row[0..8].try_into().unwrap());
    let name = str_at(&row[8..], 0)?;
    if name.is_empty() || crc > u32::MAX as u64 { return Err(Reject::VersionTable); }
    Ok((name, crc as u32))
}

fn width(kind: u32) -> Option<u64> {
    match kind {
        R_AARCH64_ABS64 | R_AARCH64_PREL64 => Some(8),
        R_AARCH64_ADD_ABS_LO12_NC | R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_CALL26
        | R_AARCH64_LDST32_ABS_LO12_NC | R_AARCH64_LDST64_ABS_LO12_NC
        | R_AARCH64_LDST8_ABS_LO12_NC | R_AARCH64_PREL32 => Some(4),
        _ => None,
    }
}

/// Inspect an input already supplied as immutable bytes. A known name or even
/// a CRC match is only a precondition; the caller cannot use this as a loader.
pub fn inspect<'a>(data: &'a [u8], known_name: impl Fn(&str) -> bool,
                    implemented_crc: impl Fn(&str) -> Option<u32>) -> Result<Report<'a>, Reject> {
    if data.len() > 512 * 1024 { return Err(Reject::Limits); }
    let elf = Elf::parse(data)?;
    if elf.header.e_version != u32::from(EV_CURRENT) || elf.section_count() > 128 {
        return Err(Reject::Limits);
    }
    let mut r = Report::default();
    let (mut module, mut modinfo, mut versions, mut symtab) = (None, None, None, None);
    let mut bytes = 0u64;
    for i in 1..elf.section_count() {
        let s = elf.section(i)?;
        if s.sh_type == 9 { return Err(Reject::Relocation); } // SHT_REL (implicit addends)
        if s.is_alloc() {
            if s.is_exec() && s.is_write() || s.flags & 0x800 != 0 || s.addralign > 16384
                || (s.addralign != 0 && !s.addralign.is_power_of_two())
            { return Err(Reject::Layout); }
            bytes = bytes.checked_add(s.size).ok_or(Reject::Limits)?;
        }
        let destination = match s.name {
            THIS => &mut module,
            ".modinfo" => &mut modinfo,
            "__versions" => &mut versions,
            ".symtab" => &mut symtab,
            ".altinstructions" | ".altinstr_replacement" => { r.altinstructions |= s.size != 0; continue; }
            "__jump_table" | ".static_call_sites" => { r.jump_labels |= s.size != 0; continue; }
            "__mcount_loc" | ".text.ftrace_trampoline" | "__dyndbg" => { r.tracing |= s.size != 0; continue; }
            "__param" => { r.module_parameters |= s.size != 0; continue; }
            _ => continue,
        };
        if destination.replace(s).is_some() { return Err(Reject::Layout); }
    }
    if bytes > 4 * 1024 * 1024 { return Err(Reject::Limits); }
    let m = module.ok_or(Reject::Layout)?;
    if m.size != 1280 || m.addralign != 64 || !m.is_alloc() || !m.is_write()
        || m.is_exec() || m.sh_type != SHT_PROGBITS
    { return Err(Reject::Layout); }
    let info = modinfo.ok_or(Reject::Vermagic)?;
    let mut magic = info.data.split(|&b| b == 0).filter_map(|x| x.strip_prefix(b"vermagic="));
    if magic.next().map(|x| x.strip_suffix(b" ").unwrap_or(x)) != Some(VERMAGIC.as_bytes())
        || magic.next().is_some()
    { return Err(Reject::Vermagic); }

    let table = symtab.ok_or(Reject::Layout)?;
    if table.sh_type != SHT_SYMTAB || table.entsize != 24 || table.size % 24 != 0
        || table.entry_count() > 2048
    { return Err(Reject::Layout); }
    let strings = elf.linked_strtab(&table)?;
    let v = versions.ok_or(Reject::VersionTable)?;
    if v.sh_type != SHT_PROGBITS || !v.is_alloc() || v.is_exec()
        || v.size == 0 || v.size % 64 != 0 || v.size > 128 * 64
    { return Err(Reject::VersionTable); }
    let (mut init, mut exit, mut this) = (None, None, false);
    for i in 1..table.entry_count() {
        let symbol = elf.symbol(&table, strings, i)?;
        if symbol.is_undefined() && !symbol.name.is_empty() {
            r.imports += 1;
            if !known_name(symbol.name) {
                r.unresolved += 1;
                r.example_unresolved = r.example_unresolved.or(Some(symbol.name));
            }
            let mut found = false;
            for row in v.data.chunks_exact(64) {
                if version(row)?.0 == symbol.name { found = true; break; }
            }
            if !found { return Err(Reject::VersionTable); }
        } else if matches!(symbol.name, "init_module" | "cleanup_module") {
            entry(&elf, &symbol)?;
            let place = if symbol.name == "init_module" { &mut init } else { &mut exit };
            if place.replace(i as u32).is_some() { return Err(Reject::Layout); }
        } else if symbol.name == "__this_module" {
            if this || symbol.shndx as usize != m.index || symbol.value != 0
                || symbol.size != m.size || symbol.sym_type() != STT_OBJECT
            { return Err(Reject::Layout); }
            this = true;
        }
    }
    if !this || init.is_none() || exit.is_none() { return Err(Reject::Layout); }
    let mut layout_crc = false;
    for (i, row) in v.data.chunks_exact(64).enumerate() {
        let (name, crc) = version(row)?;
        for previous in v.data[..i * 64].chunks_exact(64) {
            if version(previous)?.0 == name { return Err(Reject::VersionTable); }
        }
        if name == MODULE_LAYOUT { layout_crc = true; }
        match implemented_crc(name) {
            None => r.unsupported_versions += 1,
            Some(known) if known != crc => r.wrong_versions += 1,
            Some(_) => {}
        }
    }
    if !layout_crc || v.data.len() / 64 != r.imports + 1 {
        return Err(Reject::VersionTable);
    }

    let (mut init_rela, mut exit_rela) = (false, false);
    for i in 1..elf.section_count() {
        let s = elf.section(i)?;
        if s.sh_type != SHT_RELA { continue; }
        if s.link as usize != table.index || s.entsize != 24 || s.size % 24 != 0 {
            return Err(Reject::Relocation);
        }
        let target = elf.section(s.info as usize)?;
        if !target.is_alloc() { continue; }
        for j in 0..s.entry_count() {
            let rel = elf.rela(&s, j)?;
            r.relocations += 1;
            if r.relocations > 8192 || rel.sym as usize >= table.entry_count()
                || !rel.offset.checked_add(width(rel.rtype).ok_or(Reject::Relocation)?)
                    .is_some_and(|off| off <= target.size)
            { return Err(Reject::Relocation); }
            if target.index == m.index {
                if rel.rtype != R_AARCH64_ABS64 || rel.addend != 0 { return Err(Reject::Layout); }
                match rel.offset {
                    312 if Some(rel.sym) == init && !init_rela => init_rela = true,
                    1192 if Some(rel.sym) == exit && !exit_rela => exit_rela = true,
                    _ => return Err(Reject::Layout),
                }
            }
        }
    }
    if !init_rela || !exit_rela { return Err(Reject::Layout); }
    Ok(r)
}
