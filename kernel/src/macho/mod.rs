//! Mach-O 64-bit header / segment parser and chained-fixups resolver.
//!
//! The layout constants and structure sizes come verbatim from
//! `macho_loader.jsonl` and `21_image_headers.jsonl`; this module reuses the
//! asserted `abi::structs` types. Parsing is bounds-checked and read-only;
//! relocation lives in [`fixups`].
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::*;
use crate::abi::structs::*;
use core::mem::size_of;

pub mod fat;
pub mod fixups;

/// Maximum number of load commands we walk before bailing (safety).
pub const MAX_LOAD_COMMANDS: u32 = 8192;

/// Parsed, borrowed view of a Mach-O image.
pub struct MachOImage<'a> {
    bytes: &'a [u8],
    pub header: MachHeader64,
}

/// Parsing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    TooShort,
    BadMagic(u32),
    NotArm64(u32),
    BadCommandTable,
    BadCommandSize,
    OutOfBounds,
    TooManyCommands,
}

/// A load-command iterator element.
pub struct RawCommand<'a> {
    pub cmd: u32,
    pub cmdsize: u32,
    pub data: &'a [u8],
}

impl<'a> MachOImage<'a> {
    /// Parse the Mach-O header (validates magic and CPU type).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        if bytes.len() < size_of::<MachHeader64>() {
            return Err(ParseError::TooShort);
        }
        // Read the header with a manual copy to avoid alignment assumptions.
        let header = read_struct::<MachHeader64>(bytes, 0).ok_or(ParseError::TooShort)?;
        if header.magic != MH_MAGIC_64 {
            return Err(ParseError::BadMagic(header.magic));
        }
        // cputype must be ARM64 (with the 64-bit ABI bit).
        if header.cputype != CPU_TYPE_ARM64 {
            return Err(ParseError::NotArm64(header.cputype));
        }
        Ok(Self { bytes, header })
    }

    #[inline]
    pub fn ncmds(&self) -> u32 {
        self.header.ncmds
    }

    #[inline]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Iterate load commands in order.
    pub fn commands(&self) -> LoadCommandIter<'a> {
        let start = size_of::<MachHeader64>();
        let end = start.saturating_add(self.header.sizeofcmds as usize);
        LoadCommandIter {
            bytes: self.bytes,
            off: start,
            end: end.min(self.bytes.len()),
            remaining: self.header.ncmds,
        }
    }

    /// Find a segment command by name (e.g. "__TEXT").
    pub fn find_segment(&self, name: &str) -> Option<SegmentCommand64> {
        for c in self.commands() {
            if c.cmd == LC_SEGMENT_64 {
                if let Some(seg) = read_struct::<SegmentCommand64>(c.data, 0) {
                    if seg.name() == name {
                        return Some(seg);
                    }
                }
            }
        }
        None
    }

    /// Locate LC_MAIN (entry point) if present.
    pub fn entry_point(&self) -> Option<EntryPointCommand> {
        for c in self.commands() {
            if c.cmd == LC_MAIN {
                return read_struct::<EntryPointCommand>(c.data, 0);
            }
        }
        None
    }

    /// Resolve the executable entry virtual address using the LC_MAIN rule:
    /// entry_vmaddr = __TEXT.vmaddr + entryoff.
    pub fn entry_vmaddr(&self) -> Option<u64> {
        let text = self.find_segment("__TEXT")?;
        let ep = self.entry_point()?;
        Some(text.vmaddr.wrapping_add(ep.entryoff))
    }

    /// Locate `LC_LOAD_DYLINKER` and return the dynamic-linker path it names.
    ///
    /// `dylinker_command.name` is an `lc_str`: a byte offset from the start of
    /// the command to a NUL-terminated string inside the same command.
    pub fn dylinker(&self) -> Option<&'a str> {
        for c in self.commands() {
            if c.cmd != LC_LOAD_DYLINKER {
                continue;
            }
            let lc = read_struct::<DylinkerCommand>(c.data, 0)?;
            let name_off = lc.name as usize;
            if name_off >= c.data.len() {
                return None;
            }
            let tail = &c.data[name_off..];
            let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            return core::str::from_utf8(&tail[..len]).ok();
        }
        None
    }

    /// Locate `LC_ID_DYLINKER` and return the path a linker names itself with.
    pub fn id_dylinker(&self) -> Option<&'a str> {
        for c in self.commands() {
            if c.cmd != LC_ID_DYLINKER {
                continue;
            }
            let lc = read_struct::<DylinkerCommand>(c.data, 0)?;
            let name_off = lc.name as usize;
            if name_off >= c.data.len() {
                return None;
            }
            let tail = &c.data[name_off..];
            let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            return core::str::from_utf8(&tail[..len]).ok();
        }
        None
    }

    /// Locate `LC_UNIXTHREAD` (or `LC_THREAD`) and decode its arm64 thread state.
    ///
    /// A dynamic linker carries its entry point here instead of an `LC_MAIN`:
    /// the command holds a `thread_command` header (cmd, cmdsize, flavor,
    /// count) followed by `count * 4` bytes of state. Only
    /// `ARM_THREAD_STATE64` (flavor 6, 68 words = 272 bytes) is accepted.
    pub fn unixthread(&self) -> Option<ArmThreadState64> {
        for c in self.commands() {
            if c.cmd != LC_UNIXTHREAD && c.cmd != LC_THREAD {
                continue;
            }
            let tc = read_struct::<UnixThreadCommand>(c.data, 0)?;
            if tc.flavor != ARM_THREAD_STATE64 || tc.count < ARM_THREAD_STATE64_COUNT {
                continue;
            }
            if let Some(state) = read_struct::<ArmThreadState64>(c.data, size_of::<UnixThreadCommand>()) {
                return Some(state);
            }
        }
        None
    }

    /// Entry point of any image kind: `LC_MAIN` (added to `__TEXT.vmaddr`) when
    /// present, otherwise the `LC_UNIXTHREAD` PC.
    ///
    /// A dylinker has no `LC_MAIN`, so its entry only comes from the thread
    /// state; an `MH_EXECUTE` normally has `LC_MAIN` only.
    pub fn entry_vmaddr_any(&self) -> Option<u64> {
        if let Some(vm) = self.entry_vmaddr() {
            return Some(vm);
        }
        self.unixthread().map(|t| t.pc)
    }

    /// Iterate `LC_SEGMENT_64` commands, yielding the parsed header plus the
    /// segment's *file-backed bytes* slice (`bytes[fileoff .. fileoff+filesize]`).
    ///
    /// This is the primary API for the loader: it gives the loader both the
    /// permission/address metadata and the raw contents to copy.
    pub fn iter_segments(&'a self) -> SegmentIter<'a> {
        SegmentIter { image: self, idx: 0 }
    }

    /// Return a segment header and its file data by name.
    pub fn segment_by_name(&'a self, name: &str) -> Option<(SegmentCommand64, &'a [u8])> {
        for (seg, data) in self.iter_segments() {
            if seg.name() == name {
                return Some((seg, data));
            }
        }
        None
    }

    /// Slice of the image file corresponding to a segment's file data.
    pub fn segment_file_data(&self, seg: &SegmentCommand64) -> Option<&'a [u8]> {
        let start = seg.fileoff as usize;
        let end = start.checked_add(seg.filesize as usize)?;
        if end > self.bytes.len() {
            return None;
        }
        Some(&self.bytes[start..end])
    }

    /// Locate LC_DYLD_CHAINED_FIXUPS and return its (dataoff, datasize).
    pub fn chained_fixups(&self) -> Option<LinkeditDataCommand> {
        for c in self.commands() {
            if c.cmd == LC_DYLD_CHAINED_FIXUPS {
                return read_struct::<LinkeditDataCommand>(c.data, 0);
            }
        }
        None
    }

    /// Parse the dyld chained-fixups header at `offset` within the image.
    pub fn chained_fixups_header(&self, offset: usize) -> Option<DyldChainedFixupsHeader> {
        read_struct::<DyldChainedFixupsHeader>(self.bytes, offset)
    }

    /// Iterate the section headers embedded in a specific segment command.
    ///
    /// The segment's command bytes are `bytes[off .. off+cmdsize]`; sections
    /// begin immediately after the 72-byte `segment_command_64` header. We walk
    /// commands in vitro to find the exact one matching `seg` (by matching cmd
    /// bytes), so multiple segments are handled correctly.
    pub fn sections(&self, seg: &SegmentCommand64) -> SectionIter<'a> {
        let base = size_of::<SegmentCommand64>();
        let total = seg.nsects as usize * size_of::<Section64>();
        // Find the command whose header bytes equal `seg`'s first 72 bytes.
        let mut off = size_of::<MachHeader64>();
        let end_marker = off.saturating_add(self.header.sizeofcmds as usize);
        while off + size_of::<LoadCommand>() <= end_marker && off < self.bytes.len() {
            let lc = match read_struct::<LoadCommand>(self.bytes, off) {
                Some(lc) => lc,
                None => break,
            };
            if lc.cmdsize < size_of::<LoadCommand>() as u32 {
                break;
            }
            let stop = off + lc.cmdsize as usize;
            if stop > self.bytes.len() {
                break;
            }
            if lc.cmd == LC_SEGMENT_64 {
                if let Some(cand) = read_struct::<SegmentCommand64>(self.bytes, off) {
                    // Compare identity fields to locate *this* segment command.
                    if cand.vmaddr == seg.vmaddr
                        && cand.fileoff == seg.fileoff
                        && cand.nsects == seg.nsects
                        && cand.segname == seg.segname
                    {
                        let cmd_bytes = &self.bytes[off..stop];
                        let section_end = (base + total).min(cmd_bytes.len());
                        return SectionIter {
                            bytes: cmd_bytes,
                            off: base,
                            end: section_end,
                            remaining: seg.nsects,
                        };
                    }
                }
            }
            off = stop;
        }
        SectionIter::empty()
    }

    /// Print a human-readable summary of the header and segments.
    pub fn describe(&self) {
        let h = &self.header;
        println!("  Mach-O header:");
        println!("    magic     = {:#010x}", h.magic);
        println!("    cputype   = {:#010x}", h.cputype);
        println!(
            "    cpusubtyp = {:#010x} (effective {:#x}, ptrauth={})",
            h.cpusubtype,
            crate::abi::macho::effective_cpusubtype(h.cpusubtype),
            crate::abi::macho::is_ptrauth(h.cpusubtype)
        );
        println!("    filetype  = {}", h.filetype);
        println!("    ncmds     = {}", h.ncmds);
        println!("    sizeofcmds= {}", h.sizeofcmds);
        println!("    flags     = {:#010x}", h.flags);
        let mut segs = 0u32;
        for c in self.commands() {
            if c.cmd == LC_SEGMENT_64 {
                if let Some(seg) = read_struct::<SegmentCommand64>(c.data, 0) {
                    segs += 1;
                    println!(
                        "    segment {:<16} vmaddr={:#x} vmsize={:#x} fileoff={:#x} nsects={} prot={}{}{}",
                        seg.name(),
                        seg.vmaddr,
                        seg.vmsize,
                        seg.fileoff,
                        seg.nsects,
                        if seg.initprot & VM_PROT_READ != 0 { 'r' } else { '-' },
                        if seg.initprot & VM_PROT_WRITE != 0 { 'w' } else { '-' },
                        if seg.initprot & VM_PROT_EXECUTE != 0 { 'x' } else { '-' },
                    );
                }
            }
        }
        println!("  ({} segment commands)", segs);
    }
}

/// Iterator over raw load commands.
pub struct LoadCommandIter<'a> {
    bytes: &'a [u8],
    off: usize,
    end: usize,
    remaining: u32,
}

impl<'a> Iterator for LoadCommandIter<'a> {
    type Item = RawCommand<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.off + size_of::<LoadCommand>() > self.end {
            return None;
        }
        let lc = read_struct::<LoadCommand>(self.bytes, self.off)?;
        if lc.cmdsize < size_of::<LoadCommand>() as u32 {
            return None;
        }
        let stop = self.off + lc.cmdsize as usize;
        if stop > self.bytes.len() {
            return None;
        }
        let data = &self.bytes[self.off..stop];
        self.off = stop;
        self.remaining -= 1;
        Some(RawCommand {
            cmd: lc.cmd,
            cmdsize: lc.cmdsize,
            data,
        })
    }
}

/// Iterator over `LC_SEGMENT_64` commands yielding `(header, file_data)`.
pub struct SegmentIter<'a> {
    image: &'a MachOImage<'a>,
    idx: u32,
}

impl<'a> Iterator for SegmentIter<'a> {
    type Item = (SegmentCommand64, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.image.header.ncmds {
            return None;
        }
        // Walk to the n-th command each call (simple, ncmds is small).
        let mut seen = 0u32;
        let mut off = size_of::<MachHeader64>();
        let end = off.saturating_add(self.image.header.sizeofcmds as usize);
        let bytes = self.image.bytes;
        while off + size_of::<LoadCommand>() <= end && off < bytes.len() {
            let lc = read_struct::<LoadCommand>(bytes, off)?;
            if lc.cmdsize < size_of::<LoadCommand>() as u32 {
                return None;
            }
            let stop = off + lc.cmdsize as usize;
            if stop > bytes.len() {
                return None;
            }
            if seen == self.idx {
                self.idx += 1;
                if lc.cmd == LC_SEGMENT_64 {
                    let seg = read_struct::<SegmentCommand64>(bytes, off)?;
                    let data = self.image.segment_file_data(&seg).unwrap_or(&[]);
                    return Some((seg, data));
                }
                // Non-segment command: skip and continue scanning.
                off = stop;
                continue;
            }
            seen += 1;
            off = stop;
        }
        None
    }
}

/// Iterator over section headers inside a segment command's byte slice.
pub struct SectionIter<'a> {
    bytes: &'a [u8],
    off: usize,
    end: usize,
    remaining: u32,
}

impl<'a> SectionIter<'a> {
    fn empty() -> Self {
        Self { bytes: &[], off: 0, end: 0, remaining: 0 }
    }
}

impl<'a> Iterator for SectionIter<'a> {
    type Item = Section64;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.off + size_of::<Section64>() > self.end {
            return None;
        }
        let s = read_struct::<Section64>(self.bytes, self.off)?;
        self.off += size_of::<Section64>();
        self.remaining -= 1;
        Some(s)
    }
}

/// Read a `T` from `bytes[off..]` with a memcpy (no alignment requirement).
pub fn read_struct<T: Copy>(bytes: &[u8], off: usize) -> Option<T> {
    let n = size_of::<T>();
    if off.checked_add(n)? > bytes.len() {
        return None;
    }
    // SAFETY: T is `Copy` and composed of plain-old-data; we copy from a
    // correctly-sized slice into an aligned local.
    let mut tmp = core::mem::MaybeUninit::<T>::uninit();
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr().add(off), tmp.as_mut_ptr() as *mut u8, n);
        Some(tmp.assume_init())
    }
}

/// Report the synthetic self-test (no real image is embedded; we parse a tiny
/// hand-built header to exercise the parser at boot).
pub fn selftest() {
    println!("> Mach-O: parser ready (LC_SEGMENT_64={:#x}, LC_MAIN={:#x}).", LC_SEGMENT_64, LC_MAIN);

    // Build a minimal in-memory Mach-O: header + one __TEXT segment + LC_MAIN.
    let mut img = [0u8; 32 + 72 + 24];
    write_struct(&mut img, 0, &MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: CPU_SUBTYPE_ARM64E | (CPU_SUBTYPE_ARM64_PTR_AUTH_MASK & 0x0f00_0000),
        filetype: MH_EXECUTE,
        ncmds: 2,
        sizeofcmds: (72 + 24) as u32,
        flags: MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE,
        reserved: 0,
    });
    let mut seg = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72,
        segname: [0; 16],
        vmaddr: 0x1_0000_0000,
        vmsize: 0x1000,
        fileoff: 0,
        filesize: 0x1000,
        maxprot: VM_PROT_READ | VM_PROT_EXECUTE,
        initprot: VM_PROT_READ | VM_PROT_EXECUTE,
        nsects: 0,
        flags: 0,
    };
    seg.segname[..6].copy_from_slice(b"__TEXT");
    write_struct(&mut img, 32, &seg);
    let ep = EntryPointCommand {
        cmd: LC_MAIN,
        cmdsize: 24,
        entryoff: 0x7c0,
        stacksize: 0,
    };
    write_struct(&mut img, 32 + 72, &ep);

    match MachOImage::parse(&img) {
        Ok(image) => {
            println!("> Mach-O: selftest parse OK, ncmds={}", image.ncmds());
            if let Some(vm) = image.entry_vmaddr() {
                println!("> Mach-O: entry_vmaddr = {:#x}", vm);
            }
        }
        Err(e) => {
            println!("> Mach-O: selftest parse FAILED: {:?}", e);
        }
    }
}

/// Write a POD struct into a byte buffer at `off`.
fn write_struct<T: Copy>(buf: &mut [u8], off: usize, v: &T) {
    let n = size_of::<T>();
    if off + n > buf.len() {
        return;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            v as *const T as *const u8,
            buf.as_mut_ptr().add(off),
            n,
        );
    }
}
